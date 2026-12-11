// std types are just re-exports of alloc/core types. Conditional compilation is not necessary here,
// and it allows clean compilation even with no features enabled.
use {
    alloc::string::String,
    alloc::vec::Vec,
};
use fortanix_vme_abi::{self, ErrorKind, Request, Response, Addr};
use vsock::{VsockStream, VsockListener};

use crate::Error;
use crate::connection_info::ConnectionInfo;
use crate::platform::ClientPlatform;

/// A raw file descriptor. Same type as `std::os::fd::RawFd`.
pub type RawFd = libc::c_int;

/// The byte stream to the runner. Implemented for the vsock stream; tests
/// implement it for an in-memory fake.
pub(crate) trait Transport {
    fn write_all(&mut self, buf: &[u8]) -> Result<(), Error>;
    fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), Error>;
}

impl Transport for VsockStream<ClientPlatform> {
    fn write_all(&mut self, buf: &[u8]) -> Result<(), Error> {
        VsockStream::write_all(&*self, buf).map(|_| ()).map_err(Error::from)
    }
    fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        VsockStream::read_exact(&*self, buf).map_err(Error::from)
    }
}

/// A handle to the enclave runner.
///
/// Each method sends one request to the runner's command server and waits for
/// its reply. A `Client` holds no connection between calls, so creating one
/// does not contact the runner, and errors from reaching the runner are
/// returned by the method calls.
///
/// [`Client::default()`] talks to the runner on its standard port,
/// [`fortanix_vme_abi::SERVER_PORT`]. Use [`Client::new`] for another port.
#[derive(Clone, Debug)]
pub struct Client {
    port: u32,
}

impl Default for Client {
    /// A client for the runner's standard command port,
    /// [`fortanix_vme_abi::SERVER_PORT`].
    fn default() -> Self {
        Client::new(fortanix_vme_abi::SERVER_PORT)
    }
}

impl Client {
    /// Client for a runner listening on vsock `port`.
    pub fn new(port: u32) -> Self {
        Client { port }
    }

    /// Connects the runner to `addr` (`"host:port"`) and returns a vsock stream
    /// that the runner forwards to it.
    ///
    /// The caller owns the returned fd. Call
    /// [`close_connection`](Self::close_connection) before closing it.
    pub fn open_proxy_connection(&self, addr: impl Into<String>) -> Result<(RawFd, ConnectionInfo), Error> {
        let reply = Connection::open(self.port)?.request(&Request::Connect { addr: addr.into() })?;
        let Response::Connected { proxy_port, local, peer } = reply else {
            return Err(Error::IoError(ErrorKind::InvalidData));
        };

        let proxy = connect(proxy_port)?;
        let enclave_port = proxy.local_addr()?.port();
        Ok((
            proxy.into_raw_fd(), 
            ConnectionInfo::new_stream_info(enclave_port, local, peer)
        ))
    }

    /// Bind a TCP socket in the runner to the specified address. Returns a vsock
    /// listener for the connections forwarded by the runner.
    ///
    /// Use [`accept`](Self::accept) to wait for a connection. The caller owns
    /// the returned fd. Call [`close_connection`](Self::close_connection) before
    /// closing it.
    pub fn bind_socket(&self, addr: impl Into<String>) -> Result<(RawFd, ConnectionInfo), Error> {
        // Start listener socket within enclave, waiting for incoming connections from enclave
        // runner
        let listener = VsockListener::<ClientPlatform>::bind_with_cid(vsock::VMADDR_CID_ANY)?;
        let enclave_port = listener.local_addr()?.port();

        // Tell runner to start listening on the specified address and forward traffic to the
        // specified port
        let bind = Request::Bind { addr: addr.into(), enclave_port };
        let Response::Bound { local } = Connection::open(self.port)?.request(&bind)? else {
            return Err(Error::IoError(ErrorKind::InvalidData));
        };
        Ok((
            listener.into_raw_fd(),
            ConnectionInfo::new_listener_info(local, enclave_port)
        ))
    }

    /// Waits for a TCP connection on the listener at `enclave_port` (see
    /// [`bind_socket`](Self::bind_socket)).
    ///
    /// Returns the local and peer TCP addresses, and the runner's vsock port.
    /// After replying, the runner connects to the listener from that port, so
    /// accept the connection on the listener fd.
    pub fn accept(&self, enclave_port: u32) -> Result<(Addr, Addr, u32), Error> {
        let accept = Request::Accept { enclave_port };
        match Connection::open(self.port)?.request(&accept)? {
            Response::IncomingConnection { local, peer, proxy_port } => Ok((local, peer, proxy_port)),
            _ => Err(Error::IoError(ErrorKind::InvalidData)),
        }
    }

    /// Tells the runner to close the listener or connection on `enclave_port`.
    ///
    /// This doesn't close the enclave's fd. Close it afterwards, so the port
    /// isn't reused while the runner still has it.
    pub fn close_connection(&self, enclave_port: u32) -> Result<(), Error> {
        match Connection::open(self.port)?.request(&Request::Close { enclave_port })? {
            Response::Closed => Ok(()),
            _ => Err(Error::IoError(ErrorKind::InvalidData)),
        }
    }

    /// Returns the enclave's command-line arguments.
    pub fn args(&self) -> Result<Vec<String>, Error> {
        match Connection::open(self.port)?.request(&Request::Init)? {
            Response::Init { args } => Ok(args),
            _ => Err(Error::IoError(ErrorKind::InvalidData)),
        }
    }

    /// Asks the runner to exit with `code`, then exits the enclave, even if the
    /// runner can't be reached.
    pub fn exit(&self, code: i32) -> ! {
        let _ = Connection::open(self.port)
            .and_then(|conn| conn.send(&Request::Exit { code }));

        // Failed to connect to the runner, stop the enclave anyway
        // SAFETY: `exit` has no preconditions.
        unsafe { libc::exit(code as libc::c_int) }
    }
}

/// A connection to the runner's command server. The runner handles one request
/// per connection, so `request` and `send` consume it.
struct Connection {
    stream: VsockStream<ClientPlatform>,
}

impl Connection {
    fn open(port: u32) -> Result<Self, Error> {
        Ok(Connection { stream: connect(port)? })
    }

    /// Sends `req` and waits for the reply.
    fn request(mut self, req: &Request) -> Result<Response, Error> {
        send_request(&mut self.stream, req)?;
        receive_response(&mut self.stream)
    }

    /// Sends `req` without waiting for a reply (the runner doesn't answer `Exit`).
    fn send(mut self, req: &Request) -> Result<(), Error> {
        send_request(&mut self.stream, req)
    }
}

/// Establishes a VSock connection to the enclave runner on the given port.
///
/// Tries the conventional host CID first, followed by the local CID
/// for local execution and debugging. Falls back to the AWS Nitro
/// parent CID to support Nitro Enclaves.
///
/// The connection order preserves compatibility with existing
/// non-Nitro environments.
///
fn connect(port: u32) -> Result<VsockStream<ClientPlatform>, Error> {
    const AWS_NITRO_PARENT_CID: u32 = 3;

    let host_error = match VsockStream::connect_with_cid_port(
        vsock::VMADDR_CID_HOST,
        port,
    ) {
        Ok(stream) => return Ok(stream),
        Err(err) => err,
    };

    for cid in [vsock::VMADDR_CID_LOCAL, AWS_NITRO_PARENT_CID] {
        if let Ok(stream) = VsockStream::connect_with_cid_port(cid, port) {
            return Ok(stream);
        }
    }

    Err(host_error.into())
}

/// Writes `req` as one frame: the body length as a little-endian `usize`, then
/// the CBOR body. Same framing as the runner's `ClientConnection`.
pub(crate) fn send_request<S: Transport>(stream: &mut S, req: &Request) -> Result<(), Error> {
    let req: Vec<u8> = serde_cbor::ser::to_vec(req)
        .map_err(|_e| Error::SerializationError)?;
    stream.write_all(&req.len().to_le_bytes())?;
    stream.write_all(req.as_slice())?;
    Ok(())
}

/// Reads one frame and decodes it. A `Response::Failed` becomes an `Err`.
pub(crate) fn receive_response<S: Transport>(stream: &mut S) -> Result<Response, Error> {
    let mut size = [0u8; usize::BITS as usize / 8];
    stream.read_exact(&mut size[..])?;
    let size = usize::from_le_bytes(size);

    let mut resp = Vec::new();
    resp.resize(size, 0);
    stream.read_exact(&mut resp[..])?;
    let resp = serde_cbor::from_slice(&resp)
        .map_err(|_| Error::DeserializationError)?;

    match resp {
        fortanix_vme_abi::Response::Failed(fortanix_vme_abi::Error::Command(kind)) => {
            Err(Error::IoError(kind))
        }
        fortanix_vme_abi::Response::Failed(fortanix_vme_abi::Error::SystemError(errno)) => {
            Err(Error::SystemError(errno))
        }
        fortanix_vme_abi::Response::Failed(e) => Err(Error::Other(alloc::format!("{:?}", e))),
        other => Ok(other),
    }
}
