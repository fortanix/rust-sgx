use fortanix_vme_abi::{Addr};

/// What the enclave knows about a TCP socket that the runner holds for it.
///
/// Returned by [`Client::open_proxy_connection`](crate::Client::open_proxy_connection)
/// and [`Client::bind_socket`](crate::Client::bind_socket).
#[derive(Clone, Debug)]
pub enum ConnectionInfo {
    /// A TCP listener in the runner, which forwards incoming connections to a
    /// vsock listener in the enclave.
    Listener {
        /// The vsock port the enclave is listening on to receive connections from the runner
        enclave_port: u32,
        /// The local address (of the runner) the socket is bound to
        local: Addr,
    },
    /// A TCP connection in the runner, forwarded over a vsock stream to the
    /// enclave.
    Stream {
        /// The vsock port the enclave is using to communicate with the runner
        enclave_port: u32,
        /// The local address the socket is bound to.
        local: Addr,
        /// The peer the socket is connected to.
        peer: Addr,
    },
}

impl ConnectionInfo {
    /// Creates a [`ConnectionInfo::Stream`].
    pub fn new_stream_info(
        enclave_port: u32,
        local: Addr,
        peer: Addr,
    ) -> Self {
        ConnectionInfo::Stream { enclave_port, local, peer }
    }

    /// Creates a [`ConnectionInfo::Listener`].
    pub fn new_listener_info(
        local: Addr,
        enclave_port: u32,
    ) -> Self {
        ConnectionInfo::Listener { enclave_port, local }
    }

    /// Returns the enclave's vsock port for this listener or stream. The
    /// runner uses this port to identify it, for example in
    /// [`Client::accept`](crate::Client::accept) and
    /// [`Client::close_connection`](crate::Client::close_connection).
    pub fn enclave_port(&self) -> u32 {
        match self {
            ConnectionInfo::Listener { enclave_port, .. } => *enclave_port,
            ConnectionInfo::Stream { enclave_port, .. } => *enclave_port,
        }
    }
}
