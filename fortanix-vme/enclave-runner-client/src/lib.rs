//! Client for the Fortanix VME enclave runner's command protocol.
//!
//! Code inside a fortanixvme enclave has no network stack of its own. It asks
//! the enclave runner on the parent VM to open TCP connections, listen on ports
//! and pass in the enclave's arguments. Requests go over vsock to the runner at
//! [`fortanix_vme_abi::SERVER_PORT`] by default. Each one is a CBOR-encoded
//! [`fortanix_vme_abi::Request`] sent as one length-prefixed frame.
//!
//! The client tries `VMADDR_CID_HOST` first and falls back to `VMADDR_CID_LOCAL`,
//! so it also works with a runner on the same host (for debugging and simulation).
//! As last resort, it also tries `AWS_NITRO_PARENT_CID` (CID 3), specific to Nitro.
//!
//! The runner handles **one request per connection**: a [`Client`] creates a new
//! connection for each request, so the same client can be reused.
//!
//! # Features
//! - `std` (default): uses `std` to read `errno`.
//! - `alloc`: `no_std` build that reads `errno` through `libc`.
//! - `rustc-dep-of-std`: for building as a dependency of the `fortanix/rust` std.

#![no_std]
#![warn(missing_docs)]

#[cfg(feature="std")]
extern crate std;
#[cfg_attr(feature = "rustc-dep-of-std", allow(unused_extern_crates))]
extern crate alloc;

use core::fmt::{Display, Error as FmtError, Formatter};
use alloc::string::{String, ToString};

mod platform;

mod connection_info;
pub use connection_info::*;

mod client;
pub use client::*;

pub use fortanix_vme_abi::{Addr, ErrorKind as IoError};

/// Errors returned by this crate.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// An argument is not valid, for example a reserved vsock port or a wrong
    /// address type.
    InvalidInput,
    /// A system call failed with this `errno`. The call is either a local
    /// socket call or one made by the runner, which sends its `errno` back.
    SystemError(i32),
    /// An I/O error. Either the runner failed the command with this kind (for
    /// example [`IoError::ConnectionRefused`] when the remote server refuses
    /// the connection), the runner sent a reply of the wrong type
    /// ([`IoError::InvalidData`]), or the vsock connection closed or stopped
    /// accepting data ([`IoError::UnexpectedEof`], [`IoError::WriteZero`]).
    IoError(IoError),
    /// The request could not be encoded as CBOR.
    SerializationError,
    /// The runner's reply could not be decoded as a
    /// [`Response`](fortanix_vme_abi::Response).
    DeserializationError,
    /// Any other error, with a description. Used for runner errors that have no
    /// variant of their own (such as `ConnectionNotFound`), formatted with
    /// `Debug`, and for vsock failing to get random bytes for a port number.
    Other(String),
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), FmtError> {
        match self {
            Error::InvalidInput => write!(f, "invalid input"),
            Error::SystemError(errno) => write!(f, "system error {}", errno),
            Error::IoError(error) => write!(f, "I/O error: {:?}", error),
            Error::SerializationError => write!(f, "serialization error"),
            Error::DeserializationError => write!(f, "deserialization error"),
            Error::Other(reason) => write!(f, "{}", reason),
        }
    }
}

impl From<vsock::Error> for Error {
    fn from(err: vsock::Error) -> Error {
        match err {
            vsock::Error::EntropyError => {
                Error::Other("EntropyError".to_string())
            }
            vsock::Error::ReservedPort => {
                Error::InvalidInput
            }
            vsock::Error::SystemError(errno) => Error::SystemError(errno),
            vsock::Error::WrongAddressType => {
                Error::InvalidInput
            }
            vsock::Error::ZeroDurationTimeout => {
                Error::InvalidInput
            }
            vsock::Error::WriteAllEof => {
                Error::IoError(IoError::WriteZero)
            }
            vsock::Error::UnexpectedEof => {
                Error::IoError(IoError::UnexpectedEof)
            }
        }
    }
}

#[cfg(test)]
mod test;
