//! The serde implementations for fortanix-vme-abi are generated at build time
//! using the fortanix-vme-abi-codegen crate. See its README file for more
//! information.

include!(concat!(env!("OUT_DIR"), "/generated.rs"));
