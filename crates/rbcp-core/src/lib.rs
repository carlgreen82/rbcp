//! rbcp-core: the transfer engine shared by the `rbcp` client and the
//! `rbcpd` server: wire protocol, encryption, parallel sender/receiver,
//! resume, compression and the QUIC transport.

pub mod crypto;
pub mod fsutil;
pub mod proto;
#[cfg(feature = "quic")]
pub mod quic;
pub mod session;
pub mod transfer;

/// Software version, shared by all rbcp programs.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
