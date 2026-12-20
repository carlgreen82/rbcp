//! Wire protocol messages.
//!
//! Every decrypted frame starts with a one-byte type:
//! * `T_CTRL` – a JSON-encoded [`Msg`] (control connection only)
//! * `T_DATA` – `[u32 file id][u64 offset][payload…]` (data connections)
//! * `T_DATA_Z` – `[u32 file id][u64 offset][u32 raw length][zstd frame…]`
//! * `T_END`  – sender has no more blocks for this data connection

use crate::crypto::SecureConn;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

pub const PROTO_VERSION: u32 = 1;
pub const T_CTRL: u8 = 0;
pub const T_DATA: u8 = 1;
pub const T_END: u8 = 2;
pub const T_DATA_Z: u8 = 3;
pub const DATA_HDR: usize = 1 + 4 + 8;
pub const DATA_Z_HDR: usize = 1 + 4 + 8 + 4;
/// Feature names advertised in `Welcome`.
pub const FEATURE_ZSTD: &str = "zstd";

/// Features this build supports.
pub fn local_features() -> Vec<String> {
    let mut f = Vec::new();
    if cfg!(feature = "zstd") {
        f.push(FEATURE_ZSTD.to_string());
    }
    f
}
/// Manifest / plan messages are split into batches of this many entries.
pub const BATCH: usize = 5000;

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// Client sends files to the server.
    Push,
    /// Client fetches files from the server.
    Pull,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct XferOpts {
    pub streams: u32,
    pub block_size: u64,
    pub recursive: bool,
    pub resume: bool,
    pub verify: bool,
    pub preserve: bool,
    pub follow_links: bool,
    /// Bytes per second, 0 = unlimited. Enforced by the sending side.
    pub rate_limit: u64,
    /// fsync partial files before recording progress (crash-safe resume).
    #[serde(default = "default_true")]
    pub sync: bool,
    /// zstd level for data blocks; 0 = no compression.
    #[serde(default)]
    pub compress: i32,
}

fn default_true() -> bool {
    true
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Request {
    pub op: Op,
    /// Pull: paths on the server to fetch.
    pub sources: Vec<String>,
    /// Push: destination path on the server.
    pub dest: String,
    /// True when the user wrote the destination with a trailing separator.
    pub dest_is_dir: bool,
    pub opts: XferOpts,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Dir,
    File,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Entry {
    pub id: u32,
    /// Relative path using `/` separators, first component is the source's name.
    pub path: String,
    pub kind: Kind,
    pub size: u64,
    pub mtime: i64,
    pub mtime_nsec: u32,
    pub mode: u32,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct FilePlan {
    pub id: u32,
    /// Half-open ranges of block indices the receiver still needs.
    pub ranges: Vec<(u64, u64)>,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "t")]
pub enum Msg {
    OpenControl { version: u32 },
    OpenData { session: String, index: u32 },
    Welcome {
        session: String,
        version: u32,
        software: String,
        #[serde(default)]
        features: Vec<String>,
    },
    Request(Request),
    Ack,
    Manifest { entries: Vec<Entry>, more: bool },
    Plan { files: Vec<FilePlan>, more: bool },
    Hashes { hashes: Vec<(u32, String)> },
    Done { errors: Vec<String> },
    Error { message: String },
}

pub fn send_msg(conn: &mut SecureConn, msg: &Msg) -> Result<()> {
    let mut buf = Vec::with_capacity(256);
    buf.push(T_CTRL);
    serde_json::to_writer(&mut buf, msg)?;
    conn.send_buf(&mut buf)?;
    conn.flush()
}

/// Receive a control message. A remote `Error` message becomes an `Err`.
pub fn recv_msg(conn: &mut SecureConn) -> Result<Msg> {
    let mut buf = Vec::new();
    conn.recv_into(&mut buf)?;
    if buf.first() != Some(&T_CTRL) {
        bail!("protocol error: expected control message");
    }
    let msg: Msg = serde_json::from_slice(&buf[1..]).context("protocol error: bad control message")?;
    if let Msg::Error { message } = msg {
        bail!("remote: {message}");
    }
    Ok(msg)
}
