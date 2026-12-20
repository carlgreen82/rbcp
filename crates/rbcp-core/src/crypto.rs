//! Authenticated, encrypted framing over TCP.
//!
//! Every connection starts with a tiny handshake in which each side sends a
//! magic string plus a fresh 32-byte random salt. Two per-direction keys are
//! then derived from the 32-byte pre-shared session key and both salts using
//! keyed BLAKE3. All subsequent traffic is framed as
//!
//! ```text
//! [u32 BE length][ChaCha20-Poly1305 ciphertext][16-byte tag]
//! ```
//!
//! with a 96-bit nonce made from a per-direction counter. Because both sides
//! contribute randomness to the keys, recorded traffic cannot be replayed, and
//! a peer that doesn't know the session key cannot produce a single valid frame.
//!
//! Over QUIC the stream is already protected by TLS 1.3, so frames are sent
//! without the extra AEAD layer (`[u32 BE length][payload]`). Instead, each
//! side proves knowledge of the session key by sending a keyed-BLAKE3 MAC of
//! the TLS session's exported keying material ("channel binding"). A
//! man-in-the-middle terminating TLS would see different exporter values on
//! each leg and cannot forge either proof without the key.

use anyhow::{Context, Result, anyhow, bail};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use std::io::{self, BufReader, BufWriter, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

pub const KEY_LEN: usize = 32;
pub type Key = [u8; KEY_LEN];
/// Identifies a per-session key issued by a multi-user server. Not secret:
/// the key it names is what authenticates the connection.
pub type TicketId = [u8; 16];
/// Maps an incoming connection's ticket (or `None` for a pre-shared key) to
/// the key that connection must prove it holds.
pub type KeyResolver<'a> = &'a (dyn Fn(Option<&TicketId>) -> Option<Key> + Sync);

fn peer_name(stream: &TcpStream) -> String {
    stream.peer_addr().map(|a| a.to_string()).unwrap_or_else(|_| "unknown peer".into())
}

fn set_handshake_timeouts(stream: &TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))
}

const MAGIC: &[u8; 8] = b"RBCP/v1\n";
/// Hello for a client presenting a ticket (multi-user servers).
const MAGIC_TICKET: &[u8; 8] = b"RBCP/T1\n";
#[cfg_attr(not(feature = "quic"), allow(dead_code))]
const MAGIC_BOUND_TICKET: &[u8; 8] = b"RBCPQT1\n";
#[cfg_attr(not(feature = "quic"), allow(dead_code))]
const MAGIC_BOUND: &[u8; 8] = b"RBCPQ/1\n";
const SALT_LEN: usize = 32;
const TAG_LEN: usize = 16;
/// Largest frame accepted once a connection is established (max block + headers).
pub const MAX_FRAME: usize = (64 << 20) + 4096;
/// Frames before the first authenticated message are kept small so that an
/// unauthenticated peer can't make us allocate large buffers.
const HANDSHAKE_MAX_FRAME: usize = 64 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("operating system RNG unavailable");
    b
}

pub fn parse_key(s: &str) -> Result<Key> {
    let v = hex::decode(s.trim()).context("session key must be hex encoded")?;
    v.try_into()
        .map_err(|_| anyhow!("session key must be 32 bytes (64 hex characters)"))
}

/// Sending half of a transport stream.
pub trait TxHalf: Write + Send {
    /// Signal end-of-stream and wait (bounded) until the peer has the data.
    fn finish(&mut self) {}
    /// Remove handshake timeouts.
    fn clear_timeouts(&self) -> io::Result<()> {
        Ok(())
    }
}

impl TxHalf for TcpStream {
    fn clear_timeouts(&self) -> io::Result<()> {
        self.set_read_timeout(None)?;
        self.set_write_timeout(None)
    }
}

struct Ciphers {
    tx: ChaCha20Poly1305,
    rx: ChaCha20Poly1305,
}

pub struct SecureConn {
    reader: BufReader<Box<dyn Read + Send>>,
    writer: BufWriter<Box<dyn TxHalf>>,
    /// `None` when the transport itself is encrypted (QUIC/TLS).
    cipher: Option<Ciphers>,
    tx_ctr: u64,
    rx_ctr: u64,
    max_frame: usize,
    peer: String,
}

impl SecureConn {
    /// Client side of the TCP handshake. With a `ticket`, the server looks the
    /// session key up by that id (multi-user servers such as rbcpd); without
    /// one, both ends share a single pre-agreed key.
    pub fn tcp_client(stream: TcpStream, key: &Key, ticket: Option<&TicketId>) -> Result<Self> {
        let peer = peer_name(&stream);
        set_handshake_timeouts(&stream)?;
        let my_salt: [u8; SALT_LEN] = random_bytes();
        let mut hello = Vec::with_capacity(8 + SALT_LEN + 16);
        hello.extend_from_slice(if ticket.is_some() { MAGIC_TICKET } else { MAGIC });
        hello.extend_from_slice(&my_salt);
        if let Some(t) = ticket {
            hello.extend_from_slice(t);
        }
        (&stream).write_all(&hello).context("handshake: send failed")?;
        let mut theirs = [0u8; 8 + SALT_LEN];
        (&stream)
            .read_exact(&mut theirs)
            .with_context(|| format!("handshake with {peer}: connection closed"))?;
        if &theirs[..8] != MAGIC {
            bail!("handshake with {peer}: not an rbcp endpoint, or incompatible protocol version");
        }
        let peer_salt: [u8; SALT_LEN] = theirs[8..].try_into().unwrap();
        Self::tcp_finish(stream, key, &my_salt, &peer_salt, true, peer)
    }

    /// Server side of the TCP handshake. `resolve` maps the client's ticket
    /// (or `None` for a pre-shared key) to the session key. Returns the
    /// connection and the ticket it used.
    pub fn tcp_server(stream: TcpStream, resolve: KeyResolver) -> Result<(Self, Option<TicketId>)> {
        let peer = peer_name(&stream);
        set_handshake_timeouts(&stream)?;
        let my_salt: [u8; SALT_LEN] = random_bytes();
        let mut hello = [0u8; 8 + SALT_LEN];
        hello[..8].copy_from_slice(MAGIC);
        hello[8..].copy_from_slice(&my_salt);
        (&stream).write_all(&hello).context("handshake: send failed")?;

        let mut magic = [0u8; 8];
        (&stream)
            .read_exact(&mut magic)
            .with_context(|| format!("handshake with {peer}: connection closed"))?;
        let ticketed = match &magic {
            m if m == MAGIC => false,
            m if m == MAGIC_TICKET => true,
            _ => bail!("handshake with {peer}: not an rbcp endpoint, or incompatible protocol version"),
        };
        let mut peer_salt = [0u8; SALT_LEN];
        (&stream).read_exact(&mut peer_salt)?;
        let ticket = if ticketed {
            let mut t = [0u8; 16];
            (&stream).read_exact(&mut t)?;
            Some(t)
        } else {
            None
        };
        let key = resolve(ticket.as_ref())
            .ok_or_else(|| anyhow!("handshake with {peer}: unknown or expired ticket"))?;
        let conn = Self::tcp_finish(stream, &key, &my_salt, &peer_salt, false, peer)?;
        Ok((conn, ticket))
    }

    fn tcp_finish(
        stream: TcpStream,
        key: &Key,
        my_salt: &[u8; SALT_LEN],
        peer_salt: &[u8; SALT_LEN],
        initiator: bool,
        peer: String,
    ) -> Result<Self> {
        let (salt_i, salt_r) = if initiator { (my_salt, peer_salt) } else { (peer_salt, my_salt) };
        let derive = |label: &[u8]| -> [u8; 32] {
            let mut h = blake3::Hasher::new_keyed(key);
            h.update(label);
            h.update(salt_i);
            h.update(salt_r);
            *h.finalize().as_bytes()
        };
        let k_i2r = derive(b"rbcp v1 key initiator->responder");
        let k_r2i = derive(b"rbcp v1 key responder->initiator");
        let (ktx, krx) = if initiator { (k_i2r, k_r2i) } else { (k_r2i, k_i2r) };

        let _ = socket2::SockRef::from(&stream).set_keepalive(true);
        let rd: Box<dyn Read + Send> = Box::new(stream.try_clone()?);
        let wr: Box<dyn TxHalf> = Box::new(stream);
        Ok(Self {
            reader: BufReader::with_capacity(256 * 1024, rd),
            writer: BufWriter::with_capacity(256 * 1024, wr),
            cipher: Some(Ciphers {
                tx: ChaCha20Poly1305::new_from_slice(&ktx).expect("32-byte key"),
                rx: ChaCha20Poly1305::new_from_slice(&krx).expect("32-byte key"),
            }),
            tx_ctr: 0,
            rx_ctr: 0,
            max_frame: HANDSHAKE_MAX_FRAME,
            peer,
        })
    }

    fn proof(key: &Key, binding: &[u8; 32], role: &[u8]) -> blake3::Hash {
        let mut h = blake3::Hasher::new_keyed(key);
        h.update(b"rbcp quic channel binding v1 ");
        h.update(role);
        h.update(binding);
        h.finalize()
    }

    fn bound_conn(tx: Box<dyn TxHalf>, rx: Box<dyn Read + Send>, peer: String) -> Self {
        Self {
            reader: BufReader::with_capacity(256 * 1024, rx),
            writer: BufWriter::with_capacity(256 * 1024, tx),
            cipher: None,
            tx_ctr: 0,
            rx_ctr: 0,
            max_frame: HANDSHAKE_MAX_FRAME,
            peer,
        }
    }

    /// Client side of channel binding on an already-encrypted transport
    /// (QUIC/TLS): send our proof (and ticket), then check the server's.
    #[cfg_attr(not(feature = "quic"), allow(dead_code))]
    pub fn channel_bound_client(
        tx: Box<dyn TxHalf>,
        rx: Box<dyn Read + Send>,
        binding: &[u8; 32],
        key: &Key,
        ticket: Option<&TicketId>,
        peer: String,
    ) -> Result<Self> {
        let mut conn = Self::bound_conn(tx, rx, peer);
        let mut hello = Vec::with_capacity(8 + 16 + 32);
        hello.extend_from_slice(if ticket.is_some() { MAGIC_BOUND_TICKET } else { MAGIC_BOUND });
        if let Some(t) = ticket {
            hello.extend_from_slice(t);
        }
        hello.extend_from_slice(Self::proof(key, binding, b"client").as_bytes());
        conn.writer.write_all(&hello)?;
        conn.writer.flush()?;
        let mut got = [0u8; 8 + 32];
        conn.reader
            .read_exact(&mut got)
            .with_context(|| format!("handshake with {}: connection closed (wrong key or expired ticket?)", conn.peer))?;
        if &got[..8] != MAGIC_BOUND {
            bail!("handshake with {}: not an rbcp endpoint, or incompatible protocol version", conn.peer);
        }
        // blake3::Hash comparison is constant-time.
        if blake3::Hash::from_bytes(got[8..].try_into().unwrap()) != Self::proof(key, binding, b"server") {
            bail!("authentication failed for {} (wrong session key, or connection intercepted)", conn.peer);
        }
        Ok(conn)
    }

    /// Server side of channel binding: read and check the client's proof
    /// first, and only then reveal ours.
    #[cfg_attr(not(feature = "quic"), allow(dead_code))]
    pub fn channel_bound_server(
        tx: Box<dyn TxHalf>,
        rx: Box<dyn Read + Send>,
        binding: &[u8; 32],
        resolve: KeyResolver,
        peer: String,
    ) -> Result<(Self, Option<TicketId>)> {
        let mut conn = Self::bound_conn(tx, rx, peer);
        let mut magic = [0u8; 8];
        conn.reader
            .read_exact(&mut magic)
            .with_context(|| format!("handshake with {}: connection closed", conn.peer))?;
        let ticket = match &magic {
            m if m == MAGIC_BOUND => None,
            m if m == MAGIC_BOUND_TICKET => {
                let mut t = [0u8; 16];
                conn.reader.read_exact(&mut t)?;
                Some(t)
            }
            _ => bail!("handshake with {}: not an rbcp endpoint, or incompatible protocol version", conn.peer),
        };
        let mut proof = [0u8; 32];
        conn.reader.read_exact(&mut proof)?;
        let key = resolve(ticket.as_ref())
            .ok_or_else(|| anyhow!("handshake with {}: unknown or expired ticket", conn.peer))?;
        if blake3::Hash::from_bytes(proof) != Self::proof(&key, binding, b"client") {
            bail!("authentication failed for {} (wrong session key, or connection intercepted)", conn.peer);
        }
        let mut hello = MAGIC_BOUND.to_vec();
        hello.extend_from_slice(Self::proof(&key, binding, b"server").as_bytes());
        conn.writer.write_all(&hello)?;
        conn.writer.flush()?;
        Ok((conn, ticket))
    }

    /// Call once the peer has proven knowledge of the key (i.e. after the first
    /// frame decrypted successfully). Lifts frame-size and timeout limits.
    pub fn established(&mut self) -> Result<()> {
        self.max_frame = MAX_FRAME;
        self.writer.get_ref().clear_timeouts()?;
        Ok(())
    }

    /// Flush, then signal end-of-stream and wait until the peer has received
    /// everything (matters for QUIC, where dropping a connection discards
    /// unacknowledged data).
    pub fn finish(&mut self) -> Result<()> {
        self.writer.flush()?;
        self.writer.get_mut().finish();
        Ok(())
    }

    pub fn peer(&self) -> &str {
        &self.peer
    }

    fn nonce(ctr: u64) -> Nonce {
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&ctr.to_be_bytes());
        Nonce::from(n)
    }

    /// Encrypt `buf` in place and queue it for sending. `buf` is clobbered.
    /// Call [`flush`](Self::flush) when the frame must actually go out.
    pub fn send_buf(&mut self, buf: &mut Vec<u8>) -> Result<()> {
        if buf.len() + TAG_LEN > MAX_FRAME {
            bail!("internal error: frame of {} bytes too large", buf.len());
        }
        let Some(c) = &self.cipher else {
            self.writer.write_all(&(buf.len() as u32).to_be_bytes())?;
            self.writer.write_all(buf)?;
            return Ok(());
        };
        let nonce = Self::nonce(self.tx_ctr);
        self.tx_ctr = self
            .tx_ctr
            .checked_add(1)
            .ok_or_else(|| anyhow!("nonce space exhausted"))?;
        let tag = c
            .tx
            .encrypt_inout_detached(&nonce, b"", buf.as_mut_slice().into())
            .map_err(|_| anyhow!("encryption failed"))?;
        let len = (buf.len() + TAG_LEN) as u32;
        self.writer.write_all(&len.to_be_bytes())?;
        self.writer.write_all(buf)?;
        self.writer.write_all(&tag)?;
        Ok(())
    }

    pub fn flush(&mut self) -> Result<()> {
        self.writer.flush()?;
        Ok(())
    }

    /// Receive and authenticate one frame; plaintext is left in `buf`.
    pub fn recv_into(&mut self, buf: &mut Vec<u8>) -> Result<()> {
        let mut lenb = [0u8; 4];
        if let Err(e) = self.reader.read_exact(&mut lenb) {
            if e.kind() == ErrorKind::UnexpectedEof {
                bail!("connection closed by {}", self.peer);
            }
            return Err(e).with_context(|| format!("read from {}", self.peer));
        }
        let len = u32::from_be_bytes(lenb) as usize;
        let Some(c) = &self.cipher else {
            if len > self.max_frame {
                bail!("invalid frame length {len} from {}", self.peer);
            }
            buf.clear();
            buf.resize(len, 0);
            self.reader
                .read_exact(buf)
                .with_context(|| format!("truncated frame from {}", self.peer))?;
            return Ok(());
        };
        if len < TAG_LEN || len > self.max_frame {
            bail!("invalid frame length {len} from {}", self.peer);
        }
        buf.clear();
        buf.resize(len, 0);
        self.reader
            .read_exact(buf)
            .with_context(|| format!("truncated frame from {}", self.peer))?;
        let body = len - TAG_LEN;
        let tag = Tag::try_from(&buf[body..]).expect("tag length");
        let nonce = Self::nonce(self.rx_ctr);
        self.rx_ctr = self
            .rx_ctr
            .checked_add(1)
            .ok_or_else(|| anyhow!("nonce space exhausted"))?;
        c.rx
            .decrypt_inout_detached(&nonce, b"", (&mut buf[..body]).into(), &tag)
            .map_err(|_| {
                anyhow!(
                    "authentication failed for data from {} (wrong session key or corrupted stream)",
                    self.peer
                )
            })?;
        buf.truncate(body);
        Ok(())
    }
}
