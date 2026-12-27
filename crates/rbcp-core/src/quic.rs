//! QUIC transport (UDP), built on `quinn`.
//!
//! Each rbcp connection maps to one QUIC connection carrying one
//! bidirectional stream, so the parallel-stream design is the same as over
//! TCP: N data connections, each with its own congestion controller (BBR by
//! default) and its own client UDP socket (so multi-path networks can spread
//! them, and packet processing spreads across CPU cores).
//!
//! TLS 1.3 encrypts everything. Certificates are self-signed and not checked;
//! instead the peer is authenticated by a MAC of the TLS exporter secret under
//! the rbcp session key (see `SecureConn::channel_bound`).
//!
//! rbcp's engine uses plain threads, so the async quinn streams are wrapped in
//! blocking `Read`/`Write` adapters that drive a shared tokio runtime.

use crate::crypto::{Key, KeyResolver, SecureConn, TicketId, TxHalf};
use anyhow::{Context, Result, anyhow, bail};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Endpoint, EndpointConfig, TokioRuntime, TransportConfig, VarInt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use socket2::{Domain, Protocol, Socket, Type};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

const ALPN: &[u8] = b"rbcp/1";
const EXPORTER_LABEL: &[u8] = b"EXPORTER-rbcp-channel-binding-v1";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Default per-connection flow-control window. Sized for fast long-distance
/// links (e.g. ~1.3 Gbit/s per connection at 100 ms RTT).
pub const DEFAULT_WINDOW: u64 = 16 << 20;
/// UDP socket buffer we ask the OS for (it may grant less; see README).
const UDP_BUFFER: usize = 16 << 20;

fn rt() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("rbcp-quic")
            .build()
            .expect("failed to start async runtime")
    })
}

pub use crate::session::{Congestion, QuicOpts};

fn transport_config(o: &QuicOpts) -> Result<Arc<TransportConfig>> {
    let w = o.window.clamp(256 << 10, 1 << 30);
    let mut t = TransportConfig::default();
    t.stream_receive_window(VarInt::from_u64(w)?)
        .receive_window(VarInt::from_u64(w * 2)?)
        // Bounds how much unsent data quinn may buffer per connection.
        .send_window(w)
        .max_concurrent_bidi_streams(4u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .max_idle_timeout(Some(Duration::from_secs(60).try_into()?))
        .keep_alive_interval(Some(Duration::from_secs(5)));
    match o.cc {
        Congestion::Bbr => t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default())),
        Congestion::Cubic => t.congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default())),
        Congestion::Newreno => t.congestion_controller_factory(Arc::new(quinn::congestion::NewRenoConfig::default())),
    };
    Ok(Arc::new(t))
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn udp_socket(addr: SocketAddr) -> io::Result<UdpSocket> {
    let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    let _ = s.set_recv_buffer_size(UDP_BUFFER);
    let _ = s.set_send_buffer_size(UDP_BUFFER);
    s.bind(&addr.into())?;
    Ok(s.into())
}

// ---------------------------------------------------------------- stream adapters

struct QuicTx {
    send: quinn::SendStream,
    conn: quinn::Connection,
    _endpoint: Option<Endpoint>,
}

impl Write for QuicTx {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        rt().block_on(self.send.write(buf)).map_err(io::Error::from)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl TxHalf for QuicTx {
    fn finish(&mut self) {
        // quinn buffers written data internally (up to the send window), so
        // "written" is not "delivered". Wait until the peer has acknowledged
        // every byte. No timeout here on purpose: on a slow or lossy path the
        // queue can legitimately take a long time to drain, and a dead peer
        // is detected by QUIC's idle timeout, which resolves `stopped()`.
        let _ = self.send.finish();
        let stopped = self.send.stopped();
        let _ = rt().block_on(stopped);
    }
}

impl Drop for QuicTx {
    fn drop(&mut self) {
        // Reached after finish() (all data acknowledged) or on an error path,
        // so closing cannot discard data that still matters.
        self.conn.close(0u32.into(), b"done");
    }
}

struct QuicRx {
    recv: quinn::RecvStream,
}

impl Read for QuicRx {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match rt().block_on(self.recv.read(buf)) {
            Ok(Some(n)) => Ok(n),
            Ok(None) => Ok(0),
            Err(e) => Err(e.into()),
        }
    }
}

fn binding(conn: &quinn::Connection) -> Result<[u8; 32]> {
    let mut b = [0u8; 32];
    conn.export_keying_material(&mut b, EXPORTER_LABEL, b"")
        .map_err(|_| anyhow!("TLS exporter unavailable"))?;
    Ok(b)
}

// ---------------------------------------------------------------- server

pub struct QuicListener {
    endpoint: Endpoint,
}

impl QuicListener {
    pub fn bind(host: &str, ports: (u16, u16), o: &QuicOpts) -> Result<Self> {
        let cert = rcgen::generate_simple_self_signed(vec!["rbcp".to_string()])?;
        let cert_der: CertificateDer<'static> = cert.cert.der().clone();
        let key_der = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der.into())?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let mut sc = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
        sc.transport_config(transport_config(o)?);

        let mut last = None;
        for port in ports.0..=ports.1 {
            let addrs: Vec<SocketAddr> = (host, port)
                .to_socket_addrs()
                .with_context(|| format!("cannot resolve bind address {host}"))?
                .collect();
            for addr in addrs {
                match udp_socket(addr) {
                    Ok(sock) => {
                        let _guard = rt().enter();
                        let endpoint =
                            Endpoint::new(EndpointConfig::default(), Some(sc.clone()), sock, Arc::new(TokioRuntime))?;
                        return Ok(Self { endpoint });
                    }
                    Err(e) => last = Some(e),
                }
            }
        }
        bail!("could not bind UDP {host} on ports {}-{}: {:?}", ports.0, ports.1, last)
    }

    pub fn port(&self) -> Result<u16> {
        Ok(self.endpoint.local_addr()?.port())
    }

    /// Wait up to `timeout` for an incoming connection attempt.
    /// `Ok(None)` = timeout; `Err` = endpoint closed.
    pub fn accept(&self, timeout: Duration) -> Result<Option<quinn::Incoming>> {
        rt().block_on(async {
            match tokio::time::timeout(timeout, self.endpoint.accept()).await {
                Err(_) => Ok(None),
                Ok(Some(i)) => Ok(Some(i)),
                Ok(None) => bail!("QUIC endpoint closed"),
            }
        })
    }
}

/// Complete the handshake for an incoming connection and authenticate it.
/// Returns the connection and the ticket it presented, if any.
pub fn establish_server(incoming: quinn::Incoming, resolve: KeyResolver) -> Result<(SecureConn, Option<TicketId>)> {
    let peer = incoming.remote_address().to_string();
    let (conn, send, recv) = rt().block_on(async {
        let conn = tokio::time::timeout(CONNECT_TIMEOUT, incoming)
            .await
            .map_err(|_| anyhow!("QUIC handshake timed out"))??;
        let (send, recv) = tokio::time::timeout(Duration::from_secs(30), conn.accept_bi())
            .await
            .map_err(|_| anyhow!("peer opened no stream"))??;
        anyhow::Ok((conn, send, recv))
    })?;
    let b = binding(&conn)?;
    SecureConn::channel_bound_server(
        Box::new(QuicTx { send, conn, _endpoint: None }),
        Box::new(QuicRx { recv }),
        &b,
        resolve,
        peer,
    )
}

// ---------------------------------------------------------------- client

/// Accepts any server certificate (but still checks the TLS handshake
/// signatures). Authentication happens afterwards via channel binding.
#[derive(Debug)]
struct ChannelBoundVerifier(Arc<CryptoProvider>);

impl ServerCertVerifier for ChannelBoundVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub fn connect(addr: &str, key: &Key, ticket: Option<&TicketId>, o: &QuicOpts) -> Result<SecureConn> {
    let targets: Vec<SocketAddr> = addr.to_socket_addrs().with_context(|| format!("cannot resolve {addr}"))?.collect();
    if targets.is_empty() {
        bail!("no address for {addr}");
    }
    // A name like "localhost" can resolve to both ::1 and 127.0.0.1 while the
    // server listens on only one of them: try each address in turn. A failed
    // attempt never reaches the server, so a one-time ticket is not used up.
    let mut last = None;
    for target in targets {
        match connect_to(target, addr, key, ticket, o) {
            Ok(c) => return Ok(c),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap())
}

fn connect_to(target: SocketAddr, addr: &str, key: &Key, ticket: Option<&TicketId>, o: &QuicOpts) -> Result<SecureConn> {
    let p = provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ChannelBoundVerifier(p)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut cc = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    cc.transport_config(transport_config(o)?);

    let local: SocketAddr = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse().unwrap();
    let sock = udp_socket(local)?;
    // quinn spawns its endpoint/connection drivers onto the current runtime.
    let _guard = rt().enter();
    let endpoint = Endpoint::new(EndpointConfig::default(), None, sock, Arc::new(TokioRuntime))?;
    let connecting = endpoint.connect_with(cc, target, "rbcp")?;
    let (conn, send, recv) = rt()
        .block_on(async {
            let conn = tokio::time::timeout(CONNECT_TIMEOUT, connecting)
                .await
                .map_err(|_| anyhow!("timed out (is UDP blocked by a firewall?)"))??;
            let (send, recv) = conn.open_bi().await?;
            anyhow::Ok((conn, send, recv))
        })
        .with_context(|| format!("QUIC connection to {addr} failed"))?;
    let b = binding(&conn)?;
    SecureConn::channel_bound_client(
        Box::new(QuicTx { send, conn, _endpoint: Some(endpoint) }),
        Box::new(QuicRx { recv }),
        &b,
        key,
        ticket,
        addr.to_string(),
    )
}
