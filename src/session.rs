//! Connection setup: the server-side session router and the client side.

use crate::crypto::{Key, SecureConn, random_bytes};
use crate::fsutil;
use crate::proto::*;
use crate::transfer::{self, Stats, Ui};
use anyhow::{Context, Result, anyhow, bail};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

pub const MAX_STREAMS: u32 = 64;
/// Set once any client has opened an authenticated control session.
pub static SESSION_STARTED: AtomicBool = AtomicBool::new(false);
pub const MIN_BLOCK: u64 = 4 * 1024;
pub const MAX_BLOCK: u64 = 32 * 1024 * 1024;

fn tune(sock: &Socket, window: Option<usize>) {
    if let Some(w) = window {
        let _ = sock.set_send_buffer_size(w);
        let _ = sock.set_recv_buffer_size(w);
    }
}

// ---------------------------------------------------------------- server

pub struct ServerCfg {
    pub key: Key,
    pub root: Option<PathBuf>,
    pub verbose: bool,
}

/// Bind a listener on `host` using the first free port in `ports`.
pub fn bind(host: &str, ports: (u16, u16), window: Option<usize>) -> Result<TcpListener> {
    let mut last_err = None;
    for port in ports.0..=ports.1 {
        let addrs: Vec<SocketAddr> = match (host, port).to_socket_addrs() {
            Ok(a) => a.collect(),
            Err(e) => bail!("cannot resolve bind address {host}: {e}"),
        };
        for addr in addrs {
            let r = (|| -> std::io::Result<TcpListener> {
                let s = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
                #[cfg(not(windows))]
                s.set_reuse_address(true)?;
                tune(&s, window);
                s.bind(&addr.into())?;
                s.listen(128)?;
                Ok(s.into())
            })();
            match r {
                Ok(l) => return Ok(l),
                Err(e) => last_err = Some(e),
            }
        }
    }
    Err(anyhow!("could not bind {host} on ports {}-{}: {:?}", ports.0, ports.1, last_err))
}

type Router = Arc<Mutex<HashMap<String, Sender<SecureConn>>>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Congestion {
    /// Model-based; tolerant of random loss (best for long, lossy paths).
    Bbr,
    /// Loss-based, the usual TCP default.
    Cubic,
    /// Classic loss-based.
    Newreno,
}

impl Congestion {
    pub fn name(self) -> &'static str {
        match self {
            Congestion::Bbr => "bbr",
            Congestion::Cubic => "cubic",
            Congestion::Newreno => "newreno",
        }
    }
}

#[cfg_attr(not(feature = "quic"), allow(dead_code))]
#[derive(Clone, Copy, Debug)]
pub struct QuicOpts {
    pub window: u64,
    pub cc: Congestion,
}

/// Which transport(s) to use.
#[derive(Clone, Copy, Debug)]
pub enum Transport {
    Tcp,
    #[cfg(feature = "quic")]
    Quic(crate::quic::QuicOpts),
}

pub struct Listeners {
    pub tcp: Option<TcpListener>,
    #[cfg(feature = "quic")]
    pub quic: Option<crate::quic::QuicListener>,
}

struct Shared {
    cfg: ServerCfg,
    router: Router,
    once: bool,
    started: AtomicBool,
    result_tx: Mutex<Sender<Result<()>>>,
}

/// Accept connections on all given listeners forever, or until the first
/// session ends if `once` (then returns that session's result).
pub fn serve(l: Listeners, cfg: ServerCfg, once: bool) -> Result<()> {
    let (result_tx, result_rx) = mpsc::channel();
    let shared = Arc::new(Shared {
        cfg,
        router: Arc::default(),
        once,
        started: AtomicBool::new(false),
        result_tx: Mutex::new(result_tx),
    });
    let mut loops = Vec::new();
    if let Some(listener) = l.tcp {
        let shared = shared.clone();
        loops.push(thread::spawn(move || tcp_accept_loop(listener, shared)));
    }
    #[cfg(feature = "quic")]
    if let Some(listener) = l.quic {
        let shared = shared.clone();
        loops.push(thread::spawn(move || quic_accept_loop(listener, shared)));
    }
    if loops.is_empty() {
        bail!("no listeners");
    }
    if once {
        return result_rx.recv().unwrap_or(Ok(()));
    }
    for h in loops {
        let _ = h.join();
    }
    Ok(())
}

fn tcp_accept_loop(listener: TcpListener, shared: Arc<Shared>) {
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => s,
            Err(e) => {
                eprintln!("rbcp-server: accept failed: {e}");
                continue;
            }
        };
        let shared = shared.clone();
        thread::spawn(move || {
            let peer = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
            let _ = stream.set_nodelay(true);
            let conn = SecureConn::tcp_handshake(stream, &shared.cfg.key, false);
            dispatch(conn, &peer, &shared);
        });
    }
}

#[cfg(feature = "quic")]
fn quic_accept_loop(listener: crate::quic::QuicListener, shared: Arc<Shared>) {
    loop {
        let incoming = match listener.accept(Duration::from_secs(1)) {
            Ok(Some(i)) => i,
            Ok(None) => continue,
            Err(e) => {
                eprintln!("rbcp-server: {e:#}");
                return;
            }
        };
        let shared = shared.clone();
        thread::spawn(move || {
            let peer = incoming.remote_address().to_string();
            let conn = crate::quic::establish_server(incoming, &shared.cfg.key);
            dispatch(conn, &peer, &shared);
        });
    }
}

fn dispatch(conn: Result<SecureConn>, peer: &str, shared: &Shared) {
    let cfg = &shared.cfg;
    match conn.and_then(|c| handle_conn(c, shared)) {
        Ok(ConnOutcome::Data) | Ok(ConnOutcome::Ignored) => {}
        Ok(ConnOutcome::Session(res)) => {
            if let Err(e) = &res {
                // In one-shot (ssh) mode the client already shows the error.
                if cfg.verbose || !shared.once {
                    eprintln!("rbcp-server: session from {peer} failed: {e:#}");
                }
            } else if cfg.verbose {
                eprintln!("rbcp-server: session from {peer} complete");
            }
            if shared.once {
                let _ = shared.result_tx.lock().unwrap().send(res);
            }
        }
        Err(e) => {
            if cfg.verbose {
                eprintln!("rbcp-server: rejected connection from {peer}: {e:#}");
            }
        }
    }
}

enum ConnOutcome {
    Session(Result<()>),
    Data,
    Ignored,
}

fn handle_conn(mut conn: SecureConn, shared: &Shared) -> Result<ConnOutcome> {
    let cfg = &shared.cfg;
    let first = recv_msg(&mut conn)?; // over TCP this authenticates the peer
    conn.established()?;
    match first {
        Msg::OpenControl { version } => {
            if shared.once && shared.started.swap(true, Ordering::SeqCst) {
                send_msg(&mut conn, &Msg::Error { message: "server is busy with another session".into() })?;
                return Ok(ConnOutcome::Ignored);
            }
            if version != PROTO_VERSION {
                send_msg(&mut conn, &Msg::Error {
                    message: format!("protocol version mismatch (server {PROTO_VERSION}, client {version}); upgrade rbcp on both ends"),
                })?;
                conn.finish()?;
                return Ok(ConnOutcome::Session(Err(anyhow!("client protocol version {version}"))));
            }
            SESSION_STARTED.store(true, Ordering::SeqCst);
            let id = hex::encode(random_bytes::<16>());
            let (tx, rx) = mpsc::channel();
            shared.router.lock().unwrap().insert(id.clone(), tx);
            if cfg.verbose {
                eprintln!("rbcp-server: session {} from {}", &id[..8], conn.peer());
            }
            let res = run_session(&mut conn, &id, rx, cfg);
            shared.router.lock().unwrap().remove(&id);
            if let Err(e) = &res
                && !format!("{e}").starts_with("remote:")
            {
                let _ = send_msg(&mut conn, &Msg::Error { message: format!("{e:#}") });
            }
            let _ = conn.finish();
            Ok(ConnOutcome::Session(res))
        }
        Msg::OpenData { session, .. } => {
            let tx = shared.router.lock().unwrap().get(&session).cloned();
            match tx {
                Some(tx) => {
                    let _ = tx.send(conn);
                    Ok(ConnOutcome::Data)
                }
                None => bail!("data connection for unknown session"),
            }
        }
        other => bail!("unexpected first message {other:?}"),
    }
}

fn validate_opts(o: &XferOpts) -> Result<()> {
    if o.streams == 0 || o.streams > MAX_STREAMS {
        bail!("streams must be between 1 and {MAX_STREAMS}");
    }
    if o.block_size < MIN_BLOCK || o.block_size > MAX_BLOCK {
        bail!("block size must be between 4K and 32M");
    }
    Ok(())
}

fn run_session(ctrl: &mut SecureConn, id: &str, rx: Receiver<SecureConn>, cfg: &ServerCfg) -> Result<()> {
    send_msg(ctrl, &Msg::Welcome { session: id.into(), version: PROTO_VERSION, software: crate::VERSION.into() })?;
    let req = match recv_msg(ctrl)? {
        Msg::Request(r) => r,
        other => bail!("expected request, got {other:?}"),
    };
    validate_opts(&req.opts)?;
    let root = cfg.root.as_deref();
    // Resolve paths before acknowledging so bad paths are reported up front.
    let (sources, dest) = match req.op {
        Op::Pull => {
            if req.sources.is_empty() {
                bail!("no source paths given");
            }
            let s = req.sources.iter().map(|p| fsutil::resolve_path(root, p)).collect::<Result<Vec<_>>>()?;
            for p in &s {
                std::fs::metadata(p).with_context(|| format!("cannot access {}", p.display()))?;
            }
            (s, PathBuf::new())
        }
        Op::Push => (Vec::new(), fsutil::resolve_path(root, &req.dest)?),
    };
    send_msg(ctrl, &Msg::Ack)?;

    let mut data = Vec::new();
    for _ in 0..req.opts.streams {
        data.push(
            rx.recv_timeout(Duration::from_secs(30))
                .map_err(|_| anyhow!("timed out waiting for data connections (firewall blocking the port?)"))?,
        );
    }
    let ui = Ui { progress: false, verbose: cfg.verbose };
    let stats = match req.op {
        Op::Pull => transfer::run_sender(ctrl, data, &sources, &req.opts, &ui)?,
        Op::Push => transfer::run_receiver(ctrl, data, &dest, req.dest_is_dir, &req.opts, &ui)?,
    };
    if cfg.verbose {
        eprintln!("rbcp-server: {} files, {} bytes", stats.files, stats.bytes);
    }
    Ok(())
}

// ---------------------------------------------------------------- client

fn connect(addr: &str, window: Option<usize>) -> Result<TcpStream> {
    let addrs: Vec<SocketAddr> = addr
        .to_socket_addrs()
        .with_context(|| format!("cannot resolve {addr}"))?
        .collect();
    let mut last = None;
    for a in addrs {
        let r = (|| -> std::io::Result<TcpStream> {
            let s = Socket::new(Domain::for_address(a), Type::STREAM, Some(Protocol::TCP))?;
            tune(&s, window);
            s.connect_timeout(&a.into(), Duration::from_secs(15))?;
            let s: TcpStream = s.into();
            s.set_nodelay(true)?;
            Ok(s)
        })();
        match r {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(e),
        }
    }
    Err(anyhow!("cannot connect to {addr}: {}", last.map(|e| e.to_string()).unwrap_or_else(|| "no addresses".into())))
}

pub enum LocalRole {
    /// Push: local files to send.
    Send(Vec<PathBuf>),
    /// Pull: local destination.
    Receive { dest: PathBuf, dest_is_dir: bool },
}

fn open_conn(t: Transport, addr: &str, key: &Key, window: Option<usize>) -> Result<SecureConn> {
    match t {
        Transport::Tcp => SecureConn::tcp_handshake(connect(addr, window)?, key, true),
        #[cfg(feature = "quic")]
        Transport::Quic(o) => crate::quic::connect(addr, key, &o),
    }
}

pub fn run_client(
    t: Transport,
    addr: &str,
    key: &Key,
    window: Option<usize>,
    req: Request,
    role: LocalRole,
    ui: &Ui,
) -> Result<Stats> {
    let mut ctrl = open_conn(t, addr, key, window)?;
    send_msg(&mut ctrl, &Msg::OpenControl { version: PROTO_VERSION })?;
    let session = match recv_msg(&mut ctrl).context("server rejected the session (wrong key?)")? {
        Msg::Welcome { session, version, software } => {
            if ui.verbose {
                eprintln!("rbcp: connected to {addr} (rbcp {software}, protocol {version})");
            }
            session
        }
        other => bail!("unexpected reply {other:?}"),
    };
    ctrl.established()?;
    let streams = req.opts.streams;
    let opts = req.opts.clone();
    send_msg(&mut ctrl, &Msg::Request(req))?;
    match recv_msg(&mut ctrl)? {
        Msg::Ack => {}
        other => bail!("unexpected reply {other:?}"),
    }
    // Open the data streams in parallel.
    let handles: Vec<_> = (0..streams)
        .map(|i| {
            let (addr, key, session) = (addr.to_string(), *key, session.clone());
            thread::spawn(move || -> Result<SecureConn> {
                let mut c = open_conn(t, &addr, &key, window)?;
                send_msg(&mut c, &Msg::OpenData { session, index: i })?;
                c.established()?;
                Ok(c)
            })
        })
        .collect();
    let mut data = Vec::new();
    for h in handles {
        data.push(h.join().map_err(|_| anyhow!("connect thread panicked"))??);
    }
    let res = match role {
        LocalRole::Send(sources) => transfer::run_sender(&mut ctrl, data, &sources, &opts, ui),
        LocalRole::Receive { dest, dest_is_dir } => transfer::run_receiver(&mut ctrl, data, &dest, dest_is_dir, &opts, ui),
    };
    if let Err(e) = &res
        && !format!("{e}").starts_with("remote:") {
            let _ = send_msg(&mut ctrl, &Msg::Error { message: format!("{e:#}") });
        }
    let _ = ctrl.finish();
    res
}
