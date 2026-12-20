//! rbcp — a modern, cross-platform take on BBCP: fast parallel-stream file
//! copies, bootstrapped over SSH, with end-to-end encryption and restartable
//! transfers.

#[cfg(feature = "quic")]
use rbcp_core::quic;
mod site;

use rbcp_core::{crypto, proto, session, transfer};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Parser, Subcommand};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};

/// zstd level used by plain -c.
const DEFAULT_COMPRESS_LEVEL: i32 = 1;

#[derive(Parser)]
#[command(
    name = "rbcp",
    version,
    about = "Fast parallel-stream file copy (a modern BBCP)",
    long_about = "Fast parallel-stream file copy (a modern BBCP).\n\n\
        Copies files between hosts using several parallel TCP streams. The remote side\n\
        is started over SSH automatically; data flows over direct TCP connections and\n\
        is encrypted and authenticated with a one-time key sent through SSH.",
    after_help = "EXAMPLES:\n  \
        rbcp bigfile.iso user@server:/data/\n  \
        rbcp -r -s 8 ./dataset server:/scratch/\n  \
        rbcp -a -e server:/data/run42.tar .\n  \
        rbcp -r ./photos rbcp://10.0.0.5:5000/backup     (direct mode, see `rbcp serve`)\n  \
        rbcp -t quic -s 8 data.tar far-away-host:/data/   (QUIC over UDP, BBR)\n\n\
        PATHS:\n  \
        [user@]host:path     remote over SSH\n  \
        rbcp://host:port/p   remote rbcp server (pre-shared key; '//' for absolute paths)\n  \
        https://site/area/p  rbcpd site (sign in first: rbcp login https://site)\n  \
        anything else        local path",
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true
)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    #[command(flatten)]
    copy: CopyArgs,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the receiving/sending end. Started over SSH automatically, or run it
    /// yourself as a standalone server for direct (rbcp://) transfers.
    Serve(ServeArgs),
    /// Print a new random 256-bit key for standalone server mode.
    Keygen,
    /// Sign in to an rbcpd site (opens your browser; single sign-on works).
    Login {
        /// The site, e.g. https://data.example.org
        site: String,
        /// Don't open a browser here: print an address to open on any device,
        /// then paste the code it shows (for SSH sessions and servers).
        #[arg(long)]
        no_browser: bool,
        /// Trust the site's certificate if it has this SHA-256 fingerprint
        /// (for sites with self-signed certificates; rbcpd prints it).
        #[arg(long, value_name = "SHA256")]
        fingerprint: Option<String>,
        /// Trust an untrusted certificate without asking (testing only).
        #[arg(long, hide = true)]
        trust_on_first_use: bool,
    },
    /// Sign out of an rbcpd site and revoke this computer's sign-in.
    Logout { site: String },
    /// List the rbcpd sites this computer knows.
    Sites,
}

#[derive(Args, Clone)]
struct CopyArgs {
    /// Source path(s) followed by the destination.
    #[arg(required = true, num_args = 2.., value_name = "SOURCE... DEST")]
    paths: Vec<String>,

    /// Number of parallel TCP data streams.
    #[arg(short = 's', long, default_value_t = 4, value_parser = clap::value_parser!(u32).range(1..=64))]
    streams: u32,

    /// Block size per network write (e.g. 512K, 4M). Max 32M.
    #[arg(short = 'B', long = "block-size", default_value = "1M", value_parser = parse_size)]
    block_size: u64,

    /// TCP socket buffer / QUIC flow-control window per connection, e.g. 8M.
    /// Default: OS auto-tuning for TCP, 16M for QUIC.
    #[arg(short = 'w', long, value_parser = parse_size)]
    window: Option<u64>,

    /// Copy directories recursively.
    #[arg(short = 'r', long)]
    recursive: bool,

    /// Network transport: tcp (default) or quic (UDP; TLS 1.3, BBR congestion
    /// control). QUIC can be much faster on long-distance or lossy links.
    #[arg(short = 't', long, value_enum, default_value_t = TransportArg::Tcp, env = "RBCP_TRANSPORT")]
    transport: TransportArg,

    /// Congestion control for QUIC connections.
    #[arg(long, value_enum, default_value_t = session::Congestion::Bbr)]
    cc: session::Congestion,

    /// Resume: skip files already complete at the destination (same size and
    /// mtime) and continue interrupted files from where they stopped.
    #[arg(short = 'a', long)]
    resume: bool,

    /// Verify each transferred file end-to-end with a BLAKE3 checksum of the
    /// data on disk at both ends.
    #[arg(short = 'e', long)]
    verify: bool,

    /// Preserve permission bits (modification times are always preserved).
    #[arg(short = 'p', long)]
    preserve: bool,

    /// Compress blocks with zstd before sending. Helps when the network is
    /// the bottleneck and the data compresses (text, logs, CSV, raw images);
    /// blocks that don't shrink are sent as-is.
    #[arg(short = 'c', long)]
    compress: bool,

    /// zstd compression level, 1 (fastest, default) to 19 (smallest).
    /// Implies -c. Higher levels only pay off on very slow links.
    #[arg(long = "compress-level", value_name = "N", value_parser = clap::value_parser!(i32).range(1..=19))]
    compress_level: Option<i32>,

    /// Don't fsync partial files at checkpoints. Faster on some storage;
    /// resume stays correct after a kill or network failure, but not after
    /// an OS crash or power loss (use -e to catch that).
    #[arg(long = "no-sync")]
    no_sync: bool,

    /// Follow symbolic links (by default they are skipped).
    #[arg(short = 'L', long = "follow-links")]
    follow_links: bool,

    /// Limit bandwidth, bytes per second (e.g. 50M).
    #[arg(short = 'x', long = "limit", value_parser = parse_size)]
    limit: Option<u64>,

    /// SSH command used to start the remote end (may include options,
    /// e.g. "ssh -p 2222 -i ~/.ssh/id_ed25519").
    #[arg(short = 'S', long, default_value = "ssh", env = "RBCP_SSH")]
    ssh: String,

    /// Command that runs rbcp on the remote host.
    #[arg(short = 'T', long = "remote-cmd", default_value = "rbcp", env = "RBCP_REMOTE_CMD")]
    remote_cmd: String,

    /// Host name/IP used for the data connections (default: the SSH host, as
    /// resolved by `ssh -G`).
    #[arg(long = "connect-host")]
    connect_host: Option<String>,

    /// Port or port range the remote end listens on (e.g. 5000-5010), useful
    /// with firewalls. Default: any free port.
    #[arg(long = "port-range")]
    port_range: Option<String>,

    /// Key file for direct rbcp:// transfers (64 hex chars). Can also be set
    /// via the RBCP_KEY environment variable.
    #[arg(short = 'k', long = "key-file")]
    key_file: Option<PathBuf>,

    /// No progress bar or summary.
    #[arg(short = 'q', long)]
    quiet: bool,

    /// Verbose output.
    #[arg(short = 'v', long)]
    verbose: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum TransportArg {
    Tcp,
    Quic,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum ServeTransport {
    Tcp,
    Quic,
    /// TCP and UDP on the same port number.
    Both,
}

fn make_transport(t: TransportArg, cc: session::Congestion, window: Option<u64>) -> Result<session::Transport> {
    match t {
        TransportArg::Tcp => Ok(session::Transport::Tcp),
        #[cfg(feature = "quic")]
        TransportArg::Quic => Ok(session::Transport::Quic(session::QuicOpts {
            window: window.unwrap_or(quic::DEFAULT_WINDOW),
            cc,
        })),
        #[cfg(not(feature = "quic"))]
        TransportArg::Quic => {
            let _ = (cc, window);
            bail!("this build of rbcp has no QUIC support (rebuild with the default `quic` feature)")
        }
    }
}

/// Bind listeners for the requested transports on the given host/ports.
/// With both, UDP is bound on the same port number as TCP.
fn bind_listeners(
    host: &str,
    ports: (u16, u16),
    t: ServeTransport,
    cc: session::Congestion,
    window: Option<u64>,
) -> Result<(session::Listeners, u16)> {
    let want_tcp = t != ServeTransport::Quic;
    let want_quic = t != ServeTransport::Tcp;
    let tcp = if want_tcp { Some(session::bind(host, ports, window.map(|w| w as usize))?) } else { None };
    #[cfg_attr(not(feature = "quic"), allow(unused_mut))]
    let mut port = match &tcp {
        Some(l) => l.local_addr()?.port(),
        None => 0,
    };
    #[cfg(feature = "quic")]
    let quic = if want_quic {
        let opts = session::QuicOpts { window: window.unwrap_or(quic::DEFAULT_WINDOW), cc };
        let range = if tcp.is_some() { (port, port) } else { ports };
        match quic::QuicListener::bind(host, range, &opts) {
            Ok(q) => {
                port = q.port()?;
                Some(q)
            }
            Err(e) if t == ServeTransport::Both => {
                eprintln!("rbcp-server: warning: QUIC disabled: {e:#}");
                None
            }
            Err(e) => return Err(e),
        }
    } else {
        None
    };
    #[cfg(not(feature = "quic"))]
    {
        let _ = cc;
        if want_quic && t == ServeTransport::Quic {
            bail!("this build of rbcp has no QUIC support");
        }
    }
    Ok((
        session::Listeners {
            tcp,
            #[cfg(feature = "quic")]
            quic,
        },
        port,
    ))
}

#[derive(Args)]
struct ServeArgs {
    /// SSH bootstrap mode: read a one-time key from stdin, listen on a free
    /// port, announce it on stdout, serve one session, exit.
    #[arg(long, conflicts_with = "listen")]
    stdio: bool,

    /// Standalone mode: address to listen on, e.g. 0.0.0.0:5000.
    #[arg(long, value_name = "ADDR")]
    listen: Option<String>,

    /// Address to bind in --stdio mode.
    #[arg(long, default_value = "0.0.0.0")]
    bind: String,

    /// Port or range for --stdio mode (e.g. 5000-5010). Default: any.
    #[arg(long = "port-range")]
    port_range: Option<String>,

    /// Key file (standalone mode). Can also be set via RBCP_KEY.
    #[arg(short = 'k', long = "key-file")]
    key_file: Option<PathBuf>,

    /// Confine all client paths to this directory (strongly recommended in
    /// standalone mode).
    #[arg(long)]
    root: Option<PathBuf>,

    /// Exit after the first session (standalone mode).
    #[arg(long)]
    once: bool,

    /// TCP socket buffer / QUIC window size, e.g. 8M.
    #[arg(short = 'w', long, value_parser = parse_size)]
    window: Option<u64>,

    /// Transports to accept. Default: tcp for --stdio, both for --listen.
    #[arg(short = 't', long, value_enum)]
    transport: Option<ServeTransport>,

    /// Congestion control for QUIC connections (affects data this server sends).
    #[arg(long, value_enum, default_value_t = session::Congestion::Bbr)]
    cc: session::Congestion,

    #[arg(short = 'v', long)]
    verbose: bool,
}

fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let (num, mult) = match s.char_indices().find(|(_, c)| c.is_ascii_alphabetic()) {
        None => (s, 1u64),
        Some((i, _)) => {
            let unit = s[i..].to_ascii_lowercase();
            let m = match unit.trim_end_matches("ib").trim_end_matches('b') {
                "" => 1,
                "k" => 1 << 10,
                "m" => 1 << 20,
                "g" => 1 << 30,
                "t" => 1 << 40,
                _ => return Err(format!("unknown size unit in {s:?}")),
            };
            (&s[..i], m)
        }
    };
    let n: f64 = num.trim().parse().map_err(|_| format!("invalid size {s:?}"))?;
    if n < 0.0 {
        return Err("size must be positive".into());
    }
    Ok((n * mult as f64) as u64)
}

fn parse_port_range(s: Option<&str>) -> Result<(u16, u16)> {
    match s {
        None => Ok((0, 0)),
        Some(s) => {
            let (a, b) = s.split_once('-').unwrap_or((s, s));
            let a: u16 = a.trim().parse().context("bad port range")?;
            let b: u16 = b.trim().parse().context("bad port range")?;
            if a > b {
                bail!("bad port range {s}");
            }
            Ok((a, b))
        }
    }
}

// ---------------------------------------------------------------- endpoints

#[derive(Debug, Clone, PartialEq)]
enum Endpoint {
    Local(String),
    /// An rbcpd site: `https://host[:port]/area/path`.
    Site(site::SiteUrl),
    Ssh { userhost: String, host: String, path: String },
    Direct { addr: String, path: String },
}

impl Endpoint {
    fn remote_id(&self) -> Option<String> {
        match self {
            Endpoint::Local(_) => None,
            Endpoint::Ssh { userhost, .. } => Some(format!("ssh:{userhost}")),
            Endpoint::Direct { addr, .. } => Some(format!("rbcp:{addr}")),
            Endpoint::Site(u) => Some(u.origin.clone()),
        }
    }
    fn path(&self) -> &str {
        match self {
            Endpoint::Local(p) => p,
            Endpoint::Ssh { path, .. } | Endpoint::Direct { path, .. } => path,
            Endpoint::Site(u) => &u.path,
        }
    }
}

fn parse_endpoint(s: &str) -> Endpoint {
    if s.starts_with("https://")
        && let Ok(u) = site::parse_url(s)
    {
        return Endpoint::Site(u);
    }
    if let Some(rest) = s.strip_prefix("rbcp://") {
        let (addr, path) = rest.split_once('/').unwrap_or((rest, ""));
        return Endpoint::Direct {
            addr: addr.to_string(),
            path: if path.is_empty() { ".".into() } else { path.into() },
        };
    }
    let b = s.as_bytes();
    let is_drive = b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b.len() == 2 || b[2] == b'/' || b[2] == b'\\');
    if s.starts_with('/') || s.starts_with('.') || s.starts_with('\\') || is_drive {
        return Endpoint::Local(s.into());
    }
    // [user@][ipv6]:path
    let split = if let Some(close) = s.find("]:") {
        s.starts_with('[').then(|| (s[..close + 1].to_string(), s[close + 2..].to_string()))
            .or_else(|| s.find('@').filter(|&at| s[at + 1..].starts_with('[')).map(|_| (s[..close + 1].to_string(), s[close + 2..].to_string())))
    } else {
        s.find(':').map(|i| (s[..i].to_string(), s[i + 1..].to_string()))
    };
    match split {
        Some((uh, path)) if !uh.is_empty() && !uh.contains('/') && !uh.contains('\\') => {
            let host = uh.rsplit_once('@').map(|(_, h)| h).unwrap_or(&uh);
            let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
            Endpoint::Ssh {
                userhost: uh.clone(),
                host,
                path: if path.is_empty() { ".".into() } else { path },
            }
        }
        _ => Endpoint::Local(s.into()),
    }
}

fn ends_with_sep(s: &str) -> bool {
    s.ends_with('/') || s.ends_with('\\')
}

fn load_key(file: Option<&PathBuf>) -> Result<crypto::Key> {
    if let Some(f) = file {
        let s = std::fs::read_to_string(f).with_context(|| format!("read key file {}", f.display()))?;
        return crypto::parse_key(&s);
    }
    if let Ok(s) = std::env::var("RBCP_KEY") {
        return crypto::parse_key(&s);
    }
    bail!("a key is required: use --key-file FILE or set RBCP_KEY (create one with `rbcp keygen`)")
}

// ---------------------------------------------------------------- ssh bootstrap

fn shell_split(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut any = false;
    for c in s.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                any = true;
            }
            (None, c) if c.is_whitespace() => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            (None, c) => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

struct SshServer {
    child: Child,
    stdin: Option<ChildStdin>,
    port: u16,
}

impl SshServer {
    fn finish(mut self) {
        drop(self.stdin.take()); // remote watchdog sees EOF
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Resolve the real hostname of an SSH alias via `ssh -G` (OpenSSH 6.8+).
fn ssh_resolve_host(ssh: &[String], userhost: &str) -> Option<String> {
    let out = Command::new(&ssh[0])
        .args(&ssh[1..])
        .arg("-G")
        .arg(userhost)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("hostname ").map(|h| h.trim().to_string()))
}

fn start_ssh_server(a: &CopyArgs, userhost: &str, key: &crypto::Key) -> Result<SshServer> {
    let ssh = shell_split(&a.ssh);
    if ssh.is_empty() {
        bail!("empty --ssh command");
    }
    let mut remote = format!("{} serve --stdio", a.remote_cmd);
    if let Some(p) = &a.port_range {
        parse_port_range(Some(p))?;
        remote.push_str(&format!(" --port-range {p}"));
    }
    if let Some(w) = a.window {
        remote.push_str(&format!(" --window {w}"));
    }
    if a.transport == TransportArg::Quic {
        remote.push_str(&format!(" --transport quic --cc {}", a.cc.name()));
    }
    if a.verbose {
        remote.push_str(" -v");
        eprintln!("rbcp: starting remote: {} {userhost} {remote}", a.ssh);
    }
    let mut child = Command::new(&ssh[0])
        .args(&ssh[1..])
        .arg(userhost)
        .arg(&remote)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("failed to run {:?}", ssh[0]))?;
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(format!("{}\n", hex::encode(key)).as_bytes())?;
    stdin.flush()?;
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut port = None;
    let mut line = String::new();
    while reader.read_line(&mut line)? > 0 {
        if let Some(p) = line.trim().strip_prefix("RBCP-READY ") {
            port = Some(p.trim().parse::<u16>().context("bad port from remote")?);
            break;
        }
        line.clear();
    }
    let Some(port) = port else {
        let status = child.wait()?;
        match status.code() {
            // ssh itself failed: bad host name, refused connection, auth failure…
            Some(255) => bail!(
                "could not connect to {userhost} over ssh (see the ssh message above). Check the host name, and that `ssh {userhost}` works on its own."
            ),
            Some(127) => bail!(
                "rbcp was not found on {userhost}. Install it there, or give its full path with -T (e.g. -T ~/.cargo/bin/rbcp)."
            ),
            _ => bail!(
                "remote rbcp did not start (ssh exited with {status}). Is rbcp installed on {userhost} and on its PATH? Use -T to give its location."
            ),
        }
    };
    // Keep draining stdout so the remote never blocks on a full pipe.
    std::thread::spawn(move || {
        let mut sink = Vec::new();
        let _ = std::io::copy(&mut reader, &mut sink);
    });
    Ok(SshServer { child, stdin: Some(stdin), port })
}

// ---------------------------------------------------------------- commands

fn cmd_copy(a: CopyArgs) -> Result<()> {
    if a.block_size < session::MIN_BLOCK || a.block_size > session::MAX_BLOCK {
        bail!("block size must be between 4K and 32M");
    }
    if (a.compress || a.compress_level.is_some()) && !cfg!(feature = "zstd") {
        bail!("this build of rbcp has no compression support (rebuild with the default `zstd` feature)");
    }
    let (dest_s, srcs_s) = a.paths.split_last().unwrap();
    let dest = parse_endpoint(dest_s);
    let srcs: Vec<Endpoint> = srcs_s.iter().map(|s| parse_endpoint(s)).collect();
    let opts = proto::XferOpts {
        streams: a.streams,
        block_size: a.block_size,
        recursive: a.recursive,
        resume: a.resume,
        verify: a.verify,
        preserve: a.preserve,
        follow_links: a.follow_links,
        rate_limit: a.limit.unwrap_or(0),
        sync: !a.no_sync,
        compress: if a.compress || a.compress_level.is_some() {
            a.compress_level.unwrap_or(DEFAULT_COMPRESS_LEVEL)
        } else {
            0
        },
    };
    let ui = transfer::Ui { progress: !a.quiet, verbose: a.verbose, hooks: None };
    let started = Instant::now();
    let transport = make_transport(a.transport, a.cc, a.window)?;
    let window = a.window.map(|w| w as usize);

    let src_remote: Vec<Option<String>> = srcs.iter().map(|s| s.remote_id()).collect();
    let all_local = src_remote.iter().all(|r| r.is_none());
    let remote_ep: Endpoint;
    let (req, role) = if dest.remote_id().is_some() {
        if !all_local {
            bail!("remote-to-remote copies are not supported; one side must be local");
        }
        remote_ep = dest.clone();
        (
            proto::Request { op: proto::Op::Push, sources: vec![], dest: dest.path().into(), dest_is_dir: ends_with_sep(dest_s), opts },
            session::LocalRole::Send(srcs.iter().map(|s| PathBuf::from(s.path())).collect()),
        )
    } else if all_local {
        // Local copy: run an in-process server on loopback. Useful for fast
        // parallel copies between local/network filesystems.
        let key: crypto::Key = crypto::random_bytes();
        let st = if a.transport == TransportArg::Quic { ServeTransport::Quic } else { ServeTransport::Tcp };
        let (listeners, port) = bind_listeners("127.0.0.1", (0, 0), st, a.cc, a.window)?;
        std::thread::spawn(move || {
            let cfg = session::ServerCfg { auth: session::ServerAuth::Static { key, root: None }, verbose: false };
            let _ = session::serve(listeners, cfg, true);
        });
        let target = session::Target { transport, addr: format!("127.0.0.1:{port}"), key, ticket: None, window };
        let stats = session::run_client(
            &target,
            proto::Request { op: proto::Op::Push, sources: vec![], dest: dest_s.clone(), dest_is_dir: ends_with_sep(dest_s), opts },
            session::LocalRole::Send(srcs.iter().map(|s| PathBuf::from(s.path())).collect()),
            &ui,
        );
        return report(stats, &a, started);
    } else {
        let first = src_remote[0].clone();
        if first.is_none() || src_remote.iter().any(|r| *r != first) {
            // Sources on several hosts (or a mix of remote and local): one
            // session per host, one after another, into the same folder.
            return copy_from_many(&a, srcs_s, dest_s, &src_remote);
        }
        remote_ep = srcs[0].clone();
        (
            proto::Request {
                op: proto::Op::Pull,
                sources: srcs.iter().map(|s| s.path().to_string()).collect(),
                dest: String::new(),
                dest_is_dir: false,
                opts,
            },
            session::LocalRole::Receive { dest: PathBuf::from(dest.path()), dest_is_dir: ends_with_sep(dest_s) },
        )
    };

    match remote_ep {
        Endpoint::Direct { addr, .. } => {
            let key = load_key(a.key_file.as_ref())?;
            let stats = session::run_client(&session::Target { transport, addr: addr.clone(), key, ticket: None, window }, req, role, &ui);
            report(stats, &a, started)
        }
        Endpoint::Ssh { userhost, host, .. } => {
            let key: crypto::Key = crypto::random_bytes();
            let server = start_ssh_server(&a, &userhost, &key)?;
            let connect_host = match &a.connect_host {
                Some(h) => h.clone(),
                None => ssh_resolve_host(&shell_split(&a.ssh), &userhost).unwrap_or(host),
            };
            let addr = if connect_host.contains(':') {
                format!("[{connect_host}]:{}", server.port)
            } else {
                format!("{connect_host}:{}", server.port)
            };
            if a.verbose {
                eprintln!("rbcp: remote listening, connecting to {addr}");
            }
            let stats = session::run_client(&session::Target { transport, addr: addr.clone(), key, ticket: None, window }, req, role, &ui);
            server.finish();
            report(stats, &a, started)
        }
        Endpoint::Site(url) => {
            if url.path.trim_matches('/').is_empty() {
                bail!("give a storage area in the site address, e.g. {}/projects/", url.origin);
            }
            let t = site::ticket(&url)?;
            if a.transport == TransportArg::Quic && !t.quic {
                bail!("{} does not accept QUIC transfers; leave out -t quic", url.origin);
            }
            if a.follow_links && a.verbose {
                eprintln!("rbcp: note: sites never follow symbolic links on their side");
            }
            if a.verbose {
                eprintln!("rbcp: transferring through {}", t.addr);
            }
            let target = session::Target { transport, addr: t.addr, key: t.key, ticket: Some(t.id), window };
            let stats = session::run_client(&target, req, role, &ui);
            report(stats, &a, started)
        }
        Endpoint::Local(_) => unreachable!(),
    }
}

fn human(n: f64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.2} {}", units[i])
}

/// Copy sources from several places (remote hosts, sites, local paths) into
/// one local folder, one session per place.
fn copy_from_many(a: &CopyArgs, srcs: &[String], dest: &str, ids: &[Option<String>]) -> Result<()> {
    let mut groups: Vec<(Option<String>, Vec<String>)> = Vec::new();
    for (src, id) in srcs.iter().zip(ids) {
        match groups.iter_mut().find(|(g, _)| g == id) {
            Some((_, list)) => list.push(src.clone()),
            None => groups.push((id.clone(), vec![src.clone()])),
        }
    }
    // Several sources always land inside a folder.
    let dest = if ends_with_sep(dest) { dest.to_string() } else { format!("{dest}{}", std::path::MAIN_SEPARATOR) };
    let n = groups.len();
    let mut failed = Vec::new();
    for (i, (id, list)) in groups.into_iter().enumerate() {
        let from = id.clone().unwrap_or_else(|| "this computer".into());
        if !a.quiet {
            eprintln!("rbcp: [{}/{n}] from {from}", i + 1);
        }
        let mut sub = a.clone();
        sub.paths = list;
        sub.paths.push(dest.clone());
        if let Err(e) = cmd_copy(sub) {
            eprintln!("rbcp: error: from {from}: {e:#}");
            failed.push(from);
        }
    }
    if !failed.is_empty() {
        bail!("{} of {n} source location(s) failed: {}", failed.len(), failed.join(", "));
    }
    Ok(())
}

fn report(stats: Result<transfer::Stats>, a: &CopyArgs, started: Instant) -> Result<()> {
    let s = stats?;
    if !a.quiet {
        let secs = started.elapsed().as_secs_f64().max(1e-6);
        let mut line = format!(
            "rbcp: {} file(s) transferred, {} up to date, {} in {:.2}s ({}/s, {} {} streams)",
            s.files,
            s.skipped,
            human(s.bytes as f64),
            secs,
            human(s.bytes as f64 / secs),
            a.streams,
            if a.transport == TransportArg::Quic { "QUIC" } else { "TCP" }
        );
        if a.verify {
            line.push_str(&format!(", {} verified", s.verified));
        }
        if s.compressed && s.wire_bytes > 0 {
            line.push_str(&format!(
                ", compressed {:.1}:1 ({} sent)",
                s.bytes as f64 / s.wire_bytes as f64,
                human(s.wire_bytes as f64)
            ));
        }
        eprintln!("{line}");
    }
    Ok(())
}

fn cmd_serve(a: ServeArgs) -> Result<()> {
    if let Some(root) = &a.root
        && !root.is_dir() {
            bail!("--root {} is not a directory", root.display());
        }
    if a.stdio {
        // SSH bootstrap: key arrives on stdin, never on the command line.
        let mut stdin = BufReader::new(std::io::stdin());
        let mut line = String::new();
        stdin.read_line(&mut line)?;
        let key = crypto::parse_key(&line)?;
        let st = a.transport.unwrap_or(ServeTransport::Tcp);
        let (listeners, port) = bind_listeners(&a.bind, parse_port_range(a.port_range.as_deref())?, st, a.cc, a.window)?;
        println!("RBCP-READY {port}");
        std::io::stdout().flush()?;
        // Watchdog: if the client goes away (ssh closes stdin), exit.
        std::thread::spawn(move || {
            let mut sink = Vec::new();
            let _ = std::io::copy(&mut stdin, &mut sink);
            std::thread::sleep(Duration::from_secs(5));
            std::process::exit(3);
        });
        // Idle timeout: give up if no client authenticates within 120 s.
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(120));
            if !session::SESSION_STARTED.load(std::sync::atomic::Ordering::SeqCst) {
                eprintln!("rbcp-server: no client connected within 120s, exiting");
                std::process::exit(4);
            }
        });
        let cfg = session::ServerCfg { auth: session::ServerAuth::Static { key, root: a.root }, verbose: a.verbose };
        return session::serve(listeners, cfg, true);
    }
    let addr = a.listen.ok_or_else(|| anyhow!("specify --listen ADDR (standalone) or --stdio (ssh)"))?;
    let key = load_key(a.key_file.as_ref())?;
    let (host, port) = addr.rsplit_once(':').ok_or_else(|| anyhow!("--listen needs HOST:PORT"))?;
    let port: u16 = port.parse().context("bad port")?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let st = a.transport.unwrap_or(ServeTransport::Both);
    let (listeners, port) = bind_listeners(host, (port, port), st, a.cc, a.window)?;
    if a.root.is_none() {
        eprintln!("rbcp-server: warning: no --root given; clients with the key can read/write any path this user can");
    }
    let mut what = Vec::new();
    if listeners.tcp.is_some() {
        what.push("tcp");
    }
    #[cfg(feature = "quic")]
    if listeners.quic.is_some() {
        what.push("quic/udp");
    }
    eprintln!("rbcp-server: listening on {host}:{port} ({})", what.join(" + "));
    session::serve(
        listeners,
        session::ServerCfg { auth: session::ServerAuth::Static { key, root: a.root }, verbose: a.verbose },
        a.once,
    )
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.cmd {
        Some(Cmd::Serve(s)) => cmd_serve(s),
        Some(Cmd::Keygen) => {
            println!("{}", hex::encode(crypto::random_bytes::<32>()));
            Ok(())
        }
        Some(Cmd::Login { site, no_browser, fingerprint, trust_on_first_use }) => {
            site::login(&site, site::LoginOpts { no_browser, fingerprint, yes: trust_on_first_use })
        }
        Some(Cmd::Logout { site }) => site::logout(&site),
        Some(Cmd::Sites) => site::list(),
        None => cmd_copy(cli.copy),
    };
    if let Err(e) = res {
        eprintln!("rbcp: error: {e:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints() {
        assert_eq!(parse_endpoint("/tmp/x"), Endpoint::Local("/tmp/x".into()));
        assert_eq!(parse_endpoint("C:\\data"), Endpoint::Local("C:\\data".into()));
        assert_eq!(parse_endpoint("c:/data"), Endpoint::Local("c:/data".into()));
        assert_eq!(parse_endpoint("./a:b"), Endpoint::Local("./a:b".into()));
        assert_eq!(parse_endpoint("file.txt"), Endpoint::Local("file.txt".into()));
        assert_eq!(
            parse_endpoint("bob@host:/data"),
            Endpoint::Ssh { userhost: "bob@host".into(), host: "host".into(), path: "/data".into() }
        );
        assert_eq!(
            parse_endpoint("host:"),
            Endpoint::Ssh { userhost: "host".into(), host: "host".into(), path: ".".into() }
        );
        assert_eq!(
            parse_endpoint("[::1]:/x"),
            Endpoint::Ssh { userhost: "[::1]".into(), host: "::1".into(), path: "/x".into() }
        );
        assert_eq!(
            parse_endpoint("rbcp://10.0.0.1:5000/a/b"),
            Endpoint::Direct { addr: "10.0.0.1:5000".into(), path: "a/b".into() }
        );
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("4M").unwrap(), 4 << 20);
        assert_eq!(parse_size("512k").unwrap(), 512 << 10);
        assert_eq!(parse_size("1GiB").unwrap(), 1 << 30);
        assert_eq!(parse_size("1000").unwrap(), 1000);
        assert_eq!(parse_size("1.5M").unwrap(), 3 << 19);
    }

    #[test]
    fn split() {
        assert_eq!(shell_split("ssh -p 22 -o 'A B'"), vec!["ssh", "-p", "22", "-o", "A B"]);
    }
}
