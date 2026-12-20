//! rbcpd — a multi-user rbcp site server: web interface, single sign-on, and
//! fast transfers from rbcp clients.

mod api;
mod app;
mod areas;
mod auth;
mod config;
mod db;
mod state;
mod tickets;
mod uploads;
mod web;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use config::Config;
use rbcp_core::session::{self, Listeners, ServerAuth, ServerCfg};
use sha2::Digest;
use std::io::{BufRead, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const DEFAULT_CONFIG: &str = if cfg!(windows) { "C:\\ProgramData\\rbcpd\\rbcpd.toml" } else { "/etc/rbcpd/rbcpd.toml" };

#[derive(Parser)]
#[command(name = "rbcpd", version, about = "rbcp site server: web interface, single sign-on and fast transfers")]
struct Cli {
    /// Configuration file.
    #[arg(short, long, global = true, env = "RBCPD_CONFIG", default_value = DEFAULT_CONFIG)]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server.
    Run {
        /// Log every transfer session.
        #[arg(short, long)]
        verbose: bool,
    },
    /// Write an example configuration file to get started.
    Init {
        /// Overwrite the file if it exists.
        #[arg(long)]
        force: bool,
    },
    /// Check the configuration file and storage areas, then exit.
    Check,
    /// Manage password accounts (single sign-on users are created on first sign-in).
    #[command(subcommand)]
    User(UserCmd),
}

#[derive(Subcommand)]
enum UserCmd {
    /// Create a password account.
    Add {
        username: String,
        /// Group memberships (repeat for several), used in area permissions as group:NAME.
        #[arg(short, long = "group")]
        groups: Vec<String>,
        /// Read the password from standard input instead of asking.
        #[arg(long)]
        password_stdin: bool,
    },
    /// Change an account's password.
    Passwd {
        username: String,
        #[arg(long)]
        password_stdin: bool,
    },
    /// Delete an account, its sessions and client tokens.
    Remove { username: String },
    /// List accounts.
    List,
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = real_main(cli) {
        eprintln!("rbcpd: error: {e:#}");
        std::process::exit(1);
    }
}

fn real_main(cli: Cli) -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    match cli.cmd {
        Cmd::Init { force } => init(&cli.config, force),
        Cmd::Check => {
            let cfg = Config::load(&cli.config)?;
            check_areas(&cfg)?;
            println!("{}: configuration is valid ({} storage area(s))", cli.config.display(), cfg.areas.len());
            Ok(())
        }
        Cmd::User(u) => {
            let cfg = Config::load(&cli.config)?;
            let db = open_db(&cfg)?;
            user_cmd(&db, u)
        }
        Cmd::Run { verbose } => run(Config::load(&cli.config)?, verbose),
    }
}

fn init(path: &Path, force: bool) -> Result<()> {
    if path.exists() && !force {
        bail!("{} already exists (use --force to overwrite)", path.display());
    }
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    std::fs::write(path, config::EXAMPLE).with_context(|| format!("cannot write {}", path.display()))?;
    println!("Wrote {}. Edit it, then:", path.display());
    println!("  rbcpd -c {} check", path.display());
    println!("  rbcpd -c {} user add alice --group researchers", path.display());
    println!("  rbcpd -c {} run", path.display());
    Ok(())
}

fn check_areas(cfg: &Config) -> Result<()> {
    for a in &cfg.areas {
        if !a.path.is_dir() {
            bail!("storage area {:?}: folder {} does not exist", a.name, a.path.display());
        }
    }
    Ok(())
}

fn open_db(cfg: &Config) -> Result<db::Db> {
    let dir = &cfg.storage.state_dir;
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create state folder {}", dir.display()))?;
    restrict_dir(dir);
    db::Db::open(&dir.join("rbcpd.db"))
}

#[cfg(unix)]
fn restrict_dir(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
}
#[cfg(not(unix))]
fn restrict_dir(_dir: &Path) {}

fn read_password(from_stdin: bool, confirm: bool) -> Result<String> {
    let pw = if from_stdin {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        line.trim_end_matches(['\r', '\n']).to_string()
    } else {
        let pw = rpassword::prompt_password("Password: ")?;
        if confirm && rpassword::prompt_password("Again: ")? != pw {
            bail!("the passwords don't match");
        }
        pw
    };
    if pw.chars().count() < 8 {
        bail!("use a password of at least 8 characters");
    }
    Ok(pw)
}

fn user_cmd(db: &db::Db, cmd: UserCmd) -> Result<()> {
    match cmd {
        UserCmd::Add { username, groups, password_stdin } => {
            if username.is_empty() || username.contains(char::is_whitespace) || username.contains(':') {
                bail!("user names can't be empty or contain spaces or ':'");
            }
            let pw = read_password(password_stdin, true)?;
            db.add_local_user(&username, &auth::hash_password(&pw)?, &groups)?;
            println!("Added {username}");
        }
        UserCmd::Passwd { username, password_stdin } => {
            let pw = read_password(password_stdin, true)?;
            db.set_password(&username, &auth::hash_password(&pw)?)?;
            println!("Password changed for {username}; their browser sessions were signed out");
        }
        UserCmd::Remove { username } => {
            db.remove_user(&username)?;
            println!("Removed {username}");
        }
        UserCmd::List => {
            let mut out = std::io::stdout().lock();
            writeln!(out, "{:<24} {:<6} {:<30} LAST SIGN-IN", "USER", "SOURCE", "GROUPS")?;
            for (u, last) in db.list_users()? {
                let last = last.map(|t| format!("{} s ago", db::now() - t)).unwrap_or_else(|| "never".into());
                writeln!(out, "{:<24} {:<6} {:<30} {last}", u.username, u.source, u.groups.join(","))?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- TLS

struct Tls {
    cert: PathBuf,
    key: PathBuf,
    fingerprint: String,
}

fn tls_files(cfg: &Config) -> Result<Tls> {
    let (cert, key) = match (&cfg.web.tls_cert, &cfg.web.tls_key) {
        (Some(c), Some(k)) => (c.clone(), k.clone()),
        (None, None) => self_signed(cfg)?,
        _ => bail!("set both web.tls_cert and web.tls_key, or neither"),
    };
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let first = CertificateDer::pem_file_iter(&cert)
        .with_context(|| format!("cannot read {}", cert.display()))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("no certificate in {}", cert.display()))?
        .with_context(|| format!("bad certificate in {}", cert.display()))?;
    let fingerprint = hex::encode(sha2::Sha256::digest(first.as_ref()));
    Ok(Tls { cert, key, fingerprint })
}

/// A self-signed certificate kept in the state folder, made on first run.
fn self_signed(cfg: &Config) -> Result<(PathBuf, PathBuf)> {
    let dir = cfg.storage.state_dir.join("tls");
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    if cert.exists() && key.exists() {
        return Ok((cert, key));
    }
    std::fs::create_dir_all(&dir)?;
    restrict_dir(&dir);
    let host = url::Url::parse(&cfg.site.public_url)?.host_str().unwrap_or("localhost").to_string();
    let mut names = vec![host, "localhost".to_string(), "127.0.0.1".to_string()];
    names.dedup();
    let ck = rcgen::generate_simple_self_signed(names)?;
    std::fs::write(&cert, ck.cert.pem())?;
    write_private(&key, ck.signing_key.serialize_pem().as_bytes())?;
    eprintln!("rbcpd: created a self-signed certificate in {} (set web.tls_cert/tls_key to use your own)", dir.display());
    Ok((cert, key))
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)?.write_all(data)?;
    Ok(())
}

// ---------------------------------------------------------------- run

fn run(cfg: Config, verbose: bool) -> Result<()> {
    check_areas(&cfg)?;
    let db = open_db(&cfg)?;
    let n = db.mark_interrupted()?;
    if n > 0 {
        eprintln!("rbcpd: marked {n} transfer(s) from the last run as interrupted");
    }
    let tls = tls_files(&cfg)?;
    let web_addr: SocketAddr = cfg.web.listen;
    let oidc = cfg.auth.oidc.clone().map(|o| auth::OidcClient::new(o, &cfg.site.public_url)).transpose()?;

    let areas = areas::Areas::new(cfg.areas.clone(), cfg.auth.admins.clone());
    let shared = Arc::new(state::Shared { cfg, db, areas, live: Mutex::default() });
    let tickets = tickets::Tickets::new(shared.clone());

    // The data listener runs on plain threads (the transfer engine is blocking),
    // so set it up before the async runtime starts.
    let dcfg = &shared.cfg.data;
    let tcp = session::bind(&dcfg.listen, (dcfg.port, dcfg.port), None)
        .with_context(|| format!("cannot listen for transfers on {}:{}", dcfg.listen, dcfg.port))?;
    let data_port = tcp.local_addr()?.port();
    let quic = if dcfg.quic {
        let opts = session::QuicOpts { window: rbcp_core::quic::DEFAULT_WINDOW, cc: session::Congestion::Bbr };
        Some(
            rbcp_core::quic::QuicListener::bind(&dcfg.listen, (data_port, data_port), &opts)
                .with_context(|| format!("cannot listen for QUIC transfers on UDP port {data_port}"))?,
        )
    } else {
        None
    };
    let quic_on = quic.is_some();
    let listeners = Listeners { tcp: Some(tcp), quic };
    let scfg = ServerCfg { auth: ServerAuth::Tickets(tickets.clone()), verbose };
    std::thread::Builder::new().name("rbcp-data".into()).spawn(move || {
        if let Err(e) = session::serve(listeners, scfg, false) {
            eprintln!("rbcpd: transfer listener stopped: {e:#}");
            std::process::exit(1);
        }
    })?;

    let app = Arc::new(app::App {
        shared: shared.clone(),
        tickets,
        oidc,
        pending_oidc: Mutex::default(),
        pending_cli: Mutex::default(),
        cli_codes: Mutex::default(),
        uploads: Mutex::default(),
        cert_fingerprint: tls.fingerprint.clone(),
        data_port,
        quic: quic_on,
    });

    eprintln!("rbcpd {} — {}", env!("CARGO_PKG_VERSION"), shared.cfg.site.name);
    eprintln!("  web       {} (listening on {web_addr})", shared.cfg.site.public_url);
    eprintln!(
        "  transfers {}:{data_port} TCP{}",
        shared.cfg.data_host(),
        if quic_on { " + UDP (QUIC)" } else { "" }
    );
    eprintln!("  sign-in   {}", match (&app.oidc, shared.cfg.auth.local_accounts) {
        (Some(_), true) => "single sign-on and passwords",
        (Some(_), false) => "single sign-on",
        (None, true) => "passwords",
        (None, false) => "none (no one can sign in)",
    });
    eprintln!("  cert      sha256 {}", tls.fingerprint);

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(serve_web(app, web_addr, tls))
}

async fn serve_web(app: Arc<app::App>, addr: SocketAddr, tls: Tls) -> Result<()> {
    let rustls_cfg = axum_server::tls_rustls::RustlsConfig::from_pem_file(&tls.cert, &tls.key)
        .await
        .with_context(|| format!("cannot load TLS certificate {} / key {}", tls.cert.display(), tls.key.display()))?;

    let purger = app.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            let a = purger.clone();
            let _ = tokio::task::spawn_blocking(move || a.purge()).await;
        }
    });

    let handle = axum_server::Handle::new();
    let h = handle.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        eprintln!("rbcpd: shutting down");
        h.graceful_shutdown(Some(Duration::from_secs(10)));
    });

    let router = app::router(app.clone());
    axum_server::bind_rustls(addr, rustls_cfg)
        .handle(handle)
        .serve(router.into_make_service_with_connect_info::<SocketAddr>())
        .await
        .with_context(|| format!("web server on {addr} failed"))?;
    uploads::abandon_all(&app);
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
