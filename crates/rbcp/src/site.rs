//! Talking to rbcpd sites: `rbcp login`, saved sign-ins, and one-time
//! transfer tickets for `https://site/area/path` endpoints.
//!
//! The HTTPS client is deliberately tiny (a handful of small JSON requests),
//! so rbcp keeps full control over certificate checks: a certificate trusted
//! by the operating system is accepted; otherwise the user can trust a
//! site's self-signed certificate once and rbcp pins its SHA-256 fingerprint.

use anyhow::{Context, Result, anyhow, bail};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Digest;
use std::collections::BTreeMap;
use std::io::{BufRead, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- site URLs

/// `https://host[:port]` in canonical form, plus the path after it.
#[derive(Debug, Clone, PartialEq)]
pub struct SiteUrl {
    pub origin: String,
    pub host: String,
    pub port: u16,
    pub path: String,
}

pub fn parse_url(s: &str) -> Result<SiteUrl> {
    let rest = s.strip_prefix("https://").ok_or_else(|| anyhow!("site addresses start with https://"))?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    if authority.is_empty() || authority.contains('@') {
        bail!("bad site address {s:?}");
    }
    let (host, port) = if let Some(h) = authority.strip_prefix('[') {
        let (h, after) = h.split_once(']').ok_or_else(|| anyhow!("bad site address {s:?}"))?;
        (h.to_string(), after.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (authority.to_string(), None),
        }
    };
    let port = match port {
        Some(p) => p.parse().map_err(|_| anyhow!("bad port in {s:?}"))?,
        None => 443,
    };
    let host = host.to_ascii_lowercase();
    let origin = if host.contains(':') { format!("https://[{host}]:{port}") } else { format!("https://{host}:{port}") };
    let path = percent_decode(path);
    Ok(SiteUrl { origin, host, port, path })
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Some(v) = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn encode(s: &str) -> String {
    let mut o = String::new();
    for &c in s.as_bytes() {
        if c.is_ascii_alphanumeric() || b"-_.~".contains(&c) {
            o.push(c as char);
        } else {
            o.push_str(&format!("%{c:02X}"));
        }
    }
    o
}

// ---------------------------------------------------------------- saved sign-ins

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Saved {
    pub token: Option<String>,
    pub username: Option<String>,
    /// Pinned certificate (SHA-256 of the DER), for sites whose certificate
    /// the operating system doesn't trust.
    pub cert_sha256: Option<String>,
}

pub fn config_dir() -> Result<PathBuf> {
    if let Some(d) = std::env::var_os("RBCP_CONFIG_DIR") {
        return Ok(PathBuf::from(d));
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("APPDATA").ok_or_else(|| anyhow!("APPDATA is not set"))?;
        Ok(PathBuf::from(base).join("rbcp"))
    }
    #[cfg(not(windows))]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        if cfg!(target_os = "macos") {
            return Ok(home.ok_or_else(|| anyhow!("HOME is not set"))?.join("Library/Application Support/rbcp"));
        }
        match std::env::var_os("XDG_CONFIG_HOME") {
            Some(x) if !x.is_empty() => Ok(PathBuf::from(x).join("rbcp")),
            _ => Ok(home.ok_or_else(|| anyhow!("HOME is not set"))?.join(".config/rbcp")),
        }
    }
}

fn sites_file() -> Result<PathBuf> {
    Ok(config_dir()?.join("sites.json"))
}

pub fn load_sites() -> Result<BTreeMap<String, Saved>> {
    let p = sites_file()?;
    match std::fs::read(&p) {
        Ok(b) => serde_json::from_slice(&b).with_context(|| format!("{} is damaged", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", p.display())),
    }
}

fn save_sites(sites: &BTreeMap<String, Saved>) -> Result<()> {
    let p = sites_file()?;
    let dir = p.parent().unwrap();
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let tmp = p.with_extension("json.tmp");
    {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600); // holds sign-in tokens
        }
        let mut f = o.open(&tmp).with_context(|| format!("cannot write {}", tmp.display()))?;
        f.write_all(&serde_json::to_vec_pretty(sites)?)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &p)?;
    Ok(())
}

// ---------------------------------------------------------------- TLS

#[derive(Debug)]
struct Verifier {
    inner: Arc<dyn ServerCertVerifier>,
    pinned: Option<String>,
    /// Fingerprint of the certificate seen, for the trust prompt.
    seen: Mutex<Option<String>>,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let fp = hex::encode(sha2::Sha256::digest(end_entity.as_ref()));
        *self.seen.lock().unwrap() = Some(fp.clone());
        if self.pinned.as_deref() == Some(fp.as_str()) {
            return Ok(ServerCertVerified::assertion());
        }
        self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(m, c, d)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// An HTTPS client for one site.
pub struct Client {
    pub url: SiteUrl,
    pub token: Option<String>,
    pinned: Option<String>,
}

pub struct Reply {
    pub status: u16,
    pub body: Value,
}

/// Why a request failed at the TLS layer because of an untrusted certificate.
#[derive(Debug)]
pub struct Untrusted {
    pub fingerprint: String,
    pub reason: String,
}

impl std::fmt::Display for Untrusted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the site's certificate is not trusted ({}); SHA-256 fingerprint {}", self.reason, self.fingerprint)
    }
}
impl std::error::Error for Untrusted {}

impl Client {
    pub fn new(url: SiteUrl, saved: Option<&Saved>) -> Self {
        Self { url, token: saved.and_then(|s| s.token.clone()), pinned: saved.and_then(|s| s.cert_sha256.clone()) }
    }

    pub fn pin(&mut self, fp: String) {
        self.pinned = Some(fp);
    }

    pub fn request(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Reply> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let inner: Arc<dyn ServerCertVerifier> = Arc::new(
            rustls_platform_verifier::Verifier::new(provider.clone()).map_err(|e| anyhow!("certificate checks unavailable: {e}"))?,
        );
        let verifier = Arc::new(Verifier { inner, pinned: self.pinned.clone(), seen: Mutex::default() });
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth();
        let name = ServerName::try_from(self.url.host.clone()).map_err(|e| anyhow!("bad host name {}: {e}", self.url.host))?;
        let conn = rustls::ClientConnection::new(Arc::new(config), name)?;
        let addrs: Vec<_> = (self.url.host.as_str(), self.url.port)
            .to_socket_addrs()
            .with_context(|| format!("cannot resolve {}", self.url.host))?
            .collect();
        // Try every address: "localhost" may be ::1 and 127.0.0.1, and the
        // site may listen on only one of them.
        let mut sock = Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no addresses"));
        for a in &addrs {
            sock = TcpStream::connect_timeout(a, Duration::from_secs(15));
            if sock.is_ok() {
                break;
            }
        }
        let sock = sock.with_context(|| format!("cannot connect to {}", self.url.origin))?;
        sock.set_read_timeout(Some(Duration::from_secs(60)))?;
        sock.set_write_timeout(Some(Duration::from_secs(60)))?;
        let mut tls = rustls::StreamOwned::new(conn, sock);

        let payload = body.map(|b| b.to_string()).unwrap_or_default();
        let host_hdr = if self.url.port == 443 { self.url.host.clone() } else { format!("{}:{}", self.url.host, self.url.port) };
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: rbcp/{}\r\nAccept: application/json\r\nConnection: close\r\n",
            rbcp_core::VERSION
        );
        if let Some(t) = &self.token {
            head.push_str(&format!("Authorization: Bearer {t}\r\n"));
        }
        if body.is_some() || method == "POST" {
            head.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", payload.len()));
        }
        head.push_str("\r\n");
        let sent = tls.write_all(head.as_bytes()).and_then(|_| tls.write_all(payload.as_bytes())).and_then(|_| tls.flush());
        if let Err(e) = sent {
            if let Some(inner) = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>())
                && matches!(inner, rustls::Error::InvalidCertificate(_))
            {
                let fp = verifier.seen.lock().unwrap().clone().unwrap_or_default();
                return Err(Untrusted { fingerprint: fp, reason: inner.to_string() }.into());
            }
            return Err(anyhow!(e)).with_context(|| format!("cannot talk to {}", self.url.origin));
        }
        let mut raw = Vec::new();
        match tls.read_to_end(&mut raw) {
            Ok(_) => {}
            // Some servers close without a TLS close_notify; the response is complete.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => {}
            Err(e) => return Err(anyhow!(e)).with_context(|| format!("no answer from {}", self.url.origin)),
        }
        parse_response(&raw).with_context(|| format!("bad answer from {}", self.url.origin))
    }

    /// Like `request`, but turns error statuses into readable errors.
    pub fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let r = self.request(method, path, body)?;
        match r.status {
            200..=299 => Ok(r.body),
            401 => bail!("not signed in to {} (or the sign-in has expired); run: rbcp login {}", self.url.origin, self.url.origin),
            _ => {
                let msg = r.body.get("error").and_then(|e| e.as_str()).map(str::to_string).unwrap_or_else(|| format!("HTTP {}", r.status));
                bail!("{msg}")
            }
        }
    }
}

fn parse_response(raw: &[u8]) -> Result<Reply> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| anyhow!("incomplete response"))?;
    let head = std::str::from_utf8(&raw[..split])?;
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("no status line"))?;
    let mut chunked = false;
    let mut length = None;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let v = v.trim();
            if k.eq_ignore_ascii_case("transfer-encoding") && v.eq_ignore_ascii_case("chunked") {
                chunked = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                length = v.parse::<usize>().ok();
            }
        }
    }
    let mut body = raw[split + 4..].to_vec();
    if chunked {
        body = dechunk(&body)?;
    } else if let Some(n) = length {
        body.truncate(n);
    }
    let body = if body.is_empty() { Value::Null } else { serde_json::from_slice(&body).unwrap_or(Value::Null) };
    Ok(Reply { status, body })
}

fn dechunk(mut b: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let nl = b.windows(2).position(|w| w == b"\r\n").ok_or_else(|| anyhow!("bad chunk"))?;
        let size_s = std::str::from_utf8(&b[..nl])?.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_s, 16)?;
        b = &b[nl + 2..];
        if size == 0 {
            return Ok(out);
        }
        if b.len() < size {
            bail!("truncated chunk");
        }
        out.extend_from_slice(&b[..size]);
        b = b.get(size + 2..).unwrap_or(&[]);
    }
}

// ---------------------------------------------------------------- login

pub struct LoginOpts {
    pub no_browser: bool,
    pub fingerprint: Option<String>,
    pub yes: bool,
}

fn this_computer() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "this computer".into())
}

fn ask(question: &str) -> Result<String> {
    eprint!("{question}");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

/// Reach the site's public info, settling certificate trust on the way.
fn connect_info(client: &mut Client, saved: &mut Saved, o: &LoginOpts) -> Result<Value> {
    if let Some(fp) = &o.fingerprint {
        let fp = fp.replace(':', "").to_ascii_lowercase();
        client.pin(fp.clone());
        saved.cert_sha256 = Some(fp);
    }
    match client.call("GET", "/api/info", None) {
        Ok(v) => Ok(v),
        Err(e) => {
            let Some(u) = e.downcast_ref::<Untrusted>() else { return Err(e) };
            if o.fingerprint.is_some() {
                bail!("the site's certificate fingerprint is {}, not the one given", u.fingerprint);
            }
            eprintln!("The certificate of {} is not trusted by this computer ({}).", client.url.origin, u.reason);
            eprintln!("Its SHA-256 fingerprint is:\n  {}", u.fingerprint);
            eprintln!("Compare it with the one the site's administrator gave you (rbcpd prints it at start-up).");
            let yes = o.yes || ask("Trust this certificate for this site? [y/N] ")?.eq_ignore_ascii_case("y");
            if !yes {
                bail!("certificate not trusted");
            }
            client.pin(u.fingerprint.clone());
            saved.cert_sha256 = Some(u.fingerprint.clone());
            client.call("GET", "/api/info", None)
        }
    }
}

fn open_browser(url: &str) -> bool {
    use std::process::{Command, Stdio};
    let mut cmd = if cfg!(target_os = "macos") {
        let mut c = Command::new("open");
        c.arg(url);
        c
    } else if cfg!(windows) {
        let mut c = Command::new("rundll32");
        c.args(["url.dll,FileProtocolHandler", url]);
        c
    } else {
        if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
            return false;
        }
        let mut c = Command::new("xdg-open");
        c.arg(url);
        c
    };
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().is_ok()
}

pub fn login(site: &str, o: LoginOpts) -> Result<()> {
    let url = parse_url(site)?;
    let mut sites = load_sites()?;
    let mut saved = sites.get(&url.origin).cloned().unwrap_or_default();
    saved.token = None;
    let mut client = Client::new(url.clone(), Some(&saved));
    let info = connect_info(&mut client, &mut saved, &o)?;
    if info.get("software").and_then(|s| s.as_str()) != Some("rbcpd") {
        bail!("{} is not an rbcp site", url.origin);
    }
    let site_name = info.get("site").and_then(|s| s.as_str()).unwrap_or("the site").to_string();

    let state = hex::encode(rbcp_core::crypto::random_bytes::<16>());
    let label = format!("rbcp on {}", this_computer());
    let listener = if o.no_browser { None } else { TcpListener::bind("127.0.0.1:0").ok() };
    let port = match &listener {
        Some(l) => l.local_addr()?.port(),
        None => 0,
    };
    let approve = format!("{}/auth/cli?port={port}&state={state}&label={}", url.origin, encode(&label));

    let code = match listener {
        Some(l) if open_browser(&approve) => {
            eprintln!("Opened your browser to sign in to {site_name}. If it didn't open, visit:\n  {approve}");
            wait_for_callback(&l, &state)?
        }
        _ => {
            let approve = approve.replacen(&format!("port={port}"), "port=0", 1);
            eprintln!("Open this address in a browser, sign in to {site_name} and allow the client:\n  {approve}");
            let code = ask("Then paste the code shown here: ")?;
            if code.is_empty() {
                bail!("no code given");
            }
            code
        }
    };
    client.token = None;
    let r = client.call("POST", "/api/cli/exchange", Some(&json!({ "code": code })))?;
    let token = r.get("token").and_then(|t| t.as_str()).ok_or_else(|| anyhow!("the site sent no token"))?;
    let username = r.get("username").and_then(|t| t.as_str()).unwrap_or("?").to_string();
    saved.token = Some(token.to_string());
    saved.username = Some(username.clone());
    sites.insert(url.origin.clone(), saved);
    save_sites(&sites)?;
    let days = r.get("expires_in_days").and_then(|d| d.as_u64()).unwrap_or(0);
    eprintln!("Signed in to {site_name} ({}) as {username}; valid for {days} days.", url.origin);
    eprintln!("Try:  rbcp -r ./data {}/AREA/", url.origin);
    Ok(())
}

fn wait_for_callback(l: &TcpListener, state: &str) -> Result<String> {
    l.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
        let (mut s, _) = match l.accept() {
            Ok(x) => x,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() > deadline {
                    bail!("gave up waiting for the browser sign-in (5 minutes)");
                }
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        s.set_nonblocking(false)?;
        s.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut line = String::new();
        let _ = std::io::BufReader::new(&s).read_line(&mut line);
        let target = line.split(' ').nth(1).unwrap_or("");
        let Some(query) = target.strip_prefix("/callback?") else {
            let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            continue;
        };
        let params: BTreeMap<String, String> = query
            .split('&')
            .filter_map(|kv| kv.split_once('='))
            .map(|(k, v)| (k.to_string(), percent_decode(&v.replace('+', " "))))
            .collect();
        let (ok, msg) = if params.get("state").map(String::as_str) != Some(state) {
            (false, "This sign-in doesn't match the one rbcp started. Run rbcp login again.")
        } else if params.contains_key("error") {
            (false, "You denied the request. rbcp was not signed in.")
        } else {
            (true, "rbcp is signed in. You can close this tab and return to the terminal.")
        };
        let html = format!(
            "<!DOCTYPE html><meta charset=utf-8><title>rbcp</title><body style=\"font:16px system-ui;margin:15vh auto;max-width:30em\"><h1>{}</h1><p>{msg}</p>",
            if ok { "Signed in" } else { "Not signed in" }
        );
        let _ = s.write_all(
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}", html.len())
                .as_bytes(),
        );
        if params.get("state").map(String::as_str) != Some(state) {
            continue;
        }
        if params.contains_key("error") {
            bail!("sign-in was denied in the browser");
        }
        return params.get("code").cloned().ok_or_else(|| anyhow!("the browser sent no code"));
    }
}

pub fn logout(site: &str) -> Result<()> {
    let url = parse_url(site)?;
    let mut sites = load_sites()?;
    let Some(saved) = sites.get_mut(&url.origin) else {
        bail!("not signed in to {}", url.origin);
    };
    if saved.token.is_some() {
        let client = Client::new(url.clone(), Some(saved));
        if let Err(e) = client.request("POST", "/api/tokens/revoke", None) {
            eprintln!("rbcp: could not reach {} to revoke the sign-in ({e:#}); forgetting it here anyway", url.origin);
        }
    }
    saved.token = None;
    saved.username = None;
    save_sites(&sites)?;
    eprintln!("Signed out of {}", url.origin);
    Ok(())
}

pub fn list() -> Result<()> {
    let sites = load_sites()?;
    if sites.is_empty() {
        println!("No sites. Sign in with: rbcp login https://SITE");
    }
    for (origin, s) in sites {
        let who = match (&s.token, &s.username) {
            (Some(_), Some(u)) => format!("signed in as {u}"),
            _ => "signed out".into(),
        };
        let cert = if s.cert_sha256.is_some() { ", pinned certificate" } else { "" };
        println!("{origin}  {who}{cert}");
    }
    Ok(())
}

// ---------------------------------------------------------------- tickets

pub struct Ticket {
    pub addr: String,
    pub key: rbcp_core::crypto::Key,
    pub id: rbcp_core::crypto::TicketId,
    pub quic: bool,
}

/// Ask a site for a one-time transfer ticket.
pub fn ticket(url: &SiteUrl) -> Result<Ticket> {
    let sites = load_sites()?;
    let saved = sites.get(&url.origin);
    if saved.and_then(|s| s.token.as_ref()).is_none() {
        bail!("not signed in to {}; run: rbcp login {}", url.origin, url.origin);
    }
    let client = Client::new(url.clone(), saved);
    let client_label = format!("rbcp {} on {}", rbcp_core::VERSION, this_computer());
    let r = client.call("POST", "/api/tickets", Some(&json!({ "client": client_label })))?;
    let s = |k: &str| r.get(k).and_then(|v| v.as_str()).ok_or_else(|| anyhow!("the site's answer has no {k}"));
    let key = rbcp_core::crypto::parse_key(s("key")?)?;
    let id: rbcp_core::crypto::TicketId =
        hex::decode(s("ticket")?)?.try_into().map_err(|_| anyhow!("the site sent a malformed ticket"))?;
    let host = s("data_host")?;
    let port = r.get("data_port").and_then(|p| p.as_u64()).ok_or_else(|| anyhow!("the site's answer has no data_port"))?;
    let addr = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    Ok(Ticket { addr, key, id, quic: r.get("quic").and_then(|q| q.as_bool()).unwrap_or(false) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let u = parse_url("https://Site.Example.org/projects/run%2042/").unwrap();
        assert_eq!(u.origin, "https://site.example.org:443");
        assert_eq!(u.path, "projects/run 42/");
        let u = parse_url("https://[::1]:8443").unwrap();
        assert_eq!((u.host.as_str(), u.port, u.origin.as_str(), u.path.as_str()), ("::1", 8443, "https://[::1]:8443", ""));
        assert!(parse_url("http://x").is_err());
        assert!(parse_url("https://user@x/").is_err());
    }

    #[test]
    fn responses() {
        let r = parse_response(b"HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\n{\"a\":1}").unwrap();
        assert_eq!((r.status, r.body["a"].as_i64()), (200, Some(1)));
        let r = parse_response(b"HTTP/1.1 401 Unauthorized\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n{\"e\r\n6\r\n\":\"x\"}\r\n0\r\n\r\n").unwrap();
        assert_eq!((r.status, r.body["e"].as_str()), (401, Some("x")));
    }
}
