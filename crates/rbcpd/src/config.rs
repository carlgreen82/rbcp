//! rbcpd configuration (TOML).

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub site: Site,
    pub web: Web,
    pub data: Data,
    pub storage: Storage,
    pub auth: Auth,
    #[serde(default)]
    pub areas: Vec<Area>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Site {
    /// Shown in the web interface and to clients.
    pub name: String,
    /// How people and clients reach this server, e.g. https://site-a.example.org:8443
    pub public_url: String,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Web {
    /// Address for the HTTPS web interface and API.
    pub listen: SocketAddr,
    /// PEM certificate chain and key. If both are absent, rbcpd creates a
    /// self-signed certificate in the state directory.
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Data {
    /// Address the transfer listener binds to (TCP, and UDP for QUIC).
    #[serde(default = "default_data_listen")]
    pub listen: String,
    /// Port for data connections; the same number is used for TCP and UDP.
    pub port: u16,
    /// Host name clients connect to for data. Default: the host of public_url.
    pub advertise_host: Option<String>,
    /// Accept QUIC (UDP) as well as TCP. Default true.
    #[serde(default = "yes")]
    pub quic: bool,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Storage {
    /// Where rbcpd keeps its database and generated certificate.
    pub state_dir: PathBuf,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    /// Allow accounts with passwords stored by rbcpd (`rbcpd user add`).
    #[serde(default)]
    pub local_accounts: bool,
    /// Users or `group:NAME` entries with administrator rights.
    #[serde(default)]
    pub admins: Vec<String>,
    /// How long a browser sign-in lasts, in hours.
    #[serde(default = "default_session_hours")]
    pub session_hours: u64,
    /// How long a client (`rbcp login`) token lasts, in days.
    #[serde(default = "default_token_days")]
    pub token_days: u64,
    pub oidc: Option<Oidc>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Oidc {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// Claim used as the rbcp user name.
    #[serde(default = "default_username_claim")]
    pub username_claim: String,
    /// Claim listing the user's groups, used in area permissions.
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    #[serde(default = "default_button")]
    pub button_label: String,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Area {
    /// Name users see and use in paths, e.g. "projects".
    pub name: String,
    /// Directory on this server.
    pub path: PathBuf,
    /// Who may list and download: "*" (any signed-in user), a user name,
    /// or "group:NAME".
    #[serde(default)]
    pub read: Vec<String>,
    /// Who may upload and create folders. Writers can also read.
    #[serde(default)]
    pub write: Vec<String>,
}

fn yes() -> bool {
    true
}
fn default_data_listen() -> String {
    "0.0.0.0".into()
}
fn default_session_hours() -> u64 {
    12
}
fn default_token_days() -> u64 {
    30
}
fn default_scopes() -> Vec<String> {
    vec!["openid".into(), "profile".into(), "email".into()]
}
fn default_username_claim() -> String {
    "preferred_username".into()
}
fn default_groups_claim() -> String {
    "groups".into()
}
fn default_button() -> String {
    "Sign in with single sign-on".into()
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let cfg: Config = toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        let url = url::Url::parse(&self.site.public_url).context("site.public_url is not a valid URL")?;
        if url.scheme() != "https" {
            bail!("site.public_url must start with https://");
        }
        if self.web.tls_cert.is_some() != self.web.tls_key.is_some() {
            bail!("set both web.tls_cert and web.tls_key, or neither");
        }
        if !self.auth.local_accounts && self.auth.oidc.is_none() {
            bail!("no way to sign in: enable auth.local_accounts or configure [auth.oidc]");
        }
        let mut names = HashSet::new();
        for a in &self.areas {
            if a.name.is_empty() || a.name.contains(['/', '\\', ':']) || a.name.starts_with('.') {
                bail!("area name {:?} must be a plain name without slashes", a.name);
            }
            if !names.insert(a.name.as_str()) {
                bail!("area {:?} is defined twice", a.name);
            }
            if !a.path.is_absolute() {
                bail!("area {:?}: path must be absolute", a.name);
            }
        }
        Ok(())
    }

    /// Host name clients use for data connections.
    pub fn data_host(&self) -> String {
        self.data.advertise_host.clone().unwrap_or_else(|| {
            url::Url::parse(&self.site.public_url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_else(|| "localhost".into())
        })
    }
}

pub const EXAMPLE: &str = r#"# rbcpd configuration

[site]
name = "Site A"
# How people and rbcp clients reach this server.
public_url = "https://site-a.example.org:8443"

[web]
listen = "0.0.0.0:8443"
# PEM files from your certificate authority. If both are left out, rbcpd
# creates a self-signed certificate (fine for testing; clients will ask you
# to confirm its fingerprint).
# tls_cert = "/etc/rbcpd/cert.pem"
# tls_key = "/etc/rbcpd/key.pem"

[data]
# Transfers use this port for TCP, and for UDP when QUIC is on.
listen = "0.0.0.0"
port = 5000
quic = true
# advertise_host = "site-a.example.org"   # default: the host of public_url

[storage]
state_dir = "/var/lib/rbcpd"

[auth]
# Accounts with passwords kept by rbcpd (create them with `rbcpd user add`).
local_accounts = true
# Users or groups with administrator rights (they see everyone's transfers).
admins = ["group:rbcp-admins"]
session_hours = 12
token_days = 30

# Single sign-on through your organisation's OpenID Connect provider.
# Register https://site-a.example.org:8443/auth/oidc/callback as a redirect URI.
# [auth.oidc]
# issuer = "https://login.example.org/realms/main"
# client_id = "rbcpd-site-a"
# client_secret = "change-me"
# scopes = ["openid", "profile", "email"]
# username_claim = "preferred_username"
# groups_claim = "groups"
# button_label = "Sign in with single sign-on"

# Storage areas. Paths in transfers look like  <area>/<folder>/<file>.
# Permissions: "*" = any signed-in user, a user name, or "group:NAME".
[[areas]]
name = "projects"
path = "/data/projects"
read = ["*"]
write = ["group:researchers"]

[[areas]]
name = "archive"
path = "/data/archive"
read = ["group:researchers"]
write = []
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_parses() {
        // The example uses Unix paths, which aren't absolute on Windows.
        let example = if cfg!(windows) { EXAMPLE.replace("path = \"/", "path = \"C:/") } else { EXAMPLE.to_string() };
        let cfg: Config = toml::from_str(&example).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.areas.len(), 2);
        assert_eq!(cfg.data_host(), "site-a.example.org");
    }
}
