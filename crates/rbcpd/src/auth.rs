//! Signing in: local passwords, OpenID Connect single sign-on, browser
//! sessions, and client tokens for `rbcp login`.

use crate::app::App;
use crate::config::Oidc;
use crate::db::User;
use anyhow::{Context, Result, anyhow, bail};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine;
use openidconnect::core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata};
use openidconnect::reqwest;
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce, OAuth2TokenResponse, PkceCodeChallenge,
    PkceCodeVerifier, RedirectUrl, Scope, TokenResponse,
};
use serde_json::Value;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const SESSION_COOKIE: &str = "rbcpd_session";
/// Header the web interface sends with every state-changing request. A
/// cross-site page can't add custom headers without a CORS preflight, which
/// rbcpd never allows, so this blocks cross-site request forgery.
pub const CSRF_HEADER: &str = "x-rbcpd";

// ---------------------------------------------------------------- passwords

pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::encode_b64(&rbcp_core::crypto::random_bytes::<16>()).map_err(|e| anyhow!("{e}"))?;
    Ok(Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow!("hash password: {e}"))?
        .to_string())
}

pub fn verify_password(hash: &str, password: &str) -> bool {
    PasswordHash::new(hash)
        .map(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
        .unwrap_or(false)
}

/// Only same-site relative paths, so a sign-in link can't send people
/// elsewhere afterwards.
pub fn safe_return_to(r: Option<&str>) -> String {
    match r {
        Some(p) if p.starts_with('/') && !p.starts_with("//") && !p.contains('\\') => p.to_string(),
        _ => "/".to_string(),
    }
}

pub fn session_cookie(token: &str, max_age: u64) -> String {
    format!("{SESSION_COOKIE}={token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={max_age}")
}

pub fn clear_cookie() -> String {
    format!("{SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0")
}

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

pub fn session_token(headers: &HeaderMap) -> Option<&str> {
    cookie_value(headers, SESSION_COOKIE)
}

// ---------------------------------------------------------------- extractors

/// A signed-in user for API calls: by client token (`Authorization: Bearer`)
/// or browser session cookie. Cookie-based calls that change something must
/// carry the anti-forgery header.
pub struct ApiUser(pub User);

pub struct ApiError(pub StatusCode, pub String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, axum::Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError(StatusCode::BAD_REQUEST, format!("{e:#}"))
    }
}

impl FromRequestParts<Arc<App>> for ApiUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, Self::Rejection> {
        let unauthorized = || ApiError(StatusCode::UNAUTHORIZED, "sign in first".into());
        if let Some(auth) = parts.headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
            let token = auth.strip_prefix("Bearer ").ok_or_else(unauthorized)?;
            let user = app.shared.db.token_user(token.trim()).map_err(ApiError::from)?.ok_or_else(unauthorized)?;
            return Ok(ApiUser(user));
        }
        let token = session_token(&parts.headers).ok_or_else(unauthorized)?;
        let user = app.shared.db.session_user(token).map_err(ApiError::from)?.ok_or_else(unauthorized)?;
        let changes_state = !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS);
        if changes_state && parts.headers.get(CSRF_HEADER).is_none() {
            return Err(ApiError(StatusCode::FORBIDDEN, "missing anti-forgery header".into()));
        }
        Ok(ApiUser(user))
    }
}

/// A signed-in user for web pages; otherwise a redirect to the sign-in page.
pub struct PageUser(pub User);

impl FromRequestParts<Arc<App>> for PageUser {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, Self::Rejection> {
        let user = session_token(&parts.headers).and_then(|t| app.shared.db.session_user(t).ok().flatten());
        match user {
            Some(u) => Ok(PageUser(u)),
            None => {
                let here = parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
                let target = format!("/login?return_to={}", url::form_urlencoded::byte_serialize(here.as_bytes()).collect::<String>());
                Err(Redirect::to(&target).into_response())
            }
        }
    }
}

// ---------------------------------------------------------------- OIDC

/// A sign-in that has gone to the identity provider and not come back yet.
pub struct PendingOidc {
    pub verifier: PkceCodeVerifier,
    pub nonce: Nonce,
    pub return_to: String,
    pub started: Instant,
}

pub const PENDING_TTL: Duration = Duration::from_secs(600);

pub struct OidcClient {
    cfg: Oidc,
    redirect: RedirectUrl,
    http: reqwest::Client,
    metadata: tokio::sync::Mutex<Option<CoreProviderMetadata>>,
}

impl OidcClient {
    pub fn new(cfg: Oidc, public_url: &str) -> Result<Self> {
        let redirect = RedirectUrl::new(format!("{}/auth/oidc/callback", public_url.trim_end_matches('/')))?;
        let http = reqwest::ClientBuilder::new()
            // Following redirects here could be abused (SSRF); OIDC doesn't need them.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20))
            .build()?;
        Ok(Self { cfg, redirect, http, metadata: tokio::sync::Mutex::new(None) })
    }

    pub fn button_label(&self) -> &str {
        &self.cfg.button_label
    }

    /// Provider metadata, fetched on first use and then kept.
    async fn metadata(&self) -> Result<CoreProviderMetadata> {
        let mut m = self.metadata.lock().await;
        if let Some(md) = m.as_ref() {
            return Ok(md.clone());
        }
        let issuer = IssuerUrl::new(self.cfg.issuer.clone())?;
        let md = CoreProviderMetadata::discover_async(issuer, &self.http)
            .await
            .with_context(|| format!("cannot reach the single sign-on provider at {}", self.cfg.issuer))?;
        *m = Some(md.clone());
        Ok(md)
    }

    /// Start a sign-in: returns the provider URL to send the browser to, and
    /// the state to remember until it comes back.
    pub async fn begin(&self, return_to: String) -> Result<(String, String, PendingOidc)> {
        let client = CoreClient::from_provider_metadata(
            self.metadata().await?,
            ClientId::new(self.cfg.client_id.clone()),
            self.cfg.client_secret.clone().map(ClientSecret::new),
        )
        .set_redirect_uri(self.redirect.clone());
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let mut req = client.authorize_url(CoreAuthenticationFlow::AuthorizationCode, CsrfToken::new_random, Nonce::new_random);
        for s in &self.cfg.scopes {
            if s != "openid" {
                req = req.add_scope(Scope::new(s.clone()));
            }
        }
        let (url, state, nonce) = req.set_pkce_challenge(challenge).url();
        Ok((url.to_string(), state.secret().clone(), PendingOidc { verifier, nonce, return_to, started: Instant::now() }))
    }

    /// Finish a sign-in: exchange the code, verify the ID token, and return
    /// the user name, display name and groups.
    pub async fn finish(&self, code: String, pending: PendingOidc) -> Result<(String, Option<String>, Vec<String>)> {
        let md = self.metadata().await?;
        let userinfo_url = md.userinfo_endpoint().map(|u| u.url().clone());
        let client = CoreClient::from_provider_metadata(
            md,
            ClientId::new(self.cfg.client_id.clone()),
            self.cfg.client_secret.clone().map(ClientSecret::new),
        )
        .set_redirect_uri(self.redirect.clone());
        let token = client
            .exchange_code(AuthorizationCode::new(code))?
            .set_pkce_verifier(pending.verifier)
            .request_async(&self.http)
            .await
            .map_err(|e| anyhow!("the single sign-on provider refused the sign-in: {e}"))?;
        let id_token = token.id_token().ok_or_else(|| anyhow!("the provider sent no ID token"))?;
        // Checks signature, issuer, audience, expiry and nonce.
        id_token
            .claims(&client.id_token_verifier(), &pending.nonce)
            .map_err(|e| anyhow!("the ID token failed verification: {e}"))?;
        // The token is verified, so its payload can be read for claims the
        // library doesn't model (group lists, custom user-name claims).
        let raw = id_token.to_string();
        let payload = raw.split('.').nth(1).ok_or_else(|| anyhow!("malformed ID token"))?;
        let mut claims: Value = serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload)?)?;

        if claims.get(&self.cfg.groups_claim).is_none()
            && let Some(url) = userinfo_url
        {
            // Some providers put groups only in the user-info response.
            if let Ok(resp) = self.http.get(url).bearer_auth(token.access_token().secret()).send().await
                && let Ok(body) = resp.bytes().await
                && let Ok(info) = serde_json::from_slice::<Value>(&body)
                && info.get("sub") == claims.get("sub")
                && let (Some(c), Some(i)) = (claims.as_object_mut(), info.as_object())
            {
                for (k, v) in i {
                    c.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }

        let str_claim = |k: &str| claims.get(k).and_then(Value::as_str).map(str::to_string).filter(|s| !s.is_empty());
        let username = str_claim(&self.cfg.username_claim)
            .or_else(|| str_claim("preferred_username"))
            .or_else(|| str_claim("email"))
            .or_else(|| str_claim("sub"))
            .ok_or_else(|| anyhow!("the ID token has no user name"))?;
        if username.contains(['/', '\\', ':']) || username.starts_with("group") {
            bail!("user name {username:?} can't be used");
        }
        let display = str_claim("name");
        let groups = match claims.get(&self.cfg.groups_claim) {
            Some(Value::Array(a)) => a.iter().filter_map(|g| g.as_str().map(str::to_string)).collect(),
            Some(Value::String(s)) => vec![s.clone()],
            _ => Vec::new(),
        };
        Ok((username, display, groups))
    }
}

// ---------------------------------------------------------------- rbcp login

/// A pending `rbcp login`: the browser is showing the approval page.
pub struct PendingCli {
    pub user_id: i64,
    pub port: u16,
    pub state: String,
    pub label: String,
    pub started: Instant,
}

/// An approved `rbcp login` waiting for the client to collect its token.
pub struct CliCode {
    pub user_id: i64,
    pub label: String,
    pub started: Instant,
}

pub const CLI_CODE_TTL: Duration = Duration::from_secs(120);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords() {
        let h = hash_password("correct horse").unwrap();
        assert!(verify_password(&h, "correct horse"));
        assert!(!verify_password(&h, "wrong"));
        assert!(!verify_password("garbage", "x"));
    }

    #[test]
    fn return_to() {
        assert_eq!(safe_return_to(Some("/auth/cli?port=1")), "/auth/cli?port=1");
        assert_eq!(safe_return_to(Some("//evil.example")), "/");
        assert_eq!(safe_return_to(Some("https://evil.example")), "/");
        assert_eq!(safe_return_to(None), "/");
    }
}
