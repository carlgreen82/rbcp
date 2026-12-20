//! The web application: routes, sign-in pages and security headers.

use crate::auth::{self, CliCode, OidcClient, PageUser, PendingCli, PendingOidc};
use crate::state::Shared;
use crate::tickets::Tickets;
use crate::uploads::Upload;
use crate::{api, web};
use axum::extract::{DefaultBodyLimit, Form, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post, put};
use axum::{Router, middleware};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub struct App {
    pub shared: Arc<Shared>,
    pub tickets: Arc<Tickets>,
    pub oidc: Option<OidcClient>,
    pub pending_oidc: Mutex<HashMap<String, PendingOidc>>,
    /// Keyed by the approval page's anti-forgery token.
    pub pending_cli: Mutex<HashMap<String, PendingCli>>,
    pub cli_codes: Mutex<HashMap<String, CliCode>>,
    pub uploads: Mutex<HashMap<String, Arc<Upload>>>,
    pub cert_fingerprint: String,
    /// Port of the rbcp data listener, and whether it also speaks QUIC.
    pub data_port: u16,
    pub quic: bool,
}

impl App {
    /// Forget sign-ins, approvals and uploads that were abandoned.
    pub fn purge(&self) {
        self.pending_oidc.lock().unwrap().retain(|_, p| p.started.elapsed() < auth::PENDING_TTL);
        self.pending_cli.lock().unwrap().retain(|_, p| p.started.elapsed() < auth::PENDING_TTL);
        self.cli_codes.lock().unwrap().retain(|_, c| c.started.elapsed() < auth::CLI_CODE_TTL);
        crate::uploads::purge_stale(self);
        self.tickets.purge();
        if let Err(e) = self.shared.db.purge_expired() {
            eprintln!("rbcpd: purge failed: {e:#}");
        }
    }
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/static/app.js", get(|| async { web::asset("text/javascript; charset=utf-8", web::APP_JS) }))
        .route("/static/app.css", get(|| async { web::asset("text/css; charset=utf-8", web::APP_CSS) }))
        .route("/login", get(login_page))
        .route("/auth/local", post(local_login))
        .route("/auth/oidc/start", get(oidc_start))
        .route("/auth/oidc/callback", get(oidc_callback))
        .route("/auth/cli", get(cli_page))
        .route("/auth/cli/approve", post(cli_approve))
        .route("/api/info", get(api::info))
        .route("/api/me", get(api::me))
        .route("/api/logout", post(api::logout))
        .route("/api/areas", get(api::areas))
        .route("/api/list", get(api::list))
        .route("/api/download", get(api::download))
        .route("/api/mkdir", post(api::mkdir))
        .route("/api/transfers", get(api::transfers))
        .route("/api/tickets", post(api::ticket))
        .route("/api/cli/exchange", post(api::cli_exchange))
        .route("/api/tokens/revoke", post(api::revoke_token))
        .route("/api/uploads", post(crate::uploads::create))
        .route("/api/uploads/{id}", get(crate::uploads::status).delete(crate::uploads::cancel))
        .route(
            "/api/uploads/{id}/{index}",
            put(crate::uploads::put_chunk).layer(DefaultBodyLimit::max(crate::uploads::CHUNK as usize + 4096)),
        )
        .layer(middleware::map_response(security_headers))
        .with_state(app)
}

async fn security_headers(mut res: Response) -> Response {
    let h = res.headers_mut();
    let set = |h: &mut HeaderMap, k: header::HeaderName, v: &'static str| {
        h.entry(k).or_insert(HeaderValue::from_static(v));
    };
    set(
        h,
        header::CONTENT_SECURITY_POLICY,
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; form-action 'self' http://127.0.0.1:*; base-uri 'none'",
    );
    set(h, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(h, header::REFERRER_POLICY, "no-referrer");
    set(h, header::X_FRAME_OPTIONS, "DENY");
    set(h, header::STRICT_TRANSPORT_SECURITY, "max-age=31536000");
    set(h, header::CACHE_CONTROL, "no-store");
    res
}

async fn index(State(app): State<Arc<App>>, PageUser(_user): PageUser) -> Html<String> {
    Html(web::index_page(&app.shared.cfg.site.name))
}

#[derive(Deserialize)]
struct ReturnTo {
    return_to: Option<String>,
    error: Option<String>,
}

async fn login_page(State(app): State<Arc<App>>, headers: HeaderMap, Query(q): Query<ReturnTo>) -> Response {
    let return_to = auth::safe_return_to(q.return_to.as_deref());
    if auth::session_token(&headers).and_then(|t| app.shared.db.session_user(t).ok().flatten()).is_some() {
        return Redirect::to(&return_to).into_response();
    }
    Html(web::login_page(
        &app.shared.cfg.site.name,
        app.oidc.as_ref().map(|o| o.button_label()),
        app.shared.cfg.auth.local_accounts,
        &return_to,
        q.error.as_deref(),
    ))
    .into_response()
}

fn signed_in(app: &App, user_id: i64, return_to: &str) -> Response {
    let hours = app.shared.cfg.auth.session_hours;
    match app.shared.db.create_session(user_id, hours) {
        Ok(token) => {
            let _ = app.shared.db.touch_login(user_id);
            (
                StatusCode::SEE_OTHER,
                [(header::SET_COOKIE, auth::session_cookie(&token, hours * 3600)), (header::LOCATION, return_to.to_string())],
            )
                .into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")).into_response(),
    }
}

fn back_to_login(return_to: &str, error: &str) -> Response {
    let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    Redirect::to(&format!("/login?return_to={}&error={}", enc(return_to), enc(error))).into_response()
}

#[derive(Deserialize)]
struct LocalLogin {
    username: String,
    password: String,
    return_to: Option<String>,
}

async fn local_login(State(app): State<Arc<App>>, Form(f): Form<LocalLogin>) -> Response {
    let return_to = auth::safe_return_to(f.return_to.as_deref());
    if !app.shared.cfg.auth.local_accounts {
        return back_to_login(&return_to, "Password sign-in is turned off on this server.");
    }
    let hash = app.shared.db.password_hash(&f.username).ok().flatten();
    let ok = match hash {
        // Argon2 is deliberately slow: keep it off the async threads.
        Some(h) => tokio::task::spawn_blocking(move || auth::verify_password(&h, &f.password)).await.unwrap_or(false),
        None => false,
    };
    let user = if ok { app.shared.db.user_by_name(&f.username).ok().flatten() } else { None };
    match user {
        Some(u) => signed_in(&app, u.id, &return_to),
        None => {
            // Slow down password guessing.
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            back_to_login(&return_to, "Wrong user name or password.")
        }
    }
}

async fn oidc_start(State(app): State<Arc<App>>, Query(q): Query<ReturnTo>) -> Response {
    let return_to = auth::safe_return_to(q.return_to.as_deref());
    let Some(oidc) = &app.oidc else {
        return back_to_login(&return_to, "Single sign-on is not set up on this server.");
    };
    match oidc.begin(return_to.clone()).await {
        Ok((url, state, pending)) => {
            app.pending_oidc.lock().unwrap().insert(state, pending);
            Redirect::to(&url).into_response()
        }
        Err(e) => back_to_login(&return_to, &format!("{e:#}")),
    }
}

#[derive(Deserialize)]
struct OidcCallback {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

async fn oidc_callback(State(app): State<Arc<App>>, Query(q): Query<OidcCallback>) -> Response {
    let pending = q.state.as_ref().and_then(|s| app.pending_oidc.lock().unwrap().remove(s));
    let Some(pending) = pending.filter(|p| p.started.elapsed() < auth::PENDING_TTL) else {
        return back_to_login("/", "That sign-in link has expired. Please try again.");
    };
    let return_to = pending.return_to.clone();
    if let Some(err) = q.error {
        return back_to_login(&return_to, &format!("Single sign-on failed: {}", q.error_description.unwrap_or(err)));
    }
    let (Some(code), Some(oidc)) = (q.code, app.oidc.as_ref()) else {
        return back_to_login(&return_to, "Single sign-on failed.");
    };
    let result = oidc.finish(code, pending).await.and_then(|(name, display, groups)| {
        app.shared.db.upsert_oidc_user(&name, display.as_deref(), &groups)
    });
    match result {
        Ok(user) => signed_in(&app, user.id, &return_to),
        Err(e) => back_to_login(&return_to, &format!("{e:#}")),
    }
}

#[derive(Deserialize)]
struct CliQuery {
    port: u16,
    state: String,
    label: Option<String>,
}

/// `rbcp login` opens this page; the signed-in user approves the client.
async fn cli_page(State(app): State<Arc<App>>, PageUser(user): PageUser, Query(q): Query<CliQuery>) -> Response {
    // Port 0: no local listener; the page shows a code to paste instead.
    if (q.port != 0 && q.port < 1024) || q.state.len() > 128 {
        return (StatusCode::BAD_REQUEST, "invalid request").into_response();
    }
    let label: String = q.label.unwrap_or_else(|| "rbcp client".into()).chars().take(80).collect();
    let csrf = hex::encode(rbcp_core::crypto::random_bytes::<24>());
    app.pending_cli.lock().unwrap().insert(
        csrf.clone(),
        PendingCli { user_id: user.id, port: q.port, state: q.state, label: label.clone(), started: Instant::now() },
    );
    Html(web::cli_consent_page(&app.shared.cfg.site.name, &user.username, &label, &csrf)).into_response()
}

#[derive(Deserialize)]
struct CliApprove {
    csrf: String,
    decision: String,
}

async fn cli_approve(State(app): State<Arc<App>>, PageUser(user): PageUser, Form(f): Form<CliApprove>) -> Response {
    let pending = app.pending_cli.lock().unwrap().remove(&f.csrf);
    let Some(p) = pending.filter(|p| p.user_id == user.id && p.started.elapsed() < auth::PENDING_TTL) else {
        return (StatusCode::BAD_REQUEST, "This approval has expired. Run rbcp login again.").into_response();
    };
    let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    let site = &app.shared.cfg.site.name;
    if f.decision != "allow" {
        if p.port == 0 {
            return Html(web::cli_code_page(site, None)).into_response();
        }
        return Redirect::to(&format!("http://127.0.0.1:{}/callback?error=denied&state={}", p.port, enc(&p.state)))
            .into_response();
    }
    let code = hex::encode(rbcp_core::crypto::random_bytes::<32>());
    app.cli_codes
        .lock()
        .unwrap()
        .insert(code.clone(), CliCode { user_id: user.id, label: p.label, started: Instant::now() });
    if p.port == 0 {
        return Html(web::cli_code_page(site, Some(&code))).into_response();
    }
    Redirect::to(&format!("http://127.0.0.1:{}/callback?code={code}&state={}", p.port, enc(&p.state))).into_response()
}
