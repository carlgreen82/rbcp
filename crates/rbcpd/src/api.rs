//! JSON API used by the web interface and the rbcp client.

use crate::app::App;
use crate::auth::{self, ApiError, ApiUser};
use crate::db::TransferRow;
use axum::Json;
use axum::body::Body;
use axum::extract::{ConnectInfo, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;

type ApiResult<T> = Result<Json<T>, ApiError>;

fn internal(e: impl std::fmt::Display) -> ApiError {
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

/// Public facts about this server (no sign-in needed).
pub async fn info(State(app): State<Arc<App>>) -> Json<Value> {
    let cfg = &app.shared.cfg;
    Json(json!({
        "software": "rbcpd",
        "version": env!("CARGO_PKG_VERSION"),
        "site": cfg.site.name,
        "sso": app.oidc.as_ref().map(|o| o.button_label()),
        "local_accounts": cfg.auth.local_accounts,
        "data_host": cfg.data_host(),
        "data_port": app.data_port,
        "quic": app.quic,
        "cert_sha256": app.cert_fingerprint,
    }))
}

pub async fn me(State(app): State<Arc<App>>, ApiUser(user): ApiUser) -> Json<Value> {
    let admin = app.shared.areas.is_admin(&user);
    Json(json!({
        "username": user.username,
        "display_name": user.display_name,
        "source": user.source,
        "groups": user.groups,
        "admin": admin,
    }))
}

/// Sign out: ends the browser session, or revokes the client token used.
pub async fn logout(State(app): State<Arc<App>>, ApiUser(_user): ApiUser, headers: HeaderMap) -> Response {
    if let Some(t) = bearer(&headers) {
        let _ = app.shared.db.delete_token(t);
    } else if let Some(t) = auth::session_token(&headers) {
        let _ = app.shared.db.delete_session(t);
    }
    (StatusCode::NO_CONTENT, [(header::SET_COOKIE, auth::clear_cookie())]).into_response()
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ").map(str::trim)
}

pub async fn areas(State(app): State<Arc<App>>, ApiUser(user): ApiUser) -> Json<Value> {
    Json(json!({ "areas": app.shared.areas.visible(&user) }))
}

#[derive(Deserialize)]
pub struct PathQuery {
    #[serde(default)]
    path: String,
}

#[derive(Serialize)]
struct EntryView {
    name: String,
    kind: &'static str,
    size: u64,
    mtime: i64,
}

pub async fn list(State(app): State<Arc<App>>, ApiUser(user): ApiUser, Query(q): Query<PathQuery>) -> ApiResult<Value> {
    let r = app.shared.areas.resolve(&user, &q.path, false)?;
    let can_write = app.shared.areas.visible(&user).iter().any(|a| a.name == r.area && a.can_write);
    let dir = r.path.clone();
    let entries = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<EntryView>> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(&dir)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            if name.ends_with(".rbcp-upload") || name.ends_with(".rbcp-part") || name.ends_with(".rbcp-state") {
                continue; // transfers in progress
            }
            let Ok(meta) = e.path().symlink_metadata() else { continue };
            let kind = if meta.is_dir() {
                "dir"
            } else if meta.file_type().is_symlink() {
                "link"
            } else {
                "file"
            };
            let (mtime, _) = rbcp_core::fsutil::mtime_of(&meta);
            out.push(EntryView { name, kind, size: if meta.is_file() { meta.len() } else { 0 }, mtime });
        }
        out.sort_by(|a, b| (a.kind != "dir").cmp(&(b.kind != "dir")).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
        Ok(out)
    })
    .await
    .map_err(internal)?
    .map_err(|e| ApiError(StatusCode::NOT_FOUND, format!("cannot list {}: {e:#}", r.display())))?;
    Ok(Json(json!({ "path": r.display(), "area": r.area, "can_write": can_write, "entries": entries })))
}

pub async fn download(State(app): State<Arc<App>>, ApiUser(user): ApiUser, Query(q): Query<PathQuery>, req: Request) -> Response {
    let r = match app.shared.areas.resolve(&user, &q.path, false) {
        Ok(r) => r,
        Err(e) => return ApiError::from(e).into_response(),
    };
    let meta = match std::fs::symlink_metadata(&r.path) {
        Ok(m) if m.is_file() => m,
        _ => return ApiError(StatusCode::NOT_FOUND, format!("{} is not a file", r.display())).into_response(),
    };
    // Only whole-file downloads are recorded in the history; the browser
    // asks for byte ranges when it resumes.
    let whole = !req.headers().contains_key(header::RANGE) && req.method() == axum::http::Method::GET;
    let live = if whole {
        app.shared.start_transfer(&user, "web download", &r.area, &r.rel, Some("browser")).ok()
    } else {
        None
    };
    let name = r.rel.rsplit('/').next().unwrap_or("download").to_string();
    let res = tower_http::services::ServeFile::new(&r.path).try_call(req).await;
    let mut res = match res {
        Ok(res) => res.map(Body::new),
        Err(e) => {
            if let Some(l) = &live {
                app.shared.finish_transfer(l, Some(e.to_string()));
            }
            return internal(e).into_response();
        }
    };
    if let Some(l) = &live {
        use rbcp_core::transfer::TransferHooks;
        // Counted as sent once the response starts; the browser shows the rest.
        l.planned(meta.len(), 1);
        l.progressed(meta.len());
        app.shared.finish_transfer(l, if res.status().is_success() { None } else { Some(res.status().to_string()) });
    }
    let enc: String = url::form_urlencoded::byte_serialize(name.as_bytes()).collect::<String>().replace('+', "%20");
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename*=UTF-8''{enc}")) {
        res.headers_mut().insert(header::CONTENT_DISPOSITION, v);
    }
    res
}

#[derive(Deserialize)]
pub struct MkdirReq {
    path: String,
}

pub async fn mkdir(State(app): State<Arc<App>>, ApiUser(user): ApiUser, Json(req): Json<MkdirReq>) -> ApiResult<Value> {
    let r = app.shared.areas.resolve(&user, &req.path, true)?;
    if r.rel.is_empty() {
        return Err(ApiError(StatusCode::BAD_REQUEST, "give a folder name".into()));
    }
    std::fs::create_dir_all(&r.path).map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("cannot create {}: {e}", r.display())))?;
    // A link inside the area might have redirected the new folders elsewhere.
    app.shared.areas.resolve(&user, &req.path, true)?;
    Ok(Json(json!({ "path": r.display() })))
}

#[derive(Deserialize)]
pub struct TransfersQuery {
    /// "1" or "true": everyone's transfers (administrators only).
    all: Option<String>,
    limit: Option<i64>,
}

pub async fn transfers(State(app): State<Arc<App>>, ApiUser(user): ApiUser, Query(q): Query<TransfersQuery>) -> ApiResult<Value> {
    let admin = app.shared.areas.is_admin(&user);
    let all = matches!(q.all.as_deref(), Some("1" | "true"));
    let who = if all && admin { None } else { Some(user.id) };
    let rows: Vec<TransferRow> = app.shared.db.transfers(who, q.limit.unwrap_or(100).clamp(1, 1000))?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if r.status == "running"
                && let Some((total, done, files)) = app.shared.live_progress(r.id)
            {
                r.bytes_total = total as i64;
                r.bytes_done = done as i64;
                r.files = files as i64;
            }
            serde_json::to_value(r).unwrap_or(Value::Null)
        })
        .collect();
    Ok(Json(json!({ "transfers": rows, "admin": admin })))
}

#[derive(Deserialize, Default)]
pub struct TicketReq {
    /// Free text from the client ("rbcp 0.4.0 on host"), for the history.
    client: Option<String>,
}

/// Issue a one-time ticket for an rbcp transfer session.
pub async fn ticket(
    State(app): State<Arc<App>>,
    ApiUser(user): ApiUser,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Option<Json<TicketReq>>,
) -> ApiResult<Value> {
    let label: String = body.and_then(|b| b.0.client).unwrap_or_else(|| "rbcp".into()).chars().take(80).collect();
    let (id, key) = app.tickets.issue(user, Some(format!("{label} from {}", peer.ip())));
    Ok(Json(json!({
        "ticket": hex::encode(id),
        "key": hex::encode(key),
        "data_host": app.shared.cfg.data_host(),
        "data_port": app.data_port,
        "quic": app.quic,
        "expires_in": crate::tickets::CLAIM_WITHIN.as_secs(),
    })))
}

#[derive(Deserialize)]
pub struct ExchangeReq {
    code: String,
}

/// Second half of `rbcp login`: swap the one-time code for a client token.
pub async fn cli_exchange(State(app): State<Arc<App>>, Json(req): Json<ExchangeReq>) -> ApiResult<Value> {
    let code = app.cli_codes.lock().unwrap().remove(&req.code);
    let Some(code) = code.filter(|c| c.started.elapsed() < auth::CLI_CODE_TTL) else {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "the sign-in code is invalid or has expired".into()));
    };
    let days = app.shared.cfg.auth.token_days;
    let token = app.shared.db.create_token(code.user_id, &code.label, days)?;
    let user = app.shared.db.token_user(&token)?.ok_or_else(|| internal("token vanished"))?;
    Ok(Json(json!({ "token": token, "username": user.username, "expires_in_days": days })))
}

/// Revoke the client token presented with this request.
pub async fn revoke_token(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<StatusCode, ApiError> {
    let t = bearer(&headers).ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "no token given".into()))?;
    app.shared.db.delete_token(t)?;
    Ok(StatusCode::NO_CONTENT)
}
