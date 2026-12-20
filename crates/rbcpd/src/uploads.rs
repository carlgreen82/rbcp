//! Browser uploads: a file is sent as fixed-size chunks that can arrive in
//! any order and in parallel, and an interrupted upload can be resumed by
//! asking which chunks are still missing.

use crate::app::App;
use crate::auth::{ApiError, ApiUser};
use crate::state::Live;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use rbcp_core::fsutil::write_all_at;
use rbcp_core::transfer::TransferHooks;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Chunk size for browser uploads.
pub const CHUNK: u64 = 8 << 20;
/// Uploads with no activity for this long are abandoned.
const IDLE: Duration = Duration::from_secs(3600);

pub struct Upload {
    pub id: String,
    pub user_id: i64,
    pub display: String,
    dest: PathBuf,
    tmp: PathBuf,
    size: u64,
    mtime: Option<i64>,
    file: File,
    state: Mutex<UpState>,
    live: Arc<Live>,
}

struct UpState {
    have: Vec<bool>,
    /// Chunks being written right now (so a retry can't double-count).
    busy: Vec<bool>,
    last: Instant,
    finished: bool,
}

impl Upload {
    fn chunks(&self) -> u64 {
        self.size.div_ceil(CHUNK).max(1)
    }
    fn chunk_len(&self, index: u64) -> u64 {
        if self.size == 0 { 0 } else { (self.size - index * CHUNK).min(CHUNK) }
    }
    fn missing(&self) -> Vec<u64> {
        let st = self.state.lock().unwrap();
        st.have.iter().enumerate().filter(|(_, h)| !**h).map(|(i, _)| i as u64).collect()
    }
}

#[derive(Deserialize)]
pub struct CreateReq {
    /// Destination file: `area/dir/name`.
    path: String,
    size: u64,
    /// Modification time to give the file, seconds since 1970.
    mtime: Option<i64>,
}

#[derive(Serialize)]
pub struct UploadInfo {
    id: String,
    path: String,
    chunk_size: u64,
    size: u64,
    missing: Vec<u64>,
    complete: bool,
}

fn info(u: &Arc<Upload>) -> UploadInfo {
    let missing = u.missing();
    UploadInfo {
        id: u.id.clone(),
        path: u.display.clone(),
        chunk_size: CHUNK,
        size: u.size,
        complete: missing.is_empty(),
        missing,
    }
}

const MAX_UPLOADS_PER_USER: usize = 64;

pub async fn create(State(app): State<Arc<App>>, ApiUser(user): ApiUser, Json(req): Json<CreateReq>) -> Result<Json<UploadInfo>, ApiError> {
    let shared = app.shared.clone();
    let r = shared.areas.resolve(&user, &req.path, true)?;
    let name = r.rel.rsplit('/').next().unwrap_or("");
    if r.rel.is_empty() || name.is_empty() || name.ends_with(".rbcp-upload") {
        return Err(ApiError(StatusCode::BAD_REQUEST, "give a file name inside a storage area".into()));
    }
    if r.path.is_dir() {
        return Err(ApiError(StatusCode::CONFLICT, format!("{} is a folder", r.display())));
    }
    {
        let ups = app.uploads.lock().unwrap();
        if ups.values().filter(|u| u.user_id == user.id).count() >= MAX_UPLOADS_PER_USER {
            return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "too many uploads in progress".into()));
        }
    }
    let parent = r.path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let id = hex::encode(rbcp_core::crypto::random_bytes::<16>());
    let tmp = parent.join(format!(".{name}.{}.rbcp-upload", &id[..8]));
    let size = req.size;
    let (file, tmp) = tokio::task::spawn_blocking(move || -> anyhow::Result<(File, PathBuf)> {
        std::fs::create_dir_all(&parent)?;
        let f = File::options().read(true).write(true).create_new(true).open(&tmp)?;
        f.set_len(size)?;
        Ok((f, tmp))
    })
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;
    // Re-check now that the folders exist: a symbolic link must not lead out.
    if let Err(e) = shared.areas.resolve(&user, &req.path, true) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    let live = shared.start_transfer(&user, "web upload", &r.area, &r.rel, Some("browser"))?;
    live.planned(size, 1);
    let chunks = size.div_ceil(CHUNK).max(1) as usize;
    let up = Arc::new(Upload {
        id: id.clone(),
        user_id: user.id,
        display: r.display(),
        dest: r.path,
        tmp,
        size,
        mtime: req.mtime,
        file,
        state: Mutex::new(UpState { have: vec![false; chunks], busy: vec![false; chunks], last: Instant::now(), finished: false }),
        live,
    });
    let out = info(&up);
    app.uploads.lock().unwrap().insert(id, up);
    Ok(Json(out))
}

fn find(app: &App, user_id: i64, id: &str) -> Result<Arc<Upload>, ApiError> {
    app.uploads
        .lock()
        .unwrap()
        .get(id)
        .filter(|u| u.user_id == user_id)
        .cloned()
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no such upload (it may have expired)".into()))
}

pub async fn status(State(app): State<Arc<App>>, ApiUser(user): ApiUser, Path(id): Path<String>) -> Result<Json<UploadInfo>, ApiError> {
    Ok(Json(info(&find(&app, user.id, &id)?)))
}

pub async fn put_chunk(
    State(app): State<Arc<App>>,
    ApiUser(user): ApiUser,
    Path((id, index)): Path<(String, u64)>,
    body: Bytes,
) -> Result<Json<UploadInfo>, ApiError> {
    let up = find(&app, user.id, &id)?;
    if index >= up.chunks() {
        return Err(ApiError(StatusCode::BAD_REQUEST, "chunk index out of range".into()));
    }
    if body.len() as u64 != up.chunk_len(index) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            format!("chunk {index} should be {} bytes, got {}", up.chunk_len(index), body.len()),
        ));
    }
    {
        let mut st = up.state.lock().unwrap();
        st.last = Instant::now();
        if st.have[index as usize] || st.busy[index as usize] {
            drop(st);
            return Ok(Json(info(&up)));
        }
        st.busy[index as usize] = true;
    }
    let u = up.clone();
    let written = tokio::task::spawn_blocking(move || write_all_at(&u.file, &body, index * CHUNK)).await;
    let ok = matches!(written, Ok(Ok(())));
    let complete = {
        let mut st = up.state.lock().unwrap();
        st.busy[index as usize] = false;
        if ok {
            st.have[index as usize] = true;
        }
        let all = st.have.iter().all(|h| *h);
        let first = all && !st.finished;
        if first {
            st.finished = true;
        }
        first
    };
    if !ok {
        let msg = match written {
            Ok(Err(e)) => e.to_string(),
            Err(e) => e.to_string(),
            Ok(Ok(())) => unreachable!(),
        };
        return Err(ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("write failed: {msg}")));
    }
    up.live.progressed(up.chunk_len(index));
    if complete {
        app.uploads.lock().unwrap().remove(&up.id);
        let u = up.clone();
        let res = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            u.file.sync_data()?;
            if let Some(t) = u.mtime {
                let _ = filetime::set_file_handle_times(&u.file, None, Some(filetime::FileTime::from_unix_time(t, 0)));
            }
            std::fs::rename(&u.tmp, &u.dest)?;
            Ok(())
        })
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))
        .and_then(|r| r);
        match res {
            Ok(()) => app.shared.finish_transfer(&up.live, None),
            Err(e) => {
                let _ = std::fs::remove_file(&up.tmp);
                app.shared.finish_transfer(&up.live, Some(format!("{e:#}")));
                return Err(ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("could not finish upload: {e:#}")));
            }
        }
    }
    Ok(Json(info(&up)))
}

pub async fn cancel(State(app): State<Arc<App>>, ApiUser(user): ApiUser, Path(id): Path<String>) -> Result<StatusCode, ApiError> {
    let up = find(&app, user.id, &id)?;
    app.uploads.lock().unwrap().remove(&id);
    drop_upload(&app, &up, "cancelled");
    Ok(StatusCode::NO_CONTENT)
}

fn drop_upload(app: &App, up: &Upload, why: &str) {
    let _ = std::fs::remove_file(&up.tmp);
    app.shared.finish_transfer(&up.live, Some(why.into()));
}

/// Abandon uploads nobody has touched for a while.
pub fn purge_stale(app: &App) {
    let stale: Vec<Arc<Upload>> = {
        let mut ups = app.uploads.lock().unwrap();
        let ids: Vec<String> =
            ups.iter().filter(|(_, u)| u.state.lock().unwrap().last.elapsed() > IDLE).map(|(k, _)| k.clone()).collect();
        ids.iter().filter_map(|id| ups.remove(id)).collect()
    };
    for up in stale {
        drop_upload(app, &up, "abandoned (no activity for an hour)");
    }
}

/// Uploads still open when the server stops are not resumable; clean up.
pub fn abandon_all(app: &App) {
    let all: Vec<Arc<Upload>> = app.uploads.lock().unwrap().drain().map(|(_, u)| u).collect();
    for up in all {
        drop_upload(app, &up, "server stopped");
    }
}
