//! State shared by the web server and the transfer listener.

use crate::areas::Areas;
use crate::config::Config;
use crate::db::{Db, User};
use anyhow::Result;
use rbcp_core::transfer::TransferHooks;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Live progress of a running transfer, shown in the web interface.
pub struct Live {
    pub id: i64,
    pub total: AtomicU64,
    pub done: AtomicU64,
    pub files: AtomicU64,
}

impl TransferHooks for Live {
    fn planned(&self, bytes: u64, files: u64) {
        self.total.store(bytes, Ordering::Relaxed);
        self.files.store(files, Ordering::Relaxed);
    }
    fn progressed(&self, bytes: u64) {
        self.done.fetch_add(bytes, Ordering::Relaxed);
    }
}

pub struct Shared {
    pub cfg: Config,
    pub db: Db,
    pub areas: Areas,
    pub live: Mutex<HashMap<i64, Arc<Live>>>,
}

impl Shared {
    /// Record the start of a transfer and register it for live progress.
    pub fn start_transfer(&self, user: &User, kind: &str, area: &str, path: &str, client: Option<&str>) -> Result<Arc<Live>> {
        let id = self.db.transfer_start(user.id, kind, area, path, client)?;
        let live = Arc::new(Live { id, total: AtomicU64::new(0), done: AtomicU64::new(0), files: AtomicU64::new(0) });
        self.live.lock().unwrap().insert(id, live.clone());
        Ok(live)
    }

    /// Record how a transfer ended and drop its live entry.
    pub fn finish_transfer(&self, live: &Live, error: Option<String>) {
        self.live.lock().unwrap().remove(&live.id);
        let (files, total, done) = (
            live.files.load(Ordering::Relaxed),
            live.total.load(Ordering::Relaxed),
            live.done.load(Ordering::Relaxed),
        );
        if let Err(e) = self.db.transfer_finish(live.id, error.is_none(), error.as_deref(), files, total, done) {
            eprintln!("rbcpd: could not record transfer {}: {e:#}", live.id);
        }
    }

    /// Current progress of a running transfer, if it is running.
    pub fn live_progress(&self, id: i64) -> Option<(u64, u64, u64)> {
        self.live.lock().unwrap().get(&id).map(|l| {
            (l.total.load(Ordering::Relaxed), l.done.load(Ordering::Relaxed), l.files.load(Ordering::Relaxed))
        })
    }
}
