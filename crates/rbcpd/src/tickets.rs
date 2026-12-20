//! One-time tickets that let a signed-in user's rbcp client open a transfer
//! session on this server.
//!
//! The client asks the web API for a ticket (`POST /api/tickets`) and gets a
//! ticket id plus a fresh 256-bit key over HTTPS. It then connects to the
//! data port, presents the id, and proves it holds the key. Every path in the
//! session is checked against that user's area permissions.

use crate::db::User;
use crate::state::{Live, Shared};
use anyhow::Result;
use rbcp_core::crypto::{Key, TicketId, random_bytes};
use rbcp_core::proto::{Op, Request};
use rbcp_core::session::{Authorizer, Grant, TicketStore};
use rbcp_core::transfer::{Stats, TransferHooks};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

/// A ticket must be used to open a session within this time.
pub const CLAIM_WITHIN: Duration = Duration::from_secs(120);
/// Claimed tickets are forgotten after this long even if a session hangs.
const MAX_AGE: Duration = Duration::from_secs(2 * 24 * 3600);

struct Entry {
    grant: Grant,
    issued: Instant,
    claimed: bool,
}

pub struct Tickets {
    shared: Arc<Shared>,
    map: Mutex<HashMap<TicketId, Entry>>,
}

impl Tickets {
    pub fn new(shared: Arc<Shared>) -> Arc<Self> {
        Arc::new(Self { shared, map: Mutex::default() })
    }

    /// Issue a ticket for `user`. `client` describes where the request came
    /// from, for the transfer history.
    pub fn issue(self: &Arc<Self>, user: User, client: Option<String>) -> (TicketId, Key) {
        let id: TicketId = random_bytes();
        let key: Key = random_bytes();
        let session = UserSession {
            tickets: Arc::downgrade(self),
            ticket: id,
            shared: self.shared.clone(),
            user,
            client,
            state: Mutex::default(),
        };
        let grant = Grant { key, authz: Arc::new(session) };
        self.map.lock().unwrap().insert(id, Entry { grant, issued: Instant::now(), claimed: false });
        (id, key)
    }

    fn remove(&self, id: &TicketId) {
        self.map.lock().unwrap().remove(id);
    }

    /// Drop expired tickets.
    pub fn purge(&self) {
        self.map.lock().unwrap().retain(|_, e| {
            let age = e.issued.elapsed();
            if e.claimed { age < MAX_AGE } else { age < CLAIM_WITHIN }
        });
    }
}

impl TicketStore for Tickets {
    fn lookup(&self, ticket: &TicketId) -> Option<Grant> {
        let map = self.map.lock().unwrap();
        let e = map.get(ticket)?;
        let valid = if e.claimed { e.issued.elapsed() < MAX_AGE } else { e.issued.elapsed() < CLAIM_WITHIN };
        valid.then(|| e.grant.clone())
    }

    fn claim(&self, ticket: &TicketId) -> bool {
        match self.map.lock().unwrap().get_mut(ticket) {
            Some(e) if !e.claimed && e.issued.elapsed() < CLAIM_WITHIN => {
                e.claimed = true;
                true
            }
            _ => false,
        }
    }
}

#[derive(Default)]
struct SessionState {
    /// Area and path of the first path requested, for the history.
    area: Option<String>,
    path: Option<String>,
    live: Option<Arc<Live>>,
}

/// What one ticket's session may do: exactly what its user may do.
struct UserSession {
    tickets: Weak<Tickets>,
    ticket: TicketId,
    shared: Arc<Shared>,
    user: User,
    client: Option<String>,
    state: Mutex<SessionState>,
}

impl Authorizer for UserSession {
    fn resolve(&self, op: Op, requested: &str) -> Result<PathBuf> {
        let r = self.shared.areas.resolve(&self.user, requested, op == Op::Push)?;
        let mut st = self.state.lock().unwrap();
        if st.area.is_none() {
            st.area = Some(r.area.clone());
            st.path = Some(r.rel.clone());
        }
        Ok(r.path)
    }

    fn allow_follow_links(&self) -> bool {
        // Following links could reach files outside the user's areas.
        false
    }

    fn start(&self, req: &Request) -> Option<Arc<dyn TransferHooks>> {
        let mut st = self.state.lock().unwrap();
        let (kind, extra) = match req.op {
            Op::Push => ("rbcp upload", 0),
            Op::Pull => ("rbcp download", req.sources.len().saturating_sub(1)),
        };
        let mut path = st.path.clone().unwrap_or_default();
        if extra > 0 {
            path.push_str(&format!(" (+{extra} more)"));
        }
        let area = st.area.clone().unwrap_or_default();
        match self.shared.start_transfer(&self.user, kind, &area, &path, self.client.as_deref()) {
            Ok(live) => {
                st.live = Some(live.clone());
                Some(live)
            }
            Err(e) => {
                eprintln!("rbcpd: could not record transfer: {e:#}");
                None
            }
        }
    }

    fn finished(&self, req: &Request, result: &Result<Stats>) {
        let error = result.as_ref().err().map(|e| format!("{e:#}"));
        let live = self.state.lock().unwrap().live.take();
        match live {
            Some(live) => self.shared.finish_transfer(&live, error),
            None => {
                // Refused before it started (bad path, no permission): keep a
                // record so users and administrators can see why.
                if let Some(err) = error {
                    let requested = match req.op {
                        Op::Push => req.dest.clone(),
                        Op::Pull => req.sources.first().cloned().unwrap_or_default(),
                    };
                    let kind = if req.op == Op::Push { "rbcp upload" } else { "rbcp download" };
                    if let Ok(live) = self.shared.start_transfer(&self.user, kind, "", &requested, self.client.as_deref()) {
                        self.shared.finish_transfer(&live, Some(err));
                    }
                }
            }
        }
        if let Some(t) = self.tickets.upgrade() {
            t.remove(&self.ticket);
        }
    }
}
