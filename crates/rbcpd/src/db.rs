//! SQLite storage: users, browser sessions, client tokens, transfer history.
//!
//! Session cookies and API tokens are random 256-bit values; only their
//! BLAKE3 hashes are stored, so a copy of the database can't be used to sign
//! in.

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub fn new_secret(prefix: &str) -> String {
    format!("{prefix}{}", hex::encode(rbcp_core::crypto::random_bytes::<32>()))
}

fn hash_secret(s: &str) -> String {
    blake3::hash(s.as_bytes()).to_hex().to_string()
}

#[derive(Debug, Clone, Serialize)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub display_name: Option<String>,
    /// "local" or "oidc".
    pub source: String,
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TransferRow {
    pub id: i64,
    pub username: String,
    pub kind: String,
    pub area: String,
    pub path: String,
    pub files: i64,
    pub bytes_total: i64,
    pub bytes_done: i64,
    pub status: String,
    pub error: Option<String>,
    pub started: i64,
    pub finished: Option<i64>,
    pub client: Option<String>,
}

pub struct Db {
    conn: Mutex<Connection>,
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT,
    source TEXT NOT NULL,
    password_hash TEXT,
    groups TEXT NOT NULL DEFAULT '[]',
    created INTEGER NOT NULL,
    last_login INTEGER
);
CREATE TABLE IF NOT EXISTS web_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS api_tokens (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label TEXT NOT NULL,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    last_used INTEGER
);
CREATE TABLE IF NOT EXISTS transfers (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    area TEXT NOT NULL,
    path TEXT NOT NULL,
    files INTEGER NOT NULL DEFAULT 0,
    bytes_total INTEGER NOT NULL DEFAULT 0,
    bytes_done INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    error TEXT,
    started INTEGER NOT NULL,
    finished INTEGER,
    client TEXT
);
CREATE INDEX IF NOT EXISTS transfers_by_user ON transfers(user_id, id DESC);
"#;

fn user_from_row(r: &rusqlite::Row) -> rusqlite::Result<User> {
    let groups: String = r.get(4)?;
    Ok(User {
        id: r.get(0)?,
        username: r.get(1)?,
        display_name: r.get(2)?,
        source: r.get(3)?,
        groups: serde_json::from_str(&groups).unwrap_or_default(),
    })
}

const USER_COLS: &str = "u.id, u.username, u.display_name, u.source, u.groups";

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path).with_context(|| format!("open database {}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    fn c(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    // ------------------------------------------------------------ users

    pub fn user_by_name(&self, username: &str) -> Result<Option<User>> {
        Ok(self
            .c()
            .query_row(&format!("SELECT {USER_COLS} FROM users u WHERE u.username = ?1"), [username], user_from_row)
            .optional()?)
    }

    pub fn password_hash(&self, username: &str) -> Result<Option<String>> {
        Ok(self
            .c()
            .query_row(
                "SELECT password_hash FROM users WHERE username = ?1 AND source = 'local'",
                [username],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten())
    }

    pub fn add_local_user(&self, username: &str, password_hash: &str, groups: &[String]) -> Result<()> {
        if self.user_by_name(username)?.is_some() {
            bail!("user {username:?} already exists");
        }
        self.c().execute(
            "INSERT INTO users (username, source, password_hash, groups, created) VALUES (?1, 'local', ?2, ?3, ?4)",
            params![username, password_hash, serde_json::to_string(groups)?, now()],
        )?;
        Ok(())
    }

    pub fn set_password(&self, username: &str, password_hash: &str) -> Result<()> {
        let n = self.c().execute(
            "UPDATE users SET password_hash = ?2 WHERE username = ?1 AND source = 'local'",
            params![username, password_hash],
        )?;
        if n == 0 {
            bail!("no local user {username:?}");
        }
        Ok(())
    }

    pub fn remove_user(&self, username: &str) -> Result<()> {
        if self.c().execute("DELETE FROM users WHERE username = ?1", [username])? == 0 {
            bail!("no user {username:?}");
        }
        Ok(())
    }

    pub fn list_users(&self) -> Result<Vec<(User, Option<i64>)>> {
        let c = self.c();
        let mut st = c.prepare(&format!("SELECT {USER_COLS}, u.last_login FROM users u ORDER BY u.username"))?;
        let rows = st.query_map([], |r| Ok((user_from_row(r)?, r.get::<_, Option<i64>>(5)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Create or update a single sign-on user from their latest claims.
    pub fn upsert_oidc_user(&self, username: &str, display_name: Option<&str>, groups: &[String]) -> Result<User> {
        let groups_json = serde_json::to_string(groups)?;
        {
            let c = self.c();
            let existing: Option<String> = c
                .query_row("SELECT source FROM users WHERE username = ?1", [username], |r| r.get(0))
                .optional()?;
            match existing.as_deref() {
                Some("local") => bail!(
                    "the single sign-on user {username:?} has the same name as a local account; ask an administrator"
                ),
                Some(_) => {
                    c.execute(
                        "UPDATE users SET display_name = ?2, groups = ?3, last_login = ?4 WHERE username = ?1",
                        params![username, display_name, groups_json, now()],
                    )?;
                }
                None => {
                    c.execute(
                        "INSERT INTO users (username, display_name, source, groups, created, last_login) VALUES (?1, ?2, 'oidc', ?3, ?4, ?4)",
                        params![username, display_name, groups_json, now()],
                    )?;
                }
            }
        }
        self.user_by_name(username)?.context("user vanished")
    }

    pub fn touch_login(&self, user_id: i64) -> Result<()> {
        self.c().execute("UPDATE users SET last_login = ?2 WHERE id = ?1", params![user_id, now()])?;
        Ok(())
    }

    // ------------------------------------------------------------ sessions and tokens

    pub fn create_session(&self, user_id: i64, hours: u64) -> Result<String> {
        let token = new_secret("");
        self.c().execute(
            "INSERT INTO web_sessions (token_hash, user_id, created, expires) VALUES (?1, ?2, ?3, ?4)",
            params![hash_secret(&token), user_id, now(), now() + hours as i64 * 3600],
        )?;
        Ok(token)
    }

    pub fn session_user(&self, token: &str) -> Result<Option<User>> {
        Ok(self
            .c()
            .query_row(
                &format!(
                    "SELECT {USER_COLS} FROM web_sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?1 AND s.expires > ?2"
                ),
                params![hash_secret(token), now()],
                user_from_row,
            )
            .optional()?)
    }

    pub fn delete_session(&self, token: &str) -> Result<()> {
        self.c().execute("DELETE FROM web_sessions WHERE token_hash = ?1", [hash_secret(token)])?;
        Ok(())
    }

    pub fn create_token(&self, user_id: i64, label: &str, days: u64) -> Result<String> {
        let token = new_secret("rbcpt_");
        self.c().execute(
            "INSERT INTO api_tokens (token_hash, user_id, label, created, expires) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![hash_secret(&token), user_id, label, now(), now() + days as i64 * 86400],
        )?;
        Ok(token)
    }

    pub fn token_user(&self, token: &str) -> Result<Option<User>> {
        let c = self.c();
        let h = hash_secret(token);
        let user = c
            .query_row(
                &format!(
                    "SELECT {USER_COLS} FROM api_tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = ?1 AND t.expires > ?2"
                ),
                params![h, now()],
                user_from_row,
            )
            .optional()?;
        if user.is_some() {
            c.execute("UPDATE api_tokens SET last_used = ?2 WHERE token_hash = ?1", params![h, now()])?;
        }
        Ok(user)
    }

    pub fn delete_token(&self, token: &str) -> Result<bool> {
        Ok(self.c().execute("DELETE FROM api_tokens WHERE token_hash = ?1", [hash_secret(token)])? > 0)
    }

    pub fn purge_expired(&self) -> Result<()> {
        let c = self.c();
        c.execute("DELETE FROM web_sessions WHERE expires <= ?1", [now()])?;
        c.execute("DELETE FROM api_tokens WHERE expires <= ?1", [now()])?;
        Ok(())
    }

    // ------------------------------------------------------------ transfers

    pub fn transfer_start(&self, user_id: i64, kind: &str, area: &str, path: &str, client: Option<&str>) -> Result<i64> {
        let c = self.c();
        c.execute(
            "INSERT INTO transfers (user_id, kind, area, path, status, started, client) VALUES (?1, ?2, ?3, ?4, 'running', ?5, ?6)",
            params![user_id, kind, area, path, now(), client],
        )?;
        Ok(c.last_insert_rowid())
    }

    pub fn transfer_finish(&self, id: i64, ok: bool, error: Option<&str>, files: u64, total: u64, done: u64) -> Result<()> {
        self.c().execute(
            "UPDATE transfers SET status = ?2, error = ?3, files = ?4, bytes_total = ?5, bytes_done = ?6, finished = ?7 WHERE id = ?1",
            params![id, if ok { "done" } else { "failed" }, error, files as i64, total as i64, done as i64, now()],
        )?;
        Ok(())
    }

    /// Transfers still marked running when the server starts were cut off.
    pub fn mark_interrupted(&self) -> Result<usize> {
        Ok(self.c().execute(
            "UPDATE transfers SET status = 'interrupted', finished = ?1 WHERE status = 'running'",
            [now()],
        )?)
    }

    /// Recent transfers: one user's, or everyone's when `user_id` is None.
    pub fn transfers(&self, user_id: Option<i64>, limit: i64) -> Result<Vec<TransferRow>> {
        let c = self.c();
        let mut st = c.prepare(
            "SELECT t.id, u.username, t.kind, t.area, t.path, t.files, t.bytes_total, t.bytes_done, t.status, t.error, t.started, t.finished, t.client
             FROM transfers t JOIN users u ON u.id = t.user_id
             WHERE (?1 IS NULL OR t.user_id = ?1) ORDER BY t.id DESC LIMIT ?2",
        )?;
        let rows = st.query_map(params![user_id, limit], |r| {
            Ok(TransferRow {
                id: r.get(0)?,
                username: r.get(1)?,
                kind: r.get(2)?,
                area: r.get(3)?,
                path: r.get(4)?,
                files: r.get(5)?,
                bytes_total: r.get(6)?,
                bytes_done: r.get(7)?,
                status: r.get(8)?,
                error: r.get(9)?,
                started: r.get(10)?,
                finished: r.get(11)?,
                client: r.get(12)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_tokens_and_history() {
        let dir = std::env::temp_dir().join(format!("rbcpd-test-{}", hex::encode(rbcp_core::crypto::random_bytes::<6>())));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(&dir.join("t.db")).unwrap();
        db.add_local_user("alice", "hash", &["staff".into()]).unwrap();
        assert!(db.add_local_user("alice", "hash", &[]).is_err());
        let u = db.user_by_name("alice").unwrap().unwrap();
        assert_eq!(u.groups, vec!["staff".to_string()]);

        let s = db.create_session(u.id, 1).unwrap();
        assert_eq!(db.session_user(&s).unwrap().unwrap().username, "alice");
        assert!(db.session_user("nope").unwrap().is_none());
        db.delete_session(&s).unwrap();
        assert!(db.session_user(&s).unwrap().is_none());

        let t = db.create_token(u.id, "laptop", 1).unwrap();
        assert!(t.starts_with("rbcpt_"));
        assert_eq!(db.token_user(&t).unwrap().unwrap().id, u.id);
        assert!(db.delete_token(&t).unwrap());
        assert!(db.token_user(&t).unwrap().is_none());

        let id = db.transfer_start(u.id, "rbcp push", "projects", "x", None).unwrap();
        db.transfer_finish(id, true, None, 3, 100, 100).unwrap();
        let rows = db.transfers(Some(u.id), 10).unwrap();
        assert_eq!(rows[0].status, "done");
        assert!(db.upsert_oidc_user("alice", None, &[]).is_err(), "SSO must not take over a local account");
        let o = db.upsert_oidc_user("bob", Some("Bob"), &["g".into()]).unwrap();
        assert_eq!(o.source, "oidc");
        std::fs::remove_dir_all(dir).ok();
    }
}
