//! Storage areas and who may use them.
//!
//! Every path a user asks for, from the web interface or from an rbcp
//! client, goes through [`Areas::resolve`]. It checks the user's rights on
//! the area, rejects `..` and absolute paths, and refuses paths that a
//! symbolic link would take outside the area.

use crate::config::Area;
use crate::db::User;
use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;
use std::path::{Component, Path, PathBuf};

pub struct Areas {
    list: Vec<Area>,
    admins: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AreaView {
    pub name: String,
    pub can_write: bool,
}

/// A path inside an area that the user is allowed to use.
#[derive(Debug, Clone)]
pub struct Resolved {
    pub area: String,
    /// Path inside the area, with `/` separators ("" for the area itself).
    pub rel: String,
    /// The real location on disk.
    pub path: PathBuf,
}

impl Resolved {
    pub fn display(&self) -> String {
        if self.rel.is_empty() { self.area.clone() } else { format!("{}/{}", self.area, self.rel) }
    }
}

fn matches(principals: &[String], user: &User) -> bool {
    principals.iter().any(|p| {
        p == "*"
            || p == &user.username
            || p.strip_prefix("group:").is_some_and(|g| user.groups.iter().any(|ug| ug == g))
    })
}

impl Areas {
    pub fn new(list: Vec<Area>, admins: Vec<String>) -> Self {
        Self { list, admins }
    }

    pub fn is_admin(&self, user: &User) -> bool {
        matches(&self.admins, user)
    }

    fn can_read(area: &Area, user: &User) -> bool {
        matches(&area.read, user) || matches(&area.write, user)
    }

    fn can_write(area: &Area, user: &User) -> bool {
        matches(&area.write, user)
    }

    /// The areas this user can see, with whether they can write to each.
    pub fn visible(&self, user: &User) -> Vec<AreaView> {
        self.list
            .iter()
            .filter(|a| Self::can_read(a, user))
            .map(|a| AreaView { name: a.name.clone(), can_write: Self::can_write(a, user) })
            .collect()
    }

    /// Resolve `area/inner/path` for `user`, who wants to read or (with
    /// `write`) write there.
    pub fn resolve(&self, user: &User, requested: &str, write: bool) -> Result<Resolved> {
        let requested = requested.trim_start_matches('/');
        let mut parts = requested.split('/').filter(|p| !p.is_empty());
        let name = parts.next().ok_or_else(|| anyhow!("give a path that starts with a storage area name"))?;
        // Same message whether the area is missing or forbidden, so names of
        // areas a user can't see aren't revealed.
        let area = self
            .list
            .iter()
            .find(|a| a.name == name && Self::can_read(a, user))
            .ok_or_else(|| anyhow!("no storage area {name:?} that you can use"))?;
        if write && !Self::can_write(area, user) {
            bail!("you can read {name:?} but not write to it");
        }
        let mut rel = Vec::new();
        for p in parts {
            let bad = p == "." || p == ".." || p.contains('\\') || p.contains('\0') || (cfg!(windows) && p.contains(':'));
            if bad {
                bail!("path {requested:?} is not allowed");
            }
            rel.push(p);
        }
        let mut path = area.path.clone();
        for p in &rel {
            path.push(p);
        }
        check_inside(&area.path, &path).with_context(|| format!("path {requested:?} is not allowed"))?;
        Ok(Resolved { area: area.name.clone(), rel: rel.join("/"), path })
    }
}

/// Fail if `path` (or, when it doesn't exist yet, its nearest existing
/// ancestor) really lives outside `root` once symbolic links are followed.
fn check_inside(root: &Path, path: &Path) -> Result<()> {
    let root = std::fs::canonicalize(root).with_context(|| format!("storage area folder {} is missing", root.display()))?;
    let mut probe = path.to_path_buf();
    loop {
        match std::fs::canonicalize(&probe) {
            Ok(real) => {
                if !real.starts_with(&root) {
                    bail!("it leads outside its storage area");
                }
                return Ok(());
            }
            Err(_) => {
                // Doesn't exist yet: check the parent instead.
                if !probe.pop() || probe.components().next_back().is_none_or(|c| matches!(c, Component::RootDir)) {
                    bail!("cannot check where it leads");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(name: &str, groups: &[&str]) -> User {
        User {
            id: 1,
            username: name.into(),
            display_name: None,
            source: "local".into(),
            groups: groups.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn permissions_and_paths() {
        let base = std::env::temp_dir().join(format!("rbcpd-areas-{}", hex::encode(rbcp_core::crypto::random_bytes::<6>())));
        let proj = base.join("proj");
        let secret = base.join("secret");
        std::fs::create_dir_all(proj.join("sub")).unwrap();
        std::fs::create_dir_all(&secret).unwrap();
        let areas = Areas::new(
            vec![
                Area { name: "projects".into(), path: proj.clone(), read: vec!["*".into()], write: vec!["group:staff".into()] },
                Area { name: "hidden".into(), path: secret.clone(), read: vec!["bob".into()], write: vec![] },
            ],
            vec!["group:admins".into()],
        );
        let alice = user("alice", &["staff"]);
        let eve = user("eve", &[]);

        assert_eq!(areas.visible(&alice).len(), 1);
        let r = areas.resolve(&alice, "/projects/sub/new.txt", true).unwrap();
        assert_eq!(r.display(), "projects/sub/new.txt");
        assert!(areas.resolve(&eve, "projects/sub", false).is_ok());
        assert!(areas.resolve(&eve, "projects/sub", true).is_err(), "readers can't write");
        assert!(areas.resolve(&alice, "hidden/x", false).is_err(), "no access to hidden");
        assert!(areas.resolve(&alice, "projects/../hidden", false).is_err());
        assert!(areas.resolve(&alice, "nope", false).is_err());
        assert!(!areas.is_admin(&alice));
        assert!(areas.is_admin(&user("root", &["admins"])));

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&secret, proj.join("escape")).unwrap();
            assert!(areas.resolve(&alice, "projects/escape", false).is_err(), "symlink out of area");
            assert!(areas.resolve(&alice, "projects/escape/new.txt", true).is_err(), "write through symlink");
        }
        std::fs::remove_dir_all(base).ok();
    }
}
