//! Filesystem helpers: portable positional I/O, path safety, manifests.

use crate::proto::{Entry, Kind};
use anyhow::{Context, Result, bail};
use std::fs::{File, Metadata};
use std::io;
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
fn read_at(f: &File, buf: &mut [u8], off: u64) -> io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(f, buf, off)
}
#[cfg(windows)]
fn read_at(f: &File, buf: &mut [u8], off: u64) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(f, buf, off)
}
#[cfg(unix)]
fn write_at(f: &File, buf: &[u8], off: u64) -> io::Result<usize> {
    std::os::unix::fs::FileExt::write_at(f, buf, off)
}
#[cfg(windows)]
fn write_at(f: &File, buf: &[u8], off: u64) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_write(f, buf, off)
}

pub fn read_exact_at(f: &File, mut buf: &mut [u8], mut off: u64) -> io::Result<()> {
    while !buf.is_empty() {
        match read_at(f, buf, off) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "source file shrank during transfer",
                ));
            }
            Ok(n) => {
                buf = &mut buf[n..];
                off += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn write_all_at(f: &File, mut buf: &[u8], mut off: u64) -> io::Result<()> {
    while !buf.is_empty() {
        match write_at(f, buf, off) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "write returned 0")),
            Ok(n) => {
                buf = &buf[n..];
                off += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn mtime_of(meta: &Metadata) -> (i64, u32) {
    let t = filetime::FileTime::from_last_modification_time(meta);
    (t.unix_seconds(), t.nanoseconds())
}

#[cfg(unix)]
pub fn mode_of(meta: &Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o7777
}
#[cfg(not(unix))]
pub fn mode_of(meta: &Metadata) -> u32 {
    if meta.permissions().readonly() { 0o444 } else { 0o644 }
}

#[cfg(unix)]
pub fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o7777))
}
#[cfg(not(unix))]
pub fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    let mut p = std::fs::metadata(path)?.permissions();
    p.set_readonly(mode & 0o222 == 0);
    std::fs::set_permissions(path, p)
}

/// Turn a manifest path (`a/b/c`) into a safe relative `PathBuf`.
/// Rejects anything that could escape the destination directory.
pub fn sanitize_rel(rel: &str) -> Result<PathBuf> {
    let mut out = PathBuf::new();
    for comp in rel.split('/') {
        let bad = comp.is_empty()
            || comp == "."
            || comp == ".."
            || comp.contains('\\')
            || comp.contains('\0')
            || (cfg!(windows) && comp.contains(':'));
        if bad {
            bail!("refusing unsafe path from peer: {rel:?}");
        }
        out.push(comp);
    }
    if out.as_os_str().is_empty() {
        bail!("empty path from peer");
    }
    Ok(out)
}

/// Resolve a path requested by a remote client, optionally confined to `root`.
pub fn resolve_path(root: Option<&Path>, p: &str) -> Result<PathBuf> {
    let p = if p.is_empty() { "." } else { p };
    match root {
        None => Ok(PathBuf::from(p)),
        Some(root) => {
            let path = Path::new(p);
            for c in path.components() {
                match c {
                    Component::Normal(_) | Component::CurDir => {}
                    _ => bail!("path {p:?} is not allowed (server is confined to its root directory)"),
                }
            }
            Ok(root.join(path))
        }
    }
}

fn top_name(src: &Path) -> Result<String> {
    let name = match src.file_name() {
        Some(n) => n.to_owned(),
        None => std::fs::canonicalize(src)?
            .file_name()
            .map(|n| n.to_owned())
            .unwrap_or_else(|| "root".into()),
    };
    name.into_string()
        .map_err(|n| anyhow::anyhow!("file name {n:?} is not valid UTF-8"))
}

pub struct ManifestOpts {
    pub recursive: bool,
    pub follow_links: bool,
}

/// Build the list of directories and files to send.
/// Returns entries plus a list of warnings (skipped items).
pub fn build_manifest(sources: &[PathBuf], o: &ManifestOpts) -> Result<(Vec<Entry>, Vec<String>)> {
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    let mut tops = std::collections::HashSet::new();
    let push = |entries: &mut Vec<Entry>, path: String, kind: Kind, meta: &Metadata| -> Result<()> {
        let (mtime, mtime_nsec) = mtime_of(meta);
        let id = u32::try_from(entries.len()).context("too many files (max 4 billion)")?;
        entries.push(Entry {
            id,
            path,
            kind,
            size: if kind == Kind::File { meta.len() } else { 0 },
            mtime,
            mtime_nsec,
            mode: mode_of(meta),
        });
        Ok(())
    };

    for src in sources {
        let meta = std::fs::metadata(src).with_context(|| format!("cannot access {}", src.display()))?;
        let name = top_name(src)?;
        if !tops.insert(name.clone()) {
            bail!("two sources share the name {name:?}; they would overwrite each other");
        }
        if meta.is_file() {
            push(&mut entries, name, Kind::File, &meta)?;
        } else if meta.is_dir() {
            if !o.recursive {
                bail!("{} is a directory (use -r to copy directories)", src.display());
            }
            let walker = walkdir::WalkDir::new(src)
                .follow_links(o.follow_links)
                .sort_by_file_name();
            for item in walker {
                let item = match item {
                    Ok(i) => i,
                    Err(e) => {
                        warnings.push(format!("skipped: {e}"));
                        continue;
                    }
                };
                let tail = item.path().strip_prefix(src).unwrap_or(item.path());
                let mut rel = name.clone();
                let mut utf8 = true;
                for c in tail.components() {
                    match c.as_os_str().to_str() {
                        Some(s) => {
                            rel.push('/');
                            rel.push_str(s);
                        }
                        None => utf8 = false,
                    }
                }
                if !utf8 {
                    warnings.push(format!("skipped non-UTF-8 name: {}", item.path().display()));
                    continue;
                }
                let ft = item.file_type();
                if ft.is_symlink() {
                    warnings.push(format!("skipped symlink (use -L to follow): {}", item.path().display()));
                    continue;
                }
                if !ft.is_dir() && !ft.is_file() {
                    warnings.push(format!("skipped special file: {}", item.path().display()));
                    continue;
                }
                let meta = match item.metadata() {
                    Ok(m) => m,
                    Err(e) => {
                        warnings.push(format!("skipped {}: {e}", item.path().display()));
                        continue;
                    }
                };
                let kind = if ft.is_dir() { Kind::Dir } else { Kind::File };
                push(&mut entries, rel, kind, &meta)?;
            }
        } else {
            bail!("{} is not a regular file or directory", src.display());
        }
    }
    Ok((entries, warnings))
}

/// Path on the sending side for a manifest entry.
pub fn source_path(sources: &[PathBuf], rel: &str) -> PathBuf {
    let mut parts = rel.split('/');
    let top = parts.next().unwrap_or_default();
    let base = sources
        .iter()
        .find(|s| top_name(s).map(|n| n == top).unwrap_or(false))
        .cloned()
        .unwrap_or_else(|| PathBuf::from(top));
    let mut p = base;
    for c in parts {
        p.push(c);
    }
    p
}

/// Decide where each manifest entry lands on the receiver, with `cp -r`
/// semantics: if `dest` is an existing directory (or written with a trailing
/// slash, or there are several top-level items) entries go *inside* it;
/// otherwise the single top-level item is renamed to `dest`.
pub fn map_destinations(dest: &Path, dest_is_dir: bool, entries: &[Entry]) -> Result<Vec<PathBuf>> {
    let rels: Vec<PathBuf> = entries.iter().map(|e| sanitize_rel(&e.path)).collect::<Result<_>>()?;
    let tops: std::collections::HashSet<_> = rels.iter().filter_map(|r| r.components().next()).collect();
    let into = dest.is_dir() || dest_is_dir || tops.len() > 1;
    if into && !dest.exists() {
        std::fs::create_dir_all(dest).with_context(|| format!("create {}", dest.display()))?;
    }
    Ok(rels
        .iter()
        .map(|r| {
            if into {
                dest.join(r)
            } else {
                let mut c = r.components();
                c.next();
                let rest = c.as_path();
                if rest.as_os_str().is_empty() { dest.to_path_buf() } else { dest.join(rest) }
            }
        })
        .collect())
}

pub fn hash_file(path: &Path) -> Result<String> {
    let f = File::open(path).with_context(|| format!("open {} for verify", path.display()))?;
    let mut h = blake3::Hasher::new();
    h.update_reader(io::BufReader::with_capacity(1 << 20, f))?;
    Ok(h.finalize().to_hex().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize() {
        assert!(sanitize_rel("a/b/c.txt").is_ok());
        assert!(sanitize_rel("../etc/passwd").is_err());
        assert!(sanitize_rel("a/../../x").is_err());
        assert!(sanitize_rel("/abs").is_err());
        assert!(sanitize_rel("a//b").is_err());
        assert!(sanitize_rel("a\\..\\b").is_err());
    }

    #[test]
    fn confine() {
        let r = Path::new("/srv");
        assert_eq!(resolve_path(Some(r), "x/y").unwrap(), PathBuf::from("/srv/x/y"));
        assert!(resolve_path(Some(r), "../x").is_err());
        assert!(resolve_path(Some(r), "/etc").is_err());
    }
}
