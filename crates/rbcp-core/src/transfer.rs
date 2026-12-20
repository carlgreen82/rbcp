//! The transfer engine: sender and receiver roles, run over one control
//! connection plus N parallel data connections.

use crate::crypto::SecureConn;
use crate::fsutil::{self, ManifestOpts};
use crate::proto::*;
use anyhow::{Context, Result, anyhow, bail};
use indicatif::{ProgressBar, ProgressStyle};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

/// Observes a transfer as it runs (used by rbcpd for live progress and
/// history). Called from the worker threads, so keep it cheap.
pub trait TransferHooks: Send + Sync {
    /// The plan is known: this many bytes in this many files will move.
    fn planned(&self, _bytes: u64, _files: u64) {}
    /// Another `bytes` of file data have been sent or written.
    fn progressed(&self, _bytes: u64) {}
}

#[derive(Clone, Default)]
pub struct Ui {
    pub progress: bool,
    pub verbose: bool,
    pub hooks: Option<Arc<dyn TransferHooks>>,
}

impl Ui {
    fn bar(&self, total: u64) -> ProgressBar {
        if !self.progress {
            return ProgressBar::hidden();
        }
        let pb = ProgressBar::new(total);
        pb.set_style(
            ProgressStyle::with_template(
                "{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} {binary_bytes_per_sec} ETA {eta}",
            )
            .unwrap()
            .progress_chars("=> "),
        );
        pb.enable_steady_tick(Duration::from_millis(200));
        pb
    }
    fn warn(&self, msg: &str) {
        eprintln!("rbcp: warning: {msg}");
    }
}

#[derive(Debug, Default, Clone)]
pub struct Stats {
    pub files: u64,
    pub skipped: u64,
    /// File bytes transferred (uncompressed).
    pub bytes: u64,
    pub verified: u64,
    /// Block payload bytes actually sent over the network (after compression).
    pub wire_bytes: u64,
    /// Whether compression was in use (after negotiation with the peer).
    pub compressed: bool,
}

// ---------------------------------------------------------------- rate limit

/// Simple shared pacing limiter (virtual-clock scheduling).
pub struct RateLimiter {
    bytes_per_sec: f64,
    next: Mutex<Instant>,
}

impl RateLimiter {
    pub fn new(bytes_per_sec: u64) -> Option<Arc<Self>> {
        (bytes_per_sec > 0).then(|| {
            Arc::new(Self {
                bytes_per_sec: bytes_per_sec as f64,
                next: Mutex::new(Instant::now()),
            })
        })
    }
    fn acquire(&self, n: u64) {
        let wait = {
            let mut next = self.next.lock().unwrap();
            let now = Instant::now();
            // allow at most ~250ms of accumulated burst
            let floor = now.checked_sub(Duration::from_millis(250)).unwrap_or(now);
            let start = (*next).max(floor);
            *next = start + Duration::from_secs_f64(n as f64 / self.bytes_per_sec);
            next.saturating_duration_since(now)
        };
        if !wait.is_zero() {
            thread::sleep(wait);
        }
    }
}

// ---------------------------------------------------------------- helpers

fn nblocks(size: u64, bs: u64) -> u64 {
    size.div_ceil(bs)
}

fn recv_manifest(ctrl: &mut SecureConn) -> Result<Vec<Entry>> {
    let mut all = Vec::new();
    loop {
        match recv_msg(ctrl)? {
            Msg::Manifest { entries, more } => {
                all.extend(entries);
                if !more {
                    break;
                }
            }
            other => bail!("protocol error: expected manifest, got {other:?}"),
        }
    }
    for (i, e) in all.iter().enumerate() {
        if e.id as usize != i {
            bail!("protocol error: manifest ids out of order");
        }
    }
    Ok(all)
}

fn recv_plan(ctrl: &mut SecureConn) -> Result<Vec<FilePlan>> {
    let mut all = Vec::new();
    loop {
        match recv_msg(ctrl)? {
            Msg::Plan { files, more } => {
                all.extend(files);
                if !more {
                    break;
                }
            }
            other => bail!("protocol error: expected plan, got {other:?}"),
        }
    }
    Ok(all)
}

fn send_batched<T: Clone>(ctrl: &mut SecureConn, items: &[T], mk: impl Fn(Vec<T>, bool) -> Msg) -> Result<()> {
    if items.is_empty() {
        return send_msg(ctrl, &mk(Vec::new(), false));
    }
    let n = items.chunks(BATCH).count();
    for (i, chunk) in items.chunks(BATCH).enumerate() {
        send_msg(ctrl, &mk(chunk.to_vec(), i + 1 < n))?;
    }
    Ok(())
}

// ---------------------------------------------------------------- block frames

/// Builds DATA / DATA_Z frames on the sending side.
struct BlockPacker {
    #[cfg(feature = "zstd")]
    comp: Option<zstd::bulk::Compressor<'static>>,
    #[cfg(feature = "zstd")]
    raw: Vec<u8>,
    /// Incompressible-data detection: consecutive blocks of `last_fid` that
    /// didn't shrink, and a counter for occasional re-probing.
    #[cfg(feature = "zstd")]
    last_fid: u32,
    #[cfg(feature = "zstd")]
    misses: u32,
    #[cfg(feature = "zstd")]
    probe: u32,
}

/// After this many blocks of a file fail to compress, only try every
/// `PROBE_EVERY`th block of that file.
#[cfg(feature = "zstd")]
const MISSES_BEFORE_SKIP: u32 = 2;
#[cfg(feature = "zstd")]
const PROBE_EVERY: u32 = 8;

impl BlockPacker {
    fn new(level: i32) -> Result<Self> {
        #[cfg(feature = "zstd")]
        {
            let comp = if level > 0 { Some(zstd::bulk::Compressor::new(level)?) } else { None };
            Ok(Self { comp, raw: Vec::new(), last_fid: u32::MAX, misses: 0, probe: 0 })
        }
        #[cfg(not(feature = "zstd"))]
        {
            if level > 0 {
                bail!("this build of rbcp has no compression support");
            }
            Ok(Self {})
        }
    }

    fn header(buf: &mut Vec<u8>, kind: u8, fid: u32, off: u64) {
        buf.clear();
        buf.push(kind);
        buf.extend_from_slice(&fid.to_be_bytes());
        buf.extend_from_slice(&off.to_be_bytes());
    }

    /// Fill `buf` with the frame for one block and return the number of
    /// payload bytes that will go over the network.
    fn pack(&mut self, buf: &mut Vec<u8>, f: &File, fid: u32, off: u64, len: usize) -> std::io::Result<usize> {
        #[cfg(feature = "zstd")]
        if let Some(c) = self.comp.as_mut() {
            if fid != self.last_fid {
                (self.last_fid, self.misses, self.probe) = (fid, 0, 0);
            }
            let skip = self.misses >= MISSES_BEFORE_SKIP && {
                self.probe += 1;
                !self.probe.is_multiple_of(PROBE_EVERY)
            };
            if skip {
                Self::header(buf, T_DATA, fid, off);
                buf.resize(DATA_HDR + len, 0);
                fsutil::read_exact_at(f, &mut buf[DATA_HDR..], off)?;
                return Ok(len);
            }
            self.raw.resize(len, 0);
            fsutil::read_exact_at(f, &mut self.raw, off)?;
            Self::header(buf, T_DATA_Z, fid, off);
            buf.extend_from_slice(&(len as u32).to_be_bytes());
            buf.resize(DATA_Z_HDR + zstd::compress_bound(len), 0);
            let n = c.compress_to_buffer(&self.raw[..], &mut buf[DATA_Z_HDR..])?;
            // Only worth sending compressed if it saves at least ~5%;
            // already-compressed data (video, archives, JPEG) goes as-is.
            if (n as u64) * 100 < (len as u64) * 95 {
                buf.truncate(DATA_Z_HDR + n);
                self.misses = 0;
                return Ok(n);
            }
            self.misses += 1;
            Self::header(buf, T_DATA, fid, off);
            buf.extend_from_slice(&self.raw);
            return Ok(len);
        }
        Self::header(buf, T_DATA, fid, off);
        buf.resize(DATA_HDR + len, 0);
        fsutil::read_exact_at(f, &mut buf[DATA_HDR..], off)?;
        Ok(len)
    }
}

/// Decodes DATA_Z payloads on the receiving side.
#[derive(Default)]
struct BlockUnpacker {
    #[cfg(feature = "zstd")]
    dec: Option<zstd::bulk::Decompressor<'static>>,
    #[cfg(feature = "zstd")]
    out: Vec<u8>,
}

impl BlockUnpacker {
    /// Decompress one block. Output is capped at `raw_len` bytes, so a
    /// malicious peer can't use a "zip bomb" to exhaust memory.
    #[cfg_attr(not(feature = "zstd"), allow(unused_variables))]
    fn decompress(&mut self, src: &[u8], raw_len: usize) -> Result<&[u8]> {
        #[cfg(feature = "zstd")]
        {
            if self.dec.is_none() {
                self.dec = Some(zstd::bulk::Decompressor::new()?);
            }
            self.out.clear();
            self.out.reserve_exact(raw_len);
            let n = self
                .dec
                .as_mut()
                .unwrap()
                .decompress_to_buffer(src, &mut self.out)
                .map_err(|_| anyhow!("corrupt compressed block"))?;
            if n != raw_len {
                bail!("compressed block has the wrong length");
            }
            Ok(&self.out[..n])
        }
        #[cfg(not(feature = "zstd"))]
        bail!("received compressed data, but this build of rbcp has no compression support")
    }
}

// ---------------------------------------------------------------- sender

/// Hands out (file id, block index) work items to sender threads.
struct WorkQueue {
    plans: Vec<FilePlan>,
    cursor: Mutex<(usize, usize, u64)>, // (plan idx, range idx, next block)
}

impl WorkQueue {
    fn next(&self) -> Option<(u32, u64)> {
        let mut c = self.cursor.lock().unwrap();
        loop {
            let (pi, ri, blk) = *c;
            let plan = self.plans.get(pi)?;
            match plan.ranges.get(ri) {
                None => *c = (pi + 1, 0, 0),
                Some(&(start, end)) => {
                    let b = blk.max(start);
                    if b < end {
                        *c = (pi, ri, b + 1);
                        return Some((plan.id, b));
                    }
                    *c = (pi, ri + 1, 0);
                }
            }
        }
    }
}

pub fn run_sender(
    ctrl: &mut SecureConn,
    data: Vec<SecureConn>,
    sources: &[PathBuf],
    opts: &XferOpts,
    ui: &Ui,
) -> Result<Stats> {
    let (entries, warnings) = fsutil::build_manifest(
        sources,
        &ManifestOpts { recursive: opts.recursive, follow_links: opts.follow_links },
    )?;
    for w in &warnings {
        ui.warn(w);
    }
    send_batched(ctrl, &entries, |entries, more| Msg::Manifest { entries, more })?;
    let plans = recv_plan(ctrl)?;

    let bs = opts.block_size;
    let mut total = 0u64;
    for p in &plans {
        let e = entries.get(p.id as usize).ok_or_else(|| anyhow!("plan references unknown file"))?;
        if e.kind != Kind::File {
            bail!("plan references a directory");
        }
        let nb = nblocks(e.size, bs);
        for &(s, en) in &p.ranges {
            if s >= en || en > nb {
                bail!("plan has invalid block range for {}", e.path);
            }
            let last_len = e.size - (nb - 1) * bs;
            total += (en - s) * bs;
            if en == nb {
                total -= bs - last_len;
            }
        }
    }
    let file_count = entries.iter().filter(|e| e.kind == Kind::File).count() as u64;
    // Empty files need no blocks; count them as transferred (receiver creates them).
    let empty_files = entries.iter().filter(|e| e.kind == Kind::File && e.size == 0).count() as u64;
    let planned_ids: Vec<u32> = plans.iter().map(|p| p.id).collect();

    let entries = Arc::new(entries);
    let paths: Arc<Vec<PathBuf>> = Arc::new(entries.iter().map(|e| fsutil::source_path(sources, &e.path)).collect());
    let queue = Arc::new(WorkQueue { plans, cursor: Mutex::new((0, 0, 0)) });
    let abort = Arc::new(AtomicBool::new(false));
    let limiter = RateLimiter::new(opts.rate_limit);
    let pb = ui.bar(total);
    let hooks = ui.hooks.clone();
    if let Some(h) = &hooks {
        h.planned(total, planned_ids.len() as u64);
    }
    let wire = Arc::new(AtomicU64::new(0));
    let level = opts.compress;

    let mut handles = Vec::new();
    for mut conn in data {
        let (entries, paths, queue, abort, limiter, pb, wire, hooks) = (
            entries.clone(),
            paths.clone(),
            queue.clone(),
            abort.clone(),
            limiter.clone(),
            pb.clone(),
            wire.clone(),
            hooks.clone(),
        );
        handles.push(thread::spawn(move || -> Result<()> {
            let res = (|| -> Result<()> {
                let mut cur: Option<(u32, File)> = None;
                let mut buf = Vec::with_capacity(DATA_HDR + bs as usize + 16);
                let mut packer = BlockPacker::new(level)?;
                while !abort.load(Ordering::Relaxed) {
                    let Some((fid, blk)) = queue.next() else { break };
                    let e = &entries[fid as usize];
                    let off = blk * bs;
                    let len = bs.min(e.size - off) as usize;
                    if cur.as_ref().map(|c| c.0) != Some(fid) {
                        let p = &paths[fid as usize];
                        let f = File::open(p).with_context(|| format!("open {}", p.display()))?;
                        cur = Some((fid, f));
                    }
                    let f = &cur.as_ref().unwrap().1;
                    let sent = packer
                        .pack(&mut buf, f, fid, off, len)
                        .with_context(|| format!("read {}", paths[fid as usize].display()))?;
                    if let Some(l) = &limiter {
                        l.acquire(sent as u64);
                    }
                    conn.send_buf(&mut buf)?;
                    wire.fetch_add(sent as u64, Ordering::Relaxed);
                    pb.inc(len as u64);
                    if let Some(h) = &hooks {
                        h.progressed(len as u64);
                    }
                }
                buf.clear();
                buf.push(T_END);
                conn.send_buf(&mut buf)?;
                conn.finish()
            })();
            if res.is_err() {
                abort.store(true, Ordering::Relaxed);
            }
            res
        }));
    }
    let mut first_err = None;
    for h in handles {
        if let Err(e) = h.join().map_err(|_| anyhow!("sender thread panicked")).and_then(|r| r) {
            first_err.get_or_insert(e);
        }
    }
    pb.finish_and_clear();
    if let Some(e) = first_err {
        return Err(e);
    }

    let mut verified = 0;
    if opts.verify {
        let mut hashes = Vec::new();
        for id in &planned_ids {
            hashes.push((*id, fsutil::hash_file(&paths[*id as usize])?));
        }
        verified = hashes.len() as u64;
        send_msg(ctrl, &Msg::Hashes { hashes })?;
    }

    match recv_msg(ctrl)? {
        Msg::Done { errors } if errors.is_empty() => {}
        Msg::Done { errors } => bail!("receiver reported {} error(s):\n  {}", errors.len(), errors.join("\n  ")),
        other => bail!("protocol error: expected done, got {other:?}"),
    }
    Ok(Stats {
        files: planned_ids.len() as u64 + empty_files,
        skipped: file_count - planned_ids.len() as u64 - empty_files,
        bytes: total,
        verified,
        wire_bytes: wire.load(Ordering::Relaxed),
        compressed: opts.compress > 0,
    })
}

// ---------------------------------------------------------------- receiver

const STATE_MAGIC: &[u8; 8] = b"RBCPST1\0";

struct RecvFile {
    entry: Entry,
    final_path: PathBuf,
    part_path: PathBuf,
    state_path: PathBuf,
    file: RwLock<Option<File>>,
    bitmap: Mutex<Vec<u8>>,
    remaining: AtomicU64,
    nblocks: u64,
    last_flush: Mutex<Instant>,
    block_size: u64,
    preserve: bool,
    sync: bool,
}

fn sidecar(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

impl RecvFile {
    fn state_header(&self) -> Vec<u8> {
        let mut h = STATE_MAGIC.to_vec();
        h.extend_from_slice(&self.entry.size.to_le_bytes());
        h.extend_from_slice(&self.entry.mtime.to_le_bytes());
        h.extend_from_slice(&self.entry.mtime_nsec.to_le_bytes());
        h.extend_from_slice(&self.block_size.to_le_bytes());
        h
    }

    /// Load a previous partial transfer's bitmap if it matches this source file.
    fn load_state(&self) -> Option<Vec<u8>> {
        let data = std::fs::read(&self.state_path).ok()?;
        let hdr = self.state_header();
        let part_len = std::fs::metadata(&self.part_path).ok()?.len();
        let want = self.nblocks.div_ceil(8) as usize;
        (data.starts_with(&hdr) && data.len() == hdr.len() + want && part_len == self.entry.size)
            .then(|| data[hdr.len()..].to_vec())
    }

    fn write_state(&self, bitmap: &[u8]) {
        let tmp = sidecar(&self.state_path, ".tmp");
        let ok = (|| -> std::io::Result<()> {
            let mut f = File::create(&tmp)?;
            f.write_all(&self.state_header())?;
            f.write_all(bitmap)?;
            drop(f);
            std::fs::rename(&tmp, &self.state_path)
        })();
        if ok.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    }

    /// Persist progress at most once per second (or always if `force`).
    /// Order matters: snapshot bitmap -> fsync data -> write bitmap, so every
    /// block marked done on disk is really on disk.
    fn checkpoint(&self, force: bool) {
        let mut lf = if force {
            self.last_flush.lock().unwrap()
        } else {
            match self.last_flush.try_lock() {
                Ok(g) if g.elapsed() >= Duration::from_secs(1) => g,
                _ => return,
            }
        };
        *lf = Instant::now();
        let snap = self.bitmap.lock().unwrap().clone();
        match self.file.read().unwrap().as_ref() {
            None => return, // already finalized
            Some(f) => {
                if self.sync && f.sync_data().is_err() {
                    return;
                }
            }
        }
        self.write_state(&snap);
    }

    /// Returns true if this block was not yet recorded.
    fn mark(&self, blk: u64) -> bool {
        let mut bm = self.bitmap.lock().unwrap();
        let (i, bit) = ((blk / 8) as usize, 1u8 << (blk % 8));
        if bm[i] & bit != 0 {
            return false;
        }
        bm[i] |= bit;
        true
    }

    fn finalize(&self) -> Result<()> {
        if let Some(f) = self.file.write().unwrap().take() {
            drop(f);
        }
        let ft = filetime::FileTime::from_unix_time(self.entry.mtime, self.entry.mtime_nsec);
        filetime::set_file_mtime(&self.part_path, ft)
            .with_context(|| format!("set mtime on {}", self.part_path.display()))?;
        if self.preserve {
            fsutil::set_mode(&self.part_path, self.entry.mode)
                .with_context(|| format!("set permissions on {}", self.part_path.display()))?;
        }
        std::fs::rename(&self.part_path, &self.final_path)
            .with_context(|| format!("rename to {}", self.final_path.display()))?;
        let _ = std::fs::remove_file(&self.state_path);
        Ok(())
    }
}

type Prepared = Option<(Arc<RecvFile>, Vec<(u64, u64)>)>;

fn prepare_file(entry: Entry, final_path: PathBuf, opts: &XferOpts) -> Result<Prepared> {
    if let Some(parent) = final_path.parent()
        && !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }
    if opts.resume
        && let Ok(m) = std::fs::metadata(&final_path)
            && m.is_file() && m.len() == entry.size && fsutil::mtime_of(&m).0 == entry.mtime {
                return Ok(None); // already complete
            }
    if final_path.is_dir() {
        bail!("{} exists and is a directory", final_path.display());
    }
    let nb = nblocks(entry.size, opts.block_size);
    let rf = RecvFile {
        part_path: sidecar(&final_path, ".rbcp-part"),
        state_path: sidecar(&final_path, ".rbcp-state"),
        final_path,
        file: RwLock::new(None),
        bitmap: Mutex::new(vec![0u8; nb.div_ceil(8) as usize]),
        remaining: AtomicU64::new(0),
        nblocks: nb,
        last_flush: Mutex::new(Instant::now()),
        block_size: opts.block_size,
        preserve: opts.preserve,
        sync: opts.sync,
        entry,
    };
    let previous = if opts.resume { rf.load_state() } else { None };
    let fresh = previous.is_none();
    let f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(fresh)
        .open(&rf.part_path)
        .with_context(|| format!("create {}", rf.part_path.display()))?;
    if fresh {
        f.set_len(rf.entry.size)
            .with_context(|| format!("allocate {}", rf.part_path.display()))?;
        rf.write_state(&rf.bitmap.lock().unwrap());
    } else {
        *rf.bitmap.lock().unwrap() = previous.unwrap();
    }
    *rf.file.write().unwrap() = Some(f);

    // Needed ranges = runs of zero bits.
    let mut ranges = Vec::new();
    let mut missing = 0u64;
    {
        let bm = rf.bitmap.lock().unwrap();
        let mut run: Option<u64> = None;
        for b in 0..nb {
            let done = bm[(b / 8) as usize] & (1 << (b % 8)) != 0;
            if !done {
                missing += 1;
                run.get_or_insert(b);
            } else if let Some(s) = run.take() {
                ranges.push((s, b));
            }
        }
        if let Some(s) = run {
            ranges.push((s, nb));
        }
    }
    rf.remaining.store(missing, Ordering::SeqCst);
    let rf = Arc::new(rf);
    if missing == 0 {
        rf.finalize()?; // empty file, or fully received earlier but not renamed
    }
    Ok(Some((rf, ranges)))
}

pub fn run_receiver(
    ctrl: &mut SecureConn,
    data: Vec<SecureConn>,
    dest: &Path,
    dest_is_dir: bool,
    opts: &XferOpts,
    ui: &Ui,
) -> Result<Stats> {
    let entries = recv_manifest(ctrl)?;
    let file_count = entries.iter().filter(|e| e.kind == Kind::File).count() as u64;
    let dests = fsutil::map_destinations(dest, dest_is_dir, &entries)?;
    let bs = opts.block_size;

    let mut files: HashMap<u32, Arc<RecvFile>> = HashMap::new();
    let mut plans = Vec::new();
    let mut dirs = Vec::new();
    let mut total = 0u64;
    let mut transferred = 0u64;
    for (e, d) in entries.iter().zip(&dests) {
        match e.kind {
            Kind::Dir => {
                std::fs::create_dir_all(d).with_context(|| format!("create {}", d.display()))?;
                dirs.push((e.clone(), d.clone()));
            }
            Kind::File => {
                if let Some((rf, ranges)) = prepare_file(e.clone(), d.clone(), opts)? {
                    transferred += 1;
                    if !ranges.is_empty() {
                        let nb = rf.nblocks;
                        for &(s, en) in &ranges {
                            total += (en - s) * bs;
                            if en == nb {
                                total -= nb * bs - e.size;
                            }
                        }
                        plans.push(FilePlan { id: e.id, ranges });
                        files.insert(e.id, rf);
                    }
                }
            }
        }
    }
    send_batched(ctrl, &plans, |files, more| Msg::Plan { files, more })?;

    let files = Arc::new(files);
    let errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let pb = ui.bar(total);
    let hooks = ui.hooks.clone();
    if let Some(h) = &hooks {
        h.planned(total, files.len() as u64);
    }
    let wire = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::new();
    for mut conn in data {
        let (files, errors, pb, wire, hooks) = (files.clone(), errors.clone(), pb.clone(), wire.clone(), hooks.clone());
        handles.push(thread::spawn(move || {
            let res = (|| -> Result<()> {
                let mut buf = Vec::new();
                let mut unpacker = BlockUnpacker::default();
                loop {
                    conn.recv_into(&mut buf)?;
                    let compressed = match buf.first() {
                        Some(&T_END) => return Ok(()),
                        Some(&T_DATA) if buf.len() >= DATA_HDR => false,
                        Some(&T_DATA_Z) if buf.len() >= DATA_Z_HDR => true,
                        _ => bail!("protocol error on data stream"),
                    };
                    let fid = u32::from_be_bytes(buf[1..5].try_into().unwrap());
                    let off = u64::from_be_bytes(buf[5..13].try_into().unwrap());
                    let rf = files.get(&fid).ok_or_else(|| anyhow!("data for unexpected file id {fid}"))?;
                    let blk = off / bs;
                    let expect = bs.min(rf.entry.size.saturating_sub(off));
                    if off % bs != 0 || blk >= rf.nblocks {
                        bail!("malformed block for {}", rf.entry.path);
                    }
                    // Validate the (uncompressed) length before doing any work.
                    let (payload, wire_len): (&[u8], usize) = if compressed {
                        let raw_len = u32::from_be_bytes(buf[13..17].try_into().unwrap()) as u64;
                        if raw_len != expect {
                            bail!("malformed block for {}", rf.entry.path);
                        }
                        let src = &buf[DATA_Z_HDR..];
                        (unpacker.decompress(src, expect as usize)?, src.len())
                    } else {
                        let p = &buf[DATA_HDR..];
                        if p.len() as u64 != expect {
                            bail!("malformed block for {}", rf.entry.path);
                        }
                        (p, p.len())
                    };
                    wire.fetch_add(wire_len as u64, Ordering::Relaxed);
                    {
                        let guard = rf.file.read().unwrap();
                        let Some(f) = guard.as_ref() else { continue }; // duplicate after finalize
                        fsutil::write_all_at(f, payload, off)
                            .with_context(|| format!("write {}", rf.part_path.display()))?;
                    }
                    pb.inc(payload.len() as u64);
                    if let Some(h) = &hooks {
                        h.progressed(payload.len() as u64);
                    }
                    if rf.mark(blk) {
                        if rf.remaining.fetch_sub(1, Ordering::SeqCst) == 1 {
                            rf.finalize()?;
                        } else {
                            rf.checkpoint(false);
                        }
                    }
                }
            })();
            if let Err(e) = res {
                errors.lock().unwrap().push(format!("{e:#}"));
            }
        }));
    }
    for h in handles {
        if h.join().is_err() {
            errors.lock().unwrap().push("receiver thread panicked".into());
        }
    }
    pb.finish_and_clear();

    let mut errors = Arc::try_unwrap(errors).unwrap().into_inner().unwrap();
    for rf in files.values() {
        let left = rf.remaining.load(Ordering::SeqCst);
        if left > 0 {
            rf.checkpoint(true); // keep partial progress for --resume
            errors.push(format!("{}: incomplete ({left} blocks missing)", rf.entry.path));
        }
    }

    let mut verified = 0;
    if opts.verify && errors.is_empty() {
        match recv_msg(ctrl)? {
            Msg::Hashes { hashes } => {
                for (id, remote) in hashes {
                    let Some(rf) = files.get(&id) else { continue };
                    match fsutil::hash_file(&rf.final_path) {
                        Ok(local) if local == remote => verified += 1,
                        Ok(_) => errors.push(format!("{}: checksum mismatch", rf.final_path.display())),
                        Err(e) => errors.push(format!("{e:#}")),
                    }
                }
            }
            other => bail!("protocol error: expected hashes, got {other:?}"),
        }
    }

    // Directory metadata last, deepest first, so file writes don't bump mtimes.
    for (e, d) in dirs.iter().rev() {
        if opts.preserve
            && let Err(err) = fsutil::set_mode(d, e.mode) {
                errors.push(format!("{}: {err}", d.display()));
            }
        let _ = filetime::set_file_mtime(d, filetime::FileTime::from_unix_time(e.mtime, e.mtime_nsec));
    }

    send_msg(ctrl, &Msg::Done { errors: errors.clone() })?;
    if !errors.is_empty() {
        bail!("{} error(s):\n  {}", errors.len(), errors.join("\n  "));
    }
    Ok(Stats {
        files: transferred,
        skipped: file_count - transferred,
        bytes: total,
        verified,
        wire_bytes: wire.load(Ordering::Relaxed),
        compressed: opts.compress > 0,
    })
}
