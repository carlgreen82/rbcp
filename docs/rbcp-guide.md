# rbcp — Technical Guide

> A modern, cross-platform take on BBCP: parallel-stream file transfer with
> end-to-end encryption, restartable transfers, and a choice of TCP or QUIC.

This guide explains how rbcp works internally: what happens on the wire and on
disk, and why it was designed that way. For a short introduction, see the
[README](../README.md).

---

## Contents

1. [What rbcp is](#1-what-rbcp-is)
2. [Quick start](#2-quick-start)
3. [Installing on Windows](#3-installing-on-windows)
4. [Architecture](#4-architecture)
5. [Starting a session: SSH, direct, and local modes](#5-starting-a-session)
6. [The session protocol](#6-the-session-protocol)
7. [Security model](#7-security-model)
8. [Wire and on-disk formats](#8-wire-and-on-disk-formats)
9. [The parallel transfer engine](#9-the-parallel-transfer-engine)
10. [Restartable transfers](#10-restartable-transfers)
11. [End-to-end verification](#11-end-to-end-verification)
12. [Where files land](#12-where-files-land)
13. [Transports: TCP and QUIC](#13-transports-tcp-and-quic)
14. [Running a server](#14-running-a-server)
15. [Command reference](#15-command-reference)
16. [Performance tuning](#16-performance-tuning)
17. [Troubleshooting](#17-troubleshooting)
18. [Limitations and roadmap](#18-limitations-and-roadmap)
19. [Appendix: constants and limits](#19-appendix-constants-and-limits)

---

## 1. What rbcp is

`rbcp` copies files and directory trees between machines, or between local
filesystems, as fast as the network allows. Like BBCP, it splits each
transfer across several parallel connections, so one slow or congested
connection doesn't limit the whole transfer. Unlike BBCP, it:

- **encrypts and authenticates everything**: every data block and message,
  on every connection;
- **resumes interrupted transfers** at block level, and stays correct after a
  crash or power loss;
- **runs on Linux, macOS and Windows** as a single self-contained binary;
- **can use QUIC over UDP** with BBR congestion control, which is much faster
  on long, lossy network paths;
- **can compress on the fly** with zstd (`-c`), which multiplies throughput on
  slower links when the data compresses well;
- **needs no daemon**: SSH starts the remote side for each transfer, and a
  standalone server mode exists for hosts without SSH.

**When to reach for it:** large datasets, many files, long-distance links,
high-latency or lossy paths, or parallel copies between network filesystems.
For small, occasional copies, `scp` or `rsync` are just as good.

---

## 2. Quick start

Install the same `rbcp` binary on both machines and put it on the `PATH`
(on Windows, follow [§3](#3-installing-on-windows)).
Then:

```sh
# push a file
rbcp bigfile.iso alice@server:/data/

# push a directory tree over 8 parallel streams
rbcp -r -s 8 ./dataset server:/scratch/

# logs or CSV over a slower link: compress on the fly
rbcp -r -c ./logs server:/archive/

# pull, resuming anything already transferred, and verify with BLAKE3
rbcp -r -a -e server:/data/run42 ./

# long-distance / lossy link: use QUIC with BBR
rbcp -t quic -s 8 data.tar far-host:/data/

# fast local parallel copy (e.g. NFS → Lustre)
rbcp -r -s 16 /mnt/nfs/src /mnt/lustre/dst
```

How rbcp reads the paths you give it:

| Form | Meaning |
|---|---|
| `[user@]host:path` | remote over SSH (works with `~/.ssh/config` aliases) |
| `rbcp://host:port/path` | remote standalone server; use `//` for an absolute path |
| anything else | local path (including `C:\…` on Windows) |

---

## 3. Installing on Windows

rbcp runs natively on Windows 10 and 11, and Windows Server 2019 or later. This
section covers everything from building it to sending your first file. It
includes the PATH problem that commonly stops `ssh` from being found.

![Windows setup at a glance](diagrams/10-windows-setup.svg)

What a Windows machine needs depends on its role:

| Role | Needs |
|---|---|
| **Starts transfers** (you type `rbcp …` here) | `rbcp.exe` on the PATH · OpenSSH **Client** |
| **Receives via SSH** (another machine runs `rbcp … thispc:C:/data/`) | `rbcp.exe` on the **system** PATH · OpenSSH **Server** running · firewall rule for `rbcp.exe` |
| **Standalone server** (`rbcp serve --listen …`) | `rbcp.exe` · firewall rule for `rbcp.exe` (no SSH needed) |
| **Builds rbcp** | Visual Studio Build Tools (C++ workload) · Rust |

Run the commands below in **PowerShell**. Commands marked *(admin)* need an
Administrator window: right-click PowerShell or Windows Terminal and choose
*Run as administrator*.

### 3.1 Build rbcp.exe

If you already have a built `rbcp.exe`, for example from the GitHub Actions
workflow, skip to [§3.2](#32-install-rbcpexe-and-add-it-to-the-path).

**Step 1: Install the C++ build tools** *(admin)*. Rust on Windows needs
Microsoft's linker and C compiler:
```powershell
winget install Microsoft.VisualStudio.2022.BuildTools --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

**Step 2: Install Rust:**
```powershell
winget install Rustlang.Rustup
```

Without `winget`, run `rustup-init.exe` from <https://rustup.rs> instead;
it can install the build tools for you too.

**Step 3: Open a new terminal** so `cargo` is on the PATH, go to the unzipped
project, and build:
```powershell
cd C:\path\to\rbcp
cargo build --release          # → target\release\rbcp.exe
cargo test --release           # unit tests
```

The first build takes a few minutes, mostly compiling the TLS library.

NASM and CMake are **not** needed on x64 Windows. On Windows on ARM, also
install LLVM (`winget install LLVM.LLVM`) for its `clang-cl` compiler. For a
TCP-only build without QUIC or compression (and without their C libraries),
use `cargo build --release --no-default-features`.

### 3.2 Install rbcp.exe and add it to the PATH

Give rbcp a folder of its own and put that folder on the **system** PATH
*(admin)*:

```powershell
New-Item -ItemType Directory -Force "C:\Program Files\rbcp" | Out-Null
Copy-Item .\target\release\rbcp.exe "C:\Program Files\rbcp\"

$dir  = "C:\Program Files\rbcp"
$path = [Environment]::GetEnvironmentVariable("Path", "Machine")
if (($path -split ";") -notcontains $dir) {
    [Environment]::SetEnvironmentVariable("Path", "$path;$dir", "Machine")
}
```

Or use the settings window: press Win+R and run `sysdm.cpl`, then
**Advanced → Environment Variables… → System variables → Path → Edit… →
New**, and enter `C:\Program Files\rbcp`.

Open a **new** terminal and check:

```powershell
where.exe rbcp        # C:\Program Files\rbcp\rbcp.exe
rbcp --version
```

> Avoid `setx` for PATH changes: it can cut a long PATH short and mix user and
> system entries. To upgrade rbcp later, just copy the new `rbcp.exe` over the
> old one.

### 3.3 Install the SSH client

rbcp's SSH mode uses Windows' own OpenSSH client, which is an optional
feature. Install it *(admin)*:

```powershell
Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0
```

Or use **Settings → System → Optional features → View features → OpenSSH
Client**. On Windows 10 it's under **Settings → Apps → Optional features →
Add a feature**.

Open a new window and check:

```powershell
ssh -V                # OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2
```

> **Red `NativeCommandError` text is harmless.** `ssh -V` prints its version
> to stderr, and Windows PowerShell 5.1, especially PowerShell ISE, shows
> anything on stderr in red with that label. The version line inside is the
> real result. rbcp's progress and summary also go to stderr, so you may see
> the same wrapping around them.

#### If `ssh` is "not recognized" after installing

This happens when `C:\Windows\System32\OpenSSH` isn't on the system PATH. It
may also be there only in a form Windows doesn't expand, such as a literal
`%SystemRoot%\…` entry. Diagnose it:

```powershell
"ssh.exe on disk:   " + (Test-Path C:\Windows\System32\OpenSSH\ssh.exe)
"in this window:    " + [bool]($env:Path -split ';' | Where-Object { $_ -like '*OpenSSH*' })
"in system PATH:    " + [bool]([Environment]::GetEnvironmentVariable('Path','Machine') -split ';' | Where-Object { $_ -like '*OpenSSH*' })
"64-bit PowerShell: " + [Environment]::Is64BitProcess
```

| Result | Fix |
|---|---|
| on disk **True**, system PATH **False** | Add the folder to the system PATH *(admin)*, then refresh (below) |
| system PATH **True**, this window **False** | The window is older than the install: close **all** terminal windows and reopen, or refresh (below) |
| 64-bit PowerShell **False** | You're in "Windows PowerShell (x86)", which can't see `System32\OpenSSH`; use the normal PowerShell |
| on disk **False** | The install didn't finish: check `Get-WindowsCapability -Online -Name OpenSSH.Client*` |

Add the folder to the system PATH *(admin)*, then refresh the current window
and check:

```powershell
$dir  = "C:\Windows\System32\OpenSSH"
$path = [Environment]::GetEnvironmentVariable("Path", "Machine")
if (($path -split ";") -notcontains $dir) {
    [Environment]::SetEnvironmentVariable("Path", "$path;$dir", "Machine")
}
$env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')
ssh -V
```

Until the PATH is fixed, you can still point rbcp straight at the program:
`rbcp -S '"C:\Windows\System32\OpenSSH\ssh.exe"' …`.

#### First connection

Before using rbcp, make sure plain SSH works. This also lets you accept the
server's host key once:

```powershell
ssh user@yourserver           # log in, then type exit
rbcp -s 8 -B 4M C:\data\big.iso user@yourserver:/data/
```

### 3.4 Let other machines send to this PC

Skip this unless a Windows machine has to **receive** transfers started
elsewhere, or you want to test SSH mode on one machine.

**Step 1: SSH server** *(admin)*:
```powershell
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
Start-Service sshd
Set-Service sshd -StartupType Automatic       # start at boot
```

Installing it also creates a firewall rule for SSH (port 22). Check with
`Get-NetFirewallRule -Name *OpenSSH-Server*`.

**Step 2: rbcp on the system PATH** (§3.2). SSH sessions only see the **system**
PATH, and only after a restart of the service:
```powershell
Restart-Service sshd
ssh localhost where rbcp      # should print the path to rbcp.exe
```

Alternatively, the sending side can pass the location with
`-T "C:\Program Files\rbcp\rbcp.exe"`.

**Step 3: Firewall rule for rbcp** *(admin)*. Data connections go straight to
rbcp, not through port 22:
```powershell
New-NetFirewallRule -DisplayName "rbcp" -Direction Inbound -Program "C:\Program Files\rbcp\rbcp.exe" -Action Allow
```

A rule for a program covers both TCP and UDP, so it also works for
`-t quic`. To open only specific ports instead, combine it with
`--port-range` on the sending side.

**Step 4: Key-based login (optional).** For accounts in the Administrators group,
Windows' SSH server reads keys from
`C:\ProgramData\ssh\administrators_authorized_keys`, not from the user's
`~\.ssh\authorized_keys`.

Remote Windows paths look like `user@winpc:C:/data/` (forward slashes avoid
quoting trouble). The default remote shell (`cmd.exe`) is fine; rbcp sends
only `rbcp serve --stdio …` through it.

### 3.5 Test the installation

From the project folder:

```powershell
.\tests\e2e.ps1                                        # local, server, resume tests
.\tests\e2e.ps1 -SshTarget "$env:USERNAME@localhost"   # also SSH mode (needs §3.4)
```

If scripts are blocked, run
`powershell -ExecutionPolicy Bypass -File .\tests\e2e.ps1`. The script makes
about 110 MB of test data in your temp folder, prints PASS or FAIL for each
test, and cleans up after itself. If rbcp isn't on the PATH of the SSH host
yet, add `-RemoteCmd "C:\path\to\rbcp.exe"`.

### 3.6 Windows troubleshooting

| Symptom | Fix |
|---|---|
| `failed to run "ssh": program not found` | Install the OpenSSH Client (§3.3) |
| `'ssh' is not recognized…` after installing | OpenSSH folder missing from the PATH (§3.3, "not recognized") |
| `rbcp was not found on <host>` | Put rbcp on the remote's **system** PATH and `Restart-Service sshd`, or pass `-T` |
| `could not connect to <host> over ssh` | Check the host name, and that `ssh <host>` works by itself |
| `timed out waiting for data connections` | The receiving PC's firewall blocks rbcp: add the rule in §3.4 |
| `QUIC connection … timed out` | UDP blocked: same firewall rule, or use `-t tcp` |
| `link.exe not found` or `cl.exe` errors when building | Install the Build Tools with the C++ workload (§3.1) |
| Red `NativeCommandError` around normal output | Harmless (§3.3); use Windows Terminal or PowerShell 7 to avoid it |
| `running scripts is disabled on this system` | `powershell -ExecutionPolicy Bypass -File .\tests\e2e.ps1` |

---

## 4. Architecture

![rbcp architecture](diagrams/01-architecture.svg)

Both ends run the same binary. Each transfer has three kinds of channel:

1. **SSH (bootstrap only).** Starts `rbcp serve` on the remote host and passes
   it a one-time key. No file data ever travels over SSH, so SSH's own
   throughput limits don't apply.
2. **One control connection** for structured messages: request, file list,
   plan, checksums, and the final result.
3. **N data connections** (`-s N`, default 4) that carry file blocks in
   parallel.

Every connection is authenticated with the session key and encrypted.
Inside each process the code is split into layers:

| Module | Responsibility |
|---|---|
| `main.rs` | Command line, path parsing, SSH launcher, `serve` and `keygen` commands, summary output |
| `session.rs` | Client connection setup; server listeners, session router, request validation |
| `transfer.rs` | Sender and receiver roles: manifest, plan, worker threads, checkpoints, finalisation, verification, rate limiting, progress |
| `proto.rs` | Message types and the frame-type byte layout |
| `crypto.rs` | Framing; the TCP handshake and ChaCha20-Poly1305 layer; the QUIC channel-binding handshake |
| `quic.rs` | QUIC transport: quinn endpoints, TLS 1.3 setup, blocking stream adapters |
| `fsutil.rs` | Portable positional I/O, path sanitising, manifest building, destination mapping, hashing |

The transfer engine uses plain OS threads and blocking I/O, one thread per
stream on each side. The only async code is inside the QUIC transport, which
hides it behind ordinary `Read` and `Write` adapters, so the engine is the
same for TCP and QUIC.

---

## 5. Starting a session

rbcp has three ways to reach the other end. All three lead to the same
encrypted session.

### 5.1 SSH mode (`host:path`)

![SSH bootstrap](diagrams/02-ssh-bootstrap.svg)

1. The client generates a fresh random **256-bit session key** and runs
   `ssh [opts] user@host "rbcp serve --stdio"`. Any relevant flags go on that
   command line: `--transport quic --cc bbr`, `--window`, `--port-range`,
   `-v`. Use `-S` to change the SSH command (for example
   `-S "ssh -p 2222 -i key"`) and `-T` if rbcp isn't on the remote `PATH`.
2. The key is written to the remote process's **stdin** as 64 hex characters,
   never as a command-line argument. Arguments are visible to every user on
   the host through `ps` or `/proc`; stdin is not.
3. The remote binds a listener (TCP or UDP), on any free port or within
   `--port-range`, and prints `RBCP-READY <port>` on stdout.
4. The client works out the real host name with `ssh -G host`, so SSH config
   aliases work, and connects directly to that port. `--connect-host`
   overrides this, for example when the data network uses a different
   interface.
5. When the transfer ends, the client closes the SSH session's stdin and
   waits up to 5 s for SSH to exit.

The remote server is single-use. It serves exactly one session and exits, so
nothing keeps running afterwards. Two safety nets stop it lingering: it exits
5 s after its stdin closes (the client went away), and it exits if no client
authenticates within 120 s.

### 5.2 Direct mode (`rbcp://host:port/path`)

For hosts without SSH, or a permanent ingest node, run a standalone server
with a pre-shared key:

```sh
rbcp keygen > rbcp.key                       # distribute securely to clients
rbcp serve --listen 0.0.0.0:5000 -k rbcp.key --root /srv/incoming
rbcp -r -k rbcp.key ./results rbcp://ingest:5000/results
```

The key can also come from the `RBCP_KEY` environment variable. Always use
`--root` on a shared server; see [§14](#14-running-a-server).

### 5.3 Local mode (both paths local)

`rbcp -r src dst` starts an in-process server on `127.0.0.1` with a random
key, then pushes to it. This sounds roundabout, but it gives local copies the
same parallel engine, resume and verification. That is useful when both
paths are on network or parallel filesystems that perform best with many
concurrent requests.

---

## 6. The session protocol

![Session protocol](diagrams/03-session-protocol.svg)

Every session goes through five phases. The client always opens the
connections. "Push" means the client sends files and "pull" means it
receives them. The roles swap; nothing else changes.

### Phase 1: control connection

| Message | Direction | Purpose |
|---|---|---|
| `OpenControl { version }` | client → server | Asks for a new session. Over TCP, successfully decrypting this first frame proves the client has the key. |
| `Welcome { session, version, software, features }` | server → client | 128-bit random session id; protocol and software versions; optional features the server supports (currently `zstd`). If the client asked for `-c` and the server lacks `zstd`, the client warns and sends uncompressed. |
| `Request { op, sources, dest, dest_is_dir, opts }` | client → server | Push or pull, paths, and the options that both ends must agree on (streams, block size, `-r -a -e -p -L`, rate limit, compression level). |
| `Ack` | server → client | Paths resolved and checked (sources exist; `--root` respected). Problems are reported here as `Error`, before any data moves. |

The server checks the options before acknowledging: 1–64 streams, block size
4 KiB to 32 MiB. A protocol version mismatch gets a clear error asking you
to upgrade both ends.

### Phase 2: data connections

The client opens N more connections in parallel. The first message on each
is `OpenData { session, index }`. The server's **session router** hands each
connection to the session with that id, so a standalone server can run
several independent sessions at once. If the data connections don't all
arrive within 30 s, the session fails with a hint that a firewall may be
blocking the port.

### Phase 3: manifest and plan

- The **sender** walks its sources and sends a `Manifest`. Every directory
  and file gets an id, a relative path (with `/` separators on every OS),
  size, mtime (seconds + nanoseconds), and permission bits. Manifests are
  sent in batches of 5,000 entries, so a tree with millions of files never
  produces one huge message.
- The **receiver** creates directories, decides where each file lands
  ([§12](#12-where-files-land)), prepares a part file for each file, and
  replies with a `Plan`: for each file it still needs, a list of half-open
  ranges of block indices. Files that are already complete (with `-a`) don't
  appear, and partly received files ask only for their missing blocks
  ([§10](#10-restartable-transfers)).

Because the receiver writes the plan, the sender never needs to know the
state of the destination.

### Phase 4: bulk transfer

The sender's worker threads stream `DATA` frames (file id, offset, bytes) on
all N connections at once. When the work runs out, each sends `END` on its
own stream. See [§9](#9-the-parallel-transfer-engine).

### Phase 5: completion

- With `-e`, the sender sends `Hashes`: a BLAKE3 hash of each transferred
  file, computed from its disk.
- The receiver sends `Done { errors }`. An empty list means success. Anything
  else, such as missing blocks, a checksum mismatch, or a disk error, makes
  **both** ends fail with exit code 1 and show the list.

If either side hits an error at any point, it sends `Error { message }` on
the control connection. The other side shows it prefixed with `remote:` (for
example `rbcp: error: remote: path "../x" is not allowed`), so you always
see the real cause, whichever host it happened on.

---

## 7. Security model

![Security model](diagrams/04-security.svg)

### 7.1 The session key

Everything rests on one 256-bit random key, K:

- **SSH mode:** the client generates a fresh K for every transfer and sends
  it through the already-authenticated, encrypted SSH session. Whoever can
  SSH to the host can transfer files; nobody else can.
- **Direct mode:** K is a pre-shared key file made with `rbcp keygen`.
  Anyone with the key can use the server, limited by `--root`.

### 7.2 Over TCP: rbcp's own encryption

1. **Salt exchange.** Each side sends the magic string `RBCP/v1\n` and
   32 fresh random bytes.
2. **Key derivation.** Two directional keys come from K and both salts using
   keyed BLAKE3:
   `k_i→r = BLAKE3(key=K, "rbcp v1 key initiator->responder" ‖ salt_i ‖ salt_r)`,
   and likewise for `k_r→i`.
3. **Framing.** Every frame is sealed with ChaCha20-Poly1305. The nonce is
   four zero bytes followed by a 64-bit counter that is separate for each
   direction.

This gives you:

- **Authentication:** without K, the very first frame fails to decrypt and
  the connection is dropped.
- **No replay:** both sides contribute fresh salts, so recorded traffic can't
  be replayed into a new connection.
- **Integrity and order:** the tag and counter detect any changed, dropped,
  reordered or injected frame.
- **Bounded exposure before authentication:** frames are limited to 64 KiB,
  with a 30 s timeout, until the peer has proven it holds K. An
  unauthenticated client can't make the server allocate large buffers.

### 7.3 Over QUIC: TLS 1.3 plus channel binding

QUIC always encrypts with TLS 1.3, so rbcp doesn't encrypt a second time.
What TLS doesn't provide here is **identity**. Certificate authorities don't
fit a tool that starts throwaway servers on arbitrary hosts. So:

1. The server presents a throwaway **self-signed certificate**, which the
   client deliberately doesn't check. The TLS handshake signatures are still
   verified. Key exchange uses hybrid post-quantum **X25519 + ML-KEM** where
   both ends support it; ALPN is `rbcp/1`.
2. Both ends derive the same 32-byte **exporter secret**
   `E = TLS-Exporter("EXPORTER-rbcp-channel-binding-v1")`. E is unique to this
   TLS session.
3. Each side sends a proof: a keyed-BLAKE3 MAC of E under K, labelled
   `client` or `server`. Each checks the other's proof in constant time.

**Why a man-in-the-middle fails:** an attacker can terminate TLS with the
client (session 1, secret E₁) and separately with the server (session 2,
secret E₂). But E₁ ≠ E₂. The client's proof is bound to E₁ and is rejected
on E₂, and without K the attacker can't make valid proofs for either side.
This is the same idea as channel binding in Kerberos and SCRAM.

### 7.4 Protecting the filesystem

- **Paths from the other side are never trusted.** Manifest paths must be
  relative, with no `..`, no empty components, and no `\` (also no `:` on
  Windows). A malicious or buggy peer therefore can't write outside the
  destination.
- **`--root`** on a server confines every path a client asks for, so
  absolute paths and `..` are refused.

### 7.5 Out of scope

- rbcp doesn't hide **metadata** such as file sizes or timing from someone
  watching the network.
- In direct mode, **anyone holding the key** has the server account's access
  (within `--root`). Treat the key file like a password.
- **Compromised endpoints** are outside rbcp's protection, as with any
  transfer tool.
- **Compression and encryption together** can reveal something through the
  size of each compressed block, when an attacker controls part of the data
  that is mixed with secrets (the CRIME/BREACH style of attack). This is
  rarely realistic for bulk file copies, but it is one reason `-c` is off by
  default.

---

## 8. Wire and on-disk formats

![Wire and on-disk formats](diagrams/05-formats.svg)

**Frames.** Over TCP, a frame is `[u32 length][ciphertext][16-byte tag]`.
Over QUIC, it is `[u32 length][plaintext]` inside the TLS-protected stream.
The largest frame accepted is 64 MiB + 4 KiB.

**Payloads.** The first plaintext byte is the type:

| Type | Layout | Used on |
|---|---|---|
| `0x00` CTRL | `0x00` + JSON message | control connection |
| `0x01` DATA | `0x01` · `u32 file id` · `u64 offset` · block bytes | data streams |
| `0x03` DATA_Z | `0x03` · `u32 file id` · `u64 offset` · `u32 raw length` · zstd frame | data streams (`-c`) |
| `0x02` END | `0x02` | data streams |

Control messages are JSON because they are small and infrequent, and JSON is
easy to debug and to extend. Data frames are binary, with a fixed 13-byte
header in front of up to one block of file data. Compressed frames
(`DATA_Z`) add the block's uncompressed length; the receiver checks it before
decompressing and caps the output at that size.

**Resume state file** (`name.rbcp-state`, little-endian): an 8-byte magic
string `RBCPST1\0`, the source file's size, mtime seconds, mtime nanoseconds,
and the block size, followed by a bitmap. Bit *b* (least significant bit
first) is set once block *b* is safely on disk. The header is how rbcp
detects a stale state file: if the source has changed, or a different block
size is used, the file starts over.

---

## 9. The parallel transfer engine

![Parallel transfer engine](diagrams/06-engine.svg)

### 9.1 Sender

- **Work queue.** The plan becomes a stream of `(file id, block)` jobs. A
  single cursor protected by a mutex walks plan → range → block, so jobs come
  out in manifest order. With 1 MiB blocks, taking a job costs nothing next
  to moving the block.
- **Workers.** There is one thread per data stream. Each free worker takes
  the next job, reads the block with **positional reads** (`pread` on Unix,
  `seek_read` on Windows), waits for the rate limiter if `-x` is set, seals
  the frame and sends it. Each worker keeps its current file open, so
  consecutive blocks from the same file don't reopen it.
- **No fixed striping.** Blocks aren't assigned to streams in a fixed
  pattern; whichever stream is free takes the next one. A slow stream simply
  sends fewer blocks, which balances the load automatically.

### 9.2 Receiver

- **Workers.** There is one thread per stream. Each frame is checked before
  anything is written: the file id must be in the plan, the offset must be a
  multiple of the block size and within the file, and the length must match
  exactly what that block should contain. Anything else is a protocol error.
- **Positional writes** (`pwrite` / `seek_write`) put each block at its
  offset in `name.rbcp-part`. That file is preallocated to its full size
  when prepared. Blocks can arrive in any order, on any stream, with no
  locking between workers.
- **Bookkeeping.** After writing, the worker sets the block's bit in the
  bitmap and decrements the file's remaining-block counter. A block that
  arrives twice is only counted once.
- **Finalisation.** When the counter reaches zero, the worker that wrote the
  last block closes the part file, sets its mtime (and permission bits with
  `-p`), **renames** it to the final name, and deletes the state file. A
  half-written file therefore never appears under its real name.

### 9.3 Rate limiting and progress

- `-x RATE` uses one limiter shared by all sender threads. It schedules
  blocks against a virtual clock and allows at most 250 ms of burst, so the
  total rate across all streams is what you asked for.
- The progress bar (on stderr, shown only on a terminal) counts bytes on the
  local side. A one-line summary follows unless `-q` is given. Warnings, such
  as skipped symlinks, are always printed.

### 9.4 What gets sent

- Regular files and directories are sent. **Symlinks are skipped** with a
  warning unless `-L` (follow) is given. Devices, sockets and FIFOs are
  skipped.
- Names that aren't valid UTF-8 are skipped with a warning; the manifest
  needs portable names.
- Two sources with the same final name (`a/x` and `b/x`) are refused,
  because they would overwrite each other.
- **mtime is always preserved** (resume depends on it). Permission bits are
  preserved with `-p`. On Windows, only the read-only flag maps across.

### 9.5 Compression (`-c`)

With `-c`, each sender thread compresses its blocks with zstd before
encrypting them, and each receiver thread decompresses before writing. Blocks
are compressed independently, so compression fits the engine unchanged:

- **Parallel by design:** every stream compresses on its own thread, so the
  work spreads across CPU cores with no shared state.
- **Nothing else changes:** blocks keep their original offsets and can still
  arrive in any order. Resume, the block bitmap and `-e` checksums all work
  on the uncompressed data, exactly as without `-c`.
- **Incompressible data is sent as-is.** A block that doesn't shrink by at
  least 5% goes out as a normal `DATA` frame. After two such blocks in a row
  from the same file, a thread only tries every 8th block of that file, so
  video, archives and JPEGs cost almost no extra CPU.
- **Safe against "zip bombs":** the receiver decompresses into a buffer
  capped at the block's expected size and rejects anything else.
- **Rate limits apply to compressed bytes.** `-x` caps what goes over the
  network, so compressible data moves faster under the same cap.

The summary reports the result, for example
`compressed 4.1:1 (112.94 MiB sent)`.

**Levels.** `-c` uses zstd level 1, the fastest, which in testing also
compressed as well as the higher levels on typical data. `--compress-level N`
(1–19, implies `-c`) trades CPU for size; higher levels only pay off on very
slow links.

**Measured** (4 streams, 4 MiB blocks; synthetic data that compresses less
than real logs typically do):

| Data | No compression | `-c`, emulated 1 Gbit/s link | Ratio |
|---|---|---|---|
| Application logs (458 MB) | 112 MiB/s | **449 MiB/s** | 4.1:1 |
| Sensor CSV (287 MB) | 111 MiB/s | **355 MiB/s** | 3.2:1 |
| Random / media (300 MB) | 111 MiB/s | 111 MiB/s | 1.0:1 |
| All three together | 112 MiB/s | **232 MiB/s** | 2.1:1 |

**When to use it:** turn it on when the network, not the disks or the CPU,
is the bottleneck and the data is compressible: text, logs, CSV/JSON, source
code, database dumps, uncompressed images or scientific data. Leave it off
on fast LANs (10 GbE and up), where it mostly adds CPU work. On a 2-core test
machine with no bandwidth limit, `-c` lowered log throughput from about 710
to 575 MiB/s. It never helps when a disk is the bottleneck, because the disks
still read and write the full uncompressed data.

---

## 10. Restartable transfers

![Restartable transfers](diagrams/07-resume.svg)

### 10.1 Checkpointing

While a file is in progress, the receiver writes its bitmap to
`name.rbcp-state` at most once a second, in a strict order:

1. **Snapshot** the bitmap under its lock.
2. **Flush** the part file's data to disk (`sync_data`).
3. **Write** the header and the snapshot to `name.rbcp-state.tmp`.
4. **Rename** it over `name.rbcp-state`, which is atomic.

This order guarantees that every block marked done on disk was written
before the snapshot and flushed in step 2. A crash or power cut can never
leave a state file claiming data that isn't there. The cost is at most about
a second of blocks per file being sent again.

With `--no-sync`, step 2 is skipped. Progress then survives a killed process
or a dropped network, because the data is still in the OS page cache, but not
an OS crash or power loss. Use `-e` if that matters. On fast storage the
flush costs only a few percent; on slower storage it can cost more.

State files are written whether or not you use `-a`, so any failed run can
be resumed later. If a transfer fails part-way, every unfinished file's state
is checkpointed one last time before the error is reported.

### 10.2 Planning with `-a`

For each file in the manifest:

1. If the destination already has a file of the **same size and mtime**
   (seconds), skip it as up to date. This is the same quick check rsync uses.
2. Otherwise, if a **valid state file** exists (header matches the source's
   size, mtime and block size, and the part file has the full length), load
   its bitmap and ask only for the ranges whose bits are 0.
3. Otherwise, start fresh: truncate and preallocate the part file and ask
   for every block.

Without `-a`, every file takes path 3.

> **Size and mtime only.** The up-to-date check compares size and mtime, not
> contents, so it is fast. Add `-e` to verify what is transferred with
> checksums.

---

## 11. End-to-end verification

The transport already guarantees that what was received is exactly what was
sent: AEAD tags on TCP, TLS on QUIC. `-e` checks something different:
**that the bytes on the receiver's disk match the bytes on the sender's
disk.** That catches faulty storage, filesystem bugs, memory errors, and
source files changing during the transfer.

After the last block, each side reads every file it transferred back from
disk and hashes it with BLAKE3. The sender sends its hashes, and the receiver
compares them and reports any mismatch in `Done`. BLAKE3 is fast enough that
the extra read usually costs less than the transfer itself.

---

## 12. Where files land

![Where files land](diagrams/08-destination.svg)

rbcp follows `cp -r` rules. The receiver decides once per transfer:

- **Copy into** `DEST/<source name>/…` if `DEST` is an existing directory,
  or is written with a trailing `/` or `\`, or there are several sources
  (`DEST` is created if needed).
- **Rename** otherwise: the single source becomes `DEST`.

Running the same command twice, `rbcp -r photos h:/new`, first creates
`/new` as a copy of `photos`. The second run then creates `/new/photos`,
because `/new` now exists. This is exactly how `cp -r` behaves. To refresh a
copy in place, point at the parent with a trailing slash:
`rbcp -r -a photos h:/backup/`.

---

## 13. Transports: TCP and QUIC

![TCP or QUIC](diagrams/09-transports.svg)

### 13.1 Why the transport matters

Plain TCP struggles on long, lossy paths because of its congestion control,
not because of error checking. Classic algorithms (Reno, CUBIC) treat every
lost packet as congestion and cut their rate sharply. On a path with a long
round trip, recovering takes a long time, so even 0.1–1% random loss keeps a
single TCP connection far below the link's capacity. BBCP-style parallel
streams are a workaround: when one stream backs off, the others keep going.

QUIC lets rbcp choose a better congestion controller. **BBR** estimates the
path's bandwidth and round-trip time instead of reacting to each lost
packet, so random loss barely affects it.

### 13.2 How QUIC is used

- **One QUIC connection per rbcp connection.** The control connection and
  each data stream get their own QUIC connection, with their own client UDP
  socket and congestion controller. This keeps the BBCP model: N independent
  flows that are robust to loss on any one path. It also spreads packet
  processing and encryption across CPU cores.
- **Flow control.** The per-connection receive window defaults to 16 MiB;
  set it with `-w`. Each connection carries one stream, which gets the full
  window. The connection-level window is twice that. The send buffer is
  limited to the same window, which caps memory use.
- **Liveness.** Keep-alives go out every 5 s, and a connection is declared
  dead after 60 s of silence. Connecting times out after 15 s with a hint
  that UDP may be blocked.
- **Socket buffers.** rbcp asks the OS for 16 MiB UDP buffers. Linux grants
  at most `net.core.rmem_max` / `wmem_max`, so raise those on fast links
  ([§16](#16-performance-tuning)).
- **Closing correctly.** A QUIC library buffers written data internally, so
  "written" doesn't mean "delivered". Before closing a stream, rbcp waits
  until the peer has acknowledged every byte, with no timeout; a dead peer is
  detected by the idle timeout instead. An early version used a 15 s limit
  here and lost the tail of slow streams on lossy links; the test suite now
  covers that case.

### 13.3 Measured behaviour

On an emulated path with a 40 ms round trip and 2% random loss (QUIC, 4
streams, 10 MB file):

| Congestion control | Throughput |
|---|---|
| BBR | ~7.0 MiB/s (capped by the test proxy) |
| CUBIC | ~0.61 MiB/s |
| NewReno | ~0.48 MiB/s |

CUBIC and NewReno behave much like ordinary TCP here, so expect a large
speedup from `-t quic` on such paths. On clean links the picture reverses:
kernel TCP is more CPU-efficient, and on loopback it was about twice as fast
as QUIC. **Use TCP by default and QUIC for long-distance or lossy links**,
and measure on your own network.

### 13.4 Building without QUIC or compression

QUIC and compression are default Cargo features (`quic` and `zstd`). Their C
libraries (aws-lc and zstd) need a C compiler at build time; CMake isn't
needed. For a pure-Rust, TCP-only build without compression:

```sh
cargo build --release --no-default-features
```

---

## 14. Running a server

`rbcp serve` has two modes:

| | `--stdio` (SSH mode) | `--listen ADDR` (standalone) |
|---|---|---|
| Started by | the rbcp client, over SSH | you (systemd, a service manager, by hand) |
| Key | one-time, read from stdin | `-k FILE` or `RBCP_KEY` |
| Sessions | exactly one, then exits | many, concurrently (`--once` to exit after one) |
| Transports | `tcp` (default) or `quic`, as the client asks | `both` by default (TCP and UDP on the same port number) |
| Ports | any free port, or `--port-range` | the port in `ADDR` |

Server options: `--root DIR` (confine all paths; strongly recommended for
standalone servers), `-w` (socket buffer / QUIC window), `--cc` (congestion
control for data the server sends, i.e. pulls), `-v` (log sessions and
rejected connections to stderr).

**Exit codes:** `0` success · `1` error (the session failed, or bad
arguments) · `3` SSH stdin closed and the server shut itself down ·
`4` no client within 120 s (SSH mode).

**Firewalls:** data connections always go **from client to server**. Open
the server's port, or a small `--port-range`, for TCP, and for UDP too if
you use QUIC.

---

## 15. Command reference

```
rbcp [OPTIONS] SOURCE... DEST
rbcp serve (--stdio | --listen ADDR) [OPTIONS]
rbcp keygen
```

| Option | Default | Meaning |
|---|---|---|
| `-s, --streams N` | 4 | Parallel data connections (1–64) |
| `-B, --block-size SZ` | 1M | Block size, 4K–32M |
| `-w, --window SZ` | OS / 16M | TCP socket buffer, or QUIC per-connection window |
| `-t, --transport` | tcp | `tcp` or `quic` (env `RBCP_TRANSPORT`) |
| `--cc` | bbr | QUIC congestion control: `bbr`, `cubic`, `newreno` |
| `-r, --recursive` | off | Copy directories |
| `-a, --resume` | off | Skip up-to-date files; resume partial ones |
| `-e, --verify` | off | BLAKE3-verify transferred files on disk at both ends |
| `-c, --compress` | off | Compress blocks with zstd (level 1); incompressible blocks are sent as-is |
| `--compress-level N` | 1 | zstd level 1–19; implies `-c` |
| `-p, --preserve` | off | Preserve permission bits (mtime is always kept) |
| `--no-sync` | off | Skip the fsync at checkpoints; resume still survives kills and network failures, but not OS crashes or power loss |
| `-L, --follow-links` | off | Follow symlinks instead of skipping them |
| `-x, --limit RATE` | none | Total bandwidth cap in bytes/s, e.g. `200M` |
| `-S, --ssh CMD` | ssh | SSH command with options (env `RBCP_SSH`) |
| `-T, --remote-cmd CMD` | rbcp | How to run rbcp remotely (env `RBCP_REMOTE_CMD`) |
| `--connect-host H` | from `ssh -G` | Address for the data connections |
| `--port-range A-B` | any | Ports the remote end may listen on |
| `-k, --key-file F` | — | Key for `rbcp://` (or env `RBCP_KEY`) |
| `-q, --quiet` / `-v, --verbose` | — | No progress or summary / extra diagnostics |

Sizes accept `K`, `M`, `G`, `T`, with an optional `B` or `iB` suffix. Units
are binary (1M = 1,048,576 bytes), and decimals such as `1.5M` are allowed.

---

## 16. Performance tuning

| Situation | Try |
|---|---|
| Long round trip, clean link | `-s 8`…`-s 16`; raise `-w` toward bandwidth × RTT ÷ streams |
| Long round trip **and** some loss | `-t quic` (BBR), plus the above |
| 10 GbE+ LAN | TCP, `-s 4`…`8`, `-B 4M` |
| Millions of small files | Defaults work; blocks are batched across files, so per-file cost is mostly the receiver's create and rename |
| Link of a few Gbit/s or less, compressible data (logs, CSV, text) | `-c` |
| Shared link | `-x` to cap total usage |
| Firewall with few open ports | `--port-range 5000-5010` |

Host settings worth checking on Linux:

```sh
# allow large socket buffers (TCP windows and QUIC UDP buffers)
sysctl -w net.core.rmem_max=33554432 net.core.wmem_max=33554432
# kernel BBR for TCP senders (gives TCP much of QUIC/BBR's loss tolerance)
sysctl -w net.ipv4.tcp_congestion_control=bbr
```

Encryption (ChaCha20-Poly1305, or AES-GCM in TLS) runs at several GB/s per
core with modern CPU instructions and runs on every stream in parallel, so
it is rarely the bottleneck below about 10 Gbit/s.

---

## 17. Troubleshooting

| Message | Likely cause and fix |
|---|---|
| `remote rbcp did not start … Is rbcp installed on the remote host?` | Not on the remote `PATH`. Use `-T /path/to/rbcp`. |
| `timed out waiting for data connections (firewall blocking the port?)` | The server's port isn't reachable from the client. Open it, or use `--port-range` with an open range. |
| `QUIC connection … timed out (is UDP blocked by a firewall?)` | UDP is filtered. Open the UDP port or use `-t tcp`. |
| `server rejected the session (wrong key?)` / `authentication failed` | Key mismatch (direct mode), or something in the path altering traffic. |
| `path "…" is not allowed (server is confined to its root directory)` | The server runs with `--root`. Use a relative path inside it. |
| `… is a directory (use -r to copy directories)` | Add `-r`. |
| `two sources share the name "x"` | Rename one source or copy them separately. |
| `protocol version mismatch` | Different rbcp versions on the two ends. Upgrade both. |
| Leftover `*.rbcp-part` / `*.rbcp-state` | An interrupted transfer. Rerun with `-a` to resume, or delete them. |

Add `-v` to either side for connection and session details.

---

## 18. Limitations and roadmap

- **No remote-to-remote copies:** one end must be local.
- **Client always connects to server:** a reverse-connection mode (BBCP's
  `-z`) for servers behind NAT isn't implemented yet.
- **Links, ownership, ACLs, xattrs:** symlinks are skipped or followed but
  never recreated as links; ownership, ACLs and extended attributes aren't
  copied.
- **Compression is per block:** each block is compressed on its own, without
  a dictionary shared across blocks or files. Many tiny, similar files
  therefore compress less well than they would in a single archive.
- **QUIC CPU cost:** QUIC does its work in user space, so at 10 Gbit/s and
  above, many-stream TCP can still be faster on clean links.
- **Up-to-date check uses size + mtime:** content-based delta transfer
  (rsync-style) isn't a goal; rbcp is built for moving bulk data quickly.

---

## 19. Appendix: constants and limits

| Constant | Value | Where |
|---|---|---|
| Protocol version | 1 | `proto.rs` |
| Streams | 1–64 (default 4) | `session.rs`, CLI |
| Block size | 4 KiB – 32 MiB (default 1 MiB) | `session.rs`, CLI |
| Largest frame | 64 MiB + 4 KiB | `crypto.rs` |
| Frame limit before authentication | 64 KiB | `crypto.rs` |
| Handshake timeout (TCP) | 30 s | `crypto.rs` |
| Connect timeout (TCP and QUIC) | 15 s | `session.rs`, `quic.rs` |
| Wait for data connections | 30 s | `session.rs` |
| Manifest / plan batch | 5,000 entries | `proto.rs` |
| Checkpoint interval | ≥ 1 s per file | `transfer.rs` |
| Rate-limiter burst | 250 ms | `transfer.rs` |
| Socket read/write buffers | 256 KiB | `crypto.rs` |
| QUIC window (default) | 16 MiB per connection | `quic.rs` |
| QUIC idle timeout / keep-alive | 60 s / 5 s | `quic.rs` |
| UDP socket buffer requested | 16 MiB | `quic.rs` |
| SSH-mode idle exit | 120 s with no client | `main.rs` |
| SSH-mode stdin-closed exit | 5 s grace | `main.rs` |
| Part / state file suffixes | `.rbcp-part`, `.rbcp-state` | `transfer.rs` |
| Compressed frame header | 17 bytes | `proto.rs` |
| Default zstd level (`-c`) | 1 | `main.rs` |
| Minimum saving to send compressed | 5% | `transfer.rs` |
| Incompressible-file probing | after 2 misses, every 8th block | `transfer.rs` |
| QUIC ALPN / exporter label | `rbcp/1` / `EXPORTER-rbcp-channel-binding-v1` | `quic.rs` |
