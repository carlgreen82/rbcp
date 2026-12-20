# RBCP - a modern BBCP in Rust

`rbcp` copies files between machines quickly by splitting each transfer across
several parallel TCP streams, the same idea behind
[BBCP](https://www.slac.stanford.edu/~abh/bbcp/). It runs on Linux, macOS and
Windows (one binary, no runtime dependencies) and adds what BBCP lacks:

| | BBCP | rbcp |
|---|---|---|
| Parallel TCP streams | ✔ | ✔ (`-s`, up to 64) |
| Start the remote end over SSH | ✔ | ✔ (no daemon needed) |
| Data encrypted on the wire | ✘ (cleartext) | ✔ ChaCha20-Poly1305 on every stream |
| Data authenticated | weak | ✔ AEAD on every block, plus replay protection |
| Restart interrupted transfers | ✔ (`-a`) | ✔ (`-a`), block-level, crash-safe |
| End-to-end checksum | ✔ (`-e`, MD5/CRC) | ✔ (`-e`, BLAKE3) |
| Windows | ✘ | ✔ |
| Standalone server mode (no SSH) | ✘ | ✔ `rbcp serve` with a pre-shared key |
| Bandwidth limit | ✔ (`-x`) | ✔ (`-x`) |
| On-the-fly compression | ✔ (`-c`, zlib) | ✔ (`-c`, zstd per block; incompressible data skipped) |
| UDP transport for lossy / long-distance links | ✘ | ✔ QUIC with BBR (`-t quic`) |

**Sites for many people:** `rbcpd` is a separate server that gives a site a
web interface (drag-and-drop uploads), single sign-on (OpenID Connect) and
permission-checked storage areas. People send big data to it with
`rbcp login https://site` and `rbcp -r ./data https://site/projects/`.
See **[the rbcpd guide](docs/rbcpd.md)**.

For a detailed explanation of how rbcp works, with diagrams, see the
**[technical guide](docs/rbcp-guide.md)**. Windows users: see its
**[installation section](docs/rbcp-guide.md#3-installing-on-windows)**.

## Build

You need a recent stable Rust toolchain (from <https://rustup.rs>) and a C
compiler, which the QUIC transport's TLS library (aws-lc) needs. CMake is not
required.

```sh
cargo build --release
# binary: target/release/rbcp   (rbcp.exe on Windows)

# TCP-only build in pure Rust (no C compiler, smaller binary, no QUIC or compression):
cargo build --release --no-default-features
```

### Building on Windows

**Step 1.** Install the **Visual Studio Build Tools** with the *Desktop development with
C++* workload. The Rust installer offers to do this for you, or run:
`winget install Microsoft.VisualStudio.2022.BuildTools --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"`

**Step 2.** Install Rust: `winget install Rustlang.Rustup` (or rustup-init.exe from
<https://rustup.rs>), then open a new terminal.

**Step 3.** Build and test in the project folder:
```powershell
cargo build --release          # → target\release\rbcp.exe
cargo test --release
.\tests\e2e.ps1                # end-to-end tests
```

If scripts are blocked, run
`powershell -ExecutionPolicy Bypass -File .\tests\e2e.ps1` instead.

NASM and CMake are not needed on x64 Windows. Windows on ARM also needs
LLVM's clang-cl (`winget install LLVM.LLVM`).

Put the binary on your `PATH` **on both machines**. The remote side is the same
binary, started by `rbcp serve`. The included GitHub Actions workflow
(`.github/workflows/ci.yml`) builds and tests binaries for Linux x86-64/ARM64,
macOS Intel/Apple Silicon, and Windows.

## Usage

```sh
rbcp [OPTIONS] SOURCE... DEST
```

Paths:

* `[user@]host:path` — remote, reached over SSH (works with `~/.ssh/config` aliases)
* `rbcp://host:port/path` — remote `rbcp serve` in standalone mode (use `//` for an absolute path)
* `https://site/area/path` — an rbcpd site (sign in first with `rbcp login https://site`)
* anything else — local (including `C:\…` on Windows)

Examples:

```sh
rbcp bigfile.iso alice@server:/data/            # push one file
rbcp -r -s 8 ./dataset server:/scratch/         # push a tree on 8 streams
rbcp -r -a -e server:/data/run42 ./             # pull: resume and verify
rbcp -x 200M huge.tar server:                   # limit to 200 MiB/s
rbcp -r -c ./logs server:/archive/              # compress on the fly (text, logs, CSV)
rbcp -S "ssh -p 2222 -i ~/.ssh/key" f server:   # custom ssh command
rbcp -T /opt/rbcp/bin/rbcp f server:/tmp/       # rbcp is not on the remote PATH
rbcp -r -s 16 /mnt/nfs/src /mnt/lustre/dst      # local parallel copy
rbcp -r hostA:/data/x hostB:/data/y ./in/       # pull from several hosts into one folder
rbcp login https://data.example.org             # sign in to an rbcpd site (browser, SSO)
rbcp -r ./run42 https://data.example.org/projects/   # send to the site
rbcp -t quic -s 8 data.tar far-host:/data/        # QUIC (UDP) with BBR
```

Main options (the letters match BBCP where there is a BBCP equivalent):

| Option | Meaning |
|---|---|
| `-s, --streams N` | parallel data streams (default 4) |
| `-B, --block-size SZ` | block size, 4K–32M (default 1M) |
| `-w, --window SZ` | TCP socket buffer / QUIC flow-control window per connection (default: OS auto-tuning for TCP, 16M for QUIC) |
| `-r, --recursive` | copy directories |
| `-t, --transport tcp\|quic` | network transport (default tcp; env `RBCP_TRANSPORT`) |
| `--cc bbr\|cubic\|newreno` | QUIC congestion control (default bbr) |
| `-a, --resume` | skip finished files, continue partial ones |
| `-e, --verify` | BLAKE3 checksum of each file on disk at both ends |
| `-p, --preserve` | keep permission bits (mtimes are always kept) |
| `-c, --compress` | compress blocks with zstd; helps on slower links with compressible data (logs, CSV, text) |
| `--compress-level N` | zstd level 1–19 (default 1); implies `-c` |
| `--no-sync` | skip the once-a-second fsync of partial files (resume still survives kills and network failures, but not power loss) |
| `-L, --follow-links` | follow symlinks (they are skipped by default) |
| `-x, --limit RATE` | bandwidth cap in bytes/s, e.g. `100M` |
| `-S, --ssh CMD` | ssh command and options (env `RBCP_SSH`) |
| `-T, --remote-cmd CMD` | how to run rbcp on the remote host (env `RBCP_REMOTE_CMD`) |
| `--connect-host H` | address for the data connections, if it differs from the ssh host |
| `--port-range A-B` | ports the remote may listen on (for firewalls) |
| `-k, --key-file F` | key for `rbcp://` transfers (or env `RBCP_KEY`) |
| `-q`, `-v` | quiet / verbose |

Directory copies follow `cp -r` rules. `rbcp -r src dst` creates `dst` as a
copy of `src` if `dst` doesn't exist, and creates `dst/src` if it does. A
trailing `/` on the destination always means "copy into this directory".

### Standalone server (no SSH)

For hosts without SSH, or for a long-running ingest node:

```sh
rbcp keygen > rbcp.key                        # share this file with clients securely
rbcp serve --listen 0.0.0.0:5000 -k rbcp.key --root /srv/incoming
# on a client:
rbcp -r -k rbcp.key ./results rbcp://ingest.example.org:5000/results
```

`--root` confines every client path to that directory. Always use it unless
you trust every holder of the key with full access to the server account.

The standalone server accepts TCP and QUIC on the same port number by default
(`--transport both`). Open both `tcp/5000` and `udp/5000` in the firewall, or
pick one with `--transport tcp|quic`.

## TCP or QUIC?

**TCP (default)** is the right choice on LANs, in data centres, and on clean
links. Kernel TCP is very efficient, and parallel streams already work around
most of its limits. On loopback here, TCP was about twice as fast as QUIC,
because QUIC does its packet processing and encryption in user space.

**QUIC (`-t quic`)** helps on long-distance or lossy paths: intercontinental
links, satellite, Wi-Fi, congested shared networks. Classic TCP congestion
control (CUBIC, Reno) treats every lost packet as congestion and cuts its
rate. QUIC runs over UDP with **BBR**, which models the path's bandwidth and
round-trip time instead, so random loss barely slows it down. It also lets
you choose the congestion control per transfer, which kernel TCP doesn't.

Measured with the emulated-link test in `tests/` (40 ms round trip, 2% random
packet loss, through a Python UDP proxy that is itself the bottleneck):

| | throughput |
|---|---|
| QUIC + BBR, 4 streams | **~7 MiB/s** |
| QUIC + CUBIC, 4 streams | ~0.6 MiB/s |
| QUIC + NewReno, 4 streams | ~0.5 MiB/s |

QUIC with CUBIC behaves like ordinary TCP on that link, so expect a speedup of
roughly 10× or more from `-t quic` on paths like this. These numbers come from
an emulated link; measure on your own network. On Linux you can also get much
of the benefit for TCP by enabling kernel BBR on the sending host
(`sysctl net.ipv4.tcp_congestion_control=bbr`).

How QUIC works in rbcp:

* Each rbcp connection (control plus each of the `-s` data streams) is its
  own QUIC connection with its own UDP socket and congestion controller. This
  keeps the BBCP parallel-stream model and spreads work across CPU cores.
* All traffic is encrypted with TLS 1.3. Key exchange uses hybrid
  post-quantum X25519+ML-KEM where both ends support it.
* The server's certificate is a throwaway self-signed one. Peers are
  authenticated by **channel binding** instead of a certificate authority:
  each side sends a keyed-BLAKE3 MAC of the TLS session's exported secret
  under the rbcp session key. A man-in-the-middle would have different TLS
  sessions on each side and cannot produce either MAC. rbcp's own AEAD layer
  is skipped on QUIC, so data is encrypted only once.
* rbcp waits until the peer has acknowledged every byte on a stream before
  closing it, so slow or lossy links never lose a stream's tail.

## How it works

1. **Bootstrap.** For `host:path`, rbcp runs `ssh host rbcp serve --stdio` and
   writes a fresh random 256-bit session key to the remote's **stdin**, so the
   key never appears on a command line or in `ps`. The remote binds a port
   (`--port-range` if given), prints `RBCP-READY <port>`, and exits after the
   session ends. If the SSH connection drops, it exits too.
2. **Secure connections.** The client opens one control connection and N data
   connections straight to that port. Each one starts with a salt exchange.
   Per-connection, per-direction keys are derived from the session key with
   keyed BLAKE3, and every frame is sealed with ChaCha20-Poly1305 using a
   counter nonce. A wrong key fails on the first frame, and recorded traffic
   can't be replayed.
3. **Manifest and plan.** The sender lists the files and directories. The
   receiver works out which blocks it still needs: all of them normally, or
   only the missing ones with `-a`.
4. **Parallel blocks.** Sender threads pull `(file, block)` jobs from a shared
   queue and send them on their own stream. Receiver threads write each block
   at its offset with positional I/O (`pwrite` / `seek_write`), so blocks can
   arrive in any order. A file is written to `name.rbcp-part` and renamed into
   place once complete, with its mtime (and mode, with `-p`) set.
5. **Restart safety.** Next to each part file, `name.rbcp-state` stores a bitmap
   of completed blocks. It is updated at most once a second, in this order:
   take a snapshot of the bitmap, `fsync` the data, write the state file
   atomically. A block marked done is therefore always on disk, even after a
   crash or power loss. `-a` picks up from there. If the source file's size or
   mtime has changed, the transfer starts over.
6. **Verify (`-e`).** After the transfer, both ends hash the files on disk with
   BLAKE3 and compare. This catches disk or filesystem problems; the network
   path is already covered by the AEAD tags.

## Tuning

* **High-latency, high-bandwidth links** (WAN, intercontinental): this is
  where more streams help most. Try `-s 8` to `-s 16`. If the hosts' TCP
  auto-tuning limits are low, also try `-w 16M` or more. The OS caps this at
  `net.core.rmem_max` / `wmem_max` on Linux.
* **LAN / 10 GbE+**: 4–8 streams with `-B 4M` usually fills the link.
  Encryption runs at several GB/s per core with SIMD and runs on every stream
  in parallel.
* **Many small files**: transfers are block-based, so small files don't each
  pay a round-trip cost. The per-file overhead is the receiver's
  create/rename.
* **Firewalls**: open a small range on the server and pass `--port-range`.
  Data connections always go from the client to the server. For QUIC, open the
  same ports for UDP. If UDP is blocked, `-t quic` fails after 15 s with a
  hint, and you can fall back to TCP.
* **QUIC on fast links**: raise the OS UDP buffer limits, or packets are
  dropped at the socket before QUIC sees them. On Linux:
  `sysctl -w net.core.rmem_max=33554432 net.core.wmem_max=33554432`.
  On long fat pipes, also raise `-w` (per-connection window ≈ bandwidth × RTT
  ÷ streams).

## Testing

```sh
cargo test                # unit tests (path sanitising, parsing)
./tests/e2e.ps1           # Windows (PowerShell) end-to-end tests
./tests/site_e2e.sh       # rbcpd: sign-in (SSO + passwords), rbcp login,
                          # tickets, permissions, browser uploads (42 checks)
./tests/e2e.sh            # end-to-end over TCP and QUIC: local, direct
                          # push/pull, wrong key, root escape, SSH push/pull
                          # (stand-in ssh), interrupt + resume, and QUIC
                          # through a lossy 40 ms link (needs python3)
```

## Limitations and possible extensions

* No remote-to-remote (third-party) copies; one end must be local.
* Data connections go from client to server. A reverse mode (BBCP's `-z`) for
  servers behind NAT isn't implemented yet.
* Symlinks are skipped or followed (`-L`), never recreated as links. Ownership,
  ACLs and extended attributes are not copied.
* QUIC uses more CPU per byte than kernel TCP; at 10 Gbit/s and above, TCP
  with many streams may still be faster on clean links.
* Compression (`-c`) works per block, so many tiny similar files compress
  less well than they would in one archive.
* A failed run leaves `*.rbcp-part` / `*.rbcp-state` files so that `-a` can
  resume. Delete them if you don't plan to resume.

## License

This project is licensed under the [MIT License](LICENSE).
