#!/usr/bin/env bash
# End-to-end tests over TCP and QUIC: local, standalone server (push/pull),
# SSH bootstrap (via a stand-in ssh that runs commands locally), interrupt +
# resume, and (if python3 is available) QUIC through a lossy, delayed link.
set -euo pipefail
cargo build --release -q
BIN="$(pwd)/target/release/rbcp"
PROXY="$(pwd)/tests/tools/lossy_udp_proxy.py"
T="$(mktemp -d)"; trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$T"' EXIT
cd "$T"
mkdir -p bin src/data/sub/deep remote
cp "$BIN" bin/
cat > bin/fakessh <<'X'
#!/bin/sh
if [ "$1" = "-G" ]; then echo "hostname 127.0.0.1"; exit 0; fi
shift; cd "$REMOTE_HOME" && exec sh -c "$*"
X
chmod +x bin/fakessh
export PATH="$T/bin:$PATH" REMOTE_HOME="$T/remote"
head -c 100000000 /dev/urandom > src/data/big.bin
for i in $(seq 1 50); do head -c $((RANDOM * 3)) /dev/urandom > src/data/sub/f$i; done
touch src/data/sub/deep/empty
ok() { echo "PASS: $1"; }

rbcp -q -r -e -s 8 src/data local && diff -r src/data local && ok "local copy"

rbcp keygen > key
rbcp serve --listen 127.0.0.1:5077 -k key --root remote 2>/dev/null & sleep 0.5
rbcp -q -r -e -k key src/data rbcp://127.0.0.1:5077/direct && diff -r src/data remote/direct && ok "direct push"
mkdir pulled && rbcp -q -r -e -k key rbcp://127.0.0.1:5077/direct pulled/ && diff -r src/data pulled/direct && ok "direct pull"
rbcp keygen > bad
if rbcp -q -k bad src/data/big.bin rbcp://127.0.0.1:5077/x 2>/dev/null; then echo FAIL; exit 1; fi; ok "wrong key rejected"
if rbcp -q -k key src/data/big.bin rbcp://127.0.0.1:5077/../x 2>/dev/null; then echo FAIL; exit 1; fi; ok "root escape rejected"

rbcp -q -S fakessh -r -e src/data host:viassh/ && diff -r src/data remote/viassh/data && ok "ssh push"
mkdir sshpull && rbcp -q -S fakessh -r -e host:viassh/data sshpull/ && diff -r src/data sshpull/data && ok "ssh pull"
mkdir multi && rbcp -q -S fakessh -r -k key rbcp://127.0.0.1:5077/direct host:viassh/data multi/ && diff -r src/data multi/direct && diff -r src/data multi/data && ok "pull from two hosts into one folder"

mkdir res
timeout -s KILL 1 rbcp -q -x 40M src/data/big.bin res/ || true
test -f res/big.bin.rbcp-state
rbcp -q -a -e src/data/big.bin res/ && cmp src/data/big.bin res/big.bin && test ! -e res/big.bin.rbcp-state && ok "interrupt + resume"
# ---- QUIC
rbcp -q -t quic -r -e -s 8 src/data qlocal && diff -r src/data qlocal && ok "quic local copy"
rbcp -q -t quic -r -e -k key src/data rbcp://127.0.0.1:5077/qdirect && diff -r src/data remote/qdirect && ok "quic direct push (server on tcp+udp)"
mkdir qpulled && rbcp -q -t quic -r -e -k key rbcp://127.0.0.1:5077/qdirect qpulled/ && diff -r src/data qpulled/qdirect && ok "quic direct pull"
if rbcp -q -t quic -k bad src/data/big.bin rbcp://127.0.0.1:5077/x 2>/dev/null; then echo FAIL; exit 1; fi; ok "quic wrong key rejected"
rbcp -q -S fakessh -t quic -r -e src/data host:qssh/ && diff -r src/data remote/qssh/data && ok "quic ssh push"
mkdir qsshpull && rbcp -q -S fakessh -t quic -r -e host:qssh/data qsshpull/ && diff -r src/data qsshpull/data && ok "quic ssh pull"
mkdir qres
timeout -s KILL 1.5 rbcp -q -t quic -x 40M src/data/big.bin qres/ || true
rbcp -q -t quic -a -e src/data/big.bin qres/ && cmp src/data/big.bin qres/big.bin && ok "quic interrupt + resume"

# ---- compression
python3 -c "print('2026-12-05T10:00:00Z INFO [api] request completed in 12ms\n' * 400000, end='')" > src/data/app.log 2>/dev/null \
  || for i in $(seq 1 200000); do echo "2026-12-05T10:00:00Z INFO [api] request completed in ${i}ms"; done > src/data/app.log
rm -rf clocal && rbcp -q -c -r -e src/data clocal && diff -r src/data clocal && ok "compressed local copy (mixed data)"
mkdir cpull && rbcp -q -t quic -c -r -e -k key rbcp://127.0.0.1:5077/qdirect cpull/ && diff -r remote/qdirect cpull/qdirect && ok "compressed quic pull"
mkdir cres
timeout -s KILL 1 rbcp -q -c -x 2M src/data/app.log cres/ || true
rbcp -q -a -c -e src/data/app.log cres/ && cmp src/data/app.log cres/app.log && ok "compressed interrupt + resume"
rbcp -c src/data/app.log clog.out 2>&1 | grep -q "compressed [0-9.]*:1" && ok "compression ratio reported"

if command -v python3 >/dev/null; then
  rbcp serve --listen 127.0.0.1:5080 -k key --transport quic 2>/dev/null &
  python3 "$PROXY" 5081 5080 0.02 0.020 0 2>/dev/null &   # 2% loss, 40 ms RTT
  sleep 0.5
  head -c 8000000 /dev/urandom > lossy.bin; mkdir lossy
  for cc in bbr cubic; do
    rm -f lossy/*
    rbcp -t quic --cc $cc -e -k key lossy.bin "rbcp://127.0.0.1:5081/$T/lossy/" 2>&1 | grep -o "in .*"
    cmp lossy.bin lossy/lossy.bin && ok "quic over lossy link ($cc)"
  done
fi
echo "all tests passed"
