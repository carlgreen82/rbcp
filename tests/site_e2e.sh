#!/usr/bin/env bash
# End-to-end tests for rbcpd (the site server) and the rbcp client's site
# support: password and single sign-on, `rbcp login` (browser and paste
# flows), transfers over TCP and QUIC, permissions, browser uploads and
# downloads, history, sign-out.
#
# Needs: bash, curl, python3 with PyJWT and cryptography (for the mock
# OpenID Connect provider).   Usage: tests/site_e2e.sh [path/to/target/dir]
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${1:-$ROOT/target/release}
RBCP=$BIN/rbcp
RBCPD=$BIN/rbcpd
W=$(mktemp -d)
WEB_PORT=$((20000 + RANDOM % 10000)); DATA_PORT=$((WEB_PORT + 1)); IDP_PORT=$((WEB_PORT + 2))
S=https://localhost:$WEB_PORT
export RBCP_CONFIG_DIR=$W/client
unset DISPLAY WAYLAND_DISPLAY
PASS=0; FAIL=0; PIDS=()

cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; rm -rf "$W"; }
trap cleanup EXIT
ok() { echo "  ok    $1"; PASS=$((PASS + 1)); }
bad() { echo "  FAIL  $1"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
fails_with() { # name, expected text, command...
  local name=$1 want=$2; shift 2
  local out; out=$("$@" 2>&1) && { bad "$name (succeeded)"; return; }
  if grep -qF -- "$want" <<<"$out"; then ok "$name"; else bad "$name: $out"; fi
}

mkdir -p "$W"/{proj,arch,state,src/sub}
head -c 25000000 /dev/urandom >"$W/src/big.bin"
seq 1 100000 >"$W/src/sub/numbers.txt"
cat >"$W/rbcpd.toml" <<EOF
[site]
name = "Test Site"
public_url = "$S"
[web]
listen = "127.0.0.1:$WEB_PORT"
[data]
listen = "127.0.0.1"
port = $DATA_PORT
[storage]
state_dir = "$W/state"
[auth]
local_accounts = true
admins = ["group:admins"]
[auth.oidc]
issuer = "http://127.0.0.1:$IDP_PORT"
client_id = "rbcpd-test"
client_secret = "s3cret"
[[areas]]
name = "projects"
path = "$W/proj"
read = ["*"]
write = ["group:staff"]
[[areas]]
name = "archive"
path = "$W/arch"
read = ["group:staff"]
write = []
EOF

echo "rbcpd site tests ($BIN)"
check "config check" "$RBCPD" -c "$W/rbcpd.toml" check
echo 'alicepass123' | "$RBCPD" -c "$W/rbcpd.toml" user add alice -g staff --password-stdin >/dev/null
echo 'bobpass12345' | "$RBCPD" -c "$W/rbcpd.toml" user add bob --password-stdin >/dev/null
fails_with "short passwords refused" "at least 8" sh -c "echo short | '$RBCPD' -c '$W/rbcpd.toml' user add eve --password-stdin"

python3 "$ROOT/tests/tools/mock_oidc.py" $IDP_PORT rbcpd-test s3cret "$W/hint" >"$W/idp.log" 2>&1 & PIDS+=($!)
"$RBCPD" -c "$W/rbcpd.toml" run >"$W/rbcpd.log" 2>&1 & PIDS+=($!)
for _ in $(seq 100); do curl -sk "$S/api/info" >/dev/null 2>&1 && break; sleep 0.1; done
FP=$(curl -sk "$S/api/info" | python3 -c 'import sys,json; print(json.load(sys.stdin)["cert_sha256"])')
[ -n "$FP" ] && ok "server up (cert $FP)" || { bad "server did not start"; cat "$W/rbcpd.log"; exit 1; }

# --- browser sign-in
C="curl -sk"
code=$($C -c "$W/alice.jar" -o /dev/null -w '%{http_code}' -d 'username=alice&password=alicepass123&return_to=/' "$S/auth/local")
[ "$code" = 303 ] && ok "password sign-in" || bad "password sign-in ($code)"
fails_with "wrong password refused" "Wrong user name" sh -c "$C -o /dev/null -w '%{redirect_url}' -d 'username=alice&password=nope&return_to=/' '$S/auth/local' | python3 -c 'import sys,urllib.parse as u; print(u.unquote_plus(sys.stdin.read())); sys.exit(1)'"
check "pages need sign-in" sh -c "$C -o /dev/null -w '%{redirect_url}' '$S/' | grep -q /login"
check "API needs sign-in" sh -c "$C -o /dev/null -w '%{http_code}' '$S/api/areas' | grep -q 401"
check "cookie API calls need anti-forgery header" sh -c "$C -b '$W/alice.jar' -X POST -H 'content-type: application/json' -d '{\"path\":\"projects/a\"}' '$S/api/mkdir' | grep -q anti-forgery"
check "security headers" sh -c "$C -D - -o /dev/null '$S/login' | grep -qi \"content-security-policy: default-src 'self'\""

echo "dave staff,admins" >"$W/hint"
$C -c "$W/dave.jar" -b "$W/dave.jar" -L -o /dev/null "$S/auth/oidc/start"
me=$($C -b "$W/dave.jar" "$S/api/me")
grep -q '"username":"dave"' <<<"$me" && grep -q '"admin":true' <<<"$me" && ok "single sign-on (groups from user-info)" || bad "single sign-on: $me"
echo "alice staff" >"$W/hint"
check "SSO can't take over a local account" sh -c "$C -c '$W/x.jar' -b '$W/x.jar' -L -o /dev/null -w '%{url_effective}' '$S/auth/oidc/start' | grep -q 'same+name'"
check "forged SSO callback refused" sh -c "$C -o /dev/null -w '%{redirect_url}' '$S/auth/oidc/callback?code=x&state=forged' | grep -q expired"

# --- rbcp login, paste flow (no browser), trusting the self-signed certificate
fails_with "wrong fingerprint refused" "not the one given" "$RBCP" login "$S" --no-browser --fingerprint 00ff
mkfifo "$W/fifo"
("$RBCP" login "$S" --no-browser --fingerprint "$FP" <"$W/fifo" 2>"$W/login.err"; echo "exit=$?" >>"$W/login.err") &
exec 7>"$W/fifo"
for _ in $(seq 100); do grep -q "auth/cli" "$W/login.err" && break; sleep 0.1; done
url=$(grep -o "$S/auth/cli[^ ]*" "$W/login.err")
csrf=$($C -b "$W/alice.jar" "$url" | grep -o 'name="csrf" value="[^"]*"' | sed 's/.*value="//;s/"//')
paste=$($C -b "$W/alice.jar" -d "csrf=$csrf&decision=allow" "$S/auth/cli/approve" | grep -o '<code class="code">[^<]*' | sed 's/.*>//')
echo "$paste" >&7; exec 7>&-
for _ in $(seq 100); do grep -q "exit=" "$W/login.err" && break; sleep 0.1; done
grep -q "exit=0" "$W/login.err" && grep -q "as alice" "$W/login.err" && ok "rbcp login (paste code)" || { bad "rbcp login (paste code)"; cat "$W/login.err"; }
check "sign-in file is private" sh -c "[ \"\$(stat -c %a '$RBCP_CONFIG_DIR/sites.json' 2>/dev/null || stat -f %Lp '$RBCP_CONFIG_DIR/sites.json')\" = 600 ]"
check "code works only once" sh -c "$C -H 'content-type: application/json' -d '{\"code\":\"$paste\"}' '$S/api/cli/exchange' | grep -q expired"

# --- transfers
check "push folder (TCP)" "$RBCP" -q -r "$W/src" "$S/projects/"
check "pushed data matches" diff -r "$W/src" "$W/proj/src"
check "pull folder (QUIC, compressed)" "$RBCP" -q -t quic -c -r "$S/projects/src" "$W/back/"
check "pulled data matches" diff -r "$W/src" "$W/back/src"
check "resume (-a) skips unchanged" sh -c "'$RBCP' -a -r '$W/src' '$S/projects/' 2>&1 | grep -q '0 file(s) transferred'"
fails_with "read-only area refuses writes" "not write to it" "$RBCP" -q "$W/src/big.bin" "$S/archive/"
fails_with "'..' refused" "not allowed" "$RBCP" -q "$W/src/big.bin" "$S/projects/../archive/"
fails_with "unknown area refused" "no storage area" "$RBCP" -q "$S/secret/x" "$W/"
ln -s "$W/arch" "$W/proj/escape"
fails_with "symbolic link out of an area refused" "not allowed" "$RBCP" -q "$W/src/big.bin" "$S/projects/escape/"
fails_with "area needed in address" "give a storage area" "$RBCP" -q "$W/src/big.bin" "$S/"

# --- browser upload API (chunks out of order) and download
size=$(stat -c %s "$W/src/big.bin" 2>/dev/null || stat -f %z "$W/src/big.bin")
up=$($C -b "$W/alice.jar" -H 'x-rbcpd: 1' -H 'content-type: application/json' -d "{\"path\":\"projects/web/big.bin\",\"size\":$size}" "$S/api/uploads")
id=$(python3 -c 'import sys,json; print(json.loads(sys.argv[1])["id"])' "$up")
(cd "$W" && split -b 8388608 -d -a 2 src/big.bin chunk.)
for f in $(ls "$W"/chunk.* | sort -r); do i=${f##*.}; $C -b "$W/alice.jar" -H 'x-rbcpd: 1' -X PUT --data-binary @"$f" "$S/api/uploads/$id/$((10#$i))" >/dev/null; done
check "browser upload (chunks out of order)" cmp "$W/src/big.bin" "$W/proj/web/big.bin"
check "wrong chunk size refused" sh -c "id=\$($C -b '$W/alice.jar' -H 'x-rbcpd: 1' -H 'content-type: application/json' -d '{\"path\":\"projects/web/x\",\"size\":10}' '$S/api/uploads' | python3 -c 'import sys,json; print(json.load(sys.stdin)[\"id\"])'); $C -b '$W/alice.jar' -H 'x-rbcpd: 1' -X PUT --data-binary 'abc' '$S/api/uploads/'\$id/0 | grep -q 'should be 10 bytes'"
bob_jar=$W/bob.jar
$C -c "$bob_jar" -o /dev/null -d 'username=bob&password=bobpass12345' "$S/auth/local"
check "readers can't upload" sh -c "$C -b '$bob_jar' -H 'x-rbcpd: 1' -H 'content-type: application/json' -d '{\"path\":\"projects/b.txt\",\"size\":1}' '$S/api/uploads' | grep -q 'not write'"
check "readers don't see restricted areas" sh -c "! $C -b '$bob_jar' '$S/api/areas' | grep -q archive"
$C -b "$bob_jar" -o "$W/dl.bin" "$S/api/download?path=projects/src/big.bin"
check "download" cmp "$W/src/big.bin" "$W/dl.bin"
check "ranged download" sh -c "[ \"\$($C -b '$bob_jar' -H 'Range: bytes=10-19' '$S/api/download?path=projects/src/big.bin' | wc -c | tr -d ' ')\" = 10 ]"
check "download can't follow link out of area" sh -c "$C -b '$bob_jar' -o /dev/null -w '%{http_code}' '$S/api/download?path=projects/escape/x' | grep -qv 200"

# --- history
hist=$($C -b "$W/alice.jar" "$S/api/transfers")
n_done=$(python3 -c 'import sys,json; print(sum(t["status"]=="done" for t in json.loads(sys.argv[1])["transfers"]))' "$hist")
n_fail=$(python3 -c 'import sys,json; print(sum(t["status"]=="failed" for t in json.loads(sys.argv[1])["transfers"]))' "$hist")
[ "$n_done" -ge 4 ] && [ "$n_fail" -ge 3 ] && ok "history ($n_done done, $n_fail refused)" || bad "history: $hist"
check "users see only their own transfers" sh -c "! $C -b '$bob_jar' '$S/api/transfers?all=1' | grep -q alice"
check "admins see everyone's" sh -c "$C -b '$W/dave.jar' '$S/api/transfers?all=1' | grep -q alice"

# --- rbcp login, browser flow (a stand-in browser follows the redirects)
mkdir -p "$W/fakebin"
cat >"$W/fakebin/xdg-open" <<EOF
#!/bin/sh
csrf=\$(curl -sk -b '$bob_jar' "\$1" | grep -o 'name="csrf" value="[^"]*"' | sed 's/.*value="//;s/"//')
curl -sk -b '$bob_jar' -L -o /dev/null -d "csrf=\$csrf&decision=allow" '$S/auth/cli/approve' &
EOF
chmod +x "$W/fakebin/xdg-open"
cp "$RBCP_CONFIG_DIR/sites.json" "$W/sites.alice"
check "rbcp login (browser)" sh -c "PATH='$W/fakebin':\$PATH DISPLAY=:0 '$RBCP' login '$S' 2>&1 | grep -q 'as bob'"
fails_with "bob can't push to projects" "not write to it" "$RBCP" -q "$W/src/sub/numbers.txt" "$S/projects/"
check "rbcp sites" sh -c "'$RBCP' sites | grep -q 'signed in as bob'"
check "rbcp logout" "$RBCP" logout "$S"
fails_with "signed out client refused" "not signed in" "$RBCP" -q "$S/projects/src/sub/numbers.txt" "$W/"
cp "$W/sites.alice" "$RBCP_CONFIG_DIR/sites.json"
sed -i.bak 's/rbcpt_[0-9a-f]*/rbcpt_0000/' "$RBCP_CONFIG_DIR/sites.json"
fails_with "bad token refused" "rbcp login" "$RBCP" -q "$S/projects/src/sub/numbers.txt" "$W/"

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
