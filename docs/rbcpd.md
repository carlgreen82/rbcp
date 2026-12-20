# rbcpd — the rbcp site server

`rbcpd` turns a machine into an **rbcp site**: a server many people can use,
with a web interface, single sign-on, and fast transfers from the `rbcp`
client. It is a separate program from `rbcp`; people with only the client
never need it.

This is stage 1 of the platform plan: the site server, sign-in, and
laptop-to-site transfers. The desktop app (drag and drop) and site-to-site
transfers come next.

## What a site gives people

| How | For | Speed |
|---|---|---|
| **Web browser** — sign in, browse, drag files onto the page, download | small and medium files, people without the client | one HTTPS connection per file, 4 chunks in flight |
| **rbcp client** — `rbcp login https://site`, then `rbcp -r ./data https://site/projects/` | big data sets, scripts, many files | parallel streams over TCP or QUIC, resumable, verified |

Both use the same accounts, the same storage areas and permissions, and show
up in the same transfer history.

## How it fits together

```
 laptop                                       site (rbcpd)
 ──────                                       ────────────
 browser ──── HTTPS 8443: pages, API, uploads ──▶ web server ─┐
                                                              ├─ accounts, sessions,
 rbcp ─────── HTTPS 8443: login, ask for ticket ─▶ API ───────┤  tokens, history (SQLite)
   │                                                          │
   └───────── TCP/UDP 5000: ticket + streams ────▶ transfer ──┴─ storage areas
                                                   engine        (permission-checked)
```

1. `rbcp login` opens the browser. The person signs in (single sign-on or
   password) and approves the client. The client gets a **token**, kept in
   its private settings file.
2. For each transfer the client uses the token to ask the API for a
   **ticket**: a random 16-byte id and a fresh 256-bit key, sent over HTTPS.
3. The client connects to the data port, presents the ticket id and proves it
   holds the key (the same handshake as rbcp's SSH mode). Tickets work once
   and expire after 2 minutes if unused.
4. Every path in the session is checked against that person's permissions.
   The server never follows symbolic links for site users.

## Install and start

```sh
# 1. Write a configuration file and edit it (site name, URL, storage areas)
sudo rbcpd init                      # writes /etc/rbcpd/rbcpd.toml
sudo $EDITOR /etc/rbcpd/rbcpd.toml
sudo rbcpd check

# 2. Accounts with passwords (skip if everyone uses single sign-on)
sudo rbcpd user add alice --group researchers

# 3. Run it (in the foreground to try it; see "Running as a service")
sudo rbcpd run
```

At start-up rbcpd prints where it listens and the SHA-256 fingerprint of its
certificate:

```
rbcpd 0.4.0 — Site A
  web       https://site-a.example.org:8443 (listening on 0.0.0.0:8443)
  transfers site-a.example.org:5000 TCP + UDP (QUIC)
  sign-in   single sign-on and passwords
  cert      sha256 bde1805b…5e98
```

Open these ports in the firewall: **8443/TCP** (web) and **5000/TCP and
5000/UDP** (transfers).

## Configuration

`rbcpd init` writes a commented example. The parts:

```toml
[site]
name = "Site A"
public_url = "https://site-a.example.org:8443"   # how people reach it

[web]
listen = "0.0.0.0:8443"
# tls_cert = "/etc/rbcpd/cert.pem"   # your certificate; if left out rbcpd
# tls_key  = "/etc/rbcpd/key.pem"    # makes a self-signed one

[data]
listen = "0.0.0.0"
port = 5000            # TCP, and UDP when quic = true
quic = true
# advertise_host = "data.site-a.example.org"   # if transfers use another name

[storage]
state_dir = "/var/lib/rbcpd"   # database, self-signed certificate

[auth]
local_accounts = true          # passwords kept by rbcpd
admins = ["group:rbcp-admins"] # see everyone's transfers
session_hours = 12             # browser sign-ins
token_days = 30                # rbcp client sign-ins

[[areas]]
name = "projects"
path = "/data/projects"
read = ["*"]                   # any signed-in user
write = ["group:researchers"]
```

### Storage areas

People see **areas**, never server paths: `https://site/projects/run42/` is
`/data/projects/run42/` on disk. Each area lists who can read and who can
write:

* `"*"` — anyone who can sign in
* `"alice"` — one person
* `"group:NAME"` — members of a group (from single sign-on, or `--group` for
  password accounts)

People don't see areas they can't read, and the error for a missing area and a
forbidden one is the same. Writers can also read. Areas can live on any
storage the server can mount — local disks, NFS, SMB, parallel file systems.

### Single sign-on (OpenID Connect)

Works with Keycloak, Microsoft Entra ID, Okta, Google, Authentik, Dex and any
other OpenID Connect provider:

```toml
[auth.oidc]
issuer = "https://login.example.org/realms/main"
client_id = "rbcpd-site-a"
client_secret = "…"
username_claim = "preferred_username"   # or "email", "upn", …
groups_claim = "groups"
button_label = "Sign in with Example SSO"
```

Register `https://<public_url>/auth/oidc/callback` as the redirect URI in the
provider. rbcpd uses the authorization-code flow with PKCE and checks the ID
token's signature, issuer, audience, expiry and nonce. If the ID token has no
groups, rbcpd asks the provider's user-info endpoint.

Single sign-on users are created at first sign-in, and their groups are
refreshed at every sign-in. A single sign-on user can't take over a password
account with the same name; rename or remove one of them.

### Certificates

With a certificate from a public or company CA, browsers and rbcp clients
trust the site straight away. With the self-signed certificate rbcpd makes for
you, browsers show a warning and `rbcp login` shows the fingerprint and asks
once; afterwards that site's certificate is pinned. To skip the question,
give people the fingerprint:

```sh
rbcp login https://site-a.example.org:8443 --fingerprint bde1805b…5e98
```

## Using a site

### In a browser

Open the site's address and sign in. Click into an area, then drag files or
whole folders onto the list (or use **Upload files**). Uploads go in 8 MiB
chunks, four at a time, with retries. Click a file to download it. The
**Transfers** panel shows uploads, downloads and rbcp transfers, live.

### With the rbcp client

```sh
rbcp login https://site-a.example.org:8443     # once; opens the browser
rbcp -r ./results https://site-a.example.org:8443/projects/run42/
rbcp -r -t quic -c https://site-a.example.org:8443/projects/run42 ./copy/
rbcp sites                                     # where you're signed in
rbcp logout https://site-a.example.org:8443
```

All the usual options work: `-s` streams, `-t quic`, `-c` compression, `-a`
resume, `-e` verify, `-x` rate limit.

On a machine without a browser (an SSH session, a compute node), use
`rbcp login --no-browser https://…`: open the address it prints on any device,
sign in, approve, and paste the code back.

The client keeps sign-ins in `sites.json` (only readable by you) in:

* Linux: `~/.config/rbcp/` (or `$XDG_CONFIG_HOME/rbcp/`)
* macOS: `~/Library/Application Support/rbcp/`
* Windows: `%APPDATA%\rbcp\`

## Managing accounts

```sh
rbcpd user add bob --group researchers --group admins
rbcpd user passwd bob        # also signs out bob's browser sessions
rbcpd user remove bob        # also revokes bob's client sign-ins
rbcpd user list
```

`--password-stdin` reads the password from standard input, for scripts.

## Running as a service

* **Linux (systemd)**: `packaging/systemd/rbcpd.service`. Create a `rbcpd`
  user that can read and write the area folders, list the area folders in
  `ReadWritePaths`, then `systemctl enable --now rbcpd`.
* **macOS (launchd)**: `packaging/launchd/org.rbcp.rbcpd.plist`.
* **Windows**: rbcpd runs in a console or from Task Scheduler ("At startup",
  "Run whether user is logged on or not"). A native Windows service wrapper is
  planned.

rbcpd stops cleanly on Ctrl-C or SIGTERM. Transfers running at the time are
marked *interrupted* in the history; rbcp clients can finish them with `-a`.

## Security notes

* Everything goes over TLS (web) or rbcp's authenticated encryption (data).
* Browser sessions use `HttpOnly`, `Secure`, `SameSite=Lax` cookies. API calls
  that change something also need a custom header, so other sites can't forge
  them. Pages are served with a strict content security policy (no inline
  scripts), `X-Frame-Options: DENY` and HSTS.
* Passwords are hashed with Argon2id. Session, client tokens and tickets are
  random 256-bit (or 128-bit ticket id + 256-bit key) values; only hashes of
  sessions and tokens are stored.
* Approving a client needs a signed-in browser and an explicit click;
  the one-time code is valid for 2 minutes and the client gets it on
  `127.0.0.1` only.
* Paths are checked component by component (no `..`), and after resolving
  symbolic links, so links can't lead out of an area.
* Wrong passwords are delayed by a second. Put rbcpd behind your usual
  rate limiting if it faces the internet.

## Testing

```sh
tests/site_e2e.sh target/release   # 42 checks; needs python3 with pyjwt and cryptography
```

It runs a site with a mock single sign-on provider and checks sign-in, the
client login flows, TCP and QUIC transfers, permissions, link escapes,
browser uploads and downloads, history and sign-out.

## Not yet

* Site-to-site transfers (stage 3), the desktop app (stage 2).
* Resuming a browser upload after the server restarts (uploads resume after
  network errors, not restarts).
* Quotas, sharing links, and an admin page; today administrators see
  everyone's transfers and manage accounts with `rbcpd user`.
