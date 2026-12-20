#!/usr/bin/env python3
"""A tiny OpenID Connect provider for rbcpd's tests. Not for real use.

Signs everyone in at once as the user named by the `login_hint` file
(default "carol", groups ["staff"]): write `name group1,group2` to it to
change who signs in next.

    mock_oidc.py PORT CLIENT_ID CLIENT_SECRET HINT_FILE
"""
import base64, hashlib, json, os, secrets, sys, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

PORT, CLIENT_ID, CLIENT_SECRET, HINT = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
ISSUER = f"http://127.0.0.1:{PORT}"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
KID = "test-key"
codes = {}   # code -> dict(nonce, user, groups, challenge, redirect_uri)
tokens = {}  # access token -> claims


def b64u(n: int) -> str:
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def who():
    try:
        name, *rest = open(HINT).read().split()
        return name, (rest[0].split(",") if rest else [])
    except FileNotFoundError:
        return "carol", ["staff"]


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send_json(self, obj, status=200):
        b = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        if u.path == "/.well-known/openid-configuration":
            return self.send_json({
                "issuer": ISSUER,
                "authorization_endpoint": ISSUER + "/authorize",
                "token_endpoint": ISSUER + "/token",
                "userinfo_endpoint": ISSUER + "/userinfo",
                "jwks_uri": ISSUER + "/jwks",
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"],
                "code_challenge_methods_supported": ["S256"],
            })
        if u.path == "/jwks":
            pub = KEY.public_key().public_numbers()
            return self.send_json({"keys": [{"kty": "RSA", "kid": KID, "use": "sig", "alg": "RS256", "n": b64u(pub.n), "e": b64u(pub.e)}]})
        if u.path == "/authorize":
            if q.get("client_id") != CLIENT_ID or q.get("code_challenge_method") != "S256":
                return self.send_json({"error": "bad request"}, 400)
            name, groups = who()
            code = secrets.token_urlsafe(16)
            codes[code] = dict(nonce=q.get("nonce"), user=name, groups=groups, challenge=q["code_challenge"], redirect_uri=q["redirect_uri"])
            loc = q["redirect_uri"] + "?" + urllib.parse.urlencode({"code": code, "state": q["state"]})
            self.send_response(302)
            self.send_header("location", loc)
            self.end_headers()
            return
        if u.path == "/userinfo":
            tok = self.headers.get("authorization", "").removeprefix("Bearer ")
            if tok not in tokens:
                return self.send_json({"error": "invalid_token"}, 401)
            return self.send_json(tokens[tok])
        self.send_json({"error": "not found"}, 404)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0))).decode()
        f = dict(urllib.parse.parse_qsl(body))
        auth = self.headers.get("authorization", "")
        if auth.startswith("Basic "):
            cid, _, sec = base64.b64decode(auth[6:]).decode().partition(":")
            cid, sec = urllib.parse.unquote_plus(cid), urllib.parse.unquote_plus(sec)
        else:
            cid, sec = f.get("client_id"), f.get("client_secret")
        if (cid, sec) != (CLIENT_ID, CLIENT_SECRET):
            return self.send_json({"error": "invalid_client"}, 401)
        c = codes.pop(f.get("code"), None)
        if not c or f.get("redirect_uri") != c["redirect_uri"]:
            return self.send_json({"error": "invalid_grant"}, 400)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(f.get("code_verifier", "").encode()).digest()).rstrip(b"=").decode()
        if challenge != c["challenge"]:
            return self.send_json({"error": "invalid_grant", "error_description": "PKCE"}, 400)
        now = int(time.time())
        claims = {"iss": ISSUER, "sub": "sub-" + c["user"], "aud": CLIENT_ID, "iat": now, "exp": now + 300,
                  "nonce": c["nonce"], "preferred_username": c["user"], "name": c["user"].title()}
        id_token = jwt.encode(claims, KEY, algorithm="RS256", headers={"kid": KID})
        access = secrets.token_urlsafe(16)
        # Groups only from user-info, like several real providers.
        tokens[access] = {"sub": claims["sub"], "groups": c["groups"]}
        self.send_json({"access_token": access, "token_type": "Bearer", "expires_in": 300, "id_token": id_token})


ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
