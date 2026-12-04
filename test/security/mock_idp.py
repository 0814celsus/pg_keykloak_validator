#!/usr/bin/env python3
"""
Minimal Keycloak look-alike for security-testing pg_oauth_keycloak.

Serves, for realm "test":
  GET  /realms/test/protocol/openid-connect/certs              (JWKS)
  POST /realms/test/protocol/openid-connect/token/introspect   (RFC 7662)

Test control endpoints:
  GET  /stats              -> {"certs": n, "introspect": n}
  POST /control            -> JSON body merges into STATE (revoked jtis, down flags ...)
  POST /mint               -> JSON claims (+ optional "_header", "_key") -> signed JWT

Behaves like Keycloak where it matters:
  * introspection requires valid client credentials (Basic or form), else 401
  * introspection returns active:true for ANY valid, unexpired, unrevoked token
    of the realm, regardless of its audience (that is what Keycloak does)
"""
import base64
import json
import os
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

PORT = int(os.environ.get("MOCK_IDP_PORT", "18080"))
REALM = f"http://127.0.0.1:{PORT}/realms/test"
CLIENT_ID = "pg-validator"
CLIENT_SECRET = "s3cret"


def b64u_uint(n: int) -> str:
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


KEYS = {
    "kid-main": rsa.generate_private_key(public_exponent=65537, key_size=2048),
    # attacker key: never published in JWKS
    "kid-attacker": rsa.generate_private_key(public_exponent=65537, key_size=2048),
}

LOCK = threading.Lock()
STATE = {
    "revoked_jti": [],
    "certs_down": False,
    "introspect_down": False,
    "stats": {"certs": 0, "introspect": 0},
}


def jwks():
    k = KEYS["kid-main"].public_key().public_numbers()
    return {"keys": [{
        "kid": "kid-main", "kty": "RSA", "alg": "RS256", "use": "sig",
        "n": b64u_uint(k.n), "e": b64u_uint(k.e),
    }]}


def mint(claims: dict) -> str:
    header = claims.pop("_header", {"kid": "kid-main"})
    keyname = claims.pop("_key", "kid-main")
    alg = header.get("alg", "RS256")
    if alg == "none":
        h = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=")
        p = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=")
        return (h + b"." + p + b".").decode()
    if alg.startswith("HS"):
        # algorithm-confusion attempt: HMAC keyed with the public key PEM
        from cryptography.hazmat.primitives import serialization
        pem = KEYS["kid-main"].public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        import hmac, hashlib
        h = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=")
        p = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=")
        sig = hmac.new(pem, h + b"." + p, hashlib.sha256).digest()
        return (h + b"." + p + b"." + base64.urlsafe_b64encode(sig).rstrip(b"=")).decode()
    hdr = {k: v for k, v in header.items() if k != "alg"}
    return jwt.encode(claims, KEYS[keyname], algorithm=alg, headers=hdr)


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length", "0"))
        return self.rfile.read(n) if n else b""

    def do_GET(self):
        if self.path == "/realms/test/protocol/openid-connect/certs":
            with LOCK:
                STATE["stats"]["certs"] += 1
                down = STATE["certs_down"]
            if down:
                return self._send(503, {"error": "down"})
            return self._send(200, jwks())
        if self.path == "/stats":
            with LOCK:
                return self._send(200, STATE["stats"])
        self._send(404, {})

    def do_POST(self):
        body = self._body()
        if self.path == "/control":
            upd = json.loads(body or b"{}")
            with LOCK:
                if upd.pop("reset_stats", False):
                    STATE["stats"] = {"certs": 0, "introspect": 0}
                STATE.update(upd)
            return self._send(200, {"ok": True})
        if self.path == "/mint":
            return self._send(200, {"token": mint(json.loads(body))})
        if self.path == "/realms/test/protocol/openid-connect/token/introspect":
            with LOCK:
                STATE["stats"]["introspect"] += 1
                down = STATE["introspect_down"]
                revoked = set(STATE["revoked_jti"])
            if down:
                return self._send(503, {"error": "down"})
            form = urllib.parse.parse_qs(body.decode(), keep_blank_values=True)
            cid = form.get("client_id", [None])[0]
            csec = form.get("client_secret", [None])[0]
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Basic "):
                u, _, p = base64.b64decode(auth[6:]).decode().partition(":")
                cid, csec = urllib.parse.unquote(u), urllib.parse.unquote(p)
            if cid != CLIENT_ID or csec != CLIENT_SECRET:
                return self._send(401, {"error": "invalid_client"})
            tok = form.get("token", [""])[0]
            try:
                claims = jwt.decode(tok, KEYS["kid-main"].public_key(),
                                    algorithms=["RS256"],
                                    options={"verify_aud": False})
            except Exception:
                return self._send(200, {"active": False})
            if claims.get("jti") in revoked:
                return self._send(200, {"active": False})
            claims["active"] = True
            claims["client_id"] = claims.get("azp")
            claims["username"] = claims.get("preferred_username")
            return self._send(200, claims)
        self._send(404, {})


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)
    print(f"mock idp on {REALM}", file=sys.stderr, flush=True)
    srv.serve_forever()
