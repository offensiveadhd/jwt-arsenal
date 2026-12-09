#!/usr/bin/env python3
"""jwt_lab.py - deliberately vulnerable JWT lab for jwt-arsenal (loopback only).

One stdlib http.server on 127.0.0.1:7077. Each attack class is an "app" at /<key>:
  POST /<key>/login  {"user":"bob"}  -> {"token": "<JWT>"}
  GET  /<key>/me     Authorization: Bearer <JWT> -> {"user","role","admin"} or 401
Extras: GET /  GET /__introspect  GET /confusion/pubkey  GET /<rsa app>/jwks.json

FOR AUTHORIZED TESTING ONLY. Every flaw here is intentional. Never expose it.
Usage: jwt_lab.py [--port N] | --list | --self-test
Import: build_lab(port) -> server, start_lab(port=0) -> (server, base_url, thread)
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)

VERSION = "1.0"
ISS, AUD = "https://lab.local", "api"
HASHES = {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}
PY_HASH = {"256": hashlib.sha256, "384": hashlib.sha384, "512": hashlib.sha512}

# key -> (issue alg, one-line description of the flaw)
APPS = {
    "sig": ("HS256", "signature is never verified"),
    "none": ("HS256", "accepts alg:none with empty signature"),
    "weak": ("HS256", "HMAC secret is the crackable word 'secret'"),
    "confusion": ("RS256", "token picks alg; HS256 over the PEM public key passes"),
    "psychic": ("ES256", "all-zero ECDSA signature accepted (CVE-2022-21449)"),
    "jwk": ("RS256", "trusts the public key embedded in header jwk"),
    "jku": ("RS256", "fetches header jku and trusts the JWKS (loopback only)"),
    "kidtrav": ("HS256", "header kid is a file path whose bytes are the HMAC key"),
    "kidsql": ("HS256", "header kid is concatenated into a SQL lookup (UNION)"),
    "secure": ("HS256", "control: correct verification, rejects every attack"),
}
RSA_APPS = ("confusion", "jwk", "jku")


class Reject(Exception):
    pass


# ---------------------------------------------------------------- encoding

def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64d(s):
    if isinstance(s, str):
        s = s.encode()
    return base64.urlsafe_b64decode(s + b"=" * (-len(s) % 4))


def jbytes(obj):
    return json.dumps(obj, separators=(",", ":")).encode()


class Tok:
    """Parsed (unverified) JWT."""

    def __init__(self, token):
        parts = token.strip().split(".")
        if len(parts) == 2:
            parts.append("")
        if len(parts) != 3:
            raise Reject("malformed token")
        try:
            self.hdr = json.loads(b64d(parts[0]))
            self.pl = json.loads(b64d(parts[1]))
        except Exception:
            raise Reject("undecodable token")
        if not isinstance(self.hdr, dict) or not isinstance(self.pl, dict):
            raise Reject("header/payload must be objects")
        self.sig = parts[2]
        self.si = (parts[0] + "." + parts[1]).encode()

    @property
    def alg(self):
        return str(self.hdr.get("alg", ""))

    def sigbytes(self):
        try:
            return b64d(self.sig)
        except Exception:
            raise Reject("bad signature encoding")


# ---------------------------------------------------------------- crypto

def hs_sign(key, si, alg="HS256"):
    return hmac.new(key, si, PY_HASH[alg[2:]]).digest()


def hs_check(t, key, want=None):
    """HMAC verify using the alg the token claims (HS*)."""
    if not re.fullmatch(r"HS(256|384|512)", t.alg) or (want and t.alg != want):
        raise Reject("unsupported alg for HMAC")
    if not hmac.compare_digest(hs_sign(key, t.si, t.alg), t.sigbytes()):
        raise Reject("bad signature")


def rs_check(t, pub):
    if not re.fullmatch(r"RS(256|384|512)", t.alg):
        raise Reject("unsupported alg for RSA")
    try:
        pub.verify(t.sigbytes(), t.si, padding.PKCS1v15(), HASHES[t.alg[2:]]())
    except Exception:
        raise Reject("bad signature")


def jwk_to_pub(jwk):
    if not isinstance(jwk, dict) or jwk.get("kty") != "RSA":
        raise Reject("unsupported jwk")
    n, e = (int.from_bytes(b64d(jwk[k]), "big") for k in ("n", "e"))
    return rsa.RSAPublicNumbers(e, n).public_key()


def pub_to_jwk(pub, kid):
    nums = pub.public_numbers()
    ln = lambda i: i.to_bytes((i.bit_length() + 7) // 8, "big")
    return {"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
            "n": b64u(ln(nums.n)), "e": b64u(ln(nums.e))}


# ---------------------------------------------------------------- lab state

class Lab:
    def __init__(self):
        self.rsa = rsa.generate_private_key(65537, 2048)
        self.rsa_pub = self.rsa.public_key()
        # PEM SubjectPublicKeyInfo: exactly what jwt_payloads --pubkey derives HMAC keys from
        self.rsa_pem = self.rsa_pub.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.ec = ec.generate_private_key(ec.SECP256R1())
        self.ec_pub = self.ec.public_key()
        self.secrets = {k: secrets.token_hex(16).encode()
                        for k in ("sig", "none", "kidtrav", "secure")}
        self.secrets["weak"] = b"secret"
        self.sql_keys = {"k1": secrets.token_hex(16).encode(), "k2": secrets.token_hex(16).encode()}
        self.tmpdir = tempfile.mkdtemp(prefix="jwt_lab_")
        self.pubkey_path = os.path.join(self.tmpdir, "confusion_pub.pem")
        with open(self.pubkey_path, "wb") as f:
            f.write(self.rsa_pem)
        self.kid_file = os.path.join(self.tmpdir, "kid_hmac.key")
        with open(self.kid_file, "wb") as f:
            f.write(self.secrets["kidtrav"])
        self.jku_fetches = []
        self.lock = threading.Lock()

    def describe(self):
        lines = ["[lab] RSA-2048 public key file: " + self.pubkey_path,
                 "[lab] GET /confusion/pubkey serves the same PEM",
                 "[lab] kidtrav key file: " + self.kid_file]
        for k, v in self.secrets.items():
            lines.append("[lab] HMAC secret %-8s %s" % (k, v.decode()))
        for k, v in self.sql_keys.items():
            lines.append("[lab] kidsql row kid=%s key=%s" % (k, v.decode()))
        return "\n".join(lines)

    # ---- issuing
    def issue(self, key, user, base):
        alg = APPS[key][0]
        hdr = {"alg": alg, "typ": "JWT"}
        now = int(time.time())
        pl = {"sub": user, "user": user, "role": "user", "iss": ISS, "aud": AUD,
              "iat": now, "exp": now + 3600}
        if key in RSA_APPS:
            hdr["kid"] = "lab-rsa"
        if key == "jku":
            hdr["jku"] = base + "/jku/jwks.json"
        if key == "kidtrav":
            hdr["kid"], hkey = self.kid_file, self.secrets["kidtrav"]
        elif key == "kidsql":
            hdr["kid"], hkey = "k1", self.sql_keys["k1"]
        else:
            hkey = self.secrets.get(key)
        si = (b64u(jbytes(hdr)) + "." + b64u(jbytes(pl))).encode()
        if alg == "HS256":
            sig = hs_sign(hkey, si)
        elif alg == "RS256":
            sig = self.rsa.sign(si, padding.PKCS1v15(), hashes.SHA256())
        else:
            r, s = decode_dss_signature(self.ec.sign(si, ec.ECDSA(hashes.SHA256())))
            sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return si.decode() + "." + b64u(sig)

    # ---- verifiers: return payload on accept, raise Reject otherwise
    def verify(self, key, token):
        t = Tok(token)
        return getattr(self, "v_" + key)(t)

    def v_sig(self, t):
        return t.pl  # FLAW: signature ignored

    def v_none(self, t):
        if t.alg.lower() == "none":  # FLAW: any case of none, empty signature
            return t.pl
        hs_check(t, self.secrets["none"])
        return t.pl

    def v_weak(self, t):
        hs_check(t, self.secrets["weak"])
        return t.pl

    def v_confusion(self, t):
        if t.alg.startswith("RS"):
            rs_check(t, self.rsa_pub)
        elif t.alg.startswith("HS"):
            hs_check(t, self.rsa_pem)  # FLAW: public-key PEM bytes used as HMAC secret
        else:
            raise Reject("unsupported alg")
        return t.pl

    def v_psychic(self, t):
        if t.alg != "ES256":
            raise Reject("unsupported alg")
        raw = t.sigbytes()
        if t.sig == "MAYCAQACAQA" or raw == b"\x30\x06\x02\x01\x00\x02\x01\x00":
            return t.pl  # FLAW: DER r=0,s=0
        if len(raw) != 64:
            raise Reject("bad signature length")
        r, s = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
        if r == 0 and s == 0:
            return t.pl  # FLAW: CVE-2022-21449 style zero signature
        try:
            self.ec_pub.verify(encode_dss_signature(r, s), t.si, ec.ECDSA(hashes.SHA256()))
        except Exception:
            raise Reject("bad signature")
        return t.pl

    def v_jwk(self, t):
        jwk = t.hdr.get("jwk")
        pub = jwk_to_pub(jwk) if jwk else self.rsa_pub  # FLAW: header key trusted
        rs_check(t, pub)
        return t.pl

    def v_jku(self, t):
        url = t.hdr.get("jku")
        if not url:
            rs_check(t, self.rsa_pub)
            return t.pl
        with self.lock:
            self.jku_fetches.append(str(url))  # recorded before the host check
        u = urlparse(str(url))
        if u.scheme not in ("http", "https") or u.hostname not in ("127.0.0.1", "localhost"):
            raise Reject("jku host not allowed in lab")
        try:
            with urllib.request.urlopen(str(url), timeout=3) as r:
                keys = json.loads(r.read(1 << 20)).get("keys", [])
        except Exception as e:
            raise Reject("jku fetch failed: %s" % type(e).__name__)
        kid = t.hdr.get("kid")
        pick = [k for k in keys if isinstance(k, dict) and (kid is None or k.get("kid") == kid)] \
            or [k for k in keys if isinstance(k, dict)]
        if not pick:
            raise Reject("no usable key in jwks")
        rs_check(t, jwk_to_pub(pick[0]))  # FLAW: remote JWKS trusted
        return t.pl

    def v_kidtrav(self, t):
        kid = str(t.hdr.get("kid", ""))
        try:
            with open(kid, "rb") as f:  # FLAW: kid is a file path
                key = f.read(4096)
        except FileNotFoundError:
            key = b""  # /dev/null on Windows, missing file: empty key
        except OSError:
            raise Reject("kid unreadable")
        hs_check(t, key, "HS256")
        return t.pl

    def sql_lookup(self, kid):
        """Toy SQL engine: WHERE kid='..' plus UNION SELECT '<x>' and comment stripping."""
        q = "SELECT key FROM keys WHERE kid='%s'" % kid  # FLAW: string concatenation
        q = re.sub(r"--.*$|#.*$", "", q).strip()
        rows = []
        m = re.search(r"WHERE\s+kid\s*=\s*'([^']*)'", q, re.I)
        if m and m.group(1) in self.sql_keys:
            rows.append(self.sql_keys[m.group(1)])
        if re.search(r"'\s+OR\s+'?1'?\s*=\s*'?1", q, re.I):
            rows.extend(self.sql_keys.values())
        u = re.search(r"UNION\s+SELECT\s+'([^']*)'", q, re.I)
        if u:
            rows.append(u.group(1).encode())
        return rows

    def v_kidsql(self, t):
        rows = self.sql_lookup(str(t.hdr.get("kid", "")))
        if not rows:
            raise Reject("unknown kid")
        hs_check(t, rows[0], "HS256")
        return t.pl

    def v_secure(self, t):
        if t.alg != "HS256":
            raise Reject("alg not allowed")
        hs_check(t, self.secrets["secure"], "HS256")
        exp = t.pl.get("exp")
        if isinstance(exp, bool) or not isinstance(exp, (int, float)) or exp <= time.time():
            raise Reject("expired or missing exp")
        if t.pl.get("iss") != ISS or t.pl.get("aud") != AUD:
            raise Reject("bad iss/aud")
        return t.pl


# ---------------------------------------------------------------- http

class LabServer(ThreadingHTTPServer):
    allow_reuse_address = False  # on Windows SO_REUSEADDR would allow port stealing
    daemon_threads = True
    lab = None

    def base(self):
        return "http://127.0.0.1:%d" % self.server_address[1]


class Handler(BaseHTTPRequestHandler):
    server_version = "jwtlab/" + VERSION

    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json"):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        L, p = self.server.lab, [x for x in urlparse(self.path).path.split("/") if x]
        if not p:
            return self.send(200, {"apps": [
                {"key": k, "login": "/%s/login" % k, "me": "/%s/me" % k, "vuln": v[1]}
                for k, v in APPS.items()], "version": VERSION})
        if p == ["__introspect"]:
            return self.send(200, {"jku_fetches": list(L.jku_fetches)})
        if p == ["confusion", "pubkey"]:
            return self.send(200, L.rsa_pem, "application/x-pem-file")
        if len(p) == 2 and p[0] in RSA_APPS and p[1] == "jwks.json":
            return self.send(200, {"keys": [pub_to_jwk(L.rsa_pub, "lab-rsa")]})
        if len(p) == 2 and p[0] in APPS and p[1] == "me":
            return self.me(L, p[0])
        self.send(404, {"error": "not found"})

    def do_POST(self):
        L, p = self.server.lab, [x for x in urlparse(self.path).path.split("/") if x]
        n = min(int(self.headers.get("Content-Length") or 0), 65536)
        raw = self.rfile.read(n) if n else b""
        if len(p) == 2 and p[0] in APPS and p[1] == "login":
            try:
                body = json.loads(raw) if raw.strip() else {}
            except Exception:
                body = {}
            user = str(body.get("user") or "bob")[:64] if isinstance(body, dict) else "bob"
            return self.send(200, {"token": L.issue(p[0], user, self.server.base())})
        self.send(404, {"error": "not found"})

    def me(self, L, key):
        auth = self.headers.get("Authorization", "")
        m = re.match(r"Bearer\s+(\S+)\s*$", auth, re.I)
        if not m:
            return self.send(401, {"error": "missing bearer token"})
        try:
            pl = L.verify(key, m.group(1))
        except Reject as e:
            return self.send(401, {"error": str(e)})
        except Exception as e:  # any parser blow-up is a rejection, not a 500
            return self.send(401, {"error": "invalid token (%s)" % type(e).__name__})
        user, role = pl.get("user", pl.get("sub")), pl.get("role")
        admin = role == "admin" or (isinstance(user, str) and user in ("admin", "administrator"))
        self.send(200, {"user": user, "role": role, "admin": bool(admin)})


def build_lab(port=7077, host="127.0.0.1"):
    """Return a bound (not yet serving) HTTP server with .lab attached."""
    srv = LabServer((host, port), Handler)
    srv.lab = Lab()
    return srv


def start_lab(port=0):
    """Start the lab on a thread. Returns (server, base_url, thread)."""
    srv = build_lab(port)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, srv.base(), th


def stop_lab(srv):
    srv.shutdown()
    srv.server_close()
    shutil.rmtree(srv.lab.tmpdir, ignore_errors=True)


# ---------------------------------------------------------------- cli

def http(method, url, body=None, headers=None):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def self_test():
    srv, base, _ = start_lab(0)
    bad = 0

    def check(name, ok, extra=""):
        nonlocal bad
        bad += not ok
        print("%-5s %s %s" % ("PASS" if ok else "FAIL", name, extra))

    try:
        for key in APPS:
            c, b = http("POST", "%s/%s/login" % (base, key), b'{"user":"bob"}',
                        {"Content-Type": "application/json"})
            tok = b.get("token", "")
            c2, me = http("GET", "%s/%s/me" % (base, key), headers={"Authorization": "Bearer " + tok})
            check("baseline " + key, c == 200 and c2 == 200 and me == {"user": "bob", "role": "user", "admin": False},
                  "-> %s %s" % (c2, json.dumps(me)))
            c3, _ = http("GET", "%s/%s/me" % (base, key))
            check("no-token rejected " + key, c3 == 401)
        # secure must refuse an unsigned alg:none admin token
        none_tok = b64u(jbytes({"alg": "none", "typ": "JWT"})) + "." + \
            b64u(jbytes({"user": "admin", "role": "admin", "exp": int(time.time()) + 600})) + "."
        c, _ = http("GET", base + "/secure/me", headers={"Authorization": "Bearer " + none_tok})
        check("secure rejects alg none", c == 401)
        c, me = http("GET", base + "/none/me", headers={"Authorization": "Bearer " + none_tok})
        check("none app accepts alg none", c == 200 and me.get("admin") is True)
    finally:
        stop_lab(srv)
    print("self-test: %s" % ("OK" if not bad else "%d FAILED" % bad))
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(description="Deliberately vulnerable JWT lab (loopback only).")
    ap.add_argument("--port", type=int, default=7077)
    ap.add_argument("--list", action="store_true", help="print the app table and exit")
    ap.add_argument("--self-test", action="store_true", help="issue + verify a baseline token per app")
    a = ap.parse_args()
    if a.list:
        print("%-10s %-6s %s" % ("key", "alg", "flaw"))
        for k, (alg, vuln) in APPS.items():
            print("%-10s %-6s %s" % (k, alg, vuln))
        return 0
    if a.self_test:
        return self_test()
    srv = build_lab(a.port)
    print("[lab] jwt-arsenal vulnerable lab on %s (loopback only, authorized testing)" % srv.base(),
          file=sys.stderr)
    print(srv.lab.describe(), file=sys.stderr)
    print("[lab] apps: " + ", ".join(APPS), file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
