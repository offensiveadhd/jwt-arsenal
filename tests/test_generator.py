"""The generator turns one token into many; the forged signatures must verify under
the key each payload claims to use."""
import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
GEN = os.path.join(ROOT, "skills", "jwt-arsenal", "scripts", "jwt_payloads.py")


def _b64(d):
    if isinstance(d, str):
        d = d.encode()
    return base64.urlsafe_b64encode(d).rstrip(b"=").decode()


def _b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _hs256(secret):
    now = int(time.time())
    hdr = {"alg": "HS256", "typ": "JWT"}
    pl = {"sub": "1042", "user": "bob", "role": "user", "iss": "https://lab.local",
          "aud": "api", "iat": now, "exp": now + 3600}
    si = _b64(json.dumps(hdr)) + "." + _b64(json.dumps(pl))
    sig = _b64(hmac.new(secret.encode(), si.encode(), hashlib.sha256).digest())
    return si + "." + sig


def _run_gen(token, outdir, *extra):
    cmd = [sys.executable, GEN, token, "-o", outdir, "-q", *extra]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, f"generator failed: {r.stderr}\n{r.stdout}"
    with open(os.path.join(outdir, "payloads.json"), encoding="utf-8") as f:
        return json.load(f)


def test_generator_emits_many_wellformed_payloads(tmp_path):
    items = _run_gen(_hs256("secret"), str(tmp_path / "out"))
    assert len(items) > 80
    cats = {i["category"] for i in items}
    for expected in ("baseline", "alg-none", "known-secret", "kid-traversal", "claims"):
        assert expected in cats, f"missing category {expected}"
    for it in items:
        tok = it["token"]
        # compact JWS (2-3 dots incl. parser-trick 4th segment) or a JSON serialization
        assert tok.startswith("{") or "." in tok, f"bad token shape: {it['id']}"


def test_cracked_secret_signatures_verify(tmp_path):
    items = _run_gen(_hs256("secret"), str(tmp_path / "out"))
    known = [i for i in items if i["category"] == "known-secret"]
    assert known, "generator did not crack the weak secret 'secret'"
    for it in known:
        h, p, s = it["token"].split(".")
        want = hmac.new(b"secret", f"{h}.{p}".encode(), hashlib.sha256).digest()
        assert hmac.compare_digest(_b64d(s), want), f"known-secret sig mismatch id {it['id']}"


def test_alg_confusion_signatures_use_pubkey_bytes(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    pub_path = tmp_path / "pub.pem"
    pub_path.write_bytes(pub_pem)

    now = int(time.time())
    hdr = {"alg": "RS256", "typ": "JWT", "kid": "lab-rsa"}
    pl = {"sub": "1042", "user": "bob", "role": "user", "iat": now, "exp": now + 3600}
    si = _b64(json.dumps(hdr)) + "." + _b64(json.dumps(pl))
    sig = _b64(key.sign(si.encode(), padding.PKCS1v15(), hashes.SHA256()))
    rs_token = si + "." + sig

    items = _run_gen(rs_token, str(tmp_path / "out"), "--pubkey", str(pub_path))
    conf = [i for i in items if i["category"] == "alg-confusion"]
    assert conf, "no alg-confusion payloads emitted"
    # At least one confusion payload must be an HS256 MAC over the exact PEM bytes.
    ok = False
    for it in conf:
        h, p, s = it["token"].split(".")
        want = hmac.new(pub_pem, f"{h}.{p}".encode(), hashlib.sha256).digest()
        if hmac.compare_digest(_b64d(s), want):
            ok = True
            break
    assert ok, "no alg-confusion payload signed with the SPKI PEM public-key bytes"
