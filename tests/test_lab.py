"""The lab is deliberately vulnerable: every app must accept its own baseline token,
and the `secure` control app must reject a stripped-signature token."""
import json
import urllib.request
import urllib.error

APPS = ["sig", "none", "weak", "confusion", "psychic", "jwk", "jku", "kidtrav", "kidsql", "secure"]


def _req(method, url, headers=None, data=None):
    req = urllib.request.Request(url, method=method, headers=headers or {}, data=data)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def _login(base, key):
    status, body = _req("POST", f"{base}/{key}/login", data=b"{}")
    assert status == 200, f"{key}/login -> {status} {body}"
    return json.loads(body)["token"]


def _me(base, key, token):
    return _req("GET", f"{base}/{key}/me", headers={"Authorization": f"Bearer {token}"})


def test_index_lists_apps(lab):
    status, body = _req("GET", f"{lab}/")
    assert status == 200
    data = json.loads(body)
    keys = {a["key"] for a in data["apps"]}
    assert set(APPS).issubset(keys)


def test_each_app_accepts_its_baseline_token(lab):
    for key in APPS:
        token = _login(lab, key)
        status, body = _me(lab, key, token)
        assert status == 200, f"{key}/me rejected its own baseline: {status} {body}"
        who = json.loads(body)
        assert who.get("role") == "user" and who.get("admin") is False


def test_no_token_is_rejected_everywhere(lab):
    for key in APPS:
        status, _ = _req("GET", f"{lab}/{key}/me")
        assert status == 401, f"{key}/me accepted a request with no token"


def test_secure_app_rejects_stripped_signature(lab):
    token = _login(lab, "secure")
    h, p, _ = token.split(".")
    for forged in (f"{h}.{p}.", f"{h}.{p}", f"{h}.{p}.AAAA"):
        status, body = _me(lab, "secure", forged)
        assert status == 401, f"secure accepted a bad-signature token: {body}"
