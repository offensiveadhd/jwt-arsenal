#!/usr/bin/env python3
"""jwt_reburp.py - drive Burp Suite through reburp (REST on 127.0.0.1:9090). stdlib only.

Every call fails soft: short timeouts, no exceptions leak out of the public functions
for network problems. Importable (available, pull_jwts, decode, send, oast, oast_poll,
send_to_repeater) and usable as a CLI: status | pull | decode <JWT> | oast.

Authorized testing only. reburp is unauthenticated and loopback-only; see references/reburp.md.
"""
import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

try:  # sibling module, optional (only needed for the offline decode fallback)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from jwt_payloads import b64u_dec as _b64u_dec
except Exception:  # pragma: no cover
    _b64u_dec = None

DEFAULT = os.environ.get("REBURP_URL", "http://127.0.0.1:9090").rstrip("/")
SHORT = 2.0     # probe timeout
LONG = 30.0     # send timeout

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")


class ReburpError(Exception):
    pass


def _call(base, method, path, body=None, timeout=SHORT, query=None):
    """Return (status, parsed_json_or_text). Raises ReburpError on connection failure."""
    url = (base or DEFAULT).rstrip("/") + path
    if query:
        url += "?" + urllib.parse.urlencode(query)
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            status, raw = r.status, r.read()
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read()
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise ReburpError("reburp not reachable at %s (%s)" % (base, getattr(e, "reason", e)))
    text = raw.decode("utf-8", "replace")
    try:
        return status, json.loads(text)
    except ValueError:
        return status, text


def available(base=DEFAULT):
    """True if reburp answers on /api/meta/version (or /api/status) within 2s."""
    for p in ("/api/meta/version", "/api/status"):
        try:
            st, _ = _call(base, "GET", p, timeout=SHORT)
            if 200 <= st < 300:
                return True
        except ReburpError:
            return False
    return False


# ---------------------------------------------------------------- history

def _where(section, line):
    """Describe where in an HTTP message a token sits."""
    low = line.lower()
    if section == "line":
        return "request-query" if "?" in line else "request-line"
    if section == "body":
        return "request-body"
    if section == "rbody":
        return "response-body"
    name = low.split(":", 1)[0].strip()
    pre = "response-" if section == "rhead" else "request-"
    if name == "authorization":
        return pre + "header:Authorization"
    if name in ("cookie", "set-cookie"):
        return pre + "cookie"
    return pre + "header:" + name


def _scan_message(text, is_response):
    out = []
    if not text:
        return out
    head, _, body = text.replace("\r\n", "\n").partition("\n\n")
    for i, line in enumerate(head.split("\n")):
        sec = ("rhead" if is_response else ("line" if i == 0 else "head"))
        for m in JWT_RE.findall(line):
            out.append((m, _where(sec, line)))
    for m in JWT_RE.findall(body):
        out.append((m, _where("rbody" if is_response else "body", "")))
    return out


def pull_jwts(base=DEFAULT, limit=200):
    """Scan Burp proxy history for JWTs. Returns de-duplicated
    [{token, where, url, method, history_index}]. Returns [] if reburp is down."""
    try:
        # include_body=true is required, the default history listing omits raw messages.
        st, data = _call(base, "GET", "/api/proxy/history", timeout=15,
                         query={"limit": int(limit), "include_body": "true"})
    except ReburpError:
        return []
    if st != 200 or not isinstance(data, list):
        return []
    seen, found = set(), []
    for pos, e in enumerate(data):
        if not isinstance(e, dict):
            continue
        idx = e.get("id", pos)
        hits = _scan_message(e.get("request") or "", False) + \
            _scan_message(e.get("response") or "", True)
        for tok, where in hits:
            if tok in seen:
                continue
            seen.add(tok)
            found.append({"token": tok, "where": where, "url": e.get("url", ""),
                          "method": e.get("method", ""), "history_index": idx})
    return found


# ---------------------------------------------------------------- decode

def _local_decode(token):
    dec = _b64u_dec
    if dec is None:
        import base64

        def dec(s):
            return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    parts = token.strip().split(".")
    if len(parts) < 2:
        return {"error": "not a JWT"}
    try:
        h = json.loads(dec(parts[0]))
        p = json.loads(dec(parts[1]))
    except Exception as e:
        return {"error": "decode failed: %s" % e}
    issues = []
    if str(h.get("alg", "none")).lower() == "none":
        issues.append("alg=none, signature not verified")
    if len(parts) < 3 or not parts[2]:
        issues.append("no signature")
    return {"header": h, "payload": p, "issues": issues, "source": "local"}


def decode(base, token):
    """POST /api/http/jwt/decode {token}; falls back to a local decode on 404/unreachable."""
    try:
        st, d = _call(base, "POST", "/api/http/jwt/decode", {"token": token})
        if st == 200 and isinstance(d, dict):
            d.setdefault("source", "reburp")
            return d
    except ReburpError:
        pass
    return _local_decode(token)


# ---------------------------------------------------------------- send

def _split_url(url):
    u = urllib.parse.urlsplit(url)
    https = u.scheme == "https"
    port = u.port or (443 if https else 80)
    path = (u.path or "/") + ("?" + u.query if u.query else "")
    return u.hostname or "", port, https, path


def _raw_request(method, host, port, https, path, headers, body):
    hdrs = dict(headers or {})
    lower = {k.lower() for k in hdrs}
    if "host" not in lower:
        default = (port == 443 and https) or (port == 80 and not https)
        hdrs = dict([("Host", host if default else "%s:%d" % (host, port))] + list(hdrs.items()))
    if body and "content-length" not in lower:
        hdrs["Content-Length"] = str(len(body.encode()))
    lines = ["%s %s HTTP/1.1" % (method, path)] + ["%s: %s" % kv for kv in hdrs.items()]
    return "\r\n".join(lines) + "\r\n\r\n" + (body or "")


def _parse_raw_response(raw):
    if not raw:
        return 0, {}, ""
    head, _, body = raw.replace("\r\n", "\n").partition("\n\n")
    lines = head.split("\n")
    m = re.match(r"HTTP/\S+\s+(\d+)", lines[0])
    status = int(m.group(1)) if m else 0
    hdrs = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs[k.strip()] = v.strip()
    return status, hdrs, body


def send(base, request):
    """Send {url, method, headers(dict), body(str)} through Burp so it lands in history.

    Field mapping (verified against reburp src, HttpRoutes.kt POST /api/http/send,
    model SendHttpRequest):
      host, port, use_https  <- parsed from request['url']
      request                <- raw HTTP/1.1 string built from method/path/headers/body
                                (preferred: preserves exact bytes, odd headers, dup claims)
      timeout_ms             <- 30000
    Fallback if reburp rejects the raw form with 400: structured form
      method, path, headers (map), body (string).
    Response shape is {request, response (raw string), status}; parsed to
    {status, len, body, headers}. On failure returns status 0 and an 'error' key.
    """
    method = (request.get("method") or "GET").upper()
    headers = request.get("headers") or {}
    body = request.get("body") or ""
    host, port, https, path = _split_url(request.get("url", ""))
    if not host:
        return {"status": 0, "len": 0, "body": "", "headers": {}, "error": "bad url"}
    payload = {"host": host, "port": port, "use_https": https, "timeout_ms": int(LONG * 1000),
               "request": _raw_request(method, host, port, https, path, headers, body)}
    try:
        st, d = _call(base, "POST", "/api/http/send", payload, timeout=LONG + 5)
        if st == 400:  # raw form refused: try structured
            st, d = _call(base, "POST", "/api/http/send", {
                "host": host, "port": port, "use_https": https, "method": method,
                "path": path, "headers": headers, "body": body or None,
                "timeout_ms": int(LONG * 1000)}, timeout=LONG + 5)
    except ReburpError as e:
        return {"status": 0, "len": 0, "body": "", "headers": {}, "error": str(e)}
    if st != 200 or not isinstance(d, dict):
        msg = d.get("error") if isinstance(d, dict) else str(d)[:200]
        return {"status": 0, "len": 0, "body": "", "headers": {},
                "error": "reburp HTTP %s: %s" % (st, msg)}
    rstatus, rhdrs, rbody = _parse_raw_response(d.get("response") or "")
    return {"status": d.get("status") or rstatus, "len": len(rbody.encode()),
            "body": rbody, "headers": rhdrs}


def send_to_repeater(base, request, tab_name=None):
    """POST /api/repeater/send {raw_request, tab_name}. Returns True on success."""
    host, port, https, path = _split_url(request.get("url", ""))
    raw = _raw_request((request.get("method") or "GET").upper(), host, port, https, path,
                       request.get("headers"), request.get("body") or "")
    body = {"raw_request": raw}
    if tab_name:
        body["tab_name"] = tab_name
    try:
        st, _ = _call(base, "POST", "/api/repeater/send", body)
    except ReburpError:
        return False
    return 200 <= st < 300


# ---------------------------------------------------------------- collaborator

def oast(base):
    """POST /api/collaborator/generate (Burp Pro). Returns {payload, id, secret_key}
    ('id' is the secret key used to poll). Returns {} if unavailable."""
    try:
        st, d = _call(base, "POST", "/api/collaborator/generate", {})
    except ReburpError:
        return {}
    if st != 200 or not isinstance(d, dict):
        return {"error": (d.get("error") if isinstance(d, dict) else str(d)[:200])}
    return {"payload": d.get("payload"), "id": d.get("secret_key"),
            "interaction_id": d.get("interaction_id"), "secret_key": d.get("secret_key")}


def oast_poll(base, id):
    """GET /api/collaborator/poll/{secretKey}. Returns list of interactions ([] on error)."""
    try:
        st, d = _call(base, "GET", "/api/collaborator/poll/" + urllib.parse.quote(str(id), safe=""),
                      timeout=10)
    except ReburpError:
        return []
    return d if st == 200 and isinstance(d, list) else []


# ---------------------------------------------------------------- CLI

def main(argv=None):
    ap = argparse.ArgumentParser(description="reburp (Burp REST) helper for jwt-arsenal")
    ap.add_argument("--reburp-url", default=DEFAULT)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    pp = sub.add_parser("pull")
    pp.add_argument("--limit", type=int, default=200)
    dp = sub.add_parser("decode")
    dp.add_argument("jwt")
    sub.add_parser("oast")
    a = ap.parse_args(argv)
    base = a.reburp_url.rstrip("/")

    if a.cmd == "status":
        if available(base):
            print("reburp available at %s" % base)
            return 0
        print("reburp NOT available at %s (is Burp running with reburp loaded?)" % base)
        return 1
    if not available(base) and a.cmd != "decode":
        print("reburp NOT available at %s" % base, file=sys.stderr)
        return 1
    if a.cmd == "pull":
        res = pull_jwts(base, a.limit)
        for r in res:
            print("[#%s] %s %s  %s\n    %s" % (r["history_index"], r["method"], r["url"],
                                               r["where"], r["token"]))
        print("%d unique JWT(s)" % len(res), file=sys.stderr)
        return 0
    if a.cmd == "decode":
        print(json.dumps(decode(base, a.jwt), indent=2))
        return 0
    if a.cmd == "oast":
        r = oast(base)
        print(json.dumps(r, indent=2))
        return 0 if r.get("payload") else 1


if __name__ == "__main__":
    sys.exit(main())
