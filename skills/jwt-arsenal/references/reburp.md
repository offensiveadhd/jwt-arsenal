# reburp: driving Burp Suite from jwt-arsenal

## What it is

reburp is a Burp Suite extension that exposes Burp's Montoya API as a REST server on
`http://127.0.0.1:9090` (loopback only). Anything you can do in Burp (read proxy history,
send requests, push to Repeater, use Collaborator) becomes a JSON call. Upstream:
https://github.com/forefy/reburp. The maintainer of this repo keeps a fork.

## Install

1. Get `reburp.jar` (build it with `./gradlew build`, or take a release from upstream or the fork).
2. Burp Suite: Extensions > Add > Extension type Java > select `reburp.jar`.
3. The extension starts listening on port 9090. Check it:
   `python scripts/jwt_reburp.py status` (exit 0 = up, exit 1 = not available).
4. Different host or port: `REBURP_URL=http://127.0.0.1:9191` or `--reburp-url`.

Collaborator routes need Burp Suite Professional.

## Routes this skill uses

| Route | Used for |
|---|---|
| `GET /api/meta/version` | liveness probe (`available()`), falls back to `GET /api/status` |
| `GET /api/proxy/history?limit=N&include_body=true` | pull captured requests and responses to harvest JWTs |
| `POST /api/http/jwt/decode` `{token}` | decode header and payload, returns `issues` (alg none, no exp, admin role) |
| `POST /api/http/send` | send one request through Burp so it lands in proxy history |
| `POST /api/repeater/send` `{raw_request, tab_name}` | hand a forged request to the human in Repeater |
| `POST /api/collaborator/generate` | new Collaborator payload for blind jku / kid / SSRF tests |
| `GET /api/collaborator/poll/{secretKey}` | list DNS/HTTP interactions for that payload |
| `GET /openapi.json` | authoritative schema, check it if a field name ever changes |

`/api/http/send` fields (from `SendHttpRequest`): `host`, `port`, `use_https`, plus either
`request` (raw HTTP/1.1 string) or `method` + `path` + `headers` + `body`. Optional
`timeout_ms`, `redirect_mode`. The skill sends the raw form (exact bytes, nothing normalised
away) and retries with the structured form on a 400. The reply is
`{request, response, status}`; `jwt_reburp.send()` parses it into `{status, len, body, headers}`.

## Python and CLI

```
python scripts/jwt_reburp.py status
python scripts/jwt_reburp.py pull --limit 200     # JWTs found in Burp history
python scripts/jwt_reburp.py decode <JWT>         # works offline too (local fallback)
python scripts/jwt_reburp.py oast                 # {payload, id} for blind tests
python scripts/jwt_scan.py --token <JWT> --url <URL> --via-reburp
```

Every call uses short timeouts and fails soft: with Burp closed you get a clear "not available"
message and the scanner falls back to plain `urllib`.

## Threat model

reburp has no authentication. It binds to loopback only, so the exposure is any local process
or any browser page that can reach `127.0.0.1:9090` (a hostile web page can fire blind
cross-origin POSTs at it). Treat it as a local root-equivalent control channel for Burp:
load the extension only for an engagement, keep it off shared machines, and do not forward or
tunnel the port. Requests sent through it hit whatever host you name, so stay inside scope.

## Why reburp

Driving Burp by clicking its window is slow and brittle. reburp makes it headless and
scriptable: no desktop automation, no screenshots, no focus fights. Every action is a
curl-able JSON call you can log, replay and diff. Forged tokens do not vanish into a script
either: every attempt lands in Burp's proxy history, and the promising ones can be pushed to
Repeater, so the human tester picks up exactly where the automation stopped, with the full
evidence trail already in the tool they report from.
