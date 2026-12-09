# jwt-arsenal - build contract (shared interface spec for parallel subagents)

A skill + tooling repo that turns one captured JWT into every attack variant, **tests** them
against a target, drives Burp through **reburp**, and ships with a vulnerable lab so the whole
thing is verifiable in CI. Published later to github.com/offensiveadhd/jwt-arsenal.

Repo root: `C:\Users\tiko\proj\jwt-arsenal`. Python 3.14, `cryptography` available. Windows + Git Bash.
Style: no em dashes in deliverables, no AI-speak, loopback-only, authorized-testing framing.

## Attack classes (the 10 on the lets graph) - canonical keys

`sig` (no signature check), `none` (alg:none), `weak` (weak HMAC secret), `confusion`
(RS→HS alg confusion), `psychic` (ES256 r=s=0), `keyhdr` (jwk/jku/x5u/x5c injection),
`kid` (kid traversal/SQLi/cmdi), `parser` (serialization/dup-claim tricks), `lifecycle`
(revocation/type/replay), `jwe` (encrypted-token tricks). Plus `claims` (tamper after a
working forge) and `secure` (control, must reject every attack).

## Already in the repo (do not rewrite)

- `skills/jwt-arsenal/scripts/jwt_payloads.py` - the generator. CLI: `jwt_payloads.py <JWT> [opts]`,
  writes `<outdir>/payloads.txt` (one token per line) and `payloads.json`
  (list of `{id,category,test,signing_key,token}`), plus `<outdir>/attacker/{jwks.json,cert.pem}`.
  Categories emitted: baseline, signature, alg-none, weak-secret, known-secret, alg-confusion,
  psychic-sig, jwk-embed, jku, x5u, x5c, kid-traversal, kid-sqli, kid-nosqli, kid-cmdi, kid-ssrf,
  claims, format. Importable: `import jwt_payloads as J` exposes `b64u`, `b64u_dec`, `forge`,
  `seg`, `hdr`, `jdump`. **Reuse it; do not duplicate token-forging logic.**
- `skills/jwt-arsenal/references/payloads.md` - the human cheat sheet (14 sections, CVE map).

## Component 1 - Vulnerable lab  (OWNER: agent-lab, file: `lab/jwt_lab.py`)

One stdlib `http.server` (no Flask), binds `127.0.0.1:<port>` (default 7077, `--port`).
Self-contained: generates its own RSA + HMAC keys at startup, prints them to stderr.
Each attack class is one "app" mounted at `/<key>`:

- `POST /<key>/login`  body `{"user":"bob"}` (optional) -> `200 {"token":"<JWT>"}`.
  Token is a normal valid token for that app: `sub/user=bob`, `role=user`, `exp=now+3600`,
  `iss=https://lab.local`, `aud=api`, and for most apps `alg` per the app (HS256, or RS256 for
  confusion/keyhdr, ES256 for psychic).
- `GET  /<key>/me`  header `Authorization: Bearer <JWT>` -> `200 {"user":..,"role":..,"admin":<bool>}`
  when the token verifies under THAT app's (flawed) rule, else `401 {"error":".."}`.
  `admin` is `true` iff decoded `role=="admin"` or `user in {"admin","administrator"}`.
  So privilege escalation is observable as `admin:true` or a changed `user`.

Apps to implement (the flaw is in `/me` verification):
| key | issue alg | flaw in /me |
|---|---|---|
| `sig` | HS256 | decodes without verifying the signature at all |
| `none` | HS256 | accepts `alg:none` (empty sig); still verifies HS256 otherwise |
| `weak` | HS256 | secret is `secret` (crackable) |
| `confusion` | RS256 | verifies with the RSA public key but lets the token choose `alg`, so HS256 signed with the PEM public-key bytes passes |
| `psychic` | ES256 | treats an all-zero ECDSA signature as valid (emulates CVE-2022-21449) |
| `jwk` | RS256 | trusts a public key embedded in the header `jwk` |
| `jku` | RS256 | fetches the header `jku` URL and trusts the returned JWKS (SSRF-capable; only fetches `127.0.0.1`/`localhost` for lab safety, and records every fetched URL at `/__introspect`) |
| `kidtrav` | HS256 | uses header `kid` as a file path, reads the file, uses its bytes as the HMAC key (so `kid=/dev/null`-style -> empty key). On Windows also treat a missing file as empty key |
| `kidsql` | HS256 | builds `SELECT key FROM keys WHERE kid='<kid>'` against an in-memory table; a `UNION SELECT 'pwned'` makes the key `pwned` |
| `secure` | HS256 | correct: constant-time HS256 verify, rejects `none`, checks `exp`. MUST reject every attack. |

Also:
- `GET /` -> JSON index `{"apps":[{"key","login","me","vuln"}], "version"}`.
- `GET /__introspect` -> `{"jku_fetches":[...urls...]}` so tests can prove the SSRF fetch fired.
- A `--self-test` flag that issues a token from each app, calls its `/me`, and exits non-zero if a
  baseline token is not accepted (sanity for CI before the scanner runs).
- Expose `build_lab()` returning the `HTTPServer` and a `start_lab(port=0)` helper returning
  `(server, base_url, thread)` so tests start it in-process on an ephemeral port.

`python lab/jwt_lab.py --list` prints the table. Keep it under ~450 lines, stdlib + cryptography only.

## Component 2 - Active scanner  (OWNER: agent-scan, file: `skills/jwt-arsenal/scripts/jwt_scan.py`)

Takes one target, fires every generated payload, classifies accepted vs rejected against baselines,
prints a ranked table and writes a JSON report. stdlib `urllib` for HTTP (no requests).

CLI:
```
jwt_scan.py --token <JWT> --url <verify_url> [--issue-url U] [--method GET]
            [--header 'K: V']... [--success-regex RE] [--fail-regex RE]
            [--pubkey FILE] [--attacker-url U] [--collab HOST]
            [--via-reburp] [--only cat,cat] [--outdir DIR] [--rps N] [--insecure]
```
- Imports `jwt_payloads` (same dir) to build payloads in-process (do NOT shell out); reuse its
  `Payloads`/category builders by calling it as a library if practical, else `runpy` it to a temp
  outdir and read `payloads.json`. Put the token into the request by replacing the baseline token
  string wherever it appears in URL+headers+body (default: `Authorization: Bearer <token>`).
- **Baseline controls first**: original token, tampered-claims+badsig, no token. Derive the
  acceptance oracle automatically: status code and body length of the original (accepted) vs
  no-token (rejected). A payload is ACCEPTED if its response matches the accepted baseline
  (status class + body-similarity) and NOT the rejected one; `--success-regex`/`--fail-regex`
  override. Flag ESCALATION when an accepted response differs from baseline in a way that implies
  more privilege (regex `admin|administrator` appears, or the reflected user changed) - the lab
  `/me` body makes this detectable.
- Output: console table `id | category | verdict(ACCEPT/reject/ESCALATE/error) | test`, a summary
  per attack class (which classes the target is vulnerable to), and `<outdir>/scan_report.json`
  = `{target, baseline:{...}, findings:[{id,category,test,verdict,status,len,token}], vulnerable_classes:[...]}`.
- `--via-reburp`: send through `jwt_reburp.send()` (Component 3) instead of urllib, so traffic lands
  in Burp. If reburp is down, print a clear note and fall back to urllib.
- Deterministic, rate-limited (`--rps`, default 20), honors a `--dry-run` that only lists.

## Component 3 - reburp integration  (OWNER: agent-reburp, files: `skills/jwt-arsenal/scripts/jwt_reburp.py`, `skills/jwt-arsenal/references/reburp.md`)

reburp = Burp extension exposing the Montoya API as REST on `http://127.0.0.1:9090`
(unauthenticated, loopback). Base override: `REBURP_URL` env or `--reburp-url`. stdlib only.

Functions (importable):
- `available(base=DEFAULT) -> bool` : GET `/api/meta/version` (or `/api/status`) with a 2s timeout.
- `pull_jwts(base, limit=200) -> list[dict]` : GET `/api/proxy/history?limit=`, scan request+response
  for `eyJ`-prefixed JWTs (header, cookie, body, query), return
  `[{token,where,url,method,history_index}]`, de-duplicated.
- `decode(base, token) -> dict` : POST `/api/http/jwt/decode` (fall back to local decode via
  `jwt_payloads.b64u_dec` if the route 404s).
- `send(base, request) -> {status,len,body,headers}` : send one HTTP request through Burp via
  `/api/http/send` so it is logged and repeatable; accept a normalized request dict
  `{url,method,headers,body}` and translate to reburp's schema (inspect the OpenAPI at
  `/openapi.json` at runtime to confirm field names; code defensively).
- `oast(base) -> {payload,id}` and `oast_poll(base,id) -> list` : wrap
  `/api/collaborator/generate` + `/api/collaborator/poll/{secretKey}` for blind jku/kid/SSRF tests.
- `send_to_repeater(base, request)` via `/api/repeater/send` so the tester can hand a juicy forged
  token to the human in Burp.
- CLI: `jwt_reburp.py status|pull|decode <JWT>|oast` for quick manual use.
Reference doc `reburp.md`: what reburp is, install (load `reburp.jar` in Burp, port 9090), the
routes this skill uses, the loopback/unauth threat note, and a "why reburp" promo paragraph.
reburp is NOT running now, so make every call fail soft; tests mock it with a tiny local server.

## Component 4 - Tests + CI  (OWNER: agent-tests, files: `tests/test_*.py`, `tests/conftest.py`, `.github/workflows/test.yml`, `pytest.ini`)

pytest. Must pass offline, no external network, no Burp.
- `conftest.py`: fixture `lab` that imports `lab/jwt_lab.py`, `start_lab(port=0)`, yields base_url,
  tears down. Add repo paths to `sys.path`.
- `test_generator.py`: run `jwt_payloads.py` on a sample HS256 and RS256 token (make them in the
  test), assert payloads.json is non-empty, every token has 2 dots or is a JSON object, and that
  forged HS/alg-confusion signatures verify under the expected key (port the checks from
  `tools/verify_legacy.py`).
- `test_lab.py`: each vuln app accepts its own baseline token; `secure` rejects a no-sig token.
- `test_scan_end_to_end.py` (the money test): for each vuln app, run `jwt_scan` against
  `/<key>/me` and assert the matching attack class shows ACCEPT/ESCALATE; run against `secure`
  and assert NO class is accepted (zero false positives). This is the self-validating loop.
- `test_reburp.py`: stand up a tiny stub HTTP server mimicking the reburp routes used; assert
  `available`, `pull_jwts`, `send`, `oast` behave; assert `available` is False when nothing listens.
- `.github/workflows/test.yml`: ubuntu, python 3.12+3.14 matrix, `pip install cryptography pytest`,
  run `pytest -q`. Badge-ready (`JWT arsenal tests`).

## Component 5 - SKILL, docs, graph, packaging  (OWNER: agent-docs, Fable)

- `skills/jwt-arsenal/SKILL.md`: YAML frontmatter `name: jwt-arsenal`, a rich `description` with
  trigger phrases (jwt, json web token, alg none, jwt_tool, forge jwt, kid injection, jwks,
  jku, algorithm confusion, bearer token, auth bypass, reburp). Body = the workflow:
  recon -> generate (jwt_payloads.py) -> test (jwt_scan.py) -> through Burp (jwt_reburp) ->
  claim tampering -> report. Show the exact commands. Point to references/payloads.md and
  references/reburp.md. Mirror the lets-graph flow. Authorized-testing note up top.
- `README.md`: beautiful and practical. Hero with the graph, badges (tests, license MIT, python,
  "drives Burp via reburp"), a 30-second quickstart against the bundled lab, a table of the 10
  attack classes, the reburp section (promote it: what it is, install, `--via-reburp`), the lab
  section, install-as-skill instructions (Claude Code `~/.claude/skills`, Hermes, `npx skills add`),
  and a safety/authorization section. Embed the attack-map graph as `docs/graph/attack-map.svg`
  (dark-violet lets palette: bg #140d1f, idea #b48ead, step #6bf0ff, data #0e3b3b/teal text,
  decision #ff5c8a, green #7cffb2; rounded node cards, curved edges) rendered to match the lets
  board layout (recon row -> forge fan-out to 10 classes -> accepted? -> reforge -> claims ->
  report). The board JSON is at `docs/graph/jwt-attack-map.lets.json` (already written) - read it
  for the exact node labels/tooltips, and render an SVG that is legible on GitHub (viewBox ~1800x1200).
- `docs/graph/jwt-attack-map.lets.json` already exists: a lets `graph.load` payload so the user can
  reopen the board in lets. README must show how: `/lets graph` then load it (one line).
- `.claude-plugin/plugin.json` + `.claude-plugin/marketplace.json` (`"source":"./"`),
  `LICENSE` (MIT, (c) 2026 TikoTikTok), `docs/DEPLOY.md` runbook (local install + how to publish
  to offensiveadhd when ready). Follow the user's existing skill-repo repos (codeql-mrva, vulnlookup)
  for the manifest shape.

## Integration (OWNER: orchestrator)

After agents return: wire `jwt_scan --via-reburp` to `jwt_reburp.send`, run `pytest -q`, fix
mismatches, render the final README in a browser pane, and present. Do NOT `gh repo create` or push
until the user says go (their standing rule: build-ready, deploy on explicit go).
