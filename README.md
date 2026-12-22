<div align="center">

# JWT Arsenal

**One captured JWT in. Every attack out.**

A payload generator, an active scanner that names the vulnerable classes, and a deliberately
vulnerable lab to prove them on.

[![tests](https://github.com/offensiveadhd/jwt-arsenal/actions/workflows/test.yml/badge.svg)](https://github.com/offensiveadhd/jwt-arsenal/actions/workflows/test.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-black.svg)](LICENSE)
![python 3.12+](https://img.shields.io/badge/python-3.12%2B-6bf0ff.svg)
[![optional: Burp via reburp](https://img.shields.io/badge/Burp-via%20reburp-ff6633.svg)](#optional-route-it-through-burp)
![attack classes: 12](https://img.shields.io/badge/attack%20classes-12-ff5c8a.svg)

<img src="docs/graph/attack-map.svg" alt="JWT Arsenal attack map: recon, forge and test, ten attack classes, accepted?, re-forge, claim tampering, report" width="920">

</div>

Point it at a token and it forges every known JWT attack, fires them at the target and tells you
which classes the server accepts. It needs Python and one package, nothing else. The whole thing
is verifiable offline against the bundled lab, so you can learn it and trust it before you point
it at anything real.

> **Authorized testing only.** Use this against systems you own or have written permission to
> test. The `lab/` server is a safe, self-contained target for practice and CI.

## 30-second quickstart (against the bundled lab)

```bash
pip install cryptography

# 1. start the vulnerable lab
python lab/jwt_lab.py            # 127.0.0.1:7077

# 2. grab a normal token from one of its apps
curl -s -XPOST http://127.0.0.1:7077/none/login      # -> {"token":"eyJ..."}

# 3. forge every payload and fire them at the target
python skills/jwt-arsenal/scripts/jwt_scan.py \
    --token "eyJ..." \
    --url http://127.0.0.1:7077/none/me \
    --claim role=admin -o scan_out

# -> a table of ACCEPT / reject / ESCALATE, and scan_out/scan_report.json
#    "vulnerable_classes": ["none", ...]
```

Run it against `/secure/me` instead and it reports nothing: zero false positives by design.

## The two tools

### 1. Generate (`jwt_payloads.py`)

One token becomes every payload. Writes a Burp Intruder list and the attacker key material
for `jku`/`x5u` tests.

```bash
python skills/jwt-arsenal/scripts/jwt_payloads.py "<JWT>" \
    --impersonate admin --claim role=admin \
    --pubkey jwks.json \
    --attacker-url https://YOUR_HOST/jwks.json \
    --collab abc123.oastify.com \
    -o jwt_out
# jwt_out/payloads.txt   one token per line (Burp Intruder / ffuf)
# jwt_out/payloads.json  id -> which test it runs
# jwt_out/attacker/      jwks.json + cert.pem to host for jku/x5u
```

### 2. Test (`jwt_scan.py`)

Fires the payloads at a live target, derives the acceptance oracle from three baseline controls
(original token, tampered + bad signature, no token), and classifies every response.

```bash
python skills/jwt-arsenal/scripts/jwt_scan.py --token "<JWT>" --url https://target/api/me \
    --pubkey jwks.json --claim role=admin -o scan_out
```

`ESCALATE` means a forged token was accepted **and** the response shows more privilege (an admin
field, a changed identity). The report lists the vulnerable classes and the token for each.

Both tools talk plain HTTP on their own. If you work in Burp, there is an
[optional bridge](#optional-route-it-through-burp).

## The 12 attack classes

Everything on the map, with the lab app that proves each one.

| Class | What it tests | CVEs | Lab app |
|---|---|---|---|
| **No signature check** | `decode()` instead of `verify()`, stripped or empty signature | CVE-2020-28042 | `sig` |
| **alg: none** | 16 case spellings, dup/missing `alg`, original sig kept | CVE-2018-1000531, CVE-2022-23540 | `none` |
| **Weak HMAC secret** | crack HS256/384/512 offline, spray defaults | CVE-2019-20933 | `weak` |
| **Algorithm confusion** | RS/ES to HS256, public-key bytes as the HMAC secret | CVE-2016-5431, CVE-2017-11424, CVE-2022-29217, CVE-2023-48223 | `confusion` |
| **Psychic signature** | ES256 `r = s = 0` | CVE-2022-21449 | `psychic` |
| **jwk injection** | embed your own public key in the header | CVE-2018-0114 | `jwk` |
| **jku / x5u / x5c** | point key discovery at your JWKS, trusted-domain bypasses, SSRF | - | `jku` |
| **kid injection** | path traversal, `UNION SELECT 'pwned'`, command injection | - | `kidtrav`, `kidsql` |
| **Parser tricks** | JSON serialization, duplicate claims, python-jwt polyglot, nested `cty` | CVE-2022-39227 | - |
| **Lifecycle / logic** | revocation gaps, token-type confusion, cross-service replay | - | - |
| **Claim tampering** | identity, role, `exp`, `aud` (CVE-2020-26160), `iss`, 2nd-order injection | CVE-2020-26160 | - |
| **JWE** | inner `alg:none`, RSA1_5 padding oracle, invalid-curve | - | - |

Every payload string, the key-location cheat sheet, the hashcat lines and the full CVE map are in
[`references/payloads.md`](skills/jwt-arsenal/references/payloads.md).

## Optional: route it through Burp

Nothing above needs Burp. If you already work in it, `jwt_reburp.py` and the scanner's
`--via-reburp` flag send the same traffic through
[reburp](https://github.com/forefy/reburp), a Burp Suite extension that exposes Burp's Montoya
API as a local REST server on `127.0.0.1:9090`.

```bash
python skills/jwt-arsenal/scripts/jwt_reburp.py pull           # JWTs from Burp proxy history
python skills/jwt-arsenal/scripts/jwt_scan.py --token "<JWT>" --url https://target/api/me --via-reburp
```

- `jwt_reburp.py pull` lists the tokens in your proxy history.
- `jwt_scan.py --via-reburp` puts every forged request in Burp history.
- `jwt_reburp.py oast` gets a Burp Collaborator payload for blind `jku` / `kid` / SSRF tests
  (Burp Pro).
- `jwt_reburp.send_to_repeater` opens the winning token in a Repeater tab.

Without reburp running, `--via-reburp` prints a note and falls back to plain HTTP. Install: load
`reburp.jar` into Burp (Extensions tab); it starts on port 9090. The routes used are in
[`references/reburp.md`](skills/jwt-arsenal/references/reburp.md).

> reburp binds loopback only but is **unauthenticated**: anything that can reach `localhost:9090`
> can drive Burp. Run it on a trusted workstation.

## The lab

`lab/jwt_lab.py` is a stdlib HTTP server with one app per attack class, each `/me` endpoint
wired to a specific flaw, plus a correctly-implemented `secure` control that must reject
everything.

```bash
python lab/jwt_lab.py --list      # the app table
python lab/jwt_lab.py --self-test # sanity check, exits 0
```

It is the target the test suite runs against, which is how this repo proves that every attack
class actually fires and that a correct implementation is left clean.

## The attack map in lets

The graph above is a live [lets](https://github.com/offensiveadhd/lets) board. Open it and point
at any node to read the exact payloads:

```
/lets graph
```

then load [`docs/graph/jwt-attack-map.lets.json`](docs/graph/jwt-attack-map.lets.json). Regenerate
the README SVG from the board with `python tools/render_graph_svg.py`.

## Install as a skill

```bash
# Claude Code
cp -r skills/jwt-arsenal ~/.claude/skills/

# Hermes Agent
hermes skills install offensiveadhd/jwt-arsenal/skills/jwt-arsenal

# any agent
npx skills add offensiveadhd/jwt-arsenal
```

Or add the plugin marketplace (`.claude-plugin/marketplace.json`, `"source": "./"`).

## Tests

```bash
pip install cryptography pytest
python -m pytest -q      # lab, generator, scanner end-to-end, Burp bridge
```

The end-to-end suite runs the real scanner against every vulnerable lab app and asserts the
matching class is found, then asserts the `secure` app yields nothing.

## Layout

```
skills/jwt-arsenal/
  SKILL.md                 the workflow for an agent
  scripts/jwt_payloads.py  generator
  scripts/jwt_scan.py      active scanner
  scripts/jwt_reburp.py    optional Burp bridge
  references/payloads.md   human cheat sheet (14 sections, CVE map)
  references/reburp.md     reburp routes and threat note (optional)
lab/jwt_lab.py             the vulnerable lab
tests/                     the self-validating suite
tools/render_graph_svg.py  board JSON -> README SVG
docs/graph/                the lets board + rendered SVG
```

## License

MIT, (c) 2026 TikoTikTok. For authorized security testing and education.
