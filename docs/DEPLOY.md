# Deploy runbook

The repo stays private until you decide to publish. This is the build-ready checklist
and the publish steps for when you give the go.

## Verify locally

```bash
pip install cryptography pytest
python -m pytest -q                       # 22 tests: lab, generator, scanner end-to-end, reburp
python lab/jwt_lab.py --self-test         # lab sanity, exits 0
```

Smoke the full loop against the bundled lab:

```bash
python lab/jwt_lab.py &                    # 127.0.0.1:7077
TOKEN=$(curl -s -XPOST http://127.0.0.1:7077/none/login | python -c "import sys,json;print(json.load(sys.stdin)['token'])")
python skills/jwt-arsenal/scripts/jwt_scan.py --token "$TOKEN" --url http://127.0.0.1:7077/none/me --claim role=admin -o scan_out
cat scan_out/scan_report.json            # vulnerable_classes should include "none"
```

## Install as a skill

- Claude Code: copy `skills/jwt-arsenal/` into `~/.claude/skills/`, or add the plugin
  marketplace (`.claude-plugin/marketplace.json`, `"source": "./"`).
- Hermes: `hermes skills install TikoTikTok/jwt-arsenal/skills/jwt-arsenal`
  (and `-p <profile>` for a delegation profile).
- Any agent: `npx skills add offensiveadhd/jwt-arsenal`.

## Publish to offensiveadhd (on your go)

```bash
cd C:/Users/tiko/proj/jwt-arsenal
git add -A && git commit -m "jwt-arsenal: generator, scanner, reburp bridge, lab, graph"
gh repo create offensiveadhd/jwt-arsenal --private --source=. --remote=origin --push
```

Keep it private until launch. When you want it public:

```bash
gh repo edit offensiveadhd/jwt-arsenal --visibility public
```

Optional: add it to a marketplace index and announce it the way the other
offensiveadhd skills ship.

## reburp

The Burp bridge needs reburp loaded in Burp Suite (listens on `127.0.0.1:9090`).
Upstream: github.com/forefy/reburp. The scanner's `--via-reburp` and the
`jwt_reburp.py` CLI fall back cleanly when reburp is not running, so nothing here
depends on Burp being up.
