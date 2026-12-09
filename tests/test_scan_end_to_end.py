"""The money test: run the scanner against each vulnerable lab app and assert it names
the matching attack class, and against the `secure` control app assert zero findings."""
import json
import os
import subprocess
import sys
import urllib.request

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCAN = os.path.join(ROOT, "skills", "jwt-arsenal", "scripts", "jwt_scan.py")

# lab app -> attack-class key the scanner must report as vulnerable
VULN = {
    "sig": "sig",
    "none": "none",
    "weak": "weak",
    "psychic": "psychic",
    "jwk": "keyhdr",
    "kidtrav": "kid",
    "kidsql": "kid",
    "confusion": "confusion",
}


def _post(url, data=b"{}"):
    req = urllib.request.Request(url, method="POST", data=data)
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read().decode())


def _get_bytes(url):
    with urllib.request.urlopen(url, timeout=5) as r:
        return r.read()


def _scan(base, key, outdir, *extra):
    token = _post(f"{base}/{key}/login")["token"]
    cmd = [sys.executable, SCAN, "--token", token, "--url", f"{base}/{key}/me",
           "--claim", "role=admin", "-o", outdir, *extra]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
    report_path = os.path.join(outdir, "scan_report.json")
    assert os.path.exists(report_path), f"no report for {key}: {r.stderr[-800:]}\n{r.stdout[-800:]}"
    with open(report_path, encoding="utf-8") as f:
        return json.load(f), r.stdout


@pytest.mark.parametrize("key", [k for k in VULN if k != "confusion"])
def test_scanner_flags_each_vulnerable_class(lab, tmp_path, key):
    report, out = _scan(lab, key, str(tmp_path / key))
    vuln = set(report["vulnerable_classes"])
    assert VULN[key] in vuln, f"{key}: expected {VULN[key]} in {sorted(vuln)}\n{out[-1200:]}"


def test_scanner_flags_alg_confusion(lab, tmp_path):
    pub = tmp_path / "confusion_pub.pem"
    pub.write_bytes(_get_bytes(f"{lab}/confusion/pubkey"))
    report, out = _scan(lab, "confusion", str(tmp_path / "confusion"), "--pubkey", str(pub))
    assert "confusion" in report["vulnerable_classes"], f"confusion not detected\n{out[-1200:]}"


def test_scanner_is_clean_on_the_secure_app(lab, tmp_path):
    report, out = _scan(lab, "secure", str(tmp_path / "secure"))
    vuln = report["vulnerable_classes"]
    assert vuln == [], f"false positives on secure app: {vuln}\n{out[-1500:]}"
