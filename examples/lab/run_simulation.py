"""Run benign proof payloads against the local vulnerable lab.

The server is started in-process on 127.0.0.1 with an ephemeral port.
No external host is contacted. After each local request, the script scans
``app.py`` with Sourceline and correlates the successful payload with the
static finding for the same vulnerability class.
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import urlopen

LAB_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = LAB_ROOT.parents[1]
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(LAB_ROOT))

from app import make_server  # noqa: E402
from sourceline_sast import analyze_file  # noqa: E402

XSS_MARKER = "window.__sourceline_lab_xss=1"
SECRET_MARKER = "LAB-ONLY-SECRET-MARKER"


def fetch(base_url, path, params):
    url = f"{base_url}{path}?{urlencode(params)}"
    with urlopen(url, timeout=5) as response:  # noqa: S310 - loopback lab only
        return response.status, response.read().decode("utf-8")


def run_simulation():
    server = make_server(host="127.0.0.1", port=0)
    host, port = server.server_address[:2]
    if host != "127.0.0.1":
        server.server_close()
        raise RuntimeError(f"refusing non-loopback lab host: {host}")

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://{host}:{port}"
    try:
        _, denied = fetch(
            base_url,
            "/login",
            {"username": "admin", "password": "wrong-password"},
        )
        _, public_file = fetch(
            base_url, "/download", {"file": "hello.txt"}
        )

        _, xss_body = fetch(
            base_url,
            "/greet",
            {"name": f"<script>{XSS_MARKER}</script>"},
        )
        _, sqli_body = fetch(
            base_url,
            "/login",
            {"username": "admin' --", "password": "wrong-password"},
        )
        _, traversal_body = fetch(
            base_url, "/download", {"file": "../secret.txt"}
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    findings = analyze_file(LAB_ROOT / "app.py")
    by_rule = {finding.rule_id: finding for finding in findings}

    attacks = [
        {
            "name": "Reflected XSS",
            "payload": f"<script>{XSS_MARKER}</script>",
            "succeeded": XSS_MARKER in xss_body and "<script>" in xss_body,
            "evidence": "script marker reflected unescaped in HTML",
            "rule_id": "SL-XSS-001",
        },
        {
            "name": "SQL injection login bypass",
            "payload": "admin' --",
            "succeeded": sqli_body == "Welcome, admin",
            "evidence": "wrong password accepted after SQL comment payload",
            "rule_id": "SL-SQL-001",
        },
        {
            "name": "Path traversal",
            "payload": "../secret.txt",
            "succeeded": SECRET_MARKER in traversal_body,
            "evidence": "fictional lab secret read outside public/",
            "rule_id": "SL-PATH-001",
        },
    ]
    for attack in attacks:
        finding = by_rule.get(attack["rule_id"])
        attack["finding"] = finding
        attack["correlated"] = bool(attack["succeeded"] and finding)

    return {
        "host": host,
        "port": port,
        "controls": {
            "wrong_password_denied": denied == "Access denied",
            "public_file_served": "public lab file" in public_file,
        },
        "attacks": attacks,
        "findings": findings,
    }


def main():
    result = run_simulation()
    print("Sourceline local attack simulation")
    print(
        f"Target: http://{result['host']}:{result['port']} "
        "(loopback only, ephemeral port)"
    )
    print(
        "Controls: "
        f"wrong password denied={result['controls']['wrong_password_denied']}, "
        f"public file served={result['controls']['public_file_served']}"
    )
    print()
    for attack in result["attacks"]:
        finding = attack["finding"]
        status = "SUCCESS" if attack["succeeded"] else "FAILED"
        print(f"[{status}] {attack['name']}")
        print(f"  payload: {attack['payload']}")
        print(f"  evidence: {attack['evidence']}")
        if finding:
            print(
                "  Sourceline: "
                f"{finding.rule_id} {finding.cwe} "
                f"examples/lab/app.py:{finding.line} sink={finding.sink}"
            )
        else:
            print("  Sourceline: no matching finding")
        print(f"  correlated: {attack['correlated']}")

    correlated = sum(attack["correlated"] for attack in result["attacks"])
    print()
    print(
        f"Result: {correlated}/{len(result['attacks'])} local attacks "
        "correlated with Sourceline findings"
    )
    controls_ok = all(result["controls"].values())
    return 0 if controls_ok and correlated == len(result["attacks"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
