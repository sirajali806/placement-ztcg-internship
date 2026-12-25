from pathlib import Path

FILES = {
    ".gitignore": """.env
.env.*
!.env.example
*.pem
*.key
*.p12
*.pfx
*.crt
*.der
id_rsa*
id_ed25519*
credentials.json
secrets.json
__pycache__/
*.py[cod]
.venv/
venv/
artifacts/*.jsonl
artifacts/*.log
.DS_Store
Thumbs.db
""",
    ".gitleaks.toml": """title = "placement-ztcg-internship gitleaks config"

[extend]
useDefault = true

[[rules]]
id = "bearer-token-literal"
description = "Detect hardcoded Bearer tokens"
regex = '''(?i)\\bbearer\\s+[a-z0-9\\-._~+/]+=*'''
keywords = ["bearer"]

[allowlist]
description = "Lab docs and synthetic fixtures"
paths = ['(^|/)README\\.md$', '(^|/)SECURITY\\.md$', '(^|/)docs/']
""",
    "SECURITY.md": """# Security Policy

## Scope
Applies to `placement-ztcg-internship` security lab scripts, workflows, and documentation.

## Out of Scope
- GitHub hosted runner or infrastructure vulnerabilities
- Denial-of-service testing against shared public endpoints

## Reporting a Vulnerability
Do not open public GitHub Issues for security vulnerabilities. Use GitHub Private Vulnerability Reporting or contact the internship security lead directly.

## Response SLA
- Acknowledgment: within 48 hours
- Triage: within 5 business days
- Critical/High remediation target: within 7 days
""",
    "docs/branch-protection.md": """# Branch Protection Recommendations (`main`)

1. Require a pull request before merging (at least 1 approving review).
2. Require the `secret-scan` status check to pass before merging.
3. Require conversation resolution before merging.
4. Block force pushes and branch deletion on `main`.
""",
    ".github/workflows/secret-scan.yml": """name: secret-scan

on:
  pull_request:
    branches: [main]
  push:
    branches: [main]

jobs:
  gitleaks:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: gitleaks/gitleaks-action@v2
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          GITLEAKS_CONFIG: .gitleaks.toml
""",
    "scripts/generate_logs.py": """#!/usr/bin/env python3
from __future__ import annotations

import argparse
import datetime as dt
import json
import random
from pathlib import Path
from typing import Any


def generate_events(count: int, seed: int) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    base_time = dt.datetime(2026, 12, 25, 0, 0, 0, tzinfo=dt.timezone.utc)
    users = ["alice", "bob", "charlie", "dana", "svc-billing"]
    normal_ips = ["198.51.100.10", "198.51.100.14", "198.51.100.22"]
    attacker_ips = ["203.0.113.77", "203.0.113.88"]

    events: list[dict[str, Any]] = []
    for i in range(count):
        ts = (base_time + dt.timedelta(seconds=i * 15)).isoformat()
        roll = rng.random()
        if roll < 0.70:
            event = {
                "timestamp": ts,
                "category": "api_access",
                "outcome": "success",
                "user": rng.choice(users),
                "src_ip": rng.choice(normal_ips),
                "method": "GET",
                "path": f"/api/v1/projects/{rng.randint(100, 120)}",
                "status": 200,
                "seed": seed,
            }
        elif roll < 0.88:
            event = {
                "timestamp": ts,
                "category": "auth",
                "outcome": "failure",
                "reason": "invalid_credentials",
                "user": rng.choice(["alice", "admin", "root"]),
                "src_ip": rng.choice(attacker_ips),
                "method": "POST",
                "path": "/api/v1/auth/login",
                "status": 401,
                "seed": seed,
            }
        else:
            event = {
                "timestamp": ts,
                "category": "api_probe",
                "outcome": "denied",
                "probe_type": "idor",
                "user": rng.choice(["bob", "charlie"]),
                "src_ip": rng.choice(attacker_ips),
                "method": "GET",
                "path": f"/api/v1/invoices/{rng.randint(9000, 9999)}",
                "status": 403,
                "seed": seed,
            }
        events.append(event)
    return events


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic SIEM JSONL logs.")
    parser.add_argument("--count", type=int, default=200)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--out", type=Path, default=Path("artifacts/siem_logs.jsonl"))
    args = parser.parse_args()

    args.out.parent.mkdir(parents=True, exist_ok=True)
    events = generate_events(count=args.count, seed=args.seed)
    with args.out.open("w", encoding="utf-8") as fh:
        for row in events:
            fh.write(json.dumps(row, sort_keys=True) + "\\n")
    print(f"Wrote {len(events)} deterministic events to {args.out} (seed={args.seed})")


if __name__ == "__main__":
    main()
""",
    "README.md": """# placement-ztcg-internship

Week 1 • Task 1 security lab initialization with `.gitignore` hardening, `.gitleaks.toml`, `SECURITY.md`, branch protection guidance, and deterministic synthetic SIEM log generation.

## Reproduce Locally

```bash
python scripts/generate_logs.py --count 200 --seed 42 --out artifacts/siem_logs.jsonl
python scripts/generate_logs.py --count 200 --seed 42 --out artifacts/verify.jsonl
fc artifacts\\siem_logs.jsonl artifacts\\verify.jsonl
""",
}

for rel_path, content in FILES.items():
target = Path(rel_path)
target.parent.mkdir(parents=True, exist_ok=True)
target.write_text(content, encoding="utf-8")
print(f"Wrote {rel_path}")