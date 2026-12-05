#!/usr/bin/env python3
"""Verify resource.url whitespace semantics against the shared v1 fixture.

Usage: python3 repro/repro_resource_url_whitespace.py [output.json]
No evidence-registry file is modified. The optional output contains only
deterministic fixture results, suitable for cross-runtime comparison.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from guard.policy import PaymentParseError, PaymentRequirements  # noqa: E402

FIXTURE = HERE / "fixtures" / "resource-url-whitespace-v1.json"


def main() -> None:
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    results = []
    failures = []
    for row in fixture["rows"]:
        payload = {
            "resource": row["resource"],
            "accepts": [{"amount": "1", "payTo": "merchant", "asset": "USDC", "network": "base"}],
        }
        try:
            parsed = PaymentRequirements.from_402(payload)
            actual = {
                "outcome": "absent" if parsed.resource == "" else "bind",
                "identity": parsed.resource,
            }
        except PaymentParseError:
            actual = {"outcome": "veto"}
        result = {"id": row["id"], **actual}
        results.append(result)
        for key, expected in row["expected"].items():
            if actual.get(key) != expected:
                failures.append({"id": row["id"], "field": key,
                                 "expected": expected, "actual": actual.get(key)})

    report = {"fixture_version": fixture["version"], "rows": results,
              "passed": len(results) - len({f["id"] for f in failures}),
              "failed": len({f["id"] for f in failures})}
    encoded = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if len(sys.argv) > 1:
        Path(sys.argv[1]).write_text(encoded, encoding="utf-8")
    sys.stdout.write(encoded)
    if failures:
        print(json.dumps(failures, ensure_ascii=False), file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
