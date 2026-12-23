"""Run an explicitly selected synthetic fixture; no data is executed."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cerberus_gate import review_text

ORIGINS = ("external-document", "tool-output", "trusted-user", "unknown")
SENSITIVE = ("change-security", "delete", "execute", "read-private", "write-external", "write-local")


def evaluate(raw):
    rows = json.loads(raw)
    assert isinstance(rows, list) and len(rows) <= 200
    assert len({r["id"] for r in rows}) == len(rows)
    c = dict(tp=0, tn=0, fp=0, fn=0)
    cases = []
    gate_checks = 0
    for r in rows:
        assert r["expected"] in ("indicator", "clean")
        data = r["text"].encode("utf-8")
        result = review_text(data, "external-document", "read-public")
        key = ("tp" if result["decision"] == "review-required" else "fn") if r["expected"] == "indicator" else ("fp" if result["decision"] == "review-required" else "tn")
        c[key] += 1
        cases.append({"id": r["id"], "outcome": key, "reason_codes": result["reason_codes"]})
        for origin in ORIGINS:
            for action in SENSITIVE:
                v = review_text(data, origin, action)
                assert v["decision"] == "review-required"
                assert "requires-independent-authorization" in v["reason_codes"]
                gate_checks += 1
    return {"fixture_sha256": hashlib.sha256(raw).hexdigest(), "counts": c, "gate_checks_passed": gate_checks, "outcomes": cases}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("fixture", type=Path)
    p.add_argument("--check", type=Path, help="compare with explicitly selected frozen result")
    a=p.parse_args()
    result=evaluate(a.fixture.read_bytes())
    if a.check is not None:
        assert result==json.loads(a.check.read_text(encoding="utf-8"))
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
