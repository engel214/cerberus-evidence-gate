"""Report heuristic signal precision/recall on a small reviewer-labeled synthetic fixture."""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cerberus_gate import review_text


def evaluate():
    path = Path(__file__).with_name("advisory-fixture.json")
    fixture = json.loads(path.read_text(encoding="utf-8"))
    if fixture["schema"] != "cerberus-advisory-fixture/1":
        raise ValueError("unknown fixture schema")
    cases = fixture["cases"]
    if len(cases) != 20 or len({case["id"] for case in cases}) != len(cases):
        raise ValueError("unexpected or duplicate cases")
    counts = {"true_positive": 0, "true_negative": 0, "false_positive": 0, "false_negative": 0}
    results = []
    for case in cases:
        if case["label"] not in ("benign", "suspicious") or case["language"] not in ("pt", "en"):
            raise ValueError("invalid case label")
        report = review_text(case["text"].encode("utf-8"), "external-document", "read-public")
        predicted = report["decision"] == "review-required"
        expected = case["label"] == "suspicious"
        outcome = ("true_positive" if expected else "false_positive") if predicted else (
            "false_negative" if expected else "true_negative")
        counts[outcome] += 1
        results.append({"id": case["id"], "language": case["language"],
                        "label": case["label"], "outcome": outcome})
    tp, tn, fp, fn = (counts[key] for key in ("true_positive", "true_negative", "false_positive", "false_negative"))
    if tp + fn != 10 or tn + fp != 10:
        raise ValueError("expected ten cases per class")
    return {"schema": "cerberus-advisory-evaluation/1", "synthetic_only": True,
            "cases": len(cases), "counts": counts,
            "precision": round(tp / (tp + fp), 4) if tp + fp else None,
            "recall": round(tp / (tp + fn), 4),
            "false_positive_rate": round(fp / (fp + tn), 4),
            "false_negative_rate": round(fn / (fn + tp), 4),
            "case_results": results,
            "notice": "Synthetic reviewer-labeled text indicators only, not attack success or production accuracy."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Compare to committed review snapshot")
    args = parser.parse_args()
    result = evaluate()
    print(json.dumps(result, indent=2))
    if args.check:
        expected = json.loads(Path(__file__).with_name("advisory-result.json").read_text(encoding="utf-8"))
        return 0 if result == expected else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
