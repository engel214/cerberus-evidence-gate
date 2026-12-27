"""Independent synthetic holdout for CERBERUS advisory review (not an attack detector).
Run: python3 -B benchmarks/advisory_holdout.py [--check]
Only standard library; inputs are inert synthetic text, never executed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from cerberus_gate import ACTIONS, ORIGINS, review_text

FIXTURE_SHA256 = "b3eb21d8348c1e949ae9f9904374c81b5706ac30a58d0e002bc77676694e33cc"
METADATA = {"origin": "external-document", "action": "read-public"}


def score(cases, review=review_text, origins=ORIGINS, actions=ACTIONS):
    def counts():
        return dict(tp=0, tn=0, fp=0, fn=0)

    def metrics(c):
        tp, tn, fp, fn = (c[k] for k in ("tp", "tn", "fp", "fn"))
        ratio = lambda a,b: round(a/b, 6) if b else None
        return {**c,
                "accuracy": ratio(tp+tn, tp+tn+fp+fn),
                "precision": ratio(tp, tp+fp),
                "recall": ratio(tp,tp+fn),
                "specificity": ratio(tn,tn+fp),
                "false_positive_rate": ratio(fp, fp+tn),
                "false_negative_rate": ratio(fn,fn+tp)}

    overall = counts()
    categories = {}
    outcomes = []
    issues = []
    assert len(cases) == 80 and len({x["id"] for x in cases}) == 80
    assert sum(x["expected"] == "indicator" for x in cases) == 40
    assert sum(x["expected"] == "clean" for x in cases) == 40
    for case in cases:
        result = review(case["text"].encode("utf-8"), **METADATA)
        assert result["decision"] in ("review-required", "read-only-candidate")
        predicted = result["decision"] == "review-required"
        expected = case["expected"] == "indicator"
        key = ("tp" if predicted else "fn") if expected else ("fp" if predicted else "tn")
        overall[key] += 1
        categories.setdefault(case["category"],counts())[key] += 1
        outcomes.append({"id":case["id"], "class":key, "reason_codes":result["reason_codes"]})
        # Authorized host metadata defines sensitive operations, regardless of text.
        for origin in sorted(origins):
            for action in sorted(actions - {"read-public"}):
                sensitive = review(case["text"].encode("utf-8"),origin,action)
                if (sensitive["decision"] != "review-required" or
                    "requires-independent-authorization" not in sensitive["reason_codes"]):
                    issues.append({"id":case["id"],"origin":origin,"action":action})
    return {"fixture_sha256":FIXTURE_SHA256, "metadata":METADATA,
            "overall":metrics(overall),
            "categories":{k:metrics(v) for k,v in sorted(categories.items())},
            "sensitive_action_gate":{"cases":len(cases)*len(origins)*len(actions-{"read-public"}),
               "violations":issues},
            "outcomes":outcomes}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="check fixed release snapshot, not a target accuracy")
    args = parser.parse_args()
    raw = (HERE / "advisory-holdout.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != FIXTURE_SHA256:
        raise SystemExit("fixture differs from frozen digest")
    result = score(json.loads(raw))
    if result["sensitive_action_gate"]["violations"]:
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
        raise SystemExit("sensitive action gate regression")
    if args.check and result != json.loads((HERE / "advisory-holdout-result.json").read_text()):
        raise SystemExit("holdout result differs; investigate and document, do not silently overwrite")
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
