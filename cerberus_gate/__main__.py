"""CERBERUS local read-only CLI. JSON reports contain no copied text."""
import argparse
import sys
from . import (__version__, GateError, baseline, encode, read_relative,
               review_text, verify_manifest, MAX_TEXT, MAX_ENTRIES, _public_error_reason)


def _verification_output(report):
    """Project a bounded internal report; inconsistent contracts fail closed."""
    notice = "Integrity matches a supplied baseline, not authenticity or safety."
    # Only built-in containers and string keys may reach field lookup/comparison.
    if type(report) is not dict or any(type(key) is not str for key in report):
        report = {}
    rows = report.get("findings")
    bounded_rows = type(rows) is list and 1 <= len(rows) <= MAX_ENTRIES
    anchor = report.get("trusted_digest_checked")
    decision = report.get("decision")
    checked = report.get("checked")
    valid = (report.keys() == {"schema", "decision", "checked", "findings",
                              "trusted_digest_checked", "notice"}
             and type(report.get("schema")) is str
             and report["schema"] == "cerberus-verification/1"
             and type(report.get("notice")) is str and report["notice"] == notice
             and type(decision) is str and decision in ("verified", "review-required")
             and type(anchor) is bool and type(checked) is int
             and bounded_rows and checked == len(rows))
    findings = []
    for index, finding in enumerate(rows if bounded_rows else [], 1):
        if type(finding) is not dict or any(type(key) is not str for key in finding):
            finding = {}
        entry, reason = finding.get("entry"), finding.get("reason")
        if (finding.keys() != {"entry", "reason"} or type(entry) is not int
                or entry != index or type(reason) is not str):
            valid = False
        if type(reason) is not str:
            public_reason = "invalid-or-unreadable-error"
        elif reason == "match":
            public_reason = "match"
        elif reason == "content-mismatch":
            public_reason = "content-mismatch"
        elif reason == "content-size-exceeds-baseline":
            public_reason = "content-size-exceeds-baseline"
        else:
            public_reason = _public_error_reason(GateError(reason))
            if reason != public_reason:
                valid = False
        findings.append({"entry": index, "reason": public_reason})
    all_match = bool(findings) and all(item["reason"] == "match" for item in findings)
    coherent = valid and (decision == "verified") == all_match
    return {
        "schema": "cerberus-verification/1",
        "decision": "verified" if coherent and all_match else "review-required",
        "checked": len(findings),
        "findings": findings,
        "trusted_digest_checked": True if coherent and anchor is True else False,
        "notice": notice,
    }


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--version", action="version", version=__version__)
    commands = p.add_subparsers(dest="command", required=True)
    b = commands.add_parser("baseline", help="Explicit local file list; keep generated manifest private")
    b.add_argument("--root", required=True)
    b.add_argument("--file", action="append", required=True)
    v = commands.add_parser("verify", help="Verify the explicitly specified relative manifest")
    v.add_argument("--root", required=True)
    v.add_argument("--manifest", required=True)
    v.add_argument("--expect-manifest-sha256", help="Separately trusted exact-byte manifest SHA-256")
    t = commands.add_parser("review", help="Advisory text review; no execution or export")
    t.add_argument("--root", required=True)
    t.add_argument("--file", required=True)
    t.add_argument("--origin", required=True)
    t.add_argument("--action", required=True)
    args = p.parse_args(argv)
    try:
        if args.command == "baseline":
            # Explicit local manifest export intentionally contains paths and digests.
            # It is not a diagnostic or a verification report.
            manifest_export = baseline(args.root, args.file)
            print(encode(manifest_export))
            return 0
        if args.command == "verify":
            verification_report = verify_manifest(
                args.root, args.manifest, expected_manifest_sha256=args.expect_manifest_sha256
            )
            public_report = _verification_output(verification_report)
            print(encode(public_report))
            return 3 if public_report["decision"] == "review-required" else 0
        advisory_report = review_text(read_relative(args.root, args.file, MAX_TEXT), args.origin, args.action)
        print(encode(advisory_report))
        return 3 if advisory_report.get("decision") == "review-required" else 0
    except GateError as exc:
        print(encode({"decision": "invalid-or-unreadable", "reason": _public_error_reason(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
