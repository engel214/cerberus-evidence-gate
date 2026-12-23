"""CERBERUS local read-only CLI. JSON reports contain no copied text."""
import argparse
import sys
from . import (__version__, GateError, baseline, encode, read_relative,
               review_text, verify_manifest, MAX_TEXT, _public_error_reason)


def _verification_output(report):
    """Rebuild the CLI verification report solely from public status literals."""
    findings = []
    for index, finding in enumerate(report["findings"], 1):
        reason = finding["reason"]
        if reason == "match":
            public_reason = "match"
        elif reason == "content-mismatch":
            public_reason = "content-mismatch"
        elif reason == "content-size-exceeds-baseline":
            public_reason = "content-size-exceeds-baseline"
        else:
            public_reason = _public_error_reason(GateError(reason))
        findings.append({"entry": index, "reason": public_reason})
    return {
        "schema": "cerberus-verification/1",
        "decision": "verified" if (report["decision"] == "verified" and findings
                                   and all(item["reason"] == "match" for item in findings)) else "review-required",
        "checked": len(findings),
        "findings": findings,
        "trusted_digest_checked": True if report["trusted_digest_checked"] is True else False,
        "notice": "Integrity matches a supplied baseline, not authenticity or safety.",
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
