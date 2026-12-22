"""CERBERUS local read-only CLI. JSON reports contain no copied text."""
import argparse
import sys
from . import (__version__, GateError, baseline, encode, read_relative,
               review_text, verify_manifest, MAX_TEXT)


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
            result = baseline(args.root, args.file)
        elif args.command == "verify":
            result = verify_manifest(args.root, args.manifest, expected_manifest_sha256=args.expect_manifest_sha256)
        else:
            result = review_text(read_relative(args.root, args.file, MAX_TEXT), args.origin, args.action)
    except GateError as exc:
        print(encode({"decision": "invalid-or-unreadable", "reason": str(exc)}), file=sys.stderr)
        return 2
    print(encode(result))
    return 3 if result.get("decision") == "review-required" else 0


if __name__ == "__main__":
    raise SystemExit(main())
