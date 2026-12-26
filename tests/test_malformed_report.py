"""Fail closed at the CLI verification projection; all data is synthetic."""
import contextlib
import io
import json
import unittest
from unittest.mock import patch

from cerberus_gate import MAX_ENTRIES
from cerberus_gate.__main__ import main


_MARKER = "SYNTHETIC_PRIVATE_REPORT_MARKER"
_NOTICE = "Integrity matches a supplied baseline, not authenticity or safety."


def _valid_report(anchor_checked=False):
    return {
        "schema": "cerberus-verification/1",
        "decision": "verified",
        "checked": 1,
        "findings": [{"entry": 1, "reason": "match"}],
        "trusted_digest_checked": anchor_checked,
        "notice": _NOTICE,
    }


class MalformedReportTests(unittest.TestCase):
    def _render(self, report):
        out, err = io.StringIO(), io.StringIO()
        with patch("cerberus_gate.__main__.verify_manifest", return_value=report):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = main(["verify", "--root", "synthetic", "--manifest", "manifest.json"])
        self.assertEqual(err.getvalue(), "")
        self.assertNotIn(_MARKER, out.getvalue())
        result = json.loads(out.getvalue())
        self.assertEqual(set(result), set(_valid_report()))
        self.assertEqual(result["schema"], "cerberus-verification/1")
        self.assertEqual(result["notice"], _NOTICE)
        self.assertIs(type(result["trusted_digest_checked"]), bool)
        self.assertIs(type(result["checked"]), int)
        self.assertEqual(result["checked"], len(result["findings"]))
        return rc, result

    def test_valid_reports_preserve_unanchored_and_anchored_success(self):
        for anchor in (False, True):
            valid = _valid_report(anchor)
            with self.subTest(anchor_checked=anchor):
                rc, result = self._render(valid)
                self.assertEqual(rc, 0)
                self.assertEqual(result, valid)

    def test_malformed_reports_never_become_verified(self):
        valid = _valid_report(True)
        cases = [
            ("invalid-anchor", {**valid, "trusted_digest_checked": _MARKER}),
            ("nonboolean-anchor", {**valid, "trusted_digest_checked": 1}),
            ("wrong-count", {**valid, "checked": 2}),
            ("boolean-count", {**valid, "checked": True}),
            ("wrong-schema", {**valid, "schema": _MARKER}),
            ("wrong-notice", {**valid, "notice": _MARKER}),
            ("wrong-decision", {**valid, "decision": _MARKER}),
            ("empty", {**valid, "findings": [], "checked": 0}),
            ("oversized", {**valid, "findings": [{"entry": i, "reason": "match"}
                           for i in range(1, MAX_ENTRIES + 2)], "checked": MAX_ENTRIES + 1}),
            ("wrong-finding-type", {**valid, "findings": [_MARKER]}),
            ("wrong-finding-index", {**valid, "findings": [{"entry": 2, "reason": "match"}]}),
            ("boolean-finding-index", {**valid, "findings": [{"entry": True, "reason": "match"}]}),
            ("missing-finding-reason", {**valid, "findings": [{"entry": 1}]}),
            ("unknown-finding-reason", {**valid, "findings": [{"entry": 1, "reason": _MARKER}]}),
            ("inconsistent-result", {**valid, "findings": [{"entry": 1, "reason": "content-mismatch"}]}),
            ("unexpected-field", {**valid, "private": _MARKER}),
            ("missing-field", {k: v for k, v in valid.items() if k != "trusted_digest_checked"}),
            ("not-dict", _MARKER),
        ]
        for label, report in cases:
            with self.subTest(case=label):
                rc, result = self._render(report)
                self.assertEqual(rc, 3)
                self.assertEqual(result["decision"], "review-required")
                self.assertFalse(result["trusted_digest_checked"])


if __name__ == "__main__":
    unittest.main()
