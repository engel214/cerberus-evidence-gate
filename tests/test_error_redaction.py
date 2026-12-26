"""Test redaction at CLI and API reporting boundaries with inert markers."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import cerberus_gate as gate
from cerberus_gate.__main__ import main


class ErrorRedactionTests(unittest.TestCase):
    def test_cli_fixed_reason_and_arbitrary_message_never_leaks(self):
        marker = "SYNTHETIC_PRIVATE_ERROR_MARKER"
        for error, expected in ((gate.GateError(marker), "invalid-or-unreadable-error"),
                                (gate.GateError("manifest-digest-mismatch"), "manifest-digest-mismatch"),
                                (gate.GateError("invalid-size", marker), "invalid-or-unreadable-error")):
            with self.subTest(expected=expected):
                out, err = io.StringIO(), io.StringIO()
                with patch("cerberus_gate.__main__.verify_manifest", side_effect=error):
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        rc = main(["verify", "--root", "synthetic", "--manifest", "manifest.json"])
                self.assertEqual(rc, 2)
                self.assertEqual(out.getvalue(), "")
                self.assertEqual(json.loads(err.getvalue()), {"decision": "invalid-or-unreadable", "reason": expected})
                self.assertNotIn(marker, err.getvalue())

    def test_verification_cli_projects_public_fields_only(self):
        marker = "SYNTHETIC_PRIVATE_ERROR_MARKER"
        report = {"schema": marker, "decision": marker, "checked": marker,
                  "findings": [{"entry": marker, "reason": marker, "private": marker}],
                  "trusted_digest_checked": marker, "notice": marker, "private": marker}
        out, err = io.StringIO(), io.StringIO()
        with patch("cerberus_gate.__main__.verify_manifest", return_value=report):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = main(["verify", "--root", "synthetic", "--manifest", "manifest.json"])
        self.assertEqual(rc, 3)
        self.assertNotIn(marker, out.getvalue() + err.getvalue())
        result = json.loads(out.getvalue())
        self.assertFalse(result["trusted_digest_checked"])
        self.assertEqual(result["findings"], [{"entry": 1, "reason": "invalid-or-unreadable-error"}])

    def test_per_entry_report_redacts_unknown_exception_message(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "item").write_bytes(b"x")
            manifest = gate.baseline(root, ["item"])
            with patch.object(gate, "read_relative", side_effect=gate.GateError("SYNTHETIC_PRIVATE_ERROR_MARKER")):
                result = gate.verify(root, manifest)
            self.assertEqual(result["findings"], [{"entry": 1, "reason": "invalid-or-unreadable-error"}])

    def test_non_boolean_anchor_status_refused_before_read(self):
        with patch.object(gate, "read_relative") as read:
            with self.assertRaisesRegex(gate.GateError, "^invalid-anchor-check-status$"):
                gate._verify_validated("synthetic", {}, "SYNTHETIC_PRIVATE_ERROR_MARKER")
            read.assert_not_called()

    def test_root_report_redacts_unknown_exception_message(self):
        import hashlib
        manifest = {"schema": "cerberus-integrity/1", "entries": [
            {"path": "item", "size": 0, "sha256": hashlib.sha256(b"").hexdigest()}]}
        with patch.object(gate, "_opened_root", side_effect=gate.GateError("SYNTHETIC_PRIVATE_ERROR_MARKER")):
            result = gate.verify("synthetic", manifest)
        self.assertEqual(result["findings"], [{"entry": 1, "reason": "invalid-or-unreadable-error"}])


if __name__ == "__main__":
    unittest.main()
