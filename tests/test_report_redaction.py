"""Verify the output boundary with synthetic values only."""
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import cerberus_gate as gate

class ReportBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.name = "private-fixture-name.txt"
        self.marker = b"SYNTHETIC_PRIVATE_CONTENT_MARKER"
        (self.root / self.name).write_bytes(self.marker)
        self.manifest = gate.baseline(self.root, [self.name])
        self.raw = gate.encode(self.manifest).encode("ascii") + b"\n"
        self.anchor = hashlib.sha256(self.raw).hexdigest()
        self.entry_digest = hashlib.sha256(self.marker).hexdigest()
        (self.root / "manifest.json").write_bytes(self.raw)

    def assert_redacted(self, raw):
        for value in (str(self.root).encode(), self.name.encode(), self.marker,
                      self.anchor.encode(), self.entry_digest.encode()):
            self.assertNotIn(value, raw)

    def test_cli_anchor_status_is_boolean_and_no_sensitive_data(self):
        cmd = [sys.executable, "-B", "-m", "cerberus_gate", "verify",
               "--root", str(self.root), "--manifest", "manifest.json"]
        for anchor_args, wanted in [([],False),(["--expect-manifest-sha256",self.anchor],True)]:
            with self.subTest(anchored=wanted):
                out=subprocess.run(cmd+anchor_args,capture_output=True,check=True)
                report=json.loads(out.stdout)
                self.assertIs(report["trusted_digest_checked"], wanted)
                self.assert_redacted(out.stdout+out.stderr)

    def test_cli_mismatch_does_not_echo_supplied_or_expected_digest(self):
        wrong="f"*64
        out=subprocess.run([sys.executable,"-B","-m","cerberus_gate","verify",
                            "--root",str(self.root),"--manifest","manifest.json",
                            "--expect-manifest-sha256",wrong],capture_output=True)
        self.assertEqual(out.returncode,2)
        self.assert_redacted(out.stdout+out.stderr)
        self.assertNotIn(wrong.encode(),out.stdout+out.stderr)
        self.assertEqual(json.loads(out.stderr)["reason"],"manifest-digest-mismatch")

    def test_invalid_internal_status_refuses_before_evidence_reads(self):
        with patch.object(gate,"read_relative") as read:
            for value in (self.anchor,1,None,{"anchor":self.anchor}):
                with self.subTest(kind=type(value).__name__), self.assertRaisesRegex(gate.GateError,"^invalid-anchor-check-status$"):
                    gate._verify_validated(self.root,self.manifest,value)
            read.assert_not_called()

if __name__ == "__main__":
    unittest.main()
