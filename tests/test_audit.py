import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import cerberus_gate as gate


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class HardeningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.parent = Path(self.temp.name)
        self.root = self.parent / "root"
        self.root.mkdir()
        (self.root / "a").write_bytes(b"one")
        (self.root / "b").write_bytes(b"two")
        self.manifest = gate.baseline(self.root, ["a", "b"])

    def test_exact_raw_manifest_digest_and_no_anchor_status(self):
        raw = gate.encode(self.manifest).encode("ascii") + b"\n"
        self.assertFalse(gate.verify_bytes(self.root, raw)["trusted_digest_checked"])
        result = gate.verify_bytes(self.root, raw, expected_manifest_sha256=sha(raw))
        self.assertEqual(result["decision"], "verified")
        self.assertTrue(result["trusted_digest_checked"])
        self.assertNotIn(sha(raw), gate.encode(result))
        with patch.object(gate, "read_relative") as read:
            with self.assertRaisesRegex(gate.GateError, "^manifest-digest-mismatch$"):
                gate.verify_bytes(self.root, raw.rstrip(b"\n"), expected_manifest_sha256=sha(raw))
            read.assert_not_called()

    def test_exact_raw_anchor_precedes_parsing_and_evidence_reads(self):
        raw = b"not JSON"
        with patch.object(gate, "load_manifest") as parse, patch.object(gate, "read_relative") as read:
            with self.assertRaisesRegex(gate.GateError, "^manifest-digest-mismatch$"):
                gate.verify_bytes(self.root, raw, expected_manifest_sha256="0" * 64)
            parse.assert_not_called()
            read.assert_not_called()

    def test_modified_file_and_baseline_cannot_match_trusted_digest(self):
        old = gate.encode(self.manifest).encode("ascii")
        (self.root / "a").write_bytes(b"new")
        modified = gate.encode(gate.baseline(self.root, ["a", "b"])).encode("ascii")
        self.assertEqual(gate.verify_bytes(self.root, modified)["decision"], "verified")
        with patch.object(gate, "read_relative") as read:
            with self.assertRaisesRegex(gate.GateError, "^manifest-digest-mismatch$"):
                gate.verify_bytes(self.root, modified, expected_manifest_sha256=sha(old))
            read.assert_not_called()

    def test_dict_anchor_is_canonical_not_raw(self):
        canonical = gate.encode(self.manifest).encode("ascii")
        self.assertTrue(gate.verify(self.root, self.manifest,
                                    expected_manifest_sha256=sha(canonical))["trusted_digest_checked"])
        with self.assertRaisesRegex(gate.GateError, "^manifest-digest-mismatch$"):
            gate.verify(self.root, self.manifest, expected_manifest_sha256=sha(canonical + b"\n"))

    def test_invalid_digest_shape_and_raw_bound(self):
        raw = gate.encode(self.manifest).encode("ascii")
        for invalid in (True, "x" * 64, "0" * 63, "0" * 65):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(
                gate.GateError, "^invalid-expected-manifest-digest$"
            ):
                gate.verify_bytes(self.root, raw, expected_manifest_sha256=invalid)
        with self.assertRaisesRegex(gate.GateError, "^manifest-budget-exceeded$"):
            gate.verify_bytes(self.root, b"x" * (gate.MAX_MANIFEST + 1))

    def test_bad_python_inputs_fail_before_encoding_or_reads(self):
        row = dict(self.manifest["entries"][0])
        for bad in (
            {"bad": object()},
            {"schema": "cerberus-integrity/1", "entries": [object()]},
            {"schema": "cerberus-integrity/1", "entries": [row] * (gate.MAX_ENTRIES + 1)},
            {"schema": "cerberus-integrity/1", "entries": [dict(row, sha256="x" * 100000)]},
            {"schema": "cerberus-integrity/1", "entries": [dict(row, size=True)]},
        ):
            with patch.object(gate, "encode") as encode, patch.object(gate, "read_relative") as read:
                with self.assertRaises(gate.GateError):
                    gate.verify(self.root, bad)
                encode.assert_not_called()
                read.assert_not_called()

    def test_ambiguous_paths_fail_before_reads(self):
        for names in (["A", "a"], ["a."], ["a "], ["dir/a", "Dir/b"], ["dir", "Dir/a"]):
            with self.subTest(names=names), patch.object(gate, "read_relative") as read:
                with self.assertRaises(gate.GateError):
                    gate.baseline(self.root, names)
                manifest = {"schema": "cerberus-integrity/1", "entries": [
                    {"path": name, "size": 0, "sha256": sha(b"")} for name in names]}
                for operation in (lambda: gate.verify(self.root, manifest),
                                  lambda: gate.load_manifest(gate.encode(manifest).encode("ascii"))):
                    with self.assertRaises(gate.GateError):
                        operation()
                read.assert_not_called()

    def test_verify_holds_one_root_across_path_replacement(self):
        moved = self.parent / "old-root"
        original_read = gate.read_relative
        calls = []

        def read(held, name, limit):
            raw = original_read(held, name, limit)
            calls.append(held)
            if name == "a":
                self.root.rename(moved)
                self.root.mkdir()
                (self.root / "b").write_bytes(b"new")
            return raw

        with patch.object(gate, "read_relative", side_effect=read):
            result = gate.verify(self.root, self.manifest)
        self.assertEqual(result["decision"], "verified")
        self.assertIs(calls[0], calls[1])
        # Verification sampled the held directory; the pathname need not still point to it.
        self.assertEqual((self.root / "b").read_bytes(), b"new")

    def test_verify_manifest_holds_root_from_manifest_read(self):
        raw = gate.encode(self.manifest).encode("ascii") + b"\n"
        (self.root / "manifest.json").write_bytes(raw)
        moved = self.parent / "old-root"
        original_read = gate.read_relative
        calls = []

        def read(held, name, limit):
            result = original_read(held, name, limit)
            calls.append(held)
            if name == "manifest.json":
                self.root.rename(moved)
                self.root.mkdir()
            return result

        with patch.object(gate, "read_relative", side_effect=read):
            result = gate.verify_manifest(self.root, "manifest.json", expected_manifest_sha256=sha(raw))
        self.assertEqual(result["decision"], "verified")
        self.assertTrue(result["trusted_digest_checked"])
        self.assertEqual(len(calls), 3)
        self.assertTrue(all(held is calls[0] for held in calls))

    def test_timestamp_change_during_descriptor_read_fails(self):
        original_stat = os.fstat
        regular_calls = 0

        def altered_stat(fd):
            nonlocal regular_calls
            info = original_stat(fd)
            if stat.S_ISREG(info.st_mode):
                regular_calls += 1
                if regular_calls == 2:
                    attrs = {key: getattr(info, key) for key in
                             ("st_dev", "st_ino", "st_size", "st_mode",
                              "st_mtime_ns", "st_ctime_ns", "st_nlink")}
                    attrs["st_mtime_ns"] += 1
                    return SimpleNamespace(**attrs)
            return info

        with patch.object(gate.os, "fstat", side_effect=altered_stat):
            with self.assertRaisesRegex(gate.GateError, "^file-changed-during-read$"):
                gate.read_relative(self.root, "a")
        self.assertEqual(regular_calls, 2)

    def test_unsupported_platform_and_missing_root(self):
        with patch.object(gate.os, "supports_dir_fd", set()):
            with self.assertRaisesRegex(gate.GateError, "^secure-open-unsupported$"):
                gate.read_relative(self.root, "a")
        result = gate.verify(self.parent / "absent", self.manifest)
        self.assertEqual(result["decision"], "review-required")
        self.assertEqual(result["findings"], [
            {"entry": 1, "reason": "missing-file"}, {"entry": 2, "reason": "missing-file"}])

    def test_anchored_cli_exact_bytes_and_redaction(self):
        raw = gate.encode(self.manifest).encode("ascii") + b"\n"
        (self.root / "manifest.json").write_bytes(raw)
        cmd = [sys.executable, "-m", "cerberus_gate", "verify", "--root", str(self.root),
               "--manifest", "manifest.json", "--expect-manifest-sha256", sha(raw)]
        valid = subprocess.run(cmd, capture_output=True)
        self.assertEqual(valid.returncode, 0, valid.stderr)
        self.assertTrue(json.loads(valid.stdout)["trusted_digest_checked"])
        invalid = subprocess.run(cmd[:-1] + ["0" * 64], capture_output=True)
        self.assertEqual(invalid.returncode, 2)
        self.assertEqual(json.loads(invalid.stderr), {
            "decision": "invalid-or-unreadable", "reason": "manifest-digest-mismatch"})
        self.assertNotIn(str(self.root).encode(), invalid.stderr)


class ReleaseTests(unittest.TestCase):
    def test_project_version_matches_module(self):
        import re
        path = Path(__file__).resolve().parents[1] / "pyproject.toml"
        version = re.search(r'^version = "([0-9.]+)"$', path.read_text(), re.M)
        self.assertIsNotNone(version)
        self.assertEqual(version.group(1), gate.__version__)


if __name__ == "__main__":
    unittest.main()
