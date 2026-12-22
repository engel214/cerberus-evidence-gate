import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cerberus_gate import baseline, verify, read_relative

class DeclaredBudgetTests(unittest.TestCase):
    def test_growth_refused_without_starving_later_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"small").write_bytes(b"a")
            (root/"next").write_bytes(b"bc")
            manifest=baseline(root,["small","next"])
            (root/"small").write_bytes(b"a"*200000)
            with patch("cerberus_gate.read_relative", wraps=read_relative) as read:
                result=verify(root,manifest)
                self.assertEqual([call.args[2] for call in read.call_args_list],[1,2])
            self.assertEqual(result["findings"],[
                {"entry":1,"reason":"content-size-exceeds-baseline"},
                {"entry":2,"reason":"match"}])
            self.assertEqual(result["decision"],"review-required")

    def test_empty_file_growth_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"file").write_bytes(b"")
            manifest=baseline(root,["file"])
            (root/"file").write_bytes(b"x")
            self.assertEqual(verify(root,manifest)["findings"][0]["reason"],"content-size-exceeds-baseline")

    def test_exact_same_size_change_still_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"file").write_bytes(b"one")
            manifest=baseline(root,["file"])
            (root/"file").write_bytes(b"two")
            self.assertEqual(verify(root,manifest)["findings"][0]["reason"],"content-mismatch")
