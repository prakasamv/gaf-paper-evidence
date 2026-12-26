"""Rescan comparisons must use the recorded rule, not a different adapter."""

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import analyze  # noqa: E402
import gaf_common as G  # noqa: E402


class RescanIdentityTests(unittest.TestCase):
    def test_mismatched_or_missing_rule_identity_is_rejected(self):
        row = {"draft_id": "one", "code": "value = 1\n", "cwe": 78,
               "gate_block_any": False, "gate_block_matched": False}
        for digest in (None, "sha256:8172a38ccf5e31fcbc670d5d40811d7ef67c64763274ef043d2f80b1503f3cb8"):
            frame = pd.DataFrame([row if digest is None else {**row, "rule_digest": digest}])
            with self.subTest(digest=digest), patch.object(G, "scan_batch") as scanner:
                with self.assertRaisesRegex(ValueError, "rule digest"):
                    analyze.rescan_agreement(frame, "/unused")
                scanner.assert_not_called()

    def test_current_rule_can_be_rescanned(self):
        frame = pd.DataFrame([{"draft_id": "one", "code": "value = 1\n", "cwe": 78,
                               "gate_block_any": False, "gate_block_matched": False,
                               "rule_digest": G.rule_digest()}])
        with patch.object(G, "scan_batch", return_value={"one": []}):
            self.assertTrue(analyze.rescan_agreement(frame, "/unused").empty)


if __name__ == "__main__":
    unittest.main()
