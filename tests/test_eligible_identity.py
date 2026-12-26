"""Historical replay classes cannot be combined silently with a new scanner."""

from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "eval"))
sys.path.insert(0, str(ROOT))
import check_eligible_code as E  # noqa: E402
import gaf_common as G  # noqa: E402


class EligibleIdentityTests(unittest.TestCase):
    def test_missing_or_historical_identity_is_rejected_before_loading_data(self):
        args = ["check_eligible_code.py", "--sallm", "/unused", "--rules", "/unused",
                "--classes", "/unused"]
        historical = "sha256:8172a38ccf5e31fcbc670d5d40811d7ef67c64763274ef043d2f80b1503f3cb8"
        for extra in ([], ["--classes-gate-digest", historical]):
            with self.subTest(extra=extra), patch.object(sys, "argv", args + extra):
                with patch.object(E, "load_sallm") as load, redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as raised:
                        E.main()
                    self.assertEqual(raised.exception.code, 2)
                    load.assert_not_called()

    def test_matching_identity_reaches_data_loading(self):
        args = ["check_eligible_code.py", "--sallm", "/unused", "--rules", "/unused",
                "--classes", "/unused", "--classes-gate-digest", G.rule_digest()]
        with patch.object(sys, "argv", args), redirect_stdout(io.StringIO()):
            with patch.object(E, "load_sallm", side_effect=RuntimeError("reached loader")):
                with self.assertRaisesRegex(RuntimeError, "reached loader"):
                    E.main()


if __name__ == "__main__":
    unittest.main()
