"""Decisions of the reference verifier on the paper's cases. Run: python -m pytest tests/ (or python tests/test_verify.py)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import gaf_verify as V  # noqa: E402


def test_cases():
    for name, want, args in V.cases():
        got, why = V.decide(*args)
        assert got == want, (name, got, why)


def test_figure2_bounds():
    _, why = V.decide(*V.cases()[1][2])
    assert any("CWE-502: U = 0.4096" in w for w in why), why


if __name__ == "__main__":
    test_cases(); test_figure2_bounds(); print("ok")
