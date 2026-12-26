"""Reason codes shared by the Python verifier (gaf_verify.py) and the Rego policy (gaf_release.rego).

Both engines word their reasons slightly differently; these codes are what must agree. A message that maps to
no code is UNKNOWN, and an UNKNOWN code never counts as agreement."""
from __future__ import annotations

import re

RULES = [
    (r"^record signature does not verify", "INVALID_SIGNATURE"),
    (r"^record subject is not", "INVALID_SUBJECT"),
    (r"^record was decided under another policy", "INVALID_POLICY"),
    (r"^record cites report", "INVALID_REPORT_PIN"),
    (r"triggers the rule$", "BLOCK_RULE"),
    (r"^severity override", "BLOCK_SEVERITY"),
    (r"^required detector (\S+)", "HOLD_DETECTOR:{0}"),
    (r"^report \S+ not available", "HOLD_NO_REPORT"),
    (r"^report covers another rule digest", "HOLD_RULE_DIGEST"),
    (r"revoked", "HOLD_REVOKED"),
    (r"independent evaluation identity", "HOLD_SIGNER"),
    (r"validity window", "HOLD_WINDOW"),
    (r"^scope key (\S+?)(?::| differs)", "HOLD_SCOPE:{0}"),
    (r"^(CWE-\d+): unmeasured", "HOLD_UNMEASURED:{0}"),
    (r"^(CWE-\d+): (?:U = |e-process below|bound above|fallback bound above)", "HOLD_UNCERTIFIED:{0}"),
    (r"untrusted context", "HOLD_PROVENANCE"),
    (r"^all mandatory classes within budget", "ELIGIBLE"),
]


def reason_code(msg: str) -> str:
    for pat, code in RULES:
        m = re.search(pat, msg)
        if m:
            return code.format(*m.groups())
    return "UNKNOWN"


def codes(msgs) -> set:
    return {reason_code(m) for m in msgs}


def agree(dec_py: str, why_py, dec_rego: str, why_rego) -> tuple[bool, str]:
    """Decisions must match. For hold and eligible the code sets must be equal; the Python verifier stops at the
    first invalid or block reason, so there its first code must be among Rego's."""
    cp, cr = codes(why_py), codes(why_rego)
    if dec_py != dec_rego:
        return False, f"decision python={dec_py} rego={dec_rego}"
    if "UNKNOWN" in cp | cr:
        return False, "a reason maps to no code"
    if dec_py in ("hold", "eligible") and cp != cr:
        return False, f"reason codes differ: python {sorted(cp)} rego {sorted(cr)}"
    if dec_py in ("invalid", "block") and reason_code(list(why_py)[0]) not in cr:
        return False, f"python reason {reason_code(list(why_py)[0])} not among rego {sorted(cr)}"
    return True, "agree"
