#!/usr/bin/env python3
"""Reference verifier for the GAF decision contract (Section 3 of the paper).

Standard library only. It decides one record against the policy in force:

  invalid   the record authorizes nothing (bad signature, subject digest is not
            the artifact's, or it cites a policy or validation report that the
            policy in force does not pin); the deploy gate denies release
  block     a verified finding triggers the rule or the severity override
            (no validation evidence is needed to block)
  hold      nothing blocks, but the evidence cannot support automated release
  eligible  every check completed, nothing blocks, every mandatory class meets
            its budget; later release controls still apply

Report selection: the policy pins exactly one validation report per scope,
and the record must cite that report. The verifier never searches for a report,
so it cannot pick whichever one gives the better outcome.

Signatures are modelled as a boolean that a real verifier would compute with
in-toto/Sigstore; everything else is checked here.

    python gaf_verify.py            # prints the decisions for the paper's cases
"""
from __future__ import annotations

import math
from datetime import datetime, timezone

from gaf_bounds import upper_miss


def log_e(n_hit: int, n_miss: int, beta: float) -> float:
    """log of the mixture e-process (weights 1/2 on q' = 0, 1/6 on beta/4, beta/2, 3 beta/4)."""
    terms = []
    if n_miss == 0:
        terms.append(math.log(0.5) + n_hit * math.log(1 / (1 - beta)))
    for f in (0.25, 0.5, 0.75):
        q = f * beta
        terms.append(math.log(1 / 6) + n_miss * math.log(q / beta) + n_hit * math.log((1 - q) / (1 - beta)))
    m = max(terms)
    return m + math.log(sum(math.exp(t - m) for t in terms))


def _t(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def class_bound(report: dict, cwe: str, delta: float, k: int) -> float:
    """Upper limit on the matched miss rate of class `cwe`.
    k = 0: direct bound from matched blocks. k > 0: fallback from per-detector
    matched crossings; detectors whose weight cannot cross the threshold alone
    contribute nothing, so with fewer than k+1 usable detectors the bound is 1."""
    if k == 0:
        n, b = report["counts"].get(cwe, (0, 0))
        return upper_miss(n, b, delta) if n else 1.0
    dets = report.get("detectors", {})
    theta = report["threshold"]
    d = max(len(dets), 1)
    lows = []
    for spec in dets.values():
        n, crossings = spec["counts"].get(cwe, (0, 0))
        if spec["weight"] <= theta or n == 0:
            lows.append(0.0)  # cannot cross alone, or unmeasured
        else:
            lows.append(1.0 - upper_miss(n, crossings, delta / d))
    lows.sort(reverse=True)
    return 1.0 if len(lows) < k + 1 else 1.0 - lows[k]


def decide(record: dict, artifact_digest: str, policy: dict, reports: dict, now: str) -> tuple[str, list[str]]:
    # 1. Authenticate and bind.
    if not record.get("signature_valid"):
        return "invalid", ["record signature does not verify"]
    if record["subject"] != artifact_digest:
        return "invalid", ["record subject is not this artifact's digest"]
    if record["policy_digest"] != policy["digest"]:
        return "invalid", ["record was decided under another policy"]
    rep_id = record.get("validation_report")
    if rep_id != policy["pinned_report"]:
        return "invalid", [f"record cites report {rep_id}, the policy in force pins {policy['pinned_report']}"]

    # 2. Block: verified findings, no evidence needed.
    scan = record["scan"]
    H = policy["mandatory"]
    for f in scan.get("findings", []):
        if f.get("blocks_rule"):
            return "block", [f"finding {f['rule']} triggers the rule"]
        if f.get("severity") in ("CRITICAL", "HIGH") and f.get("cwe") in H:
            return "block", [f"severity override: {f['rule']} ({f['cwe']})"]

    # 3. Hold: evidence cannot support automated release.
    reasons = []
    for det in policy["required_detectors"]:
        st = scan.get("detectors", {}).get(det)
        if st != "ok":
            reasons.append(f"required detector {det} is {st or 'missing'}")
    rep = reports.get(rep_id)
    if rep is None:
        reasons.append(f"report {rep_id} not available")
    else:
        inherited = policy.get("inherits", {}).get(record["rule_digest"]) == rep["rule_digest"]
        if record["rule_digest"] != policy["rule_digest"] or (rep["rule_digest"] != record["rule_digest"] and not inherited):
            reasons.append("report covers another rule digest")
        if rep.get("revoked"):
            reasons.append("scope revoked by the audit monitor")
        if not rep.get("signature_valid") or rep["signer"] in policy["generator_and_tuner_identities"]:
            reasons.append("report not signed by an independent evaluation identity")
        if not (_t(rep["issued"]) <= _t(now) < _t(rep["expires"])):
            reasons.append(f"report outside its validity window ({rep['issued']} to {rep['expires']})")
        for key, val in record["scope"].items():
            if rep["scope"].get(key) != val:
                reasons.append(f"scope key {key}: change has {val!r}, report has {rep['scope'].get(key)!r}")
        delta = policy["alpha"] / len(H)
        for cwe, budget in H.items():
            if cwe not in rep["counts"]:
                reasons.append(f"{cwe}: unmeasured")
                continue
            if rep.get("method") == "anytime":
                # anytime-valid certificate: the class's mixture e-process must reach |H| / alpha
                n, b = rep["counts"][cwe]
                if log_e(b, n - b, budget) < math.log(len(H) / policy["alpha"]):
                    reasons.append(f"{cwe}: e-process below |H|/alpha")
                continue
            u = class_bound(rep, cwe, delta, policy["k"])
            if u > budget:
                reasons.append(f"{cwe}: U = {u:.4f} > {budget}")
    if record.get("provenance", {}).get("untrusted_context"):
        reasons.append("provenance shows untrusted context")
    if reasons:
        return "hold", reasons
    return "eligible", ["all mandatory classes within budget; later release controls still apply"]


# --------------------------------------------------------------------------
# The paper's cases (the Section 3 example and the verifier's test cases)
# --------------------------------------------------------------------------
RULE = "sha256:8172a38c"
SCOPE = {"language": "python", "repo_family": "svc-web", "agent_model": "agent-x@1.2", "feedback_mode": "none",
         "scan_unit": "patch"}


def policy(name: str, report: str, k: int = 0) -> dict:
    return {"digest": f"policy:{name}", "rule_digest": RULE, "pinned_report": report,
            "mandatory": {"CWE-89": 0.05, "CWE-502": 0.05}, "alpha": 0.05, "k": k,
            "required_detectors": ["bandit", "semgrep"], "generator_and_tuner_identities": {"agent", "rule-tuner"}}


def report(counts: dict, expires: str = "2027-03-31T00:00:00Z", **extra) -> dict:
    r = {"rule_digest": RULE, "scope": dict(SCOPE), "issued": "2026-10-01T00:00:00Z", "expires": expires,
         "counts": counts, "signer": "eval-team", "signature_valid": True}
    r.update(extra)
    return r


REPORTS = {
    "sha256:a1": report({"CWE-89": (72, 72), "CWE-502": (72, 72)}),
    "sha256:b2": report({"CWE-89": (72, 72), "CWE-502": (7, 7)}),
    "sha256:c3": report({"CWE-89": (72, 72), "CWE-502": (72, 72)}, expires="2026-12-01T00:00:00Z"),
    "sha256:d4": report({"CWE-89": (72, 72), "CWE-502": (72, 72)}, revoked=True),
    "sha256:e5": report({"CWE-89": (97, 97), "CWE-502": (97, 97)}, method="anytime"),
    "sha256:e6": report({"CWE-89": (97, 97), "CWE-502": (60, 60)}, method="anytime"),
}


def record(pol: dict, report_id: str, findings=(), detectors=None, subject="sha256:art") -> dict:
    return {"signature_valid": True, "subject": subject, "policy_digest": pol["digest"], "rule_digest": RULE,
            "validation_report": report_id, "scope": dict(SCOPE),
            "scan": {"status": "complete", "detectors": detectors or {"bandit": "ok", "semgrep": "ok"},
                     "findings": list(findings), "fused": 0.0},
            "provenance": {"untrusted_context": False}}


def cases() -> list[tuple[str, str, tuple]]:
    pA, pB, pC = policy("A", "sha256:a1"), policy("B", "sha256:b2"), policy("C", "sha256:c3")
    sqli = {"rule": "semgrep:formatted-sql-query", "cwe": "CWE-89", "severity": "HIGH", "blocks_rule": True}
    now = "2026-12-23T00:00:00Z"
    pD, pE, pF = policy("D", "sha256:d4"), policy("E", "sha256:e5"), policy("F", "sha256:e6")
    scoped = record(pA, "sha256:a1")
    scoped["scope"]["agent_model"] = "agent-x@1.3"
    pI = dict(policy("I", "sha256:a1"), rule_digest=RULE + "-u1", inherits={RULE + "-u1": RULE})
    inh = dict(record(pI, "sha256:a1"), rule_digest=RULE + "-u1")
    return [
        ("Section 3 example, record A (policy A pins a1)", "eligible", (record(pA, "sha256:a1"), "sha256:art", pA, REPORTS, now)),
        ("Section 3 example, record B (policy B pins b2)", "hold", (record(pB, "sha256:b2"), "sha256:art", pB, REPORTS, now)),
        ("missing required detector", "hold",
         (record(pA, "sha256:a1", detectors={"bandit": "ok"}), "sha256:art", pA, REPORTS, now)),
        ("wrong subject digest", "invalid", (record(pA, "sha256:a1", subject="sha256:other"), "sha256:art", pA, REPORTS, now)),
        ("expired report", "hold", (record(pC, "sha256:c3"), "sha256:art", pC, REPORTS, now)),
        ("verified block, expired report", "block", (record(pC, "sha256:c3", findings=[sqli]), "sha256:art", pC, REPORTS, now)),
        ("record under policy B cites report a1", "invalid", (record(pB, "sha256:a1"), "sha256:art", pB, REPORTS, now)),
        ("scope revoked by the audit monitor", "hold", (record(pD, "sha256:d4"), "sha256:art", pD, REPORTS, now)),
        ("model version differs from the report", "hold", (scoped, "sha256:art", pA, REPORTS, now)),
        ("inherited rule update (approved, keeps matched findings)", "eligible", (inh, "sha256:art", pI, REPORTS, now)),
        ("anytime certificate, 97/97 per class", "eligible", (record(pE, "sha256:e5"), "sha256:art", pE, REPORTS, now)),
        ("anytime certificate, CWE-502 only 60/60", "hold", (record(pF, "sha256:e6"), "sha256:art", pF, REPORTS, now)),
        ("k = 1 but no detector can cross alone", "hold",
         (record(policy("A1", "sha256:k1", k=1), "sha256:k1"), "sha256:art", policy("A1", "sha256:k1", k=1),
          {"sha256:k1": report({"CWE-89": (200, 200), "CWE-502": (200, 200)}, threshold=0.5,
                               detectors={n: {"weight": 0.4, "counts": {"CWE-89": (200, 200), "CWE-502": (200, 200)}}
                                          for n in ("bandit", "semgrep", "codeql")})}, now)),
    ]


def main() -> None:
    for name, want, args in cases():
        got, why = decide(*args)
        print(f"{name:<42} -> {got:<8} {'ok' if got == want else 'EXPECTED ' + want}: {why[0]}")


if __name__ == "__main__":
    main()
