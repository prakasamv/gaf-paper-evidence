"""Plans (frozen once, never edited), the attempts registry, budgets and approvals."""
from __future__ import annotations

import hashlib
import json
import math
import re
from pathlib import Path

from .core import ROOT, SCOPE_KEYS, Refusal, canon, dump, file_sha, load, now_iso, sha, write_atomic  # noqa: F401
from gaf_bounds import upper_prop  # noqa: E402
from gaf_common import gate_identity  # noqa: E402
from gaf_verify import decide, log_e  # noqa: E402


# ------------------------------------------------------------------ rule and plan identity
def rule_identity(plan: dict, base: Path) -> dict:
    """The active gate's frozen identity plus its CWE crosswalk; a mapped crosswalk is a different rule."""
    ident = gate_identity()
    cw = plan.get("crosswalk", {"mode": "exact"})
    if cw["mode"] == "exact":
        return ident
    if cw["mode"] == "mapped":
        table = (base / cw["parents_table"]).read_bytes()
        return dict(ident, decision=ident["decision"] + "; also credits the task CWE's parent or child in CWE "
                    "research view 1000 v" + str(cw.get("cwe_version", "4.9")),
                    crosswalk_table_sha256=hashlib.sha256(table).hexdigest())
    raise Refusal("crosswalk.mode must be 'exact' or 'mapped'")


def alpha_spent(plan: dict) -> float:
    """Attempt j (1, 2, ...) spends alpha * 2^-j, so all attempts in a scope spend at most alpha.
    'none' spends the whole alpha once: then the scope can never be restarted (the registry enforces it)."""
    if plan.get("alpha_spending", "halving") == "none":
        return plan["alpha"]
    return plan["alpha"] * 2.0 ** (-int(plan["attempt"]))


def plan_id(plan: dict) -> str:
    return "plan:" + sha({k: v for k, v in plan.items() if k != "plan_id"})[7:]


def check_plan(plan: dict) -> None:
    if plan.get("plan_id") != plan_id(plan):
        raise Refusal("plan content does not match its plan_id: plans are never edited after freezing")


# ------------------------------------------------------------------ attempts registry (append-only, hash-chained)
class Registry:
    def __init__(self, path):
        self.path = Path(path)
        self.entries = []
        if self.path.exists():
            prev = "genesis"
            for line in self.path.read_text().splitlines():
                e = json.loads(line)
                body = {k: v for k, v in e.items() if k != "hash"}
                if e.get("prev") != prev or e.get("hash") != sha(body):
                    raise Refusal(f"attempts registry {self.path.name} is broken or edited at entry {len(self.entries) + 1}")
                self.entries.append(e)
                prev = e["hash"]

    def append(self, entry: dict) -> None:
        e = dict(entry, prev=self.entries[-1]["hash"] if self.entries else "genesis", time=now_iso())
        e["hash"] = sha(e)
        self.entries.append(e)
        write_atomic(self.path, "".join(json.dumps(x, sort_keys=True) + "\n" for x in self.entries))

    def plans(self, scope_id):
        return [e for e in self.entries if e["kind"] == "plan" and e["scope_id"] == scope_id]

    def looks(self, pid):
        return [e for e in self.entries if e["kind"] == "look" and e["plan_id"] == pid]

    def has_plan(self, pid):
        return any(e["kind"] == "plan" and e["plan_id"] == pid for e in self.entries)


# ------------------------------------------------------------------ freeze
def cmd_freeze(a):
    p = load(a.policy)
    base = Path(a.policy).resolve().parent
    errs = []
    if not str(p.get("exposure_rationale", "")).strip():
        errs.append("exposure_rationale is empty: H must come from the component's exposure, not from convenience")
    missing = [k for k in SCOPE_KEYS if k not in p.get("scope", {})]
    if missing:
        errs.append(f"scope keys missing: {missing}")
    for c, b in p.get("mandatory", {}).items():
        if not re.fullmatch(r"CWE-\d+", c):
            errs.append(f"class {c!r} is not 'CWE-<n>'")
        if not 0 < b < 1:
            errs.append(f"budget for {c} must be in (0, 1)")
    if not p.get("mandatory"):
        errs.append("no mandatory classes")
    if not 0 < p.get("alpha", 0) < 1:
        errs.append("alpha must be in (0, 1)")
    if int(p.get("attempt", 0)) < 1:
        errs.append("attempt must be 1, 2, ... (attempt j spends alpha * 2^-j)")
    if p.get("k", 0) > 0 and p.get("method") != "fixed":
        errs.append("the k-detector fallback (Property 2) uses fixed-sample limits: set method 'fixed'")
    if p.get("method") == "fixed" and set(p.get("fixed_n", {})) != set(p.get("mandatory", {})):
        errs.append("method 'fixed' needs fixed_n for every class, declared before any positive is seen")
    s = p.get("sampling", {})
    if s.get("design") not in ("census", "random"):
        errs.append("sampling.design must be 'census' (every in-scope change reviewed) or 'random' (equal-probability review)")
    elif s["design"] == "census" and s.get("inclusion_prob") != 1:
        errs.append("a census has inclusion_prob 1")
    elif s["design"] == "random" and not 0 < float(s.get("inclusion_prob", 0)) <= 1:
        errs.append("a random review needs inclusion_prob in (0, 1]")
    if not p.get("signer", {}).get("identity") or not p.get("signer", {}).get("issuer"):
        errs.append("signer.identity and signer.issuer (the evaluation identity's Sigstore certificate) are required")
    gen = set(p.get("generator_and_tuner_identities", []))
    if p.get("evaluation_identity") in gen:
        errs.append("the evaluation identity must differ from the generator and the rule's tuner")
    appr = set(p.get("approvers", []))
    if not appr:
        errs.append("approvers: at least one identity who may pin a report")
    if appr & (gen | {p.get("evaluation_identity")}):
        errs.append("approvers must differ from the evaluation identity, the generator and the tuner")
    if "prevalence_ucl" in p:
        pu = p["prevalence_ucl"]
        used = sum(pu[c] * b for c, b in p["mandatory"].items()) + pu.get("outside_H", 0)
        if used > p.get("escape_target", 1):
            errs.append(f"escape bound e0 = {used:.4f} exceeds the target {p['escape_target']}")
    reg = Registry(a.registry) if a.registry else None
    if reg:
        prior = reg.plans(p.get("scope_id"))
        if prior and p.get("alpha_spending") == "none":
            errs.append("alpha_spending 'none' spends alpha once: this scope already has an attempt")
        if any(int(e["attempt"]) >= int(p.get("attempt", 0)) for e in prior):
            errs.append(f"attempt {p.get('attempt')} is not above every earlier attempt in this scope "
                        f"({sorted(int(e['attempt']) for e in prior)}): no reused attempt ids, no reset of error spending")
    if errs:
        raise Refusal(*errs)
    frozen = {k: v for k, v in p.items() if not k.startswith("_")}
    ident = rule_identity(p, base)
    frozen.update(rule_identity=ident, rule_digest="sha256:" + hashlib.sha256(
        json.dumps(ident, sort_keys=True).encode()).hexdigest(),  # same serialization as gaf_common.rule_digest
        alpha_total=p["alpha"], alpha_spent=alpha_spent(p), frozen_at=now_iso())
    frozen["plan_id"] = plan_id(frozen)
    dump(frozen, a.out)
    if reg:
        reg.append({"kind": "plan", "scope_id": frozen["scope_id"], "plan_id": frozen["plan_id"], "attempt": int(frozen["attempt"])})
    print(f"frozen {frozen['scope_id']} attempt {frozen['attempt']}: {frozen['plan_id'][:20]}..., rule "
          f"{frozen['rule_digest'][:19]}..., alpha spent {frozen['alpha_spent']:.4g}")


# ------------------------------------------------------------------ budgets
def zero_miss_positives(beta: float, n_classes: int, alpha: float, cap: int = 100000) -> int:
    thr = math.log(n_classes / alpha)
    lo, hi = 1, cap
    while lo < hi:
        mid = (lo + hi) // 2
        if log_e(mid, 0, beta) >= thr:
            hi = mid
        else:
            lo = mid + 1
    return lo


def cmd_budgets(a):
    counts = {k: int(v) for k, v in (kv.split("=") for kv in a.count)}
    H = list(counts)
    d = a.alpha_prev / (len(H) + 1)
    ucl = {c: upper_prop(a.reviewed, x, d) for c, x in counts.items()}
    ucl_out = upper_prop(a.reviewed, a.outside, d)
    e_prime = a.escape_target - ucl_out
    if e_prime <= 0:
        raise Refusal(f"weaknesses outside H alone (UCL {ucl_out:.4f}) use up the escape target {a.escape_target}: "
                      "add their classes to H or narrow the component")
    if a.rule == "equalize":
        beta = {c: min(e_prime / (len(H) * ucl[c]), a.cap) for c in H}
    else:
        s = sum(math.sqrt(ucl[c]) for c in H)
        beta = {c: min(e_prime / (math.sqrt(ucl[c]) * s), a.cap) for c in H}
    used = sum(ucl[c] * beta[c] for c in H)
    rows = []
    for c in H:
        n = zero_miss_positives(beta[c], len(H), a.alpha)
        rate = a.recall * a.volume * counts[c] / a.reviewed
        rows.append({"class": c, "prevalence": counts[c] / a.reviewed, "prevalence_ucl": ucl[c], "beta": beta[c],
                     "zero_miss_positives": n, "weeks_at_q0": n / rate if rate else float("inf")})
    out = {"H": H, "E": a.escape_target, "outside_H_ucl": ucl_out, "E_prime": e_prime, "rule": a.rule,
           "sum_pi_beta": used, "within_target": used <= e_prime + 1e-12, "alpha_spent": a.alpha, "classes": rows,
           "weeks_until_all_certify_at_q0": max(r["weeks_at_q0"] for r in rows),
           "note": "per-class limits are per reviewed task family; a claim per released change also needs the "
                   "task-to-change weighting to be representative (RUNBOOK.md)"}
    if a.out:
        dump(out, a.out)
    for r in rows:
        print(f"{r['class']}: prevalence {r['prevalence']:.4f} (UCL {r['prevalence_ucl']:.4f}), beta {r['beta']:.4f}, "
              f"{r['zero_miss_positives']} positives, {r['weeks_at_q0']:.1f} weeks at q = 0")
    print(f"E' = {e_prime:.4f}; sum pi*beta = {used:.4f} ({'within' if out['within_target'] else 'OVER'} target); "
          f"all classes certify after {out['weeks_until_all_certify_at_q0']:.1f} weeks at best")


# ------------------------------------------------------------------ approval (separate from the plan)
def verifier_policy(plan: dict, approval: dict) -> dict:
    """The approved plan in the shape gaf_verify.decide and scai/gaf_release.rego take. Its digest is the
    approval id, so a record decided under another approval (or none) is invalid."""
    return {"digest": approval["approval_id"], "rule_digest": plan["rule_digest"], "pinned_report": approval["report_id"],
            "mandatory": plan["mandatory"], "alpha": plan["alpha_spent"], "k": plan.get("k", 0),
            "required_detectors": plan["required_detectors"],
            "generator_and_tuner_identities": sorted(plan["generator_and_tuner_identities"]),
            "inherits": plan.get("inherits", {})}


def report_id(report: dict) -> str:
    return sha({k: v for k, v in report.items() if k != "report_id"})


def verify_report_bindings(plan: dict, report: dict, ledger=None, intake=None, label_audit=None) -> list[str]:
    """Problems with a report's bindings to its plan and evidence files (empty list = all bind)."""
    bad = []
    if report.get("report_id") != report_id(report):
        bad.append("report content does not match its report_id")
    if report.get("plan_id") != plan["plan_id"]:
        bad.append("report belongs to another plan")
    if report.get("rule_digest") != plan["rule_digest"] or report.get("scope") != plan["scope"]:
        bad.append("report is for another rule or scope")
    for name, path, key in (("accepted ledger", ledger, "ledger_sha256"), ("intake summary", intake, "intake_summary_sha256"),
                            ("label audit", label_audit, "label_audit_sha256")):
        if path is not None and file_sha(path) != report.get(key):
            bad.append(f"{name} changed since the report was issued")
    return bad


def probe_decision(plan, approval, report, now):
    """Preflight only: how the verifier would decide a clean in-scope change under this approval."""
    vp = verifier_policy(plan, approval)
    rec = {"signature_valid": True, "subject": "sha256:probe", "policy_digest": vp["digest"], "rule_digest": vp["rule_digest"],
           "validation_report": report["report_id"], "scope": dict(plan["scope"]),
           "scan": {"status": "complete", "detectors": {d: "ok" for d in vp["required_detectors"]}, "findings": [], "fused": 0.0},
           "provenance": {"untrusted_context": False}}
    return decide(rec, "sha256:probe", dict(vp, generator_and_tuner_identities=set(vp["generator_and_tuner_identities"])),
                  {report["report_id"]: dict(report, signature_valid=True, revoked=False)}, now)


def cmd_approve(a):
    plan, report = load(a.plan), load(a.report)
    check_plan(plan)
    bad = verify_report_bindings(plan, report, a.ledger, a.intake_summary, a.label_audit)
    if a.approver not in plan["approvers"]:
        bad.append(f"{a.approver} is not an approver in this plan")
    if bad:
        raise Refusal(*bad)
    approval = {"plan_id": plan["plan_id"], "report_id": report["report_id"], "report_sha256": file_sha(a.report),
                "scope_id": plan["scope_id"], "attempt": int(plan["attempt"]), "approver": a.approver,
                "approved_at": a.now or now_iso()}
    approval["approval_id"] = "approval:" + sha(approval)[7:]
    got, why = probe_decision(plan, approval, report, approval["approved_at"])
    if got != "eligible":
        raise Refusal(f"not every class is certified: a clean change would get {got} ({why[0]})")
    dump(approval, a.out)
    dump(verifier_policy(plan, approval), Path(a.out).with_suffix(".verifier.json"))
    from .core import SCAI_TYPE, statement
    dump(statement(Path(a.out).name, file_sha(a.out), SCAI_TYPE, {
        "attributes": [{"attribute": "GAF_APPROVAL", "conditions": {k: approval[k] for k in (
            "approval_id", "plan_id", "report_id", "report_sha256", "approver", "approved_at")}}],
        "producer": {"name": a.approver}}), Path(a.out).with_suffix(".statement.json"))
    print(f"approved {approval['approval_id'][:24]}...: plan {plan['plan_id'][:16]}..., report {report['report_id'][:16]}...; "
          f"sign {Path(a.out).name} as {a.approver} (cosign attest) for the deployment gate")
