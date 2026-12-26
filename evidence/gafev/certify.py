"""Certification from the accepted ledger, and the immutable validation report.

The report never changes after it is written: revocations live in the status log (monitor.py)."""
from __future__ import annotations

import math
from datetime import timedelta
from pathlib import Path

from .core import SCAI_TYPE, Refusal, dump, file_sha, load, now_iso, read_csv, statement, ts, iso, yes
from .plan import Registry, check_plan, report_id
from gaf_bounds import upper_miss  # noqa: E402
from gaf_verify import log_e  # noqa: E402


def class_status(plan: dict, rows: list[dict]) -> tuple[list[dict], dict, dict]:
    H, al = plan["mandatory"], plan["alpha_spent"]
    thr, delta = math.log(len(H) / al), al / len(H)
    status, counts, dets = [], {}, {}
    for c, beta in H.items():
        rs = [r for r in rows if r["cwe"] == c]
        if plan.get("method") == "fixed":
            need = int(plan["fixed_n"][c])
            used = rs[:need]
            n, b = len(used), sum(yes(r["matched_block"]) for r in used)
            if n < need:
                st = {"class": c, "n": n, "blocked": b, "state": f"accruing ({n}/{need}; one look at {need})"}
            elif plan.get("k", 0) == 0:
                u = upper_miss(n, b, delta)
                st = {"class": c, "n": n, "blocked": b, "U": u, "state": "certified" if u <= beta else "not certified"}
            else:
                names = list(plan["required_detectors"])
                lows = sorted((1 - upper_miss(n, sum(yes(r["det_" + d]) for r in used), delta / len(names)) for d in names), reverse=True)
                u = 1.0 if len(lows) < plan["k"] + 1 else 1 - lows[plan["k"]]
                for d in names:
                    dets.setdefault(d, {"weight": 1.0, "counts": {}})["counts"][c] = [n, sum(yes(r["det_" + d]) for r in used)]
                st = {"class": c, "n": n, "blocked": b, "U_fallback": u, "state": "certified" if u <= beta else "not certified"}
        else:
            n, b = len(rs), sum(yes(r["matched_block"]) for r in rs)
            le = log_e(b, n - b, beta) if n else -math.inf
            more = 0
            if le < thr:
                more = 1
                while log_e(b + more, n - b, beta) < thr and more < 100000:
                    more += 1
            st = {"class": c, "n": n, "blocked": b, "misses": n - b, "logE": le, "threshold": thr,
                  "state": "certified" if le >= thr else f"not certified ({more} more zero-miss positives needed)"}
        counts[c] = [st["n"], st["blocked"]]
        status.append(st)
    return status, counts, dets


def cmd_certify(a):
    plan = load(a.plan)
    check_plan(plan)
    reg = Registry(a.registry)
    problems = []
    if not reg.has_plan(plan["plan_id"]):
        problems.append("plan is not in the attempts registry (freeze it with --registry)")
    intake, audit = load(a.intake_summary), load(a.label_audit)
    if intake.get("plan_id") != plan["plan_id"]:
        problems.append("intake summary belongs to another plan")
    if intake.get("accepted_ledger_sha256") != file_sha(a.ledger):
        problems.append("accepted ledger differs from the one intake produced")
    if not audit.get("all_resolved") or not audit.get("kappa_defined"):
        problems.append("label audit has unresolved packets or no defined agreement score")
    rows = sorted(read_csv(a.ledger), key=lambda r: r["arrival"])
    if plan.get("k", 0) > 0:
        lacking = [d for d in plan["required_detectors"] if rows and "det_" + d not in rows[0]]
        if lacking:
            problems.append(f"fallback needs per-detector inputs for every required detector; missing {lacking}")
    if plan.get("method") == "fixed" and reg.looks(plan["plan_id"]):
        problems.append("this fixed sample has already had its one look: start a new attempt (new plan, higher attempt, new positives)")
    if problems:
        raise Refusal(*problems)
    status, counts, dets = class_status(plan, rows)
    for st in status:
        print({k: (round(v, 4) if isinstance(v, float) else v) for k, v in st.items()})
    looked = plan.get("method") != "fixed" or all(not st["state"].startswith("accruing") for st in status)
    if looked:
        reg.append({"kind": "look", "plan_id": plan["plan_id"], "scope_id": plan["scope_id"], "attempt": int(plan["attempt"]),
                    "method": plan.get("method", "anytime"), "certified": {st["class"]: st["state"] == "certified" for st in status},
                    "positives": sorted(r["change_id"] for r in rows)})
    issued = ts(a.now or now_iso())
    report = {"plan_id": plan["plan_id"], "rule_digest": plan["rule_digest"], "scope": plan["scope"], "scope_id": plan["scope_id"],
              "issued": iso(issued), "expires": iso(issued + timedelta(days=plan.get("validity_days", 180))),
              "counts": counts, "method": plan.get("method", "anytime"), "signer": plan["evaluation_identity"],
              "alpha_spent": plan["alpha_spent"], "attempt": int(plan["attempt"]), "sampling": plan["sampling"],
              "sampling_unit": "task family", "ledger_sha256": file_sha(a.ledger),
              "intake_summary_sha256": file_sha(a.intake_summary), "label_audit_sha256": file_sha(a.label_audit),
              "label_audit": {"kappa": audit["kappa"], "weighted_label_error": audit["weighted_label_error"],
                              "weighted_label_error_ci95": audit["weighted_label_error_ci95"]}}
    if dets:
        report.update(threshold=0.5, detectors=dets)
    report["report_id"] = report_id(report)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    dump(report, out / "validation_report.json")
    st = statement("validation_report.json", file_sha(out / "validation_report.json"), SCAI_TYPE, {
        "attributes": [{"attribute": "GAF_VALIDATION_SCOPE", "conditions": {
            "plan_id": plan["plan_id"], "report_id": report["report_id"], "rule_digest": plan["rule_digest"],
            "scope": plan["scope"], "issued": report["issued"], "expires": report["expires"], "method": report["method"],
            "alpha_spent": report["alpha_spent"], "attempt": report["attempt"], "sampling": plan["sampling"],
            "ledger_sha256": report["ledger_sha256"], "intake_summary_sha256": report["intake_summary_sha256"],
            "label_audit_sha256": report["label_audit_sha256"]}}] + [
            {"attribute": "GAF_CLASS_EVIDENCE", "conditions": {"cwe": c, "tasks": n, "matched_blocks": b}} for c, (n, b) in counts.items()],
        "producer": {"name": plan["evaluation_identity"], "uri": plan["signer"]["identity"],
                     "annotations": {"issuer": plan["signer"]["issuer"]}}})
    dump(st, out / "validation_report.statement.json")
    ready = all(s["state"] == "certified" for s in status)
    print(f"report {report['report_id'][:19]}... written; every class certified: {ready}. Next: the evaluation identity signs "
          f"validation_report.statement.json (cosign attest), then an approver runs `approve`.")
