"""Readiness preflight and the protected deployment gate.

`readiness` is a preflight: it checks the approved scope is in order before anyone relies on it. Only `gate`,
run inside the protected deployment job after cosign has verified every attestation (evidence/deploy/),
can return ELIGIBLE, and only for the exact artifact digest it evaluated. Any failure or unknown is HOLD."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .core import ROOT, Refusal, dump, envelope_payload, file_sha, load, now_iso, ts, write_atomic
from .monitor import StatusLog
from .plan import check_plan, probe_decision, verify_report_bindings, verifier_policy
from gaf_verify import decide  # noqa: E402

sys.path.insert(0, str(ROOT / "scai"))
from reason_codes import agree, codes  # noqa: E402

REGO = ROOT / "scai" / "gaf_release.rego"
QUERY = 'x := {"decision": data.gaf.release.decision, "reasons": sort(data.gaf.release.reasons)}'


def run_opa(opa: str, inp: dict, timeout: float, rego=REGO):
    """(result, problem). Missing OPA, a non-zero exit, a timeout or an undefined result are all problems."""
    exe = shutil.which(opa) if not os.path.sep in opa else (opa if Path(opa).exists() else None)
    if not exe:
        return None, "OPA not available"
    fd, path = tempfile.mkstemp(suffix=".json")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(inp, f)
        out = subprocess.run([exe, "eval", "-f", "json", "-d", str(rego), "-i", path, QUERY],
                             capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, f"OPA timed out after {timeout}s"
    finally:
        os.unlink(path)
    if out.returncode != 0:
        return None, "OPA failed: " + (out.stderr.strip().splitlines() or ["?"])[-1][:200]
    res = json.loads(out.stdout or "{}").get("result")
    if not res or "decision" not in res[0].get("bindings", {}).get("x", {}):
        return None, "Rego result undefined"
    return res[0]["bindings"]["x"], None


def attr(st: dict, name: str) -> dict:
    for at in st.get("predicate", {}).get("attributes", []):
        if at.get("attribute") == name:
            return at.get("conditions", {})
    raise Refusal(f"statement has no {name} attribute")


def subject_sha(st: dict) -> str:
    return st["subject"][0]["digest"]["sha256"]


# ------------------------------------------------------------------ deployment gate
def cmd_gate(a):
    now = a.now or now_iso()
    problems, checks = [], []
    plan, approval, report = load(a.plan), load(a.approval), load(a.report)
    try:
        return _gate(a, now, plan, approval, report, problems, checks)
    except Refusal as e:  # malformed or missing evidence is a hold, and is logged like any decision
        problems.extend(e.problems)
        return finish(a, now, plan, approval, report, None, None, None, problems, checks)


def _gate(a, now, plan, approval, report, problems, checks):

    def need(ok, what):
        checks.append((what, bool(ok)))
        if not ok:
            problems.append(what)

    try:
        check_plan(plan)
        need(True, "plan is intact")
    except Refusal:
        need(False, "plan content does not match its plan_id")
    need(not verify_report_bindings(plan, report), "report binds to this plan, rule and scope")
    # 1. attestations (cosign verified them in this job; here their content must bind to what is deployed)
    rst, ast, sst, cst = (envelope_payload(x) for x in (a.report_envelope, a.approval_envelope, a.status_envelope, a.record_envelope))
    need(subject_sha(rst) == file_sha(a.report), "signed report statement covers these report bytes")
    rv = attr(rst, "GAF_VALIDATION_SCOPE")
    need(rv.get("plan_id") == plan["plan_id"] and rv.get("report_id") == report["report_id"], "signed report statement names this plan and report")
    need(rst["predicate"].get("producer", {}).get("name") == plan["evaluation_identity"] == report["signer"]
         and rst["predicate"]["producer"].get("uri") == plan["signer"]["identity"], "report signed by the plan's evaluation identity")
    need(subject_sha(ast) == file_sha(a.approval), "signed approval statement covers these approval bytes")
    av = attr(ast, "GAF_APPROVAL")
    need(av.get("approval_id") == approval["approval_id"] and approval["plan_id"] == plan["plan_id"]
         and approval["report_id"] == report["report_id"] and approval["report_sha256"] == file_sha(a.report),
         "approval pins this plan and these report bytes")
    need(ast["predicate"].get("producer", {}).get("name") == approval["approver"] in plan["approvers"], "approval signed by a plan approver")
    # 2. the candidate: its own signed record, for this exact artifact
    rec = attr(cst, "GAF_DECISION_RECORD")
    need(subject_sha(cst) == a.artifact_digest.replace("sha256:", "") and rec.get("subject") == a.artifact_digest,
         "signed scan record is for the artifact being deployed")
    need(cst["predicate"].get("producer", {}).get("name") == plan.get("record_signer", {}).get("name"), "scan record signed by the plan's record signer")
    need(rec.get("policy_digest") == approval["approval_id"] and rec.get("validation_report") == report["report_id"]
         and rec.get("rule_digest") == plan["rule_digest"], "scan record was decided under this approval, report and rule")
    src = rec.get("scanned_source_digest")
    if src and src != a.artifact_digest:
        if not a.provenance_envelope:
            need(False, "source was scanned but no build provenance links it to the artifact")
        else:
            pst = envelope_payload(a.provenance_envelope)
            deps = pst.get("predicate", {}).get("buildDefinition", {}).get("resolvedDependencies", [])
            need(subject_sha(pst) == a.artifact_digest.replace("sha256:", "")
                 and any(d.get("digest", {}).get("sha256") == src.replace("sha256:", "") for d in deps),
                 "build provenance links the scanned source to the artifact")
    # 3. status: signed, chained, fresh, not rolled back, not held
    try:
        log = StatusLog(a.status)
        sm = log.summary()
    except Refusal as e:
        problems.extend(e.problems)
        log, sm = None, {"held": True, "seq": 0}
    if log:
        need(subject_sha(sst) == file_sha(a.status), "signed status statement covers this status log")
        need(sst["predicate"].get("producer", {}).get("name") == plan["evaluation_identity"], "status signed by the evaluation identity")
        need(sm["approval_id"] == approval["approval_id"], "status log belongs to this approval")
        need(sm.get("valid_until") and ts(now) < ts(sm["valid_until"]), "status is fresh")
    gs = load(a.gate_state) if a.gate_state and Path(a.gate_state).exists() else {"approvals": {}, "scopes": {}}
    seen = gs["approvals"].get(approval["approval_id"], {})
    need(sm["seq"] >= seen.get("max_seq", 0), "status not rolled back below a version this gate has seen")
    need(not seen.get("alarm"), "this approval has not alarmed before")
    last_alarm = gs["scopes"].get(plan["scope_id"], {}).get("last_alarm")
    need(not last_alarm or ts(approval["approved_at"]) > ts(last_alarm), "approval is newer than the scope's last alarm")
    held = bool(sm.get("held"))
    # 4. decide the actual record in Python and Rego
    vp = verifier_policy(plan, approval)
    rep_view = dict(report, signature_valid=True, revoked=held)
    record = dict(rec, signature_valid=True)
    py = decide(record, a.artifact_digest, dict(vp, generator_and_tuner_identities=set(vp["generator_and_tuner_identities"])),
                {report["report_id"]: rep_view}, now)
    rg, why = run_opa(a.opa, {"record": record, "artifact_digest": a.artifact_digest, "policy": vp,
                              "reports": {report["report_id"]: rep_view}, "now": now}, a.timeout)
    if rg is None:
        need(False, why)
    else:
        ok, detail = agree(py[0], py[1], rg["decision"], rg["reasons"])
        need(ok, "Python and Rego agree on decision and reason codes" + ("" if ok else f" ({detail})"))
    # remember what this gate has seen (alarms are permanent for an approval)
    if log:
        gs["approvals"][approval["approval_id"]] = {"max_seq": max(sm["seq"], seen.get("max_seq", 0)), "alarm": held or seen.get("alarm", False)}
        if held:
            gs["scopes"].setdefault(plan["scope_id"], {})["last_alarm"] = max([x["time"] for x in sm["alarms"]] + ([last_alarm] if last_alarm else []))
        if a.gate_state:
            dump(gs, a.gate_state)
    return finish(a, now, plan, approval, report, py, rg, sm, problems, checks)


def finish(a, now, plan, approval, report, py, rg, sm, problems, checks):
    if problems:
        final = "hold"
    elif py and py[0] == "eligible":
        final = "eligible"
    elif py and py[0] == "block":
        final = "block"
    else:
        final = "hold"
    entry = {"time": now, "artifact": a.artifact_digest, "final": final, "python": py[0] if py else None,
             "python_codes": sorted(codes(py[1])) if py else None, "rego": rg["decision"] if rg else None,
             "plan_id": plan.get("plan_id"), "approval_id": approval.get("approval_id"), "report_id": report.get("report_id"),
             "status_seq": sm.get("seq") if sm else None, "rego_sha256": file_sha(REGO),
             "verifier_sha256": file_sha(ROOT / "gaf_verify.py"), "problems": problems}
    if a.log:
        with open(a.log, "a") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
    for what, ok in checks:
        print(f"{'PASS' if ok else 'FAIL'}  {what}")
    named = {w for w, _ in checks}
    for p in problems:
        if p not in named:
            print(f"FAIL  {p}")
    print(f"DECISION: {final.upper()}" + (f"  (python {py[0]}: {py[1][0]})" if py else "") +
          ("" if final == "eligible" else "  -> do not deploy automatically"))
    return 0 if final == "eligible" else (2 if final == "block" else 1)


# ------------------------------------------------------------------ readiness preflight
def cmd_readiness(a):
    plan, approval, report = load(a.plan), load(a.approval), load(a.report)
    now = a.now or now_iso()
    checks = []

    def add(name, ok, detail, level="FAIL"):
        checks.append((name, "PASS" if ok else level, detail))

    try:
        check_plan(plan)
        add("1a plan intact (plan_id recomputes)", True, plan["plan_id"][:20])
    except Refusal:
        add("1a plan intact (plan_id recomputes)", False, "edited after freezing")
    bad = verify_report_bindings(plan, report, a.ledger, a.intake_summary, a.label_audit)
    add("1b report binds to the plan, ledger, intake summary and label audit", not bad, "; ".join(bad) or "hashes match")
    add("1c approval pins this plan and these report bytes",
        approval["plan_id"] == plan["plan_id"] and approval["report_id"] == report["report_id"] and approval["report_sha256"] == file_sha(a.report),
        approval["approval_id"][:24])
    st = load(a.report_statement) if a.report_statement else None
    add("1d report statement covers the report bytes (cosign signs it; the gate verifies it)",
        bool(st) and subject_sha(st) == file_sha(a.report) and st["predicate"]["producer"]["name"] == plan["evaluation_identity"],
        "no statement" if not st else "")
    got, why = probe_decision(plan, approval, report, now)
    add("2a preflight: a clean in-scope change would be eligible", got == "eligible", f"{got}: {why[0]}")
    ins = load(a.intake_summary) if a.intake_summary else {}
    add("2b positives representative, blind, one per task family",
        ins.get("plan_id") == plan["plan_id"] and ins.get("all_accepted_blind") and ins.get("one_per_task_family"),
        f"sampling {ins.get('sampling', {}).get('design')}, accepted {ins.get('accepted')}")
    ag = load(a.label_audit) if a.label_audit else {}
    add("2c label audit resolved, kappa >= plan minimum", bool(ag) and ag.get("all_resolved") and ag.get("kappa_defined")
        and ag["kappa"] >= plan.get("min_kappa", 0.6), f"kappa {ag.get('kappa')} (min {plan.get('min_kappa', 0.6)})")
    t = subprocess.run([sys.executable, "-I", str(ROOT / "tests" / "test_verify.py")], capture_output=True, text=True)
    add("3a reference verifier cases pass", t.returncode == 0, (t.stdout.strip().splitlines() or [""])[-1])
    if shutil.which(a.opa) or Path(a.opa).exists():
        env = dict(os.environ, PATH=str(Path(shutil.which(a.opa) or a.opa).parent) + os.pathsep + os.environ.get("PATH", ""))
        t = subprocess.run([sys.executable, "-I", str(ROOT / "scai" / "test_policy.py")], capture_output=True, text=True, env=env)
        add("3b Rego policy agrees with Python (decisions and reason codes)", t.returncode == 0, (t.stdout.strip().splitlines() or [""])[-1])
    else:
        add("3b Rego policy agrees with Python", False, "OPA not available: production approval is blocked")
    log = StatusLog(a.status) if a.status and Path(a.status).exists() else None
    sm = log.summary() if log else {}
    add("4a status log for this approval, chained and fresh", bool(log) and sm["approval_id"] == approval["approval_id"]
        and sm.get("valid_until") and ts(now) < ts(sm["valid_until"]), f"seq {sm.get('seq')}, fresh until {sm.get('valid_until')}")
    add("4b scope not held by an alarm", bool(log) and not sm.get("held"), str(sm.get("alarms", [])))
    need = plan["audit_share"] * a.eligible_per_week * a.audit_hours
    add("4c audit capacity >= rho x eligible volume x hours per audit", a.capacity_hours >= need,
        f"needs {need:.1f} h/week, budgeted {a.capacity_hours:.1f}")
    add("4d monitor threshold set from a false-alarm limit (monitor-design)", bool(plan.get("monitor")),
        "ln(1/alpha_audit) only" if not plan.get("monitor") else f"limit {plan['monitor']['scope_false_alarm_limit']} over "
        f"{plan['monitor']['horizon_observed_weaknesses_per_class']}", level="WARN")
    width = max(len(c[0]) for c in checks)
    for name, res, detail in checks:
        print(f"{res:<4}  {name:<{width}}  {detail}")
    ok = all(r != "FAIL" for _, r, _ in checks)
    print("PREFLIGHT PASSED: the deployment gate may now be enabled in shadow mode" if ok else "PREFLIGHT FAILED: the scope stays hold-all")
    if a.out:
        dump({"ready": ok, "checks": [dict(zip(("check", "result", "detail"), c)) for c in checks], "at": now}, a.out)
    return 0 if ok else 1


# ------------------------------------------------------------------ the candidate's decision record (scan job)
def cmd_record(a):
    """Write the signed-to-be statement of one candidate's scan, for the deployment gate. Run by the scan job,
    whose identity (plan.record_signer) signs it with cosign."""
    from .core import SCAI_TYPE, statement
    plan, approval = load(a.plan), load(a.approval)
    fs = load(a.findings) if a.findings else []
    findings = [{"rule": f"{f['tool']}:{f['rule_id']}", "cwe": f"CWE-{c}", "severity": f.get("severity", "MEDIUM"),
                 "blocks_rule": True} for f in fs for c in (f.get("cwes") or [0])]
    rec = {"subject": a.artifact_digest, "policy_digest": approval["approval_id"], "rule_digest": plan["rule_digest"],
           "validation_report": approval["report_id"], "scope": dict(plan["scope"], **dict(kv.split("=", 1) for kv in a.scope_override)),
           "scan": {"status": "complete", "detectors": dict(kv.split("=", 1) for kv in a.detectors), "findings": findings, "fused": 0.0},
           "provenance": {"untrusted_context": bool(a.untrusted_context)}}
    if a.scanned_source_digest:
        rec["scanned_source_digest"] = a.scanned_source_digest
    st = statement(a.artifact_name, a.artifact_digest.replace("sha256:", ""), SCAI_TYPE, {
        "attributes": [{"attribute": "GAF_DECISION_RECORD", "conditions": rec}],
        "producer": {"name": plan["record_signer"]["name"], "uri": plan["record_signer"]["identity"]}})
    dump(st, a.out)
    print(f"record statement for {a.artifact_digest[:19]}... written ({len(findings)} counted findings); sign it as "
          f"{plan['record_signer']['name']}")
