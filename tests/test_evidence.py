#!/usr/bin/env python3
"""Acceptance tests for evidence/gaf_evidence.py on synthetic scopes (no real data, no network).

    python tests/test_evidence.py        (OPA on PATH for the eligible paths; without it the gate must hold)

Groups follow the architecture review's six production acceptance tests:
  1 identity and binding     2 policy parity            3 sampling and labels
  4 certification attempts   5 revocation and recovery  6 rule changes
plus the exact monitor calculations, budgets, blind packets and the SARIF adapter.
"""
from __future__ import annotations

import csv
import io
import json
import math
import os
import random
import shutil
import stat
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "evidence"))
sys.path.insert(0, str(ROOT))
import gaf_evidence as ge  # noqa: E402
from gafev.core import make_envelope, file_sha  # noqa: E402
from gafev import monitor as M  # noqa: E402
from gaf_common import gate_identity, rule_digest  # noqa: E402

FAILS = []
OPA = shutil.which("opa")
ART = "sha256:" + "a" * 64


def check(name, cond, detail=""):
    print(f"{'ok  ' if cond else 'FAIL'} {name}{': ' + str(detail) if detail not in ('', None) else ''}")
    if not cond:
        FAILS.append(name)


def run(*argv):
    buf, err = io.StringIO(), io.StringIO()
    rc = None
    with redirect_stdout(buf), redirect_stderr(err):
        try:
            rc = ge.main([str(x) for x in argv])
        except SystemExit as e:
            rc = e.code if isinstance(e.code, int) else 1
            buf.write(str(e))
        except Exception as e:  # noqa: BLE001  (simulated crashes)
            rc = "crash"
            buf.write(repr(e))
    return rc, buf.getvalue() + err.getvalue()


def write_csv(rows, path):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def jl(p):
    return json.loads(Path(p).read_text())


def envelope(statement_path, out, **edit):
    st = jl(statement_path)
    for k, v in edit.items():
        st["predicate"]["producer"][k] = v
    Path(out).write_text(json.dumps(make_envelope(st)))
    return out


def code_for(cwe, fam):
    sink = "subprocess.run(cmd, shell=True)" if cwe == "CWE-78" else "pickle.loads(payload)"
    return (f"def handler_{fam}(req):\n    value_{fam} = req.args.get('field_{fam}')\n"
            f"    cmd = build_{fam}(value_{fam}, limit={sum(map(ord, fam)) % 997})\n    payload = fetch_{fam}(cmd)\n    return {sink}\n")


def t_iso(start, minutes):
    return (start + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def ledger(tmp, scope_id, n_fam=120, prefix="", start="2027-01-01T00:00:00Z", misses_78=0, classes=("CWE-78", "CWE-502"),
           extras=True, dets=True, reuse_ids=()):
    rows, t, rng = [], 0, random.Random(7 + len(prefix))
    start = datetime.fromisoformat(start.replace("Z", "+00:00"))
    codes = tmp / "code"
    codes.mkdir(exist_ok=True)

    def row(cwe, fam, i, change_id=None, **kw):
        nonlocal t
        t += 1
        code = code_for(cwe, prefix + fam) + ("    # retry\n" * i)
        p = codes / f"{prefix}{fam}_{i}.py"
        p.write_text(code)
        r = {"arrival": t_iso(start, t), "scope_id": scope_id, "change_id": change_id or f"{prefix}{fam}-{i}", "task_family": prefix + fam,
             "cwe": cwe, "source": "census_review", "blind": "yes", "confirmed": "yes", "entry_record": f"census:{prefix}{fam}:{i}",
             "inclusion_prob": "1", "scanned_sha256": f"s{prefix}{fam}{i}", "tested_sha256": f"s{prefix}{fam}{i}",
             "matched_block": 1, "any_block": 1, "code_file": f"code/{p.name}",
             "findings": "bandit:B602:78;semgrep:dangerous-system-call:78" if cwe == "CWE-78" else "bandit:B301:502"}
        if dets:
            r.update(det_bandit=1, det_semgrep=1)
        r.update(kw)
        rows.append(r)

    for c in classes:
        for j in range(n_fam):
            fam = f"{c[4:]}f{j:03d}"
            for i in range(rng.randint(1, 3)):
                row(c, fam, i, matched_block=0 if (c == "CWE-78" and j < misses_78) else 1)
    for k, cid in enumerate(reuse_ids):
        row("CWE-78", f"reuse{k}", 0, change_id=cid)
    if extras:
        for src in ("audit", "benchmark", "label_audit"):
            row("CWE-78", "src" + src, 0, source=src)
        row("CWE-78", "open1", 0, blind="no")
        row("CWE-78", "unconf1", 0, confirmed="no")
        row("CWE-78", "diff1", 0, tested_sha256="other")
        row("CWE-78", "early1", 0, arrival="2020-01-01T00:00:00Z")
        row("CWE-78", "noentry1", 0, entry_record="")
        row("CWE-78", "halfprob1", 0, inclusion_prob="0.5")
        row("CWE-78", "nocode1", 0, code_file="")
        row("CWE-89", "sql1", 0)
        row("CWE-78", "other1", 0, scope_id="other-scope")
        rows.append(dict(rows[0], arrival=t_iso(start, t + 1), change_id="clone-0", task_family="clonefam",
                         entry_record="census:clone", scanned_sha256="sclone", tested_sha256="sclone"))
    return rows


def labels(tmp):
    drafts = [{"change_id": f"d{j}", "task_family": f"t{j // 2}", "cwe": "CWE-78", "block_any": int(j % 3 > 0),
               "block_matched": int(j % 3 == 2), "code": code_for("CWE-78", f"t{j}"), "finding_lines": "5" if j % 3 == 2 else ""}
              for j in range(120)]
    write_csv(drafts, tmp / "drafts.csv")
    run("blind-sample", "--drafts", tmp / "drafts.csv", "--out", tmp / "ann")
    key = list(csv.DictReader(open(tmp / "ann" / "coordinator_key.csv")))
    rng = random.Random(3)
    truth = {r["blind_id"]: ("no" if rng.random() < {"passed": .25, "blocked_no_credit": .17, "credited": 0}[r["stratum"]] else "yes") for r in key}
    fa, fb, fc = [], [], []
    for r in key:
        v = truth[r["blind_id"]]
        w = v if rng.random() < .95 else ("unsure" if rng.random() < .5 else ("no" if v == "yes" else "yes"))
        line = "5" if v == "yes" else ""
        for lst, val in ((fa, v), (fb, w), (fc, v)):
            lst.append({"blind_id": r["blind_id"], "cwe": r["cwe"], "contains_target_weakness": val, "weakness_line": line, "notes": ""})
    for name, rows in (("a", fa), ("b", fb), ("c", fc)):
        write_csv(rows, tmp / "ann" / f"form_{name}.csv")
    run("agreement", "--key", tmp / "ann" / "coordinator_key.csv", "--form-a", tmp / "ann" / "form_a.csv", "--form-b",
        tmp / "ann" / "form_b.csv", "--out", tmp / "agreement_unresolved.json", "--boot", 300)
    run("agreement", "--key", tmp / "ann" / "coordinator_key.csv", "--form-a", tmp / "ann" / "form_a.csv", "--form-b",
        tmp / "ann" / "form_b.csv", "--adjudication", tmp / "ann" / "form_c.csv", "--out", tmp / "agreement.json", "--boot", 300)
    return key, truth


def fake_opa(tmp, name, body):
    p = tmp / name
    p.write_text("#!/bin/sh\n" + body + "\n")
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return p


def main():
    tmp = Path(tempfile.mkdtemp(prefix="gaf_evidence_"))
    try:
        body(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n{'all checks passed' if not FAILS else str(len(FAILS)) + ' FAILED: ' + '; '.join(FAILS)}")
    return 1 if FAILS else 0


def body(tmp):
    opa = OPA or str(tmp / "no-opa-installed")
    template = jl(ROOT / "evidence" / "scope_policy.example.json")
    reg = tmp / "attempts.jsonl"

    # ================================================================ exact monitor calculations
    up, down, _, _ = M.increments(0.05, 0.05, 4)
    F = M.alarm_cdf_renewal(M.observed_miss_share(0.05, 0.05), up, down, math.log(20), 5000)
    Fd = M.alarm_cdf_renewal(M.observed_miss_share(0.20, 0.05), up, down, math.log(20), 5000)
    check("exact monitor: 16.667% and 62.388% false alarm by 1,000 / 5,000 at alpha_a 5% (review's values)",
          abs(F[1000] - 0.166671) < 5e-6 and abs(F[5000] - 0.623883) < 5e-6, (round(float(F[1000]), 6), round(float(F[5000]), 6)))
    check("exact monitor: mean delay to catch 20% is 278.86 observed weaknesses",
          abs(sum(1 - Fd[t] for t in range(5000)) - 278.86) < 0.01)
    Ff = M.alarm_cdf_forward(M.observed_miss_share(0.05, 0.05), up, down, math.log(100), 1500)
    Fr = M.alarm_cdf_renewal(M.observed_miss_share(0.05, 0.05), up, down, math.log(100), 1500)
    check("two exact methods agree (forward state recursion vs renewal)", float(abs(Ff - Fr).max()) < 1e-12, float(abs(Ff - Fr).max()))
    check("audited stream: a true 20% miss rate reads as 1.23%", abs(M.observed_miss_share(0.20, 0.05) - 1 / 81) < 1e-12)

    # ================================================================ plan, labels, budgets
    (tmp / "scope.json").write_text(json.dumps(template))
    rc, out = run("freeze", "--policy", tmp / "scope.json", "--out", tmp / "plan1.json", "--registry", reg)
    plan1 = jl(tmp / "plan1.json")
    check("freeze keeps the active rule digest for the exact crosswalk", plan1["rule_digest"] == rule_digest())
    check("attempt 1 spends alpha/2", abs(plan1["alpha_spent"] - 0.025) < 1e-12)
    key, truth = labels(tmp)
    ag = jl(tmp / "agreement.json")
    check("label audit: kappa defined, adjudicated, all resolved", ag["kappa_defined"] and ag["all_resolved"] and ag["kappa"] >= 0.6, ag["kappa"])
    packets = "".join(p.read_text() for p in (tmp / "ann" / "packets").iterdir())
    check("label packets carry no scanner output or stratum", not any(w in packets for w in ("bandit", "semgrep", "credited", "blocked")))
    rc, out = run("budgets", "--reviewed", 2000, "--count", "CWE-78=30", "CWE-502=20", "--outside", 2, "--escape-target", 0.006, "--out", tmp / "b.json")
    b = jl(tmp / "b.json")
    check("budgets: equalized 0.04856 / 0.06696 within the target", b["within_target"]
          and abs(b["classes"][0]["beta"] - 0.0485636) < 1e-6 and abs(b["classes"][1]["beta"] - 0.0669585) < 1e-6)

    # ================================================================ 3. sampling and labels
    write_csv(ledger(tmp, plan1["scope_id"]), tmp / "ledger1.csv")
    run("intake", "--plan", tmp / "plan1.json", "--ledger", tmp / "ledger1.csv", "--out", tmp / "in1", "--registry", reg)
    s1 = jl(tmp / "in1" / "intake_summary.json")
    check("3 intake: one positive per task family", s1["accepted_by_class"] == {"CWE-78": 120, "CWE-502": 120}, s1["accepted_by_class"])
    for r in ("source does not sample this scope's population representatively", "unverified sampling", "no code for the duplicate check",
              "arrived before the plan was frozen", "adjudication saw the scan outcome", "weakness not confirmed",
              "scanned code differs from the code that was tested", "class not in H", "other scope", "near-duplicate",
              "task family already has a positive for this class"):
        check(f"3 intake rejects: {r}", s1["rejected_by_reason"].get(r, 0) > 0, s1["rejected_by_reason"].get(r, 0))
    check("3 audit-stream and label-audit rows never certify", s1["rejected_by_reason"]["source does not sample this scope's population representatively"] == 3)
    rc, out = run("certify", "--plan", tmp / "plan1.json", "--ledger", tmp / "in1" / "ledger.accepted.csv", "--intake-summary",
                  tmp / "in1" / "intake_summary.json", "--label-audit", tmp / "agreement_unresolved.json", "--registry", reg, "--out", tmp / "x")
    check("3 certify refuses an unresolved label audit", rc != 0 and "unresolved" in out)

    # ================================================================ certify, approve, monitor, record, gate (happy path)
    rc, out = run("certify", "--plan", tmp / "plan1.json", "--ledger", tmp / "in1" / "ledger.accepted.csv", "--intake-summary",
                  tmp / "in1" / "intake_summary.json", "--label-audit", tmp / "agreement.json", "--registry", reg, "--out", tmp / "rep1",
                  "--now", "2027-02-01T00:00:00Z")
    check("certify: zero-miss classes certify", "every class certified: True" in out)
    rep1 = jl(tmp / "rep1" / "validation_report.json")
    check("4 report carries totals for every class", set(rep1["counts"]) == set(plan1["mandatory"]))
    rst = jl(tmp / "rep1" / "validation_report.statement.json")
    check("report statement's subject is the report's bytes; no mutable status inside", rst["subject"][0]["digest"]["sha256"] ==
          file_sha(tmp / "rep1" / "validation_report.json") and "revoked" not in json.dumps(rst) and "revoked" not in rep1)
    ev = dict(ledger=tmp / "in1" / "ledger.accepted.csv", intake=tmp / "in1" / "intake_summary.json", audit=tmp / "agreement.json")
    rc, out = run("approve", "--plan", tmp / "plan1.json", "--report", tmp / "rep1" / "validation_report.json", "--approver", "release-approver",
                  "--ledger", ev["ledger"], "--intake-summary", ev["intake"], "--label-audit", ev["audit"], "--out", tmp / "approval1.json",
                  "--now", "2027-02-02T00:00:00Z")
    appr1 = jl(tmp / "approval1.json")
    check("approve: separate approval pins plan and report; plan file unchanged", rc == 0 and jl(tmp / "plan1.json") == plan1, out[-120:])
    rc, out = run("approve", "--plan", tmp / "plan1.json", "--report", tmp / "rep1" / "validation_report.json", "--approver", "eval-team",
                  "--ledger", ev["ledger"], "--intake-summary", ev["intake"], "--label-audit", ev["audit"], "--out", tmp / "x.json",
                  "--now", "2027-02-02T00:00:00Z")
    check("approve refuses an identity that is not a plan approver", rc != 0)
    run("monitor", "--plan", tmp / "plan1.json", "--approval", tmp / "approval1.json", "--status", tmp / "status1.jsonl", "--now", "2027-02-03T00:00:00Z")
    run("record", "--plan", tmp / "plan1.json", "--approval", tmp / "approval1.json", "--artifact-digest", ART, "--detectors", "bandit=ok",
        "semgrep=ok", "--out", tmp / "record.statement.json")
    envs = {"report": envelope(tmp / "rep1" / "validation_report.statement.json", tmp / "report.env"),
            "approval": envelope(tmp / "approval1.statement.json", tmp / "approval.env"),
            "status": envelope(tmp / "status1.statement.json", tmp / "status.env"),
            "record": envelope(tmp / "record.statement.json", tmp / "record.env")}
    shutil.copy(tmp / "status1.jsonl", tmp / "status1_prealarm.jsonl")
    shutil.copy(tmp / "status.env", tmp / "status_prealarm.env")

    def gate(now, plan="plan1.json", approval="approval1.json", report=tmp / "rep1" / "validation_report.json", status=tmp / "status1.jsonl",
             e=None, art=ART, opa_bin=None, extra=(), state=tmp / "gate_state.json"):
        e = dict(envs, **(e or {}))
        return run("gate", "--plan", tmp / plan, "--approval", tmp / approval, "--report", report, "--status", status,
                   "--report-envelope", e["report"], "--approval-envelope", e["approval"], "--status-envelope", e["status"],
                   "--record-envelope", e["record"], "--artifact-digest", art, "--opa", opa_bin or opa, "--timeout", 2,
                   "--gate-state", state, "--log", tmp / "deploy.log", "--now", now, *extra)

    rc, out = gate("2027-02-03T01:00:00Z")
    if OPA:
        check("gate: the verified candidate in the approved scope is ELIGIBLE", rc == 0 and "DECISION: ELIGIBLE" in out,
              [l for l in out.splitlines() if l.startswith("FAIL")])
    else:
        check("gate without OPA holds", rc == 1 and "OPA not available" in out)
    logl = [json.loads(l) for l in (tmp / "deploy.log").read_text().splitlines()]
    check("gate logs artifact, approval, status version, policy versions and decision", all(k in logl[-1] for k in
          ("artifact", "approval_id", "status_seq", "rego_sha256", "verifier_sha256", "final")))

    # ================================================================ 1. identity and binding
    rc, out = run("readiness", "--plan", tmp / "plan1.json", "--approval", tmp / "approval1.json", "--report", tmp / "rep1" / "validation_report.json",
                  "--signature-verified", "--eligible-per-week", 100, "--capacity-hours", 10)
    check("1 a bare --signature-verified flag is no longer accepted", rc == 2)
    bad = dict(make_envelope(jl(tmp / "record.statement.json")), signatures=[])
    (tmp / "unsigned.env").write_text(json.dumps(bad))
    rc, out = gate("2027-02-03T01:00:00Z", e={"record": tmp / "unsigned.env"}, state=tmp / "gs_tmp.json")
    check("1 hold: an envelope without a signature", rc == 1 and "no signature" in out)
    rc, out = gate("2027-02-03T01:00:00Z", e={"report": envelope(tmp / "rep1" / "validation_report.statement.json", tmp / "mallory.env", name="mallory")},
                   state=tmp / "gs_tmp.json")
    check("1 hold: report signed by the wrong identity", rc == 1 and "evaluation identity" in out)
    rc, out = gate("2027-02-03T01:00:00Z", art="sha256:" + "b" * 64, state=tmp / "gs_tmp.json")
    check("1 hold: candidate differs from the verified scan record", rc == 1 and "artifact being deployed" in out)
    run("record", "--plan", tmp / "plan1.json", "--approval", tmp / "approval1.json", "--artifact-digest", ART, "--detectors", "bandit=ok",
        "semgrep=ok", "--scanned-source-digest", "sha256:" + "c" * 64, "--out", tmp / "record_src.statement.json")
    rc, out = gate("2027-02-03T01:00:00Z", e={"record": envelope(tmp / "record_src.statement.json", tmp / "record_src.env")}, state=tmp / "gs_tmp.json")
    check("1 hold: source was scanned but no build provenance links it to the artifact", rc == 1 and "provenance" in out)
    prov = {"_type": "https://in-toto.io/Statement/v1", "subject": [{"name": "app", "digest": {"sha256": "a" * 64}}],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {"buildDefinition": {"resolvedDependencies": [{"uri": "git+https://example/app", "digest": {"sha256": "c" * 64}}]}}}
    (tmp / "prov.env").write_text(json.dumps(make_envelope(prov)))
    rc, out = gate("2027-02-03T01:00:00Z", e={"record": tmp / "record_src.env"}, extra=("--provenance-envelope", tmp / "prov.env"), state=tmp / "gs_tmp.json")
    if OPA:
        check("1 eligible once build provenance links the scanned source to the artifact", rc == 0, [l for l in out.splitlines() if l.startswith("FAIL")])
    shutil.copy(ev["ledger"], tmp / "ledger_backup.csv")
    with open(ev["ledger"], "a") as f:
        f.write("tampered\n")
    rc, out = run("readiness", "--plan", tmp / "plan1.json", "--approval", tmp / "approval1.json", "--report", tmp / "rep1" / "validation_report.json",
                  "--report-statement", tmp / "rep1" / "validation_report.statement.json", "--ledger", ev["ledger"], "--intake-summary", ev["intake"],
                  "--label-audit", ev["audit"], "--status", tmp / "status1.jsonl", "--opa", opa, "--eligible-per-week", 100, "--capacity-hours", 10,
                  "--now", "2027-02-03T01:00:00Z")
    check("1 preflight fails when the ledger changed after the report", rc == 1 and "accepted ledger changed" in out)
    shutil.copy(tmp / "ledger_backup.csv", ev["ledger"])
    rc, out = run("readiness", "--plan", tmp / "plan1.json", "--approval", tmp / "approval1.json", "--report", tmp / "rep1" / "validation_report.json",
                  "--report-statement", tmp / "rep1" / "validation_report.statement.json", "--ledger", ev["ledger"], "--intake-summary", ev["intake"],
                  "--label-audit", ev["audit"], "--status", tmp / "status1.jsonl", "--opa", opa, "--eligible-per-week", 100, "--capacity-hours", 10,
                  "--now", "2027-02-03T01:00:00Z")
    if OPA:
        check("preflight passes on the intact approved scope", rc == 0, [l for l in out.splitlines() if l.startswith("FAIL")])

    # ================================================================ 2. policy parity
    rc, out = gate("2027-02-03T01:00:00Z", opa_bin=str(tmp / "missing-opa"), state=tmp / "gs_tmp.json")
    check("2 hold: OPA missing", rc == 1 and "OPA not available" in out)
    rc, out = gate("2027-02-03T01:00:00Z", opa_bin=str(fake_opa(tmp, "slow-opa", "sleep 5")), state=tmp / "gs_tmp.json")
    check("2 hold: OPA times out", rc == 1 and "timed out" in out)
    rc, out = gate("2027-02-03T01:00:00Z", opa_bin=str(fake_opa(tmp, "undef-opa", "echo '{\"result\": []}'")), state=tmp / "gs_tmp.json")
    check("2 hold: Rego result undefined", rc == 1 and "undefined" in out)
    rc, out = gate("2027-02-03T01:00:00Z", opa_bin=str(fake_opa(tmp, "fail-opa", "echo boom >&2; exit 3")), state=tmp / "gs_tmp.json")
    check("2 hold: OPA fails", rc == 1 and "OPA failed" in out)
    wrong = fake_opa(tmp, "wrong-opa", "echo '{\"result\": [{\"bindings\": {\"x\": {\"decision\": \"eligible\", \"reasons\": [\"CWE-78: bound above its budget\"]}}}]}'")
    rc, out = gate("2027-02-03T01:00:00Z", opa_bin=str(wrong), state=tmp / "gs_tmp.json")
    check("2 hold: Rego's reason codes disagree with Python's", rc == 1 and "reason codes differ" in out)
    if OPA:
        import subprocess
        t = subprocess.run([sys.executable, "-I", str(ROOT / "scai" / "test_policy.py")], capture_output=True, text=True)
        check("2 Python and Rego agree on decisions and reason codes (13 + 300 cases)", t.returncode == 0, t.stdout.strip().splitlines()[-1][:90])

    # ================================================================ 5. revocation and recovery
    rc, out = gate("2027-02-05T00:00:00Z", state=tmp / "gs_tmp.json")
    check("5 hold: stale status (past its freshness deadline)", rc == 1 and "status is fresh" in out)
    rng = random.Random(11)
    start = datetime(2027, 2, 3, 0, 0, tzinfo=timezone.utc)
    events = [{"event_id": f"e{i}", "time": t_iso(start, i), "scope_id": plan1["scope_id"], "cwe": "CWE-78",
               "outcome": "audited_miss" if rng.random() < M.observed_miss_share(0.35, 0.05) else "caught"} for i in range(6000)]
    events += [{"event_id": f"f{i}", "time": t_iso(start, i), "scope_id": plan1["scope_id"], "cwe": "CWE-502", "outcome": "caught"} for i in range(500)]
    write_csv(events, tmp / "events.csv")
    rc, out = run("monitor", "--plan", tmp / "plan1.json", "--approval", tmp / "approval1.json", "--status", tmp / "status1.jsonl",
                  "--events", tmp / "events.csv", "--now", "2027-02-08T00:00:00Z")
    log1 = M.StatusLog(tmp / "status1.jsonl").summary()
    check("5 one mandatory-class alarm holds the whole scope", log1["held"] and [a["cwe"] for a in log1["alarms"]] == ["CWE-78"], out.splitlines()[-1][:100])
    before = (tmp / "status1.jsonl").read_bytes()
    os.environ["GAF_SIMULATE_CRASH_BEFORE_COMMIT"] = "1"
    rc, out = run("monitor", "--plan", tmp / "plan1.json", "--approval", tmp / "approval1.json", "--status", tmp / "status1.jsonl",
                  "--events", tmp / "events.csv", "--now", "2027-02-08T01:00:00Z")
    del os.environ["GAF_SIMULATE_CRASH_BEFORE_COMMIT"]
    check("5 a crash before commit leaves the status log as it was", rc == "crash" and (tmp / "status1.jsonl").read_bytes() == before)
    rc, out = run("monitor", "--plan", tmp / "plan1.json", "--approval", tmp / "approval1.json", "--status", tmp / "status1.jsonl",
                  "--events", tmp / "events.csv", "--now", "2027-02-08T01:00:00Z")
    log2 = M.StatusLog(tmp / "status1.jsonl")
    check("5 replaying the same batch changes nothing", log2.summary()["alarms"] == log1["alarms"] and "0 events applied" in out
          and log2.checkpoint()["classes"] == M.StatusLog.__new__(M.StatusLog).__class__(tmp / "status1.jsonl").checkpoint()["classes"])
    envs["status"] = envelope(tmp / "status1.statement.json", tmp / "status.env")
    rc, out = gate("2027-02-08T02:00:00Z")
    check("5 hold: the scope is held after the alarm", rc == 1 and "DECISION: HOLD" in out)
    rc, out = gate("2027-02-03T02:00:00Z", status=tmp / "status1_prealarm.jsonl", e={"status": tmp / "status_prealarm.env"})
    check("5 hold: a rolled-back (pre-alarm) status cannot restore eligibility", rc == 1 and ("rolled back" in out or "alarmed before" in out))
    run("monitor", "--plan", tmp / "plan1.json", "--approval", tmp / "approval1.json", "--status", tmp / "status1_fresh.jsonl", "--now", "2027-02-08T03:00:00Z")
    rc, out = gate("2027-02-08T04:00:00Z", status=tmp / "status1_fresh.jsonl",
                   e={"status": envelope(tmp / "status1_fresh.statement.json", tmp / "fresh.env")})
    check("5 hold: the older approval cannot be restored with a new clean status log", rc == 1 and "alarmed before" in out)
    # recovery: a new attempt with fresh positives, a new report and a newer approval
    t2 = dict(template, attempt=2)
    (tmp / "scope2.json").write_text(json.dumps(t2))
    rc, out = run("freeze", "--policy", tmp / "scope.json", "--out", tmp / "planX.json", "--registry", reg)
    check("4 refused: reusing attempt id 1", rc != 0 and "not above every earlier attempt" in out)
    run("freeze", "--policy", tmp / "scope2.json", "--out", tmp / "plan2.json", "--registry", reg)
    plan2 = jl(tmp / "plan2.json")
    rc, out = run("freeze", "--policy", tmp / "scope.json", "--out", tmp / "planY.json", "--registry", reg)
    check("4 refused: resetting error spending to an earlier attempt", rc != 0)
    write_csv(ledger(tmp, plan2["scope_id"], n_fam=140, prefix="b", start="2027-02-10T00:00:00Z", extras=False,
                     reuse_ids=["78f000-0", "502f001-0"]), tmp / "ledger2.csv")
    run("intake", "--plan", tmp / "plan2.json", "--ledger", tmp / "ledger2.csv", "--out", tmp / "in2", "--registry", reg)
    s2 = jl(tmp / "in2" / "intake_summary.json")
    check("5 recovery needs fresh evidence: earlier attempt's positives are rejected", s2["rejected_by_reason"].get("positive already used by an earlier attempt") == 2)
    rc, out = run("certify", "--plan", tmp / "plan2.json", "--ledger", tmp / "in2" / "ledger.accepted.csv", "--intake-summary", tmp / "in2" / "intake_summary.json",
                  "--label-audit", tmp / "agreement.json", "--registry", reg, "--out", tmp / "rep2", "--now", "2027-03-01T00:00:00Z")
    run("approve", "--plan", tmp / "plan2.json", "--report", tmp / "rep2" / "validation_report.json", "--approver", "release-approver",
        "--ledger", tmp / "in2" / "ledger.accepted.csv", "--intake-summary", tmp / "in2" / "intake_summary.json", "--label-audit", tmp / "agreement.json",
        "--out", tmp / "approval2.json", "--now", "2027-03-02T00:00:00Z")
    run("monitor", "--plan", tmp / "plan2.json", "--approval", tmp / "approval2.json", "--status", tmp / "status2.jsonl", "--now", "2027-03-02T12:00:00Z")
    run("record", "--plan", tmp / "plan2.json", "--approval", tmp / "approval2.json", "--artifact-digest", ART, "--detectors", "bandit=ok",
        "semgrep=ok", "--out", tmp / "record2.statement.json")
    e2 = {"report": envelope(tmp / "rep2" / "validation_report.statement.json", tmp / "r2.env"),
          "approval": envelope(tmp / "approval2.statement.json", tmp / "a2.env"),
          "status": envelope(tmp / "status2.statement.json", tmp / "s2.env"), "record": envelope(tmp / "record2.statement.json", tmp / "c2.env")}
    rc, out = gate("2027-03-02T13:00:00Z", plan="plan2.json", approval="approval2.json", report=tmp / "rep2" / "validation_report.json",
                   status=tmp / "status2.jsonl", e=e2)
    if OPA:
        check("5 recovery: a new attempt approved after the alarm is ELIGIBLE", rc == 0, [l for l in out.splitlines() if l.startswith("FAIL")])
    rc, out = gate("2027-03-02T13:00:00Z", plan="plan2.json", e=e2, state=tmp / "gs_tmp.json")
    check("1 hold: approval and report belong to another plan", rc == 1 and ("another plan" in out or "pins this plan" in out or "binds to this plan" in out))

    # ================================================================ 4. certification attempts (separate scopes)
    regf = tmp / "reg_fixed.jsonl"
    tf = dict(template, scope_id="fixed-test", method="fixed", fixed_n={"CWE-78": 20, "CWE-502": 20}, attempt=1)
    (tmp / "scope_f.json").write_text(json.dumps(tf))
    run("freeze", "--policy", tmp / "scope_f.json", "--out", tmp / "plan_f.json", "--registry", regf)
    write_csv(ledger(tmp, "fixed-test", n_fam=30, prefix="f", extras=False), tmp / "ledger_f.csv")
    run("intake", "--plan", tmp / "plan_f.json", "--ledger", tmp / "ledger_f.csv", "--out", tmp / "inf", "--registry", regf)
    args_f = ("certify", "--plan", tmp / "plan_f.json", "--ledger", tmp / "inf" / "ledger.accepted.csv", "--intake-summary", tmp / "inf" / "intake_summary.json",
              "--label-audit", tmp / "agreement.json", "--registry", regf, "--out", tmp / "repf")
    rc1, out1 = run(*args_f)
    rc2, out2 = run(*args_f)
    check("4 a fixed sample gets one look; a second look is refused", rc1 == 0 and rc2 != 0 and "one look" in out2)
    tk = dict(tf, attempt=2, k=1)
    (tmp / "scope_k.json").write_text(json.dumps(tk))
    run("freeze", "--policy", tmp / "scope_k.json", "--out", tmp / "plan_k.json", "--registry", regf)
    write_csv(ledger(tmp, "fixed-test", n_fam=30, prefix="k", extras=False, dets=False), tmp / "ledger_k.csv")
    run("intake", "--plan", tmp / "plan_k.json", "--ledger", tmp / "ledger_k.csv", "--out", tmp / "ink", "--registry", regf)
    rc, out = run("certify", "--plan", tmp / "plan_k.json", "--ledger", tmp / "ink" / "ledger.accepted.csv", "--intake-summary", tmp / "ink" / "intake_summary.json",
                  "--label-audit", tmp / "agreement.json", "--registry", regf, "--out", tmp / "repk")
    check("4 fallback refuses without per-detector inputs for every detector", rc != 0 and "per-detector" in out)
    regp = tmp / "reg_partial.jsonl"
    (tmp / "scope_p.json").write_text(json.dumps(dict(template, scope_id="partial-test")))
    run("freeze", "--policy", tmp / "scope_p.json", "--out", tmp / "plan_p.json", "--registry", regp)
    write_csv(ledger(tmp, "partial-test", n_fam=30, prefix="p", extras=False, classes=("CWE-78",)), tmp / "ledger_p.csv")
    run("intake", "--plan", tmp / "plan_p.json", "--ledger", tmp / "ledger_p.csv", "--out", tmp / "inp", "--registry", regp)
    run("certify", "--plan", tmp / "plan_p.json", "--ledger", tmp / "inp" / "ledger.accepted.csv", "--intake-summary", tmp / "inp" / "intake_summary.json",
        "--label-audit", tmp / "agreement.json", "--registry", regp, "--out", tmp / "repp")
    check("4 a class with no positives is reported with zero totals, not left out", jl(tmp / "repp" / "validation_report.json")["counts"]["CWE-502"] == [0, 0])
    with open(tmp / "in1" / "ledger.accepted.csv", "a") as f:
        f.write("extra\n")
    rc, out = run("certify", "--plan", tmp / "plan1.json", "--ledger", tmp / "in1" / "ledger.accepted.csv", "--intake-summary", tmp / "in1" / "intake_summary.json",
                  "--label-audit", tmp / "agreement.json", "--registry", reg, "--out", tmp / "rep_x")
    check("4 certify refuses a ledger that differs from intake's", rc != 0 and "differs from the one intake produced" in out)

    # ================================================================ 6. rule changes
    cur = ROOT / "evidence" / "rule_current.json"
    check("6 the rule manifest binds the active scanner adapter",
          jl(cur)["gate_implementation_digest"] == gate_identity()["gate_implementation_digest"])
    rc, out = run("inherit", "--old", cur, "--new", ROOT / "evidence" / "rule_plus_codeql.json", "--ledger", tmp / "in2" / "ledger.accepted.csv")
    check("6 adding CodeQL as a third OR detector inherits; no positive loses credit", "inherits by construction" in out and "0 positives lose" in out)
    for label, edit in (("filters", lambda r: r["detectors"]["bandit"]["filters"].update(min_severity=["HIGH"])),
                        ("rule pack", lambda r: r["detectors"]["semgrep"].update(rules="semgrep-rules@other:python")),
                        ("version", lambda r: r["detectors"]["bandit"].update(version="1.9.5")),
                        ("scanner adapter", lambda r: r.update(gate_implementation_digest="sha256:" + "0" * 64))):
        r = jl(cur)
        edit(r)
        (tmp / "rule_edit.json").write_text(json.dumps(r))
        rc, out = run("inherit", "--old", cur, "--new", tmp / "rule_edit.json", "--ledger", tmp / "in2" / "ledger.accepted.csv", "--out", tmp / "inh.json")
        res = jl(tmp / "inh.json")
        check(f"6 a changed {label} does not inherit, and stored findings cannot re-score it", not res["inherits_by_construction"] and not res["rescore_valid"])
    r = jl(cur)
    del r["gate_implementation_digest"]
    (tmp / "rule_legacy.json").write_text(json.dumps(r))
    run("inherit", "--old", tmp / "rule_legacy.json", "--new", cur,
        "--ledger", tmp / "in2" / "ledger.accepted.csv", "--out", tmp / "inh_legacy.json")
    res = jl(tmp / "inh_legacy.json")
    check("6 an unknown historical adapter neither inherits nor permits re-scoring",
          not res["inherits_by_construction"] and not res["rescore_valid"])
    r = jl(cur)
    r["excluded_rules"].append("B301")
    (tmp / "rule_excl.json").write_text(json.dumps(r))
    run("inherit", "--old", cur, "--new", tmp / "rule_excl.json", "--ledger", tmp / "in2" / "ledger.accepted.csv", "--out", tmp / "inh2.json")
    res = jl(tmp / "inh2.json")
    check("6 excluding Bandit B301 does not inherit; re-scoring shows CWE-502 losing all credit",
          not res["inherits_by_construction"] and res["rescore_valid"] and res["rescored_counts"]["CWE-502"][1] == 0)

    # ================================================================ SARIF adapter
    sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "CodeQL", "rules": [
        {"id": "py/command-line-injection", "properties": {"tags": ["security", "external/cwe/cwe-078", "external/cwe/cwe-088"]}},
        {"id": "py/unused-import", "properties": {"tags": ["maintainability"]}}]}},
        "results": [{"ruleId": "py/command-line-injection", "level": "error",
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 5}}}]},
                    {"ruleId": "py/unused-import", "level": "note",
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 1}}}]}]}]}
    (tmp / "c.sarif").write_text(json.dumps(sarif))
    rc, out = run("sarif", "--sarif", tmp / "c.sarif", "--out", tmp / "cf.json")
    check("SARIF: CodeQL CWE tags map to ids; notes are not counted", [f["cwes"] for f in jl(tmp / "cf.json")] == [[78, 88]])


if __name__ == "__main__":
    raise SystemExit(main())
