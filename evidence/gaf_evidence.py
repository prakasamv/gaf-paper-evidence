#!/usr/bin/env python3
"""GAF evidence pipeline: one offline CLI, separate modules (evidence/gafev/), standard library only
(monitor-design and the exact monitor calculations use numpy).

Order of use for one scope (RUNBOOK.md):

  monitor-design  choose CUSUM thresholds from a scope false-alarm limit over a horizon (before freezing)
  budgets         class budgets from reviewed prevalence counts
  freeze          plan -> frozen plan (plan_id), registered as attempt j in the attempts registry
  blind-sample    label-quality sample: scanner-blind packets (never used for certification)
  agreement       dual annotation -> kappa, label error, adjudication
  intake          certification ledger -> accepted positives (representative sampling only)
  certify         accepted positives -> immutable validation report + statement to sign
  approve         a plan approver pins plan_id and report_id (separate signed approval)
  monitor         audit events -> class CUSUM -> hash-chained status log (alarms hold the scope)
  record          the scan job's decision record for one candidate artifact
  readiness       preflight of the approved scope
  gate            the protected deployment job's decision for one artifact (ELIGIBLE or HOLD)
  sarif, inherit  detector intake and rule-change checks

    python evidence/gaf_evidence.py <command> --help
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gafev import certify, detectors, gate, labels, ledger, monitor, plan  # noqa: E402


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def cmd(name, f, help_):
        s = sub.add_parser(name, help=help_)
        s.set_defaults(f=f)
        return s

    s = cmd("monitor-design", monitor.cmd_monitor_design, "pick CUSUM thresholds from a false-alarm limit")
    s.add_argument("--policy", required=True, help="plan template (before freezing)")
    s.add_argument("--scope-limit", type=float, required=True, help="false-alarm probability allowed for the whole scope")
    s.add_argument("--horizon", type=int, required=True, help="observed weaknesses per class over the operating period")
    s.add_argument("--attempts", type=int, default=2, help="attempts (restarts) the limit must cover")
    s.add_argument("--write", action="store_true", help="write the monitor block into the template"); s.add_argument("--out")

    s = cmd("budgets", plan.cmd_budgets, "class budgets from prevalence counts")
    s.add_argument("--reviewed", type=int, required=True); s.add_argument("--count", nargs="+", required=True)
    s.add_argument("--outside", type=int, required=True); s.add_argument("--escape-target", type=float, required=True)
    s.add_argument("--alpha", type=float, default=0.025); s.add_argument("--alpha-prev", type=float, default=0.05)
    s.add_argument("--rule", choices=["equalize", "sqrt"], default="equalize"); s.add_argument("--volume", type=float, default=1000)
    s.add_argument("--recall", type=float, default=1.0); s.add_argument("--cap", type=float, default=0.5); s.add_argument("--out")

    s = cmd("freeze", plan.cmd_freeze, "freeze a plan and register its attempt")
    s.add_argument("--policy", required=True); s.add_argument("--out", required=True)
    s.add_argument("--registry", required=True, help="attempts registry (append-only)")

    s = cmd("blind-sample", labels.cmd_blind_sample, "label-quality packets")
    s.add_argument("--drafts", required=True); s.add_argument("--out", required=True)
    s.add_argument("--n", nargs="+", default=["passed=20", "blocked_no_credit=12", "credited=12"]); s.add_argument("--seed", type=int, default=424242)

    s = cmd("agreement", labels.cmd_agreement, "dual-annotation agreement")
    s.add_argument("--key", required=True); s.add_argument("--form-a", required=True); s.add_argument("--form-b", required=True)
    s.add_argument("--adjudication"); s.add_argument("--out", required=True)
    s.add_argument("--boot", type=int, default=2000); s.add_argument("--seed", type=int, default=2026)

    s = cmd("intake", ledger.cmd_intake, "accept representative positives")
    s.add_argument("--plan", required=True); s.add_argument("--ledger", required=True); s.add_argument("--out", required=True)
    s.add_argument("--registry", required=True, help="attempts registry: positives of earlier attempts are not reused")
    s.add_argument("--jaccard", type=float, default=0.9)

    s = cmd("certify", certify.cmd_certify, "certify and write the immutable report")
    s.add_argument("--plan", required=True); s.add_argument("--ledger", required=True)
    s.add_argument("--intake-summary", required=True); s.add_argument("--label-audit", required=True)
    s.add_argument("--registry", required=True); s.add_argument("--out", required=True); s.add_argument("--now")

    s = cmd("approve", plan.cmd_approve, "pin plan and report in a separate approval")
    s.add_argument("--plan", required=True); s.add_argument("--report", required=True); s.add_argument("--approver", required=True)
    s.add_argument("--ledger", required=True); s.add_argument("--intake-summary", required=True); s.add_argument("--label-audit", required=True)
    s.add_argument("--out", required=True); s.add_argument("--now")

    s = cmd("monitor", monitor.cmd_monitor, "apply audit events to the status log")
    s.add_argument("--plan", required=True); s.add_argument("--approval", required=True); s.add_argument("--status", required=True)
    s.add_argument("--events"); s.add_argument("--now")

    s = cmd("record", gate.cmd_record, "the scan job's record for one artifact")
    s.add_argument("--plan", required=True); s.add_argument("--approval", required=True)
    s.add_argument("--artifact-digest", required=True); s.add_argument("--artifact-name", default="artifact")
    s.add_argument("--findings"); s.add_argument("--detectors", nargs="+", required=True)
    s.add_argument("--scanned-source-digest"); s.add_argument("--untrusted-context", action="store_true")
    s.add_argument("--scope-override", nargs="*", default=[]); s.add_argument("--out", required=True)

    s = cmd("readiness", gate.cmd_readiness, "preflight of the approved scope")
    for x in ("plan", "approval", "report"):
        s.add_argument("--" + x, required=True)
    s.add_argument("--report-statement"); s.add_argument("--ledger"); s.add_argument("--intake-summary"); s.add_argument("--label-audit")
    s.add_argument("--status"); s.add_argument("--opa", default="opa")
    s.add_argument("--eligible-per-week", type=float, required=True); s.add_argument("--audit-hours", type=float, default=0.5)
    s.add_argument("--capacity-hours", type=float, required=True); s.add_argument("--out"); s.add_argument("--now")

    s = cmd("gate", gate.cmd_gate, "deployment decision for one artifact")
    for x in ("plan", "approval", "report", "status", "report-envelope", "approval-envelope", "status-envelope", "record-envelope",
              "artifact-digest"):
        s.add_argument("--" + x, required=True)
    s.add_argument("--provenance-envelope"); s.add_argument("--opa", default="opa"); s.add_argument("--timeout", type=float, default=20)
    s.add_argument("--gate-state"); s.add_argument("--log"); s.add_argument("--now")

    s = cmd("sarif", detectors.cmd_sarif, "SARIF to CWE-tagged findings")
    s.add_argument("--sarif", required=True); s.add_argument("--levels", default="error,warning")
    s.add_argument("--min-security-severity", type=float); s.add_argument("--out")

    s = cmd("inherit", detectors.cmd_inherit, "rule-change check")
    s.add_argument("--old", required=True); s.add_argument("--new", required=True); s.add_argument("--ledger"); s.add_argument("--out")

    a = ap.parse_args(argv)
    return a.f(a) or 0


if __name__ == "__main__":
    raise SystemExit(main())
