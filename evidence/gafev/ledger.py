"""Certification ledger intake: only representative, blind, independent positives count.

Certification counts are unweighted, so every accepted positive must come from a sampling design whose
inclusion does not depend on the scan outcome: a census of in-scope changes (every change reviewed blind,
as while the scope holds every clean change) or an equal-probability random review of all submissions.
The production audit stream (every catch observed, misses seen only at rate rho) feeds the monitor only:
a 20% miss rate would look like 1.2% in it."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from .core import Refusal, dump, file_sha, load, read_csv, ts, write_csv, yes
from .plan import Registry, check_plan

REQUIRED = ("arrival", "scope_id", "change_id", "task_family", "cwe", "source", "blind", "confirmed", "entry_record",
            "inclusion_prob", "scanned_sha256", "tested_sha256", "matched_block", "any_block")


def norm_tokens(code: str) -> list[str]:
    code = re.sub(r'(?s)("""|\'\'\').*?\1', " ", code)
    code = re.sub(r"#[^\n]*", " ", code)
    return re.findall(r"\w+|[^\s\w]", code)


def shingles(tokens, k=5) -> set:
    return {" ".join(tokens[i:i + k]) for i in range(max(1, len(tokens) - k + 1))}


def cmd_intake(a):
    plan = load(a.plan)
    check_plan(plan)
    rows = sorted(read_csv(a.ledger), key=lambda r: r["arrival"])
    missing = [c for c in REQUIRED if rows and c not in rows[0]]
    if missing:
        raise Refusal(f"ledger lacks columns {missing}")
    base = Path(a.ledger).resolve().parent
    frozen = ts(plan["frozen_at"])
    design, p_incl = plan["sampling"]["design"], float(plan["sampling"]["inclusion_prob"])
    certifying = set(plan.get("certifying_sources", ["census_review", "random_review"]))
    reg = Registry(a.registry)
    used_before = {cid for e in reg.entries if e["kind"] == "look" and e["plan_id"] != plan["plan_id"]
                   and e.get("scope_id", plan["scope_id"]) == plan["scope_id"] for cid in e.get("positives", [])}
    seen_family, kept_code = set(), {}
    acc, rej = [], []
    for r in rows:
        reason, code, sh = None, "", None
        if r["scope_id"] != plan["scope_id"]:
            reason = "other scope"
        elif r["cwe"] not in plan["mandatory"]:
            reason = "class not in H"
        elif ts(r["arrival"]) < frozen:
            reason = "arrived before the plan was frozen"
        elif not yes(r["confirmed"]):
            reason = "weakness not confirmed"
        elif not yes(r["blind"]):
            reason = "adjudication saw the scan outcome"
        elif r["source"] not in certifying:
            reason = "source does not sample this scope's population representatively"
        elif not r["entry_record"].strip() or abs(float(r["inclusion_prob"] or -1) - p_incl) > 1e-12:
            reason = "unverified sampling"
        elif r["change_id"] in used_before:
            reason = "positive already used by an earlier attempt"
        elif r["scanned_sha256"] != r["tested_sha256"]:
            reason = "scanned code differs from the code that was tested"
        else:
            code = r.get("code") or ((base / r["code_file"]).read_text() if r.get("code_file") else "")
            if not code.strip():
                reason = "no code for the duplicate check"
            elif (r["cwe"], r["task_family"]) in seen_family:
                reason = "task family already has a positive for this class"
            else:
                sh = shingles(norm_tokens(code))
                for other, osh in kept_code.get(r["cwe"], []):
                    if len(sh & osh) / max(1, len(sh | osh)) >= a.jaccard:
                        reason = f"near-duplicate of {other}"
                        break
        if reason:
            rej.append(dict(r, reject_reason=reason))
            continue
        seen_family.add((r["cwe"], r["task_family"]))
        kept_code.setdefault(r["cwe"], []).append((r["change_id"], sh))
        acc.append(r)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    fields = list(rows[0].keys()) if rows else list(REQUIRED)
    write_csv(acc, out / "ledger.accepted.csv", fields)
    write_csv(rej, out / "ledger.rejected.csv", fields + ["reject_reason"])
    by_reason = {}
    for r in rej:
        k = r["reject_reason"].split(" of ")[0]
        by_reason[k] = by_reason.get(k, 0) + 1
    summary = {"scope_id": plan["scope_id"], "plan_id": plan["plan_id"], "sampling": plan["sampling"], "rows": len(rows),
               "accepted": len(acc), "accepted_by_class": {c: sum(r["cwe"] == c for r in acc) for c in plan["mandatory"]},
               "rejected_by_reason": by_reason, "all_accepted_blind": all(yes(r["blind"]) for r in acc),
               "one_per_task_family": True, "accepted_ledger_sha256": file_sha(out / "ledger.accepted.csv")}
    dump(summary, out / "intake_summary.json")
    print({k: summary[k] for k in ("rows", "accepted", "accepted_by_class", "rejected_by_reason")})
