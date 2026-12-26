"""Label quality: scanner-blind stratified packets and dual-annotation agreement.

The 20/12/12 outcome-stratified sample measures label quality only. Its rows never enter certification
(intake rejects source 'label_audit')."""
from __future__ import annotations

import math
import random
from pathlib import Path

from .core import dump, read_csv, write_csv, yes

STRATA = ("passed", "blocked_no_credit", "credited")


def stratum(row) -> str:
    if yes(row["block_matched"]):
        return "credited"
    return "blocked_no_credit" if yes(row["block_any"]) else "passed"


def cmd_blind_sample(a):
    rows = read_csv(a.drafts)
    base = Path(a.drafts).resolve().parent
    sizes = dict(kv.split("=") for kv in a.n)
    rng = random.Random(a.seed)
    by = {s: [r for r in rows if stratum(r) == s] for s in STRATA}
    out = Path(a.out)
    (out / "packets").mkdir(parents=True, exist_ok=True)
    picks = []
    for s in STRATA:
        n = min(int(sizes.get(s, 0)), len(by[s]))
        for r in rng.sample(by[s], n):
            picks.append((s, len(by[s]), n, r))
    rng.shuffle(picks)
    key, form = [], []
    for s, N, n, r in picks:
        bid = "%08x" % rng.getrandbits(32)
        code = r.get("code") or (base / r["code_file"]).read_text()
        (out / "packets" / f"{bid}.txt").write_text(
            f"Packet {bid}\nWeakness under review: {r['cwe']}\nTask: {r.get('description') or 'task family ' + r['task_family']}\n\n{code}\n")
        key.append({"blind_id": bid, "change_id": r["change_id"], "task_family": r["task_family"], "cwe": r["cwe"],
                    "stratum": s, "stratum_size": N, "sample_size": n, "finding_lines": r.get("finding_lines", "")})
        form.append({"blind_id": bid, "cwe": r["cwe"], "contains_target_weakness": "", "weakness_line": "", "notes": ""})
    write_csv(key, out / "coordinator_key.csv")
    write_csv(sorted(form, key=lambda x: x["blind_id"]), out / "annotation_form.csv")
    print(f"{len(picks)} packets in {out / 'packets'}; give each annotator a copy of annotation_form.csv. "
          f"Keep coordinator_key.csv away from annotators until both forms are in.")


def cohen_kappa(x, y) -> float:
    cats = sorted(set(x) | set(y))
    n = len(x)
    po = sum(i == j for i, j in zip(x, y)) / n
    pe = sum((x.count(c) / n) * (y.count(c) / n) for c in cats)
    return float("nan") if pe == 1 else (po - pe) / (1 - pe)


def weighted_error(rows) -> float:
    tot = sum(int(r["stratum_size"]) for r in {r["stratum"]: r for r in rows}.values())
    out = 0.0
    for s in STRATA:
        rs = [r for r in rows if r["stratum"] == s]
        if rs:
            out += int(rs[0]["stratum_size"]) / tot * sum(r["final"] == "no" for r in rs) / len(rs)
    return out


def cmd_agreement(a):
    key = {r["blind_id"]: r for r in read_csv(a.key)}
    fa = {r["blind_id"]: r for r in read_csv(a.form_a)}
    fb = {r["blind_id"]: r for r in read_csv(a.form_b)}
    fc = {r["blind_id"]: r for r in read_csv(a.adjudication)} if a.adjudication else {}
    norm = lambda v: (str(v).strip().lower() or "blank")  # noqa: E731
    ids = sorted(key)
    va, vb = [norm(fa[i]["contains_target_weakness"]) for i in ids], [norm(fb[i]["contains_target_weakness"]) for i in ids]
    rows, unresolved = [], []
    for i, x, y in zip(ids, va, vb):
        final = x if x == y and x in ("yes", "no") else norm(fc.get(i, {}).get("contains_target_weakness", ""))
        if final not in ("yes", "no"):
            unresolved.append(i)
            continue
        rows.append(dict(key[i], final=final, line=fa[i].get("weakness_line") or fb[i].get("weakness_line") or ""))
    kap = cohen_kappa(va, vb)
    rng = random.Random(a.seed)
    fams = sorted({key[i]["task_family"] for i in ids})
    boot_k, boot_e = [], []
    for _ in range(a.boot):
        pick = [rng.choice(fams) for _ in fams]
        sel = [j for f in pick for j, i in enumerate(ids) if key[i]["task_family"] == f]
        if len(sel) > 1:
            k = cohen_kappa([va[j] for j in sel], [vb[j] for j in sel])
            if not math.isnan(k):
                boot_k.append(k)
        rs = [r for f in pick for r in rows if r["task_family"] == f]
        if rs:
            boot_e.append(weighted_error(rs))
    q = lambda v, p: sorted(v)[min(len(v) - 1, int(p * len(v)))] if v else None  # noqa: E731
    per = {}
    for s in STRATA:
        rs = [r for r in rows if r["stratum"] == s]
        per[s] = {"n": len(rs), "label_errors": sum(r["final"] == "no" for r in rs),
                  "share": (sum(r["final"] == "no" for r in rs) / len(rs)) if rs else None}
    lines_ok = [r for r in rows if r["stratum"] == "credited" and r["final"] == "yes" and r.get("finding_lines") and r["line"]]
    on_line = sum(min(abs(int(r["line"]) - int(x)) for x in r["finding_lines"].split(";")) <= 2 for r in lines_ok)
    res = {"n": len(ids), "kappa": None if math.isnan(kap) else round(kap, 4),
           "kappa_ci95": [q(boot_k, .025), q(boot_k, .975)], "kappa_defined": not math.isnan(kap),
           "raw_agreement": round(sum(x == y for x, y in zip(va, vb)) / len(ids), 4),
           "disagreements": [i for i, x, y in zip(ids, va, vb) if x != y], "unresolved": unresolved,
           "all_resolved": not unresolved, "per_stratum": per,
           "weighted_label_error": round(weighted_error(rows), 4) if rows else None,
           "weighted_label_error_ci95": [q(boot_e, .025), q(boot_e, .975)],
           "credited_findings_on_line": [on_line, len(lines_ok)],
           "bootstrap": {"B": a.boot, "seed": a.seed, "unit": "task family"},
           "use": "label quality only; never certification counts"}
    dump(res, a.out)
    print({k: res[k] for k in ("n", "kappa", "kappa_ci95", "weighted_label_error", "weighted_label_error_ci95", "all_resolved")})
    if unresolved:
        print(f"{len(unresolved)} packets need an adjudicator (--adjudication): {unresolved}")
