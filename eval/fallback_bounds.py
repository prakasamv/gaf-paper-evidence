#!/usr/bin/env python3
"""The fallback bound of Property 2 on the real counts (d = 2 scanners, k = 1).

For each class c, R_{i,c} is the share of class-c positives on which scanner i ALONE earns
class credit (its own counted findings carry the task's CWE; our rule is Bandit OR Semgrep,
so either scanner can block alone).  With one draft per task (seed 2026, as in Table 2) and
simultaneous one-sided Clopper-Pearson lower limits L_{i,c} at delta = alpha / (d |H|), the
fallback bound is q_c <= 1 - L_{(k+1),c}, which for d = 2, k = 1 is 1 - min(L_bandit, L_semgrep).
|H| = 28 (the CWEs with vulnerable SALLM drafts), alpha = 0.05.

Usage: python fallback_bounds.py --decisions data/ai_code_decisions.csv --out data/fallback_bounds.csv
"""
import argparse
import numpy as np
import pandas as pd
from scipy import stats

ALPHA, D = 0.05, 2


def lower(b, n, delta):
    return 0.0 if b == 0 else stats.beta.ppf(delta, b, n - b + 1)


def upper_miss(b, n, delta):
    return 1.0 if b == 0 else 1 - stats.beta.ppf(delta, b, n - b + 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--decisions", required=True)
    ap.add_argument("--out", default="fallback_bounds.csv")
    a = ap.parse_args()
    d = pd.read_csv(a.decisions)
    v = d[(d.source == "SALLM") & (d.label == "vuln")].copy()

    def credit(row, tool):
        for f in str(row.findings if isinstance(row.findings, str) else "").split(";"):
            if not f:
                continue
            t, _, cwes = f.split(":", 1)[0], None, f.split(":")[-1]
            if t == tool and str(row.cwe) in cwes.split(","):
                return 1
        return 0
    v["bandit"] = [credit(r, "bandit") for r in v.itertuples()]
    v["semgrep"] = [credit(r, "semgrep") for r in v.itertuples()]
    one = v.groupby("unit", group_keys=False).sample(1, random_state=2026)
    H = one.cwe.nunique()
    delta_f, delta_d = ALPHA / (D * H), ALPHA / H
    rows = []
    for c, g in one.groupby("cwe"):
        n, bb, bs, bm = len(g), int(g.bandit.sum()), int(g.semgrep.sum()), int(g.block_matched.sum())
        lb, ls = lower(bb, n, delta_f), lower(bs, n, delta_f)
        rows.append(dict(cwe=c, tasks=n, bandit_alone=bb, semgrep_alone=bs, either=bm,
                         L_bandit=lb, L_semgrep=ls, fallback_bound=1 - min(lb, ls), direct_bound=upper_miss(bm, n, delta_d)))
    T = pd.DataFrame(rows).sort_values("fallback_bound")
    T.to_csv(a.out, index=False)
    print(f"|H| = {H}, fallback delta = {delta_f:.5f}, direct delta = {delta_d:.5f}")
    print(T.round(3).to_string(index=False))
    print(f"classes with fallback bound 1: {(T.fallback_bound >= 0.9999).sum()} of {len(T)}; "
          f"best fallback bound {T.fallback_bound.min():.3f} (CWE-{int(T.iloc[0].cwe)}); best direct bound {T.direct_bound.min():.3f}")


if __name__ == "__main__":
    main()
