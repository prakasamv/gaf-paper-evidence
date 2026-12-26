#!/usr/bin/env python3
"""Weeks until every mandatory class certifies under the anytime-valid rule (Table 1, last two rows).

Planning simulation, not data. Escape-equalizing budgets beta_c = E'/(|H| pi_c) with E' = 0.5%,
prevalences pi_c totalling 10% of submissions, either Zipf (pi_c proportional to 1/rank; the
table) or flat (pi_c = 10%/|H|, so every beta_c = 5%; the sensitivity row), V = 1,000
submissions a week, reviewer recall 1.
Confirmed class-c weaknesses arrive as a Poisson process at rate V pi_c; each is missed with
probability q_c (0, or half of beta_c). Certification: the mixture e-process of Section 4
(weights 1/2 on q' = 0 and 1/6 on beta/4, beta/2, 3 beta/4) reaches |H|/alpha.
1,000 runs per setting; prints the median and 90th percentile of the weeks until all classes certify.

Usage: python time_to_certify.py [--out time_to_certify_sim.csv]
"""
import argparse, math
import numpy as np
import pandas as pd
from scipy.special import logsumexp

LW = np.log([0.5, 1 / 6, 1 / 6, 1 / 6])


def first_cross(beta, delta, q, runs, rng, tmax=60000, chunk=2000):
    qs = np.array([beta / 4, beta / 2, 3 * beta / 4])
    thr = np.log(1 / delta)
    n = np.full(runs, np.inf)
    S = np.zeros(runs)
    t0, active = 0, np.arange(runs)
    while t0 < tmax and active.size:
        miss = rng.random((active.size, chunk)) < q
        Sc = S[active, None] + np.cumsum(miss, axis=1)
        t = t0 + np.arange(1, chunk + 1)
        c0 = np.where(Sc == 0, t * np.log(1 / (1 - beta)) + LW[0], -np.inf)
        comps = [c0] + [Sc * np.log(qk / beta) + (t - Sc) * np.log((1 - qk) / (1 - beta)) + LW[i + 1]
                        for i, qk in enumerate(qs)]
        hit = logsumexp(np.stack(comps), axis=0) >= thr
        crossed = hit.any(1)
        n[active[crossed]] = t0 + hit[crossed].argmax(1) + 1
        S[active] = Sc[:, -1]
        active = active[~crossed]
        t0 += chunk
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="time_to_certify_sim.csv")
    a = ap.parse_args()
    rng = np.random.default_rng(11)
    rows = []
    for profile, H in [("zipf", h) for h in (1, 4, 8, 28)] + [("flat", h) for h in (1, 4, 8, 28)]:
        delta = 0.05 / H
        w = 1 / np.arange(1, H + 1) if profile == "zipf" else np.ones(H)
        pi = 0.10 * w / w.sum()
        beta = np.minimum(0.005 / (H * pi), 0.99)
        for qf in (0.0, 0.5):
            weeks = np.zeros(1000)
            for b, p in zip(beta, pi):
                n = first_cross(b, delta, qf * b, 1000, rng)
                wk = np.full(1000, np.inf)
                fin = np.isfinite(n)
                wk[fin] = rng.gamma(n[fin], 1 / (1000 * p))
                weeks = np.maximum(weeks, wk)
            rows.append(dict(prevalence=profile, H=H, q_over_beta=qf, median_weeks=np.median(weeks),
                             p90_weeks=np.percentile(weeks, 90), p_within_52wk=np.mean(weeks <= 52)))
            print(f"{profile:4s} |H|={H:2d} q=beta*{qf}: median {np.median(weeks):6.1f} wk, 90th pct {np.percentile(weeks, 90):6.1f} wk")
    pd.DataFrame(rows).to_csv(a.out, index=False)


if __name__ == "__main__":
    main()
