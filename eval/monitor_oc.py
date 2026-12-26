#!/usr/bin/env python3
"""Exact operating characteristics of the class-level audit monitor (Property 4).

The monitor of evidence/gafev/monitor.py: a CUSUM over observed class-c weaknesses, each an audited miss (Z = 1)
or caught (Z = 0), with p0 = rho*beta/(1 - beta + rho*beta) and the alternative q1 = 4*beta. It restarts at zero
when its score would go negative and alarms when the score reaches h = ln(1/alpha_a). For alpha_a in {5%, 1%, 0.1%}
this computes, exactly (renewal recursion; no sampling), the probability of a false alarm within 1,000 and 5,000
observed weaknesses for a class exactly at its budget (q = beta) and at half of it, and the number of observed
weaknesses needed to catch a rise to q = 20% (mean, median, 90th percentile). rho = beta = 5%.

The results agree with an independent forward recursion over the full state (evidence/gafev/monitor.py) and with
the reviewer's GAF_Review_Checks.py to every printed digit.

    python eval/monitor_oc.py --out data/monitor_operating_characteristics.json
"""
import argparse
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evidence"))
from gafev import monitor as M  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="monitor_operating_characteristics.json")
    a = ap.parse_args()
    beta, rho, factor = 0.05, 0.05, 4
    up, down, _, _ = M.increments(beta, rho, factor)
    rows = []
    for aa in (0.05, 0.01, 0.001):
        h = math.log(1 / aa)
        F05 = M.alarm_cdf_renewal(M.observed_miss_share(beta, rho), up, down, h, 5000)
        F025 = M.alarm_cdf_renewal(M.observed_miss_share(beta / 2, rho), up, down, h, 5000)
        Fd = M.alarm_cdf_renewal(M.observed_miss_share(factor * beta, rho), up, down, h, 20000)
        row = {"alpha_a": aa, "fa_1000_beta": float(F05[1000]), "fa_5000_beta": float(F05[5000]),
               "fa_1000_half": float(F025[1000]), "fa_5000_half": float(F025[5000]),
               "drift_mean": float(sum(1 - Fd[t] for t in range(20000))),
               "drift_median": next(t for t, f in enumerate(Fd) if f >= .5),
               "drift_p90": next(t for t, f in enumerate(Fd) if f >= .9)}
        rows.append(row)
        print(json.dumps({k: (round(v, 6) if isinstance(v, float) else v) for k, v in row.items()}))
    json.dump({"beta": beta, "rho": rho, "q1": factor * beta, "method": "exact renewal recursion", "rows": rows},
              open(a.out, "w"), indent=1)


if __name__ == "__main__":
    main()
