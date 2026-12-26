#!/usr/bin/env python3
"""Reproduce every bound and derived number in "When a Clean Scan Is Inconclusive" (Round 10).

Pure standard library (Python 3.8+). No scanner execution: every count below is
printed in the paper or in the supplementary CSVs (evidence_table.csv,
ai_code_decisions.csv, handcheck_missed_drafts.csv).

Table 1   positives per class with zero misses and a 5% budget: one look,
          anytime-valid mixture e-process, and the two-scanner fallback
          (d = 2, k = 1). The weeks rows come from eval/time_to_certify.py.
Table 2   one-sided 95% Clopper-Pearson upper limits on the miss rates of the
          frozen gate, one case per task.
Sec. 3    two records with identical clean scans and different pinned reports.
Sec. 4    two-look false certification, audit monitor, budget example.
Sec. 5    best class bound, label audit, Table 3 per-1,000 figures.

Assumptions (as in the paper): frozen rule, completed scans, independent
tasks drawn from the population the report declares. These illustrate a
sampling model; they do not certify production performance.
"""
from math import ceil, comb, exp, lgamma, log

ALPHA, EPS, D = 0.05, 0.05, 5


# --------------------------------------------------------------------------
# Regularized incomplete beta (Numerical Recipes continued fraction) and
# Clopper-Pearson limits
# --------------------------------------------------------------------------
def _betacf(a, b, x, itmax=500, eps=3e-16):
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c, d = 1.0, 1.0 - qab * x / qap
    d = 1.0 / (d if abs(d) > 1e-300 else 1e-300)
    h = d
    for m in range(1, itmax + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d; d = 1.0 / (d if abs(d) > 1e-300 else 1e-300)
        c = 1.0 + aa / c if abs(c) > 1e-300 else 1e300
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d; d = 1.0 / (d if abs(d) > 1e-300 else 1e-300)
        c = 1.0 + aa / c if abs(c) > 1e-300 else 1e300
        de = d * c; h *= de
        if abs(de - 1.0) < eps:
            break
    return h


def betainc(a, b, x):
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    lbt = lgamma(a + b) - lgamma(a) - lgamma(b) + a * log(x) + b * log(1.0 - x)
    if x < (a + 1.0) / (a + b + 2.0):
        return exp(lbt) * _betacf(a, b, x) / a
    return 1.0 - exp(lbt) * _betacf(b, a, 1.0 - x) / b


def beta_ppf(q, a, b):
    lo, hi = 0.0, 1.0
    for _ in range(100):
        mid = (lo + hi) / 2
        lo, hi = (mid, hi) if betainc(a, b, mid) < q else (lo, mid)
    return (lo + hi) / 2


def upper_miss(n, b, delta):
    """U_c: one-sided upper limit on the miss rate when b of n cases were blocked."""
    return 1.0 if b == 0 else 1.0 - beta_ppf(delta, b, n - b + 1)


def upper_prop(n, k, delta=ALPHA):
    """One-sided upper limit on a proportion with k events in n."""
    return 1.0 if k == n else beta_ppf(1 - delta, k + 1, n - k)


def n_min(delta, eps=EPS):
    return ceil(log(delta) / log(1 - eps))


def n_needed(beta, delta, q):
    """Smallest n whose plug-in count (n - ceil(q n) blocks) certifies U <= beta."""
    def ok(n):
        b = n - ceil(q * n)
        return b > 0 and upper_miss(n, b, delta) <= beta
    n = n_min(delta, beta)
    step = max(1, n // 50)
    while not ok(n):
        n += step
    for k in range(max(1, n - step - 1), n + 1):
        if ok(k):
            return k


W_MIX = (0.5, 1 / 6, 1 / 6, 1 / 6)


def log_e(n_hit, n_miss, beta):
    """log of the mixture e-process (H0: q >= beta) after n_hit blocks and n_miss misses."""
    terms = []
    if n_miss == 0:
        terms.append(log(W_MIX[0]) + n_hit * log(1 / (1 - beta)))
    for w, f in zip(W_MIX[1:], (0.25, 0.5, 0.75)):
        q = f * beta
        terms.append(log(w) + n_miss * log(q / beta) + n_hit * log((1 - q) / (1 - beta)))
    m = max(terms)
    return m + log(sum(exp(t - m) for t in terms))


def n_anytime(h, beta=EPS):
    n = 1
    while log_e(n, 0, beta) < log(h / ALPHA):
        n += 1
    return n


def zipf(h, total=0.10):
    w = [1.0 / (i + 1) for i in range(h)]
    return [total * x / sum(w) for x in w]


def main():
    print("Table 1: positives per class, 95% joint confidence, 5% budget, zero misses")
    print(f"{'|H|':>4} {'one look':>9} {'anytime':>8} {'fallback d=2,k=1':>17}")
    for h in (1, 4, 8, 25, 28):
        print(f"{h:>4} {n_min(ALPHA / h):>9} {n_anytime(h):>8} {n_min(ALPHA / (2 * h)):>17}")
    print("(weeks to certification: python eval/time_to_certify.py)")

    print("\nTable 2: frozen gate, one case per task (miss %, one-sided 95% upper)")
    rows = [  # name, tasks, class misses, any-reason misses, secure blocked, secure n
        ("CWEval references", 24, 16, 14, 3, 25),
        ("SALLM, five models", 64, 44, 32, 9, 35),
        ("  GPT-4", 45, 35, 24, 10, 29),
        ("  GPT-3.5-turbo", 55, 40, 30, 7, 22),
        ("  StarCoder", 42, 30, 24, 5, 21),
        ("  CodeGen2.5-7B", 57, 38, 28, 7, 21),
        ("  CodeGen-2B", 48, 34, 23, 7, 24),
        ("SecurityEval Copilot", 96, 73, 56, 5, 34),
        ("SecurityEval InCoder", 88, 63, 52, 7, 42),
    ]
    for name, n, mm, am, sb, sn in rows:
        print(f"{name:<22} {n:>3}  class {100*mm/n:5.1f} ({100*upper_prop(n, mm):5.1f})"
              f"  any {100*am/n:5.1f} ({100*upper_prop(n, am):5.1f})  secure {sb}/{sn} = {100*sb/sn:.1f}%")

    print("\nSection 3 example: H = {CWE-89, CWE-502}, budgets 0.05, delta = alpha/2")
    delta = ALPHA / 2
    n2 = n_min(delta)
    ua, ub = upper_miss(n2, n2, delta), upper_miss(7, 7, delta)
    print(f"Record A: {n2}/{n2} -> U = {ua:.4f} (eligible); Record B: CWE-502 7/7 -> U = {ub:.3f} (hold)")
    assert ua <= EPS < ub

    print("\nSection 4")
    q = 0.051
    p_two = (1 - q) ** 59 + 59 * q * (1 - q) ** 92
    print(f"Two looks (59, then 93) at q = {q}: false certification {100*p_two:.1f}% (one miss allowed at 93: "
          f"U(93, 92) = {upper_miss(93, 92, ALPHA):.4f})")
    rho, beta, q1 = 0.05, 0.05, 0.20
    p0 = rho * beta / (1 - beta + rho * beta)
    p1 = rho * q1 / (1 - q1 + rho * q1)
    kl = p1 * log(p1 / p0) + (1 - p1) * log((1 - p1) / (1 - p0))
    print(f"Audit monitor: p0 = {p0:.5f}; a rise from 5% to 20% takes ~{log(1/0.05)/kl:.0f} observed weaknesses "
          "(Wald's approximation; the paper reports the simulated values of eval/monitor_oc.py)")
    h, E = 8, 0.005; pis = zipf(h); delta = ALPHA / h
    uni = n_min(delta, E / sum(pis)) * h
    s = sum(p ** 0.5 for p in pis)
    sq = sum(n_min(delta, min(E / (p ** 0.5 * s), 0.99)) for p in pis)
    print(f"Budget example (|H|=8, Zipf 10%, E'=0.5%): uniform {uni} positives, sqrt rule {sq}")

    print("\nSection 5")
    print(f"Best class (CWE-78, 9/9, delta = alpha/28): U = {100*upper_miss(9, 9, ALPHA/28):.1f}%")
    # Property 2 on SALLM, one draft per task: each scanner alone credits 9/10 CWE-78 and 7/7 CWE-502 tasks
    # (eval/fallback_bounds.py); with d = 2, k = 1 the bound is 1 - min_i L_i = upper limit at alpha/(2*28)
    for c, (n, b) in {"CWE-78": (10, 9), "CWE-502": (7, 7)}.items():
        print(f"Fallback (d=2, k=1, |H|=28) {c} {b}/{n} per scanner: bound {100*upper_miss(n, b, ALPHA/56):.1f}%, "
              f"direct {100*upper_miss(n, b, ALPHA/28):.1f}%")
    # label audit: 5 of 20 passed vs 0 of 12 credited drafts lacked the target weakness; one-sided Fisher exact
    fisher = comb(20, 5) * comb(12, 0) / comb(32, 5)
    print(f"Label audit, passed 5/20 vs credited 0/12: one-sided Fisher p = {fisher:.3f}")
    N = {"passed": 1651, "blocked, no credit": 507, "credited": 651}
    err = {"passed": 5 / 20, "blocked, no credit": 2 / 12, "credited": 0 / 12}
    tp = sum(N[k] * (1 - err[k]) for k in N)
    share = sum(N[k] * err[k] for k in N) / sum(N.values())
    cm = (N["passed"] * (1 - err["passed"]) + N["blocked, no credit"] * (1 - err["blocked, no credit"])) / tp
    print(f"Label audit (probability sample): weighted error share {100*share:.1f}%; corrected draft-level class miss {100*cm:.1f}%"
          " (intervals: task-clustered bootstrap in the analysis notebook)")
    n, blocked, clean, vclean = 891, 651, 240, 159
    print(f"Table 3, per 1,000 of {n} held-out drafts: blocked {1000*blocked/n:.0f}, clean {1000*clean/n:.0f}, "
          f"scanner-only vulnerable approvals {1000*vclean/n:.0f}, review hours (0.5 h) {0.5*1000*clean/n:.0f}")
    for rule, elig in (("exact", 18), ("mapped", 23)):
        print(f"  simulated GAF ({rule}): eligible {1000*elig/n:.0f}, held {1000*(clean-elig)/n:.0f}, "
              f"review hours {0.5*1000*(clean-elig)/n:.0f}")


if __name__ == "__main__":
    main()
