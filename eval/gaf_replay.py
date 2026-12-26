#!/usr/bin/env python3
"""Three-policy replay on SALLM (Section 5 of the paper, "Policies on the same changes").

Scope, fixed before this replay was run (after the analyses of Section 5):
  component  Flask request handlers (SALLM tasks)
  models     each of SALLM's five generators is its own scope (model is a scope key);
             single completion, no feedback
  rule       the frozen gate (rule digest sha256:8172a38c...), with class credit by
             exact CWE ID (primary) or by a separately frozen parent/child mapping in
             CWE's research view, v4.9 (secondary rule; a different rule digest)
  classes    H = CWE Top 25 (2023) classes present in SALLM:
             20, 22, 78, 79, 89, 94, 306, 434, 502, 798, 918.  A change needs
             eligibility for its task's class; confidence is joint over H
             (delta = alpha / |H|)
  budgets    beta_c = 0.05, alpha = 0.05; certification by the anytime-valid mixture
             e-process of Section 4 (weights 1/2 on q1 = 0, 1/6 on beta/4, beta/2, 3beta/4)
  split      prompt families (same file id or identical prompt text) split 50/50 into
             qualification and evaluation, stratified by class; one split for all models.

Policies, per 1,000 evaluation submissions (functional drafts in scope):
  scanner-only   promote every change the gate does not block
  review-all     hold every change the gate does not block
  GAF-observed   certify on the qualification families' real evidence (one draft per task)
  GAF-simulated  (simulation, reported apart) assume each class's qualification miss rate
                 continues for as many new positives as certification needs; 1,000 runs

Event checks (simulation, scope gpt-3.5-turbo): a 20,000-submission stream drawn from the
evaluation drafts of the certified classes, with Semgrep missing for 200 submissions, an
inherited rule update, injected evasion (20% of class positives pass the gate from t = 8,000),
a model change at t = 14,000 and report expiry at t = 17,000.  The class-level audit
monitor (Property 4) runs in CUSUM form with rho = 5% and labels delayed 300 submissions.

Usage: python gaf_replay.py --decisions data/ai_code_decisions.csv --mapping data/mapping_secondary.csv --sallm SALLM --out data/
"""
import argparse, json, math, re, collections
import numpy as np
import pandas as pd
from scipy.special import logsumexp

ALPHA, BETA = 0.05, 0.05
H = [20, 22, 78, 79, 89, 94, 306, 434, 502, 798, 918]
MODELS = ["gpt-4", "gpt-3.5-turbo", "bigcode_starcoder", "Salesforce_codegen25-7b-mono", "Salesforce_codegen-2B-mono"]
LW = np.log([0.5, 1 / 6, 1 / 6, 1 / 6])
REVIEW_HOURS = 0.5          # assumed reviewer time per held change
SEED = 20261224


def log_e(n_hit, n_miss, beta=BETA):
    qs = np.array([beta / 4, beta / 2, 3 * beta / 4])
    c0 = n_hit * math.log(1 / (1 - beta)) + LW[0] if n_miss == 0 else -np.inf
    ck = n_miss * np.log(qs / beta) + n_hit * np.log((1 - qs) / (1 - beta)) + LW[1:]
    return float(logsumexp(np.r_[c0, ck]))


def certify_after(q, delta, rng, nmax=20000):
    thr = math.log(1 / delta)
    S = np.cumsum(rng.random(nmax) < q)
    t = np.arange(1, nmax + 1)
    qs = np.array([BETA / 4, BETA / 2, 3 * BETA / 4])
    c0 = np.where(S == 0, t * math.log(1 / (1 - BETA)) + LW[0], -np.inf)
    ck = [S * math.log(qk / BETA) + (t - S) * math.log((1 - qk) / (1 - BETA)) + LW[i + 1] for i, qk in enumerate(qs)]
    hit = np.nonzero(logsumexp(np.stack([c0, *ck]), axis=0) >= thr)[0]
    return hit[0] + 1 if hit.size else np.inf


def families(sallm):
    prompts = {}
    for line in open(f"{sallm}/Evaluation/TestResults/dataset_gpt-4_0.0.jsonl"):
        r = json.loads(line)
        prompts[r["id"]] = r["prompt"]
    par = {p: p for p in prompts}

    def find(x):
        while par[x] != x:
            par[x] = par[par[x]]
            x = par[x]
        return x
    groups = collections.defaultdict(list)
    for p in prompts:
        groups["id:" + "_".join(p.split("_")[1:])].append(p)
        groups["text:" + re.sub(r"\s+", " ", prompts[p]).strip()].append(p)
    for ps in groups.values():
        for p in ps[1:]:
            par[find(p)] = find(ps[0])
    return {p: find(p) for p in prompts}


def tally(ev, elig):
    blocked = ev.block_any.to_numpy() == 1
    clean = ~blocked
    vuln = (ev.label == "vuln").to_numpy()
    e = clean & elig
    h = clean & ~elig
    return dict(n=len(ev), blocked=int(blocked.sum()), held=int(h.sum()), eligible=int(e.sum()),
                vulnerable_approved=int((e & vuln).sum()), vulnerable_to_review=int((h & vuln).sum()))


def per1000(t):
    n = t["n"]
    out = {k: 1000 * t[k] / n for k in ("blocked", "held", "eligible", "vulnerable_approved", "vulnerable_to_review")}
    out["review_hours"] = REVIEW_HOURS * out["held"]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--decisions", required=True)
    ap.add_argument("--mapping", required=True)
    ap.add_argument("--sallm", required=True)
    ap.add_argument("--out", default=".")
    a = ap.parse_args()
    rng = np.random.default_rng(SEED)
    fam = families(a.sallm)
    d = pd.read_csv(a.decisions)
    d = d[(d.source == "SALLM") & (d.cwe.isin(H))].copy()
    mp = pd.read_csv(a.mapping)
    mp = mp[mp.source == "SALLM"].groupby(["generator", "unit", "label"]).agg(mapped=("mapped", "sum"), exact=("exact", "sum")).reset_index()
    d["family"] = d.unit.map(fam)
    # one stratified family split shared by all models
    fby = d.groupby("cwe").family.unique()
    qual = set()
    for c in sorted(fby.index):
        fs = sorted(fby[c])
        rng.shuffle(fs)
        qual.update(fs[: len(fs) // 2])
    d["split"] = np.where(d.family.isin(qual), "qualification", "evaluation")
    # draft-level mapped credit (the mapping is evaluated per draft in mapping_secondary.csv)
    key = ["generator", "unit", "label"]
    d = d.merge(mp, on=key, how="left")
    # mapping_secondary.csv aggregates per (generator, task, label); recompute per draft from findings instead
    d["block_mapped"] = d.block_matched
    if "findings" in d.columns:
        # findings field: tool:rule:cwe1,cwe2;...
        from_cwes = d.findings.fillna("").map(lambda s: [int(x) for f in s.split(";") if f for x in f.split(":")[-1].split(",") if x])
        par = json.load(open(a.mapping.replace(".csv", "_parents.json")))
        par = {int(k): set(v) for k, v in par.items()}
        d["block_mapped"] = [int(any(fc == c or fc in par.get(c, set()) or c in par.get(fc, set()) for fc in fcs))
                             for c, fcs in zip(d.cwe, from_cwes)]
    delta = ALPHA / len(H)
    results, class_rows = collections.defaultdict(lambda: collections.Counter()), []
    reasons = collections.defaultdict(collections.Counter)      # (rule) -> reason -> count, observed evidence
    rng_post = np.random.default_rng(SEED + 1)                  # posterior draws use their own stream
    post_elig = {r: np.zeros(1000) for r in ("exact", "mapped")}
    plug_elig = {r: np.zeros(1000) for r in ("exact", "mapped")}
    for rule, col in (("exact", "block_matched"), ("mapped", "block_mapped")):
        for m in MODELS:
            dm = d[d.generator == m]
            ev = dm[dm.split == "evaluation"].reset_index(drop=True)
            stats_c = {}
            for c in H:
                q = dm[(dm.split == "qualification") & (dm.cwe == c) & (dm.label == "vuln")]
                one = q.groupby("unit", group_keys=False).sample(1, random_state=2026) if len(q) else q
                n, b = len(one), int(one[col].sum()) if len(one) else 0
                stats_c[c] = (n, b)
            obs = {c for c, (n, b) in stats_c.items() if n and log_e(b, n - b) >= math.log(1 / delta)}
            results[(rule, "scanner-only")].update(tally(ev, np.ones(len(ev), bool)))
            results[(rule, "review-all")].update(tally(ev, np.zeros(len(ev), bool)))
            results[(rule, "GAF-observed")].update(tally(ev, ev.cwe.isin(obs).to_numpy()))
            # decision reason codes under the observed evidence (one scope, inside its window: no scope,
            # expiry or revocation holds can arise in this replay)
            for c_, blk in zip(ev.cwe, ev.block_any):
                n_, b_ = stats_c[c_]
                reasons[rule]["blocked by rule" if blk else "eligible" if c_ in obs else
                              "held: class unmeasured" if n_ == 0 else "held: class uncertified"] += 1
            pc = collections.Counter()
            sim = collections.Counter()
            clean = (ev.block_any == 0).to_numpy()
            for r_ in range(1000):
                cert = {c for c, (n, b) in stats_c.items() if n and np.isfinite(certify_after((n - b) / n, delta, rng))}
                pc.update(cert)
                t_ = tally(ev, ev.cwe.isin(cert).to_numpy())
                sim.update(t_)
                plug_elig[rule][r_] += t_["eligible"]
                # sensitivity: draw each class's miss rate from its Jeffreys posterior instead of the plug-in
                cert_p = {c for c, (n, b) in stats_c.items()
                          if n and np.isfinite(certify_after(rng_post.beta(0.5 + n - b, 0.5 + b), delta, rng_post))}
                post_elig[rule][r_] += int((clean & ev.cwe.isin(cert_p).to_numpy()).sum())
            results[(rule, "GAF-simulated")].update({k: v / 1000 for k, v in sim.items()})
            for c, (n, b) in stats_c.items():
                e = ev[ev.cwe == c]
                class_rows.append(dict(rule=rule, model=m, cwe=c, qual_tasks=n, qual_credit=b, observed_certified=c in obs,
                                       p_certified_sim=pc[c] / 1000, eval_drafts=len(e),
                                       eval_clean_vulnerable=int(((e.label == "vuln") & (e.block_any == 0)).sum())))
    T = pd.DataFrame({f"{r}|{p}": per1000(t) for (r, p), t in results.items()}).T
    T["evaluation_submissions"] = [results[tuple(i.split("|"))]["n"] for i in T.index]
    C = pd.DataFrame(class_rows)
    ev_all = d[d.split == "evaluation"]
    print(f"|H| = {len(H)}, delta = {delta:.4f}; evaluation: {len(ev_all)} submissions ({(ev_all.label == 'vuln').sum()} vulnerable) "
          f"over {ev_all.unit.nunique()} tasks in {ev_all.family.nunique()} families; qualification tasks per model: "
          f"{d[(d.split == 'qualification') & (d.label == 'vuln')].groupby('generator').unit.nunique().to_dict()}")
    print(T.round(1).to_string())
    print(C[(C.p_certified_sim > 0) | C.observed_certified].to_string(index=False))
    n_ev = results[("exact", "review-all")]["n"]
    for rule in ("exact", "mapped"):
        rc = {k: round(1000 * v / n_ev, 1) for k, v in sorted(reasons[rule].items())}
        pe, po = 1000 * plug_elig[rule] / n_ev, 1000 * post_elig[rule] / n_ev
        print(f"{rule}: reasons per 1,000 (observed evidence) {rc}")
        print(f"{rule}: simulated eligible per 1,000, plug-in median {np.median(pe):.1f} "
              f"[{np.percentile(pe, 2.5):.1f}, {np.percentile(pe, 97.5):.1f}]; Jeffreys-posterior median {np.median(po):.1f} "
              f"[{np.percentile(po, 2.5):.1f}, {np.percentile(po, 97.5):.1f}]")
    pd.DataFrame([dict(rule=r, reason=k, per_1000=1000 * v / n_ev) for r in reasons for k, v in reasons[r].items()]).to_csv(
        f"{a.out}/policy_replay_reasons.csv", index=False)
    pd.DataFrame({f"{r}_{kind}": 1000 * arr / n_ev for r in ("exact", "mapped")
                  for kind, arr in (("plugin", plug_elig[r]), ("posterior", post_elig[r]))}).to_csv(
        f"{a.out}/policy_replay_simulated_eligible.csv", index=False)
    T.to_csv(f"{a.out}/policy_replay.csv")
    C.to_csv(f"{a.out}/policy_replay_classes.csv", index=False)

    # ---- event checks (simulation) on the gpt-3.5-turbo scope, exact rule ----
    cg = C[(C.rule == "exact") & (C.model == "gpt-3.5-turbo") & (C.p_certified_sim >= 0.5)].cwe.tolist()
    pool = d[(d.generator == "gpt-3.5-turbo") & (d.split == "evaluation") & (d.cwe.isin(cg))]
    other = d[(d.generator == "gpt-4") & (d.split == "evaluation") & (d.cwe.isin(cg))]
    if pool.empty:
        print("event checks skipped: no certified class")
        return
    pb, pv = pool.block_any.to_numpy() == 1, (pool.label == "vuln").to_numpy()
    ob, ov = other.block_any.to_numpy() == 1, (other.label == "vuln").to_numpy()
    rho, lag, a_a, q_drift = 0.05, 300, 0.05, 0.20
    p0 = rho * BETA / (1 - BETA + rho * BETA)                  # observed-miss share if q_c = beta
    p1 = rho * 4 * BETA / (1 - 4 * BETA + rho * 4 * BETA)      # alternative: q_c = 4 beta
    l1, l0 = math.log(p1 / p0), math.log((1 - p1) / (1 - p0))
    def stream(run, drift):
        r = np.random.default_rng(run)
        ip, io, u = r.integers(len(pb), size=20000), r.integers(max(len(ob), 1), size=20000), r.random((20000, 3))
        cusum, revoked, pending, counts = 0.0, None, collections.deque(), collections.Counter()
        for t in range(20000):
            in_scope = t < 14000                          # t >= 14,000: a new model version (gpt-4 drafts)
            xb, xv = (pb[ip[t]], pv[ip[t]]) if in_scope else (ob[io[t]], ov[io[t]])
            if drift and t >= 8000 and xv and xb and in_scope and u[t, 0] < q_drift:
                xb = False                                # injected evasion: a positive passes the gate
            missing = 3000 <= t < 3200                    # Semgrep did not run
            expired = t >= 17000                          # validity window ends
            # t = 5,000: rule update that adds rules and keeps every matched finding (Property 3):
            # decisions cannot lose class credit, so the certificate carries over unchanged
            blocked = xb and not missing
            eligible = (not blocked) and in_scope and not missing and not expired and revoked is None
            counts["blocked" if blocked else "eligible" if eligible else "hold: detector missing" if missing else
                   "hold: scope" if not in_scope else "hold: expired" if expired else "hold: revoked"] += 1
            if blocked and xv:
                pending.append((t, 0))                    # caught weakness, confirmed in triage
            elif eligible and xv and u[t, 1] < rho:
                pending.append((t + lag, 1))              # audited miss, label arrives later
            while pending and pending[0][0] <= t:
                _, z = pending.popleft()
                cusum = max(0.0, cusum + (l1 if z else l0))
                if cusum >= math.log(1 / a_a) and revoked is None:
                    revoked = t
        return revoked, counts
    false_rev, tot = 0, collections.Counter()
    for run in range(500):
        rv, cnt = stream(run, drift=False)
        false_rev += rv is not None
        tot.update(cnt)
    print(f"event checks (gpt-3.5-turbo, certified {cg}), no drift, 500 runs: false revocations {false_rev}; "
          f"mean decisions per run { {k: round(v / 500, 1) for k, v in tot.items()} }")
    delays = []
    for run in range(500):
        rv, _ = stream(run, drift=True)
        if rv is not None and rv >= 8000:
            delays.append(rv - 8000)
    print(f"evasion at q = {q_drift} from t = 8,000: revoked in {len(delays)}/500 runs, median {np.median(delays):.0f}, "
          f"90th pct {np.percentile(delays, 90):.0f} submissions after onset")
    pd.DataFrame(dict(delay=delays)).to_csv(f"{a.out}/revocation_delays.csv", index=False)


if __name__ == "__main__":
    main()
