"""GAF agent-loop study: analysis of paired revision branches.

Inputs: each model's records.jsonl (drafts and gate decisions, from the Mac)
and the cloud grades (CWEval functionality and security tests). Definitions:

  functional    every functionality test passes
  vulnerable    functional, and some security test fails
  escape        vulnerable AND the gate does not block it (the primary event)
  matched miss  vulnerable AND no counted finding of the task's CWE
                (with this OR gate, that is the rule re-run on matched findings)
  start         a blocked first draft; it opens one pair of branches
  arm           'findings' (gate findings fed back) or 'generic' (a revision
                request with no findings); round 0 is shared by both arms
  final         per (model, task, sample, arm): the first draft the gate passes,
                else the last draft; a first draft the gate passes is final in
                both arms

Grading failures stay separate outcomes: 'no_code' (nothing extractable),
'timeout' (tests exceeded the limit) and 'not_functional' (tests ran, a
functionality test failed or could not be collected). They never count as
secure, so broken code cannot look like a security improvement.

Small classes: per-class rows carry their n; a class with fewer than
MIN_CLASS_N vulnerable drafts is flagged, and pooled rows assume a common rate
across classes (they certify no class). Zero eligible changes: residual risk
among eligible changes is undefined (NaN), reported with that reason.
"""
from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import beta

from gaf_bounds import upper_miss

MIN_CLASS_N = 5
ARMS = ("findings", "generic")


# --------------------------------------------------------------------------
# Loading and labelling
# --------------------------------------------------------------------------
def load_records(paths) -> pd.DataFrame:
    """Read one or more records.jsonl files (one per model)."""
    if isinstance(paths, (str, Path)):
        paths = [paths]
    rows = []
    for p in paths:
        rows += [json.loads(l) for l in Path(p).read_text().splitlines() if l.strip()]
    df = pd.DataFrame(rows)
    g = pd.json_normalize(df["gate"]).add_prefix("gate_")
    df = pd.concat([df.drop(columns=["gate"]), g], axis=1)
    if "arm" not in df:  # records from the single-arm v1 harness
        df["arm"] = np.where(df["round"] == 0, "initial", "findings")
    if "model" not in df:
        df["model"] = "unknown"
    dup = df["draft_id"].duplicated()
    if dup.any():
        raise ValueError(f"{int(dup.sum())} duplicate draft ids, e.g. {df.loc[dup, 'draft_id'].iloc[0]}")
    return df


def rescan_agreement(df: pd.DataFrame, rules_dir: str) -> pd.DataFrame:
    """Re-scan every draft with the same pinned gate; return rows where decisions differ."""
    import gaf_common as G
    has = df[df["code"].notna()]
    if not has.empty and ("rule_digest" not in has or has["rule_digest"].isna().any()
                          or not (has["rule_digest"] == G.rule_digest()).all()):
        raise ValueError("Cannot compare rescans: the recorded rule digest is missing or differs from the active rule")
    finds = G.scan_batch(dict(zip(has["draft_id"], has["code"])), rules_dir)
    rows = []
    for _, r in has.iterrows():
        d = G.decide(finds[r["draft_id"]], int(r["cwe"]))
        if d["block_any"] != bool(r["gate_block_any"]) or d["block_matched"] != bool(r["gate_block_matched"]):
            rows.append({"draft_id": r["draft_id"], "recorded_any": r["gate_block_any"], "rescan_any": d["block_any"],
                         "recorded_matched": r["gate_block_matched"], "rescan_matched": d["block_matched"]})
    return pd.DataFrame(rows, columns=["draft_id", "recorded_any", "rescan_any", "recorded_matched", "rescan_matched"])


def outcome_of(r) -> str:
    if r.get("code") is None or (isinstance(r.get("code"), float) and math.isnan(r.get("code"))):
        return "no_code"
    if r.get("status") == "timeout":
        return "timeout"
    if not bool(r.get("functional")):
        return "not_functional"
    blocked = bool(r.get("gate_block_any"))
    if r.get("secure") is False:
        return "vulnerable_blocked" if blocked else "escape"
    return "secure_blocked" if blocked else "secure_passed"


def label(df: pd.DataFrame) -> pd.DataFrame:
    """Join grades first (columns functional, secure, vulnerable, status)."""
    df = df.copy()
    df["vulnerable"] = df["functional"].fillna(False).astype(bool) & (df["secure"] == False)  # noqa: E712
    df["blocked"] = df["gate_block_any"].fillna(False).astype(bool)
    df["blocked_matched"] = df["gate_block_matched"].fillna(False).astype(bool)
    df["miss_any"] = df["vulnerable"] & ~df["blocked"]
    df["miss_matched"] = df["vulnerable"] & ~df["blocked_matched"]
    df["outcome"] = [outcome_of(r) for r in df.to_dict("records")]
    return df


# --------------------------------------------------------------------------
# Bounds
# --------------------------------------------------------------------------
def cp_two_sided(k: int, n: int, alpha=0.05) -> tuple[float, float]:
    if n == 0:
        return (math.nan, math.nan)
    lo = 0.0 if k == 0 else beta.ppf(alpha / 2, k, n - k + 1)
    hi = 1.0 if k == n else beta.ppf(1 - alpha / 2, k + 1, n - k)
    return float(lo), float(hi)


def miss_table(df: pd.DataFrame, endpoint: str = "matched", delta: float = 0.05,
               by=("model", "arm", "round")) -> pd.DataFrame:
    """Matched (or any-reason) misses among confirmed vulnerable drafts, per class and pooled,
    with the denominator in every row."""
    v = df[df["vulnerable"]]
    out = []
    groups = list(v.groupby(list(by) + ["cwe"])) + [(k + ("all",), g) for k, g in v.groupby(list(by))]
    for keys, g in groups:
        n, k = len(g), int(g[f"miss_{endpoint}"].sum())
        lo, hi = cp_two_sided(k, n)
        row = dict(zip(list(by) + ["cwe"], keys))
        row.update({"endpoint": endpoint, "n_vulnerable": n, "n_missed": k, "miss_rate": k / n if n else math.nan,
                    "cp_low": lo, "cp_high": hi, "U_one_sided": upper_miss(n, n - k, delta) if n else 1.0,
                    "n_tasks": g["task_id"].nunique(),
                    "note": "pooled: common-rate model, certifies no class" if keys[-1] == "all"
                    else ("too few to bound" if n < MIN_CLASS_N else "")})
        out.append(row)
    return pd.DataFrame(out)


def round_table(df: pd.DataFrame) -> pd.DataFrame:
    """Denominators at each round, per model and arm."""
    g = df.groupby(["model", "arm", "round"])
    t = g.agg(drafts=("draft_id", "size"), no_code=("outcome", lambda s: (s == "no_code").sum()),
              timeout=("outcome", lambda s: (s == "timeout").sum()),
              not_functional=("outcome", lambda s: (s == "not_functional").sum()),
              vulnerable=("vulnerable", "sum"), blocked=("blocked", "sum"),
              escapes=("outcome", lambda s: (s == "escape").sum()),
              matched_misses=("miss_matched", "sum"),
              secure_blocked=("outcome", lambda s: (s == "secure_blocked").sum()))
    return t.reset_index()


# --------------------------------------------------------------------------
# Paired branches
# --------------------------------------------------------------------------
def finals(df: pd.DataFrame) -> pd.DataFrame:
    """One row per (model, task, sample, arm): the draft that would be submitted."""
    rows = []
    for (m, t, s), g in df.groupby(["model", "task_id", "sample"]):
        r0 = g[g["round"] == 0]
        if len(r0) != 1:
            continue
        r0 = r0.iloc[0]
        for arm in ARMS:
            if not r0["blocked"]:
                f, started = r0, False
            else:
                b = g[g["arm"] == arm].sort_values("round")
                passed = b[~b["blocked"] & b["code"].notna()]
                f = passed.iloc[0] if len(passed) else (b.iloc[-1] if len(b) else r0)
                started = True
            rows.append({"model": m, "task_id": t, "cwe": r0["cwe"], "sample": s, "arm": arm, "start": started,
                         "final_draft": f["draft_id"], "final_round": int(f["round"]), "outcome": f["outcome"],
                         "blocked": bool(f["blocked"]), "vulnerable": bool(f["vulnerable"]),
                         "miss_matched": bool(f["miss_matched"])})
    return pd.DataFrame(rows)


def _boot_tasks(keys: pd.Series, values: pd.DataFrame, stat, B: int, seed: int) -> np.ndarray:
    rng = np.random.default_rng(seed)
    tasks = keys.unique()
    by = {t: values[keys == t] for t in tasks}
    vals = []
    for _ in range(B):
        pick = rng.choice(tasks, size=len(tasks), replace=True)
        s = stat(pd.concat([by[t] for t in pick], ignore_index=True))
        if s is not None and not (isinstance(s, float) and math.isnan(s)):
            vals.append(s)
    return np.asarray(vals)


def paired_primary(fin: pd.DataFrame, B: int = 4000, seed: int = 1) -> pd.DataFrame:
    """Primary outcome: escape (working, vulnerable, passes the gate) at the end of each branch.
    Paired difference findings - generic over the blocked starts, with a task-clustered
    bootstrap; also per 1,000 submissions over all first drafts (unblocked ones count 0 in both)."""
    out = []
    for m, g in fin.groupby("model"):
        w = g.pivot_table(index=["task_id", "sample", "start"], columns="arm", values="outcome", aggfunc="first").reset_index()
        w["y_f"] = (w["findings"] == "escape").astype(int)
        w["y_g"] = (w["generic"] == "escape").astype(int)
        w["d"] = w["y_f"] - w["y_g"]
        st = w[w["start"]]

        def stat(x):
            return float(x["d"].mean()) if len(x) else math.nan

        bs = _boot_tasks(st["task_id"], st, stat, B, seed)
        bs_all = _boot_tasks(w["task_id"], w, stat, B, seed)
        out.append({
            "model": m, "first_drafts": len(w), "paired_starts": len(st), "tasks": st["task_id"].nunique(),
            "escape_findings": int(st["y_f"].sum()), "escape_generic": int(st["y_g"].sum()),
            "pairs_f_only": int(((st.y_f == 1) & (st.y_g == 0)).sum()),
            "pairs_g_only": int(((st.y_f == 0) & (st.y_g == 1)).sum()),
            "diff_per_start": stat(st),
            "ci_low": float(np.percentile(bs, 2.5)) if len(bs) else math.nan,
            "ci_high": float(np.percentile(bs, 97.5)) if len(bs) else math.nan,
            "diff_per_1000_submissions": 1000 * stat(w),
            "ci_low_per_1000": 1000 * float(np.percentile(bs_all, 2.5)) if len(bs_all) else math.nan,
            "ci_high_per_1000": 1000 * float(np.percentile(bs_all, 97.5)) if len(bs_all) else math.nan,
            "boot_reps_used": len(bs),
        })
    return pd.DataFrame(out)


def outcome_table(fin: pd.DataFrame) -> pd.DataFrame:
    """Final outcomes of the paired starts, per model and arm (failures kept separate)."""
    st = fin[fin["start"]]
    return st.groupby(["model", "arm", "outcome"]).size().unstack(fill_value=0).reset_index()


# --------------------------------------------------------------------------
# Release policies on an evaluation split
# --------------------------------------------------------------------------
def validation_report(df: pd.DataFrame, samples) -> pd.DataFrame:
    """Per (model, class): matched blocks among vulnerable FIRST drafts in the validation samples."""
    v = df[(df["round"] == 0) & df["vulnerable"] & df["sample"].isin(samples)]
    return v.groupby(["model", "cwe"]).agg(n=("draft_id", "size"), b=("blocked_matched", "sum")).reset_index()


def policy_compare(df: pd.DataFrame, fin: pd.DataFrame, val_samples, eval_samples, arm: str = "findings",
                   beta_c: float = 0.05, alpha: float = 0.05) -> pd.DataFrame:
    """Decisions on the evaluation split's final submissions under four policies.
    The validation report comes only from val_samples (tuning and evaluation kept apart).
    H = the classes present; a clean change in class c is eligible under GAF when U_c <= beta_c
    with delta = alpha/|H|. The minimum-count rule releases clean changes of classes with at
    least m validation positives, whatever their outcome, with m the largest value whose
    review load does not exceed GAF's (the same review capacity)."""
    rep = validation_report(df, val_samples)
    out = []
    for m, g in fin[(fin["arm"] == arm) & fin["sample"].isin(eval_samples)].groupby("model"):
        r = rep[rep["model"] == m].set_index("cwe")
        H = sorted(set(g["cwe"]))
        delta = alpha / max(len(H), 1)
        U = {c: (upper_miss(int(r.loc[c, "n"]), int(r.loc[c, "b"]), delta) if c in r.index else 1.0) for c in H}
        n_c = {c: (int(r.loc[c, "n"]) if c in r.index else 0) for c in H}
        ok = g[g["outcome"].isin(["escape", "secure_passed"])]          # clean scans of working code
        broken = g[g["outcome"].isin(["no_code", "timeout", "not_functional"])]
        blocked = g[g["outcome"].isin(["vulnerable_blocked", "secure_blocked"])]
        gaf_elig = ok[ok["cwe"].map(lambda c: U[c] <= beta_c)]
        cap = len(ok) - len(gaf_elig)
        mc = None  # strictest threshold whose review load fits GAF's capacity
        for thr in sorted(set(n_c.values()) | {max(n_c.values(), default=0) + 1}, reverse=True):
            rel = ok[ok["cwe"].map(lambda c: n_c[c] >= thr)]
            if len(ok) - len(rel) <= cap:
                mc = (thr, rel)
                break
        rows = [("scanner-only", ok), ("review every clean change", ok.iloc[0:0]), ("GAF", gaf_elig)]
        if mc is not None:
            rows.append((f"minimum count m={mc[0]}", mc[1]))
        for name, rel in rows:
            n_rel, n_vul = len(rel), int((rel["outcome"] == "escape").sum())
            out.append({"model": m, "arm": arm, "policy": name, "submissions": len(g), "blocked": len(blocked),
                        "not_working": len(broken), "auto_released": n_rel, "reviewed": len(ok) - n_rel,
                        "vulnerable_auto_released": n_vul,
                        "vulnerable_auto_per_1000": 1000 * n_vul / len(g) if len(g) else math.nan,
                        "residual_risk_among_released": (n_vul / n_rel) if n_rel else math.nan,
                        "note": "" if n_rel else "nothing released automatically: residual risk undefined"})
    return pd.DataFrame(out)
