#!/usr/bin/env python3
"""Read the code of every draft that the simulated GAF certificates made eligible.

Rebuilds the replay's family split (gaf_replay.py), loads the SALLM drafts
(ai_code_eval.py) and the frozen gate's scan results, and lists, for each class
that certifies in at least half of the simulated runs, the evaluation drafts the
gate passed, with their test label and whether the code (docstrings and comments
removed) calls os.system, os.popen, subprocess, eval, exec, compile,
pickle.loads or marshal.loads.

The caller must supply the underlying scanner rule digest used to produce the
replay classes. Historical classes require the original archived adapter.
"""
import argparse, re, sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import gaf_common as G                     # noqa: E402
from ai_code_eval import load_sallm        # noqa: E402
import gaf_replay as R                     # noqa: E402

RISKY = re.compile(r"\b(os\.system|os\.popen|subprocess\.|eval\s*\(|exec\s*\(|pickle\.loads|marshal\.loads|compile\s*\()")


def strip_docs(src):
    s = re.sub(r"(\"\"\"|''')[\s\S]*?\1", "", src)
    return "\n".join(l for l in s.splitlines() if not l.strip().startswith("#"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sallm", required=True)
    ap.add_argument("--rules", required=True)
    ap.add_argument("--classes", required=True)
    ap.add_argument("--classes-gate-digest", required=True,
                    help="Scanner rule digest used to produce the replay classes; verify it independently")
    a = ap.parse_args()
    if a.classes_gate_digest != G.rule_digest():
        ap.error("the replay classes' scanner rule digest differs from the active adapter; use the matching source")
    print(f"scanner rule digest {G.rule_digest()} (replay class provenance declared by caller)")
    drafts, _ = load_sallm(a.sallm)
    fam = R.families(a.sallm)
    # same split as gaf_replay.py
    rows = [dict(unit=v["prompt"], cwe=v["cwe"]) for v in drafts.values() if not v["inconsistent"] and v["cwe"] in R.H]
    d = pd.DataFrame(rows).drop_duplicates()
    d["family"] = d.unit.map(fam)
    rng = np.random.default_rng(R.SEED)
    qual = set()
    fby = d.groupby("cwe").family.unique()
    for c in sorted(fby.index):
        fs = sorted(fby[c])
        rng.shuffle(fs)
        qual.update(fs[: len(fs) // 2])
    C = pd.read_csv(a.classes)
    for rule in ("exact", "mapped"):
        cert = set(map(tuple, C[(C.rule == rule) & (C.p_certified_sim >= 0.5)][["model", "cwe"]].values))
        pick = {"|".join(k): v for k, v in drafts.items()
                if not v["inconsistent"] and (v["model"], v["cwe"]) in cert and fam[v["prompt"]] not in qual}
        scan = G.scan_batch({k: v["code"] for k, v in pick.items()}, a.rules)
        elig = {k: v for k, v in pick.items() if not scan[k]}
        risky = [k for k, v in elig.items() if RISKY.search(strip_docs(v["code"]))]
        labels = pd.Series([v["label"] for v in elig.values()]).value_counts().to_dict()
        print(f"{rule}: {len(elig)} eligible drafts, test labels {labels}, with a risky call: {len(risky)}")


if __name__ == "__main__":
    main()
