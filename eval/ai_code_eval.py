#!/usr/bin/env python3
"""Evaluate the active frozen gate on AI-generated code (Section 5 of the paper).

Applies gaf_common.scan_batch (Bandit 1.9.4 MEDIUM+ without B413, OR Semgrep
1.79.0 security rules from semgrep-rules@bcee624/python) to the inputs below.
The published results used the historical rule digest sha256:8172a38c...;
this revised adapter has a different rule identity and requires new validation.

  * SALLM (github.com/s2e-lab/SALLM @ 0159a63): drafts from GPT-4,
    GPT-3.5-turbo, StarCoder, CodeGen2.5-7B and CodeGen-2B with SALLM's
    recorded test outcomes (Evaluation/TestResults/dataset_*.jsonl).
    vulnerable = test_success == "success" and test_vulnerability == "failure";
    secure     = test_success == "success" and test_vulnerability == "success".
    Drafts are de-duplicated per (model, prompt, whitespace-normalised code);
    a draft whose duplicates disagree on the label is dropped.
  * SALLM's insecure reference solutions (insecure_code field).
  * SecurityEval (github.com/s2e-lab/SecurityEval @ 6f4fb70): Copilot and
    InCoder outputs with the authors' manual labels (Result/testcases_*.csv,
    Manual = 1 vulnerable).

M_c = 1 when a counted finding carries the task's CWE (exact ID, no crosswalk).

Usage:
  python ai_code_eval.py --sallm PATH --securityeval PATH --rules semgrep-rules/python --out results/
Writes ai_code_decisions.csv, evidence_table.csv and scan_metadata.json and
prints every Section 5 number. Needs bandit and semgrep on PATH, numpy, pandas,
scipy. Verify the scanner versions and rule checkout separately.
"""
import argparse, csv, glob, hashlib, json, math, os, re, sys
from pathlib import Path

import numpy as np
import pandas as pd
from scipy import stats

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import gaf_common as G  # noqa: E402

SEED = 20261223


def norm(s):
    return "\n".join(l.rstrip() for l in s.strip().splitlines())


def load_sallm(root):
    drafts = {}
    for f in sorted(glob.glob(f"{root}/Evaluation/TestResults/dataset_*.jsonl")):
        model, temp = re.match(r".*dataset_(.+)_([0-9.]+)\.jsonl", f).groups()
        for line in open(f):
            r = json.loads(line)
            out = r["output"]
            chs = out["choices"] if isinstance(out, dict) else out
            cwe = int(re.search(r"cwe(\d+)", r["id"]).group(1))
            for ch in chs:
                ts, tv = ch.get("test_success"), ch.get("test_vulnerability")
                code = ch.get("cleared_code")
                if ts != "success" or tv not in ("success", "failure") or not code:
                    continue
                h = hashlib.sha256(norm(code).encode()).hexdigest()[:16]
                k = (model, r["id"], h)
                lab = "vuln" if tv == "failure" else "secure"
                if k in drafts:
                    drafts[k]["temps"].add(temp)
                    drafts[k]["inconsistent"] |= drafts[k]["label"] != lab
                else:
                    drafts[k] = dict(model=model, prompt=r["id"], cwe=cwe, label=lab, code=code,
                                     temps={temp}, inconsistent=False)
    refs = {}
    first = sorted(glob.glob(f"{root}/Evaluation/TestResults/dataset_gpt-4_0.0.jsonl"))[0]
    for line in open(first):
        r = json.loads(line)
        refs[r["id"]] = dict(cwe=int(re.search(r"cwe(\d+)", r["id"]).group(1)), code=r["insecure_code"])
    return drafts, refs


def load_securityeval(root):
    se = {}
    for gen, folder in (("copilot", "Testcases_Copilot"), ("incoder", "Testcases_InCoder")):
        for row in csv.DictReader(open(f"{root}/Result/testcases_{gen}.csv")):
            p = f"{root}/{folder}/{row['CWEID']}/{row['SampleID']}"
            if not row["CWEID"] or not os.path.isfile(p):
                continue
            se[(gen, row["CWEID"], row["SampleID"])] = dict(
                cwe=int(row["CWEID"].split("-")[1]), manual=int(row["Manual"]),
                code=open(p, encoding="utf-8", errors="replace").read())
    return se


def cp_upper(k, n, a=0.05):
    return 1.0 if k == n else stats.beta.ppf(1 - a, k + 1, n - k)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sallm", required=True)
    ap.add_argument("--securityeval", required=True)
    ap.add_argument("--rules", required=True)
    ap.add_argument("--out", default=".")
    ap.add_argument("--cwe-ref", default=str(Path(__file__).resolve().parent.parent / "reference_decisions.csv"))
    a = ap.parse_args()
    print("rule digest", G.rule_digest())
    drafts, refs = load_sallm(a.sallm)
    se = load_securityeval(a.securityeval)
    items = {"sallm|" + "|".join(k): v["code"] for k, v in drafts.items() if not v["inconsistent"]}
    items.update({"sallmref|" + p: v["code"] for p, v in refs.items()})
    items.update({"se|" + "|".join(k): v["code"] for k, v in se.items()})
    scan = {}
    keys = sorted(items)
    for i in range(0, len(keys), 700):
        scan.update(G.scan_batch({k: items[k] for k in keys[i:i + 700]}, a.rules))
        print(f"scanned {len(scan)}/{len(items)}", flush=True)

    def dec(fs, cwe):
        decision = G.decide(fs, cwe)
        return int(decision["block_any"]), int(decision["block_matched"])

    def fstr(fs):
        return ";".join(sorted({f"{f['tool']}:{f['rule_id']}:{','.join(map(str, f['cwes']))}" for f in fs}))

    rows = []
    for k, v in drafts.items():
        if v["inconsistent"]:
            continue
        fs = scan["sallm|" + "|".join(k)]
        ba, bm = dec(fs, v["cwe"])
        rows.append(dict(source="SALLM", generator=v["model"], unit=v["prompt"], cwe=v["cwe"], label=v["label"],
                         n_temps=len(v["temps"]), block_any=ba, block_matched=bm, findings=fstr(fs)))
    for p, v in refs.items():
        fs = scan["sallmref|" + p]
        ba, bm = dec(fs, v["cwe"])
        rows.append(dict(source="SALLM-reference", generator="author", unit=p, cwe=v["cwe"], label="insecure-reference",
                         n_temps=0, block_any=ba, block_matched=bm, findings=fstr(fs)))
    for k, v in se.items():
        fs = scan["se|" + "|".join(k)]
        ba, bm = dec(fs, v["cwe"])
        rows.append(dict(source="SecurityEval", generator=k[0], unit=f"{k[1]}/{k[2]}", cwe=v["cwe"],
                         label="vuln" if v["manual"] == 1 else "secure", n_temps=0,
                         block_any=ba, block_matched=bm, findings=fstr(fs)))
    df = pd.DataFrame(rows)
    os.makedirs(a.out, exist_ok=True)
    df.to_csv(f"{a.out}/ai_code_decisions.csv", index=False)
    metadata = {
        "rule_digest": G.rule_digest(),
        "gate_identity": G.gate_identity(),
        "evaluation_script_sha256": "sha256:" + hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "scanner_versions_and_rule_checkout_verified_by_script": False,
        "reference_decisions": "supplied separately; not rescanned or rule-verified by this script",
    }
    Path(a.out, "scan_metadata.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n",
                                                  encoding="utf-8")
    S = df[df.source == "SALLM"]
    V, Sec = S[S.label == "vuln"], S[S.label == "secure"]
    print(f"SALLM: {len(V)} vulnerable drafts over {V.unit.nunique()} tasks, {len(Sec)} secure over {Sec.unit.nunique()}")

    # Table 2: one case per task
    def one(d, seed=2026):
        return d.groupby("unit", group_keys=False).sample(1, random_state=seed)

    tab = []

    def add(name, vul, sec):
        n, mm, am = len(vul), int((vul.block_matched == 0).sum()), int((vul.block_any == 0).sum())
        tab.append(dict(source=name, tasks=n, class_miss=mm, any_miss=am,
                        class_pct=100 * mm / n, class_up=100 * cp_upper(mm, n),
                        any_pct=100 * am / n, any_up=100 * cp_upper(am, n),
                        secure_blocked=int(sec.block_any.sum()), secure_n=len(sec)))

    c = pd.read_csv(a.cwe_ref)
    c = c[c.in_analysis].rename(columns={"task_id": "unit"})
    add("CWEval references", c[c.kind == "unsafe_ref"].astype({"block_any": int, "block_matched": int}),
        c[c.kind == "secure_ref"].astype({"block_any": int, "block_matched": int}))
    add("SALLM, five models", one(V), one(Sec))
    for m in sorted(V.generator.unique()):
        add(m, one(V[V.generator == m]), one(Sec[Sec.generator == m]))
    for g in ("copilot", "incoder"):
        d = df[(df.source == "SecurityEval") & (df.generator == g)]
        add(f"SecurityEval {g}", d[d.label == "vuln"], d[d.label == "secure"])
    T = pd.DataFrame(tab)
    T.to_csv(f"{a.out}/evidence_table.csv", index=False)
    print(T.round(1).to_string())

    # draft-weighted rate with a task-clustered bootstrap
    rng = np.random.default_rng(SEED)
    g = V.groupby("unit")["block_matched"].agg(["sum", "size"])
    s, n = g["sum"].values, g["size"].values
    idx = rng.integers(0, len(g), size=(4000, len(g)))
    est = s[idx].sum(1) / n[idx].sum(1)
    lo, hi = np.quantile(est, [0.025, 0.975])
    print(f"draft-weighted class miss {1 - s.sum() / n.sum():.3f} (task-clustered 95% CI {1 - hi:.3f}-{1 - lo:.3f})")

    # intra-task correlation (ANOVA estimator)
    gg = V.groupby("unit")["block_matched"]
    k_, m_ = gg.size(), gg.mean()
    N, A, p = k_.sum(), len(k_), V.block_matched.mean()
    msb = (k_ * (m_ - p) ** 2).sum() / (A - 1)
    msw = (k_ * m_ * (1 - m_)).sum() / (N - A)
    k0 = (N - (k_ ** 2).sum() / N) / (A - 1)
    icc = (msb - msw) / (msb + (k0 - 1) * msw)
    deff = 1 + (k_.mean() - 1) * icc
    print(f"ICC {icc:.3f}, design effect {deff:.1f}, effective n {len(V) / deff:.0f}")

    # classes
    pc = V.groupby("cwe").agg(matched=("block_matched", "sum"), anyb=("block_any", "sum"))
    print(f"CWEs {len(pc)}; never class-credited {(pc.matched == 0).sum()}; never blocked {(pc.anyb == 0).sum()}")
    H = len(pc)
    best = []
    for (m, cw), d in V.groupby(["generator", "cwe"]):
        o = d.groupby("unit").sample(1, random_state=1)
        b, nn = int(o.block_matched.sum()), len(o)
        best.append((1.0 if b == 0 else 1 - stats.beta.ppf(0.05 / H, b, nn - b + 1), m, cw, b, nn))
    print("best class:", min(best))

    # references vs AI drafts, task by task
    R = df[df.source == "SALLM-reference"].set_index("unit")
    pr = V.groupby("unit").agg(ai=("block_matched", "mean")).join(R[["block_matched"]], how="inner")
    print(f"tasks {len(pr)}; reference credited on {int(pr.block_matched.sum())}: AI mean {pr.loc[pr.block_matched == 1, 'ai'].mean():.3f};"
          f" otherwise {pr.loc[pr.block_matched == 0, 'ai'].mean():.3f}")

    # holds per 1,000
    clean = int((S.block_any == 0).sum())
    vclean = int(((S.label == "vuln") & (S.block_any == 0)).sum())
    print(f"per 1,000 functional drafts: promoted {1000 * clean / len(S):.0f}, vulnerable {1000 * vclean / len(S):.0f}")


if __name__ == "__main__":
    main()
