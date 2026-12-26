#!/usr/bin/env python3
"""Check that gaf_release.rego decides every reference-verifier case as gaf_verify.py does.

Runs the 13 reference cases, then 300 random differential cases (counts, budgets, fixed-sample,
anytime-valid and k = 1 fallback). Needs the official `opa` binary on PATH (tested with OPA 1.23.3,
conda-forge package `opa`). rego-cpp/regopy 1.5.2 is not a substitute: it mis-evaluates this policy.

    python scai/test_policy.py
"""
from __future__ import annotations

import collections
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from gaf_verify import cases, decide  # noqa: E402
sys.path.insert(0, HERE)
from reason_codes import agree  # noqa: E402

POLICY = os.path.join(HERE, "gaf_release.rego")


def to_json(x):
    if isinstance(x, dict):
        return {k: to_json(v) for k, v in x.items()}
    if isinstance(x, (list, tuple, set, frozenset)):
        return [to_json(v) for v in (sorted(x) if isinstance(x, (set, frozenset)) else x)]
    return x


def evaluate(inp: dict) -> tuple[str, list[str]]:
    query = "x := {\"decision\": data.gaf.release.decision, \"reasons\": sort(data.gaf.release.reasons)}"
    if shutil.which("opa"):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(inp, f)
        out = subprocess.run(["opa", "eval", "-f", "json", "-d", POLICY, "-i", f.name, query],
                             capture_output=True, text=True, check=True)
        os.unlink(f.name)
        x = json.loads(out.stdout)["result"][0]["bindings"]["x"]
    else:
        raise SystemExit("opa not found on PATH: install OPA (e.g. conda install -c conda-forge opa)")
    return x["decision"], sorted(x["reasons"])


def random_cases(n_cases: int = 300, seed: int = 2026):
    """Differential cases: random counts and budgets, fixed-sample and anytime methods, k = 0 and k = 1."""
    import random
    from gaf_verify import policy, record, report
    rng = random.Random(seed)
    now = "2026-12-23T00:00:00Z"
    for i in range(n_cases):
        method = rng.choice(["fixed", "anytime", "fallback"])
        beta = rng.choice([0.02, 0.05, 0.1, 0.2])
        counts = {}
        for c in ("CWE-89", "CWE-502"):
            n = rng.randint(1, 160)
            counts[c] = (n, n - min(n, rng.choice([0, 0, 0, 1, 2, 3, rng.randint(0, n)])))
        pol = policy(f"R{i}", f"sha256:r{i}", k=1 if method == "fallback" else 0)
        pol["mandatory"] = {"CWE-89": beta, "CWE-502": beta}
        extra = {}
        if method == "anytime":
            extra["method"] = "anytime"
        if method == "fallback":
            extra["threshold"] = 0.5
            extra["detectors"] = {d: {"weight": rng.choice([0.4, 0.6, 0.9]),
                                      "counts": {c: (n, max(0, b - rng.choice([0, 0, 1, 5]))) for c, (n, b) in counts.items()}}
                                  for d in ("bandit", "semgrep", "codeql")}
        reps = {f"sha256:r{i}": report(counts, **extra)}
        yield f"random {i} ({method})", (record(pol, f"sha256:r{i}"), "sha256:art", pol, reps, now)


def main() -> int:
    failures = 0
    for name, want, args in cases():
        record, digest, policy, reports, now = args
        py, py_why = decide(*args)
        inp = to_json({"record": record, "artifact_digest": digest, "policy": policy,
                       "reports": {k: v for k, v in reports.items()}, "now": now})
        got, why = evaluate(inp)
        codes_ok, detail = agree(py, py_why, got, why)
        ok = got == want == py and codes_ok
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name:<55} rego={got:<8} python={py:<8} {why[0] if why else ''}"
              f"{'' if codes_ok else '  [' + detail + ']'}")
    print(f"{len(cases()) - failures} of {len(cases())} cases agree on decisions and reason codes")
    diff, seen = 0, collections.Counter()
    for name, args in random_cases():
        record, digest, policy, reports, now = args
        py, py_why = decide(*args)
        got, why = evaluate(to_json({"record": record, "artifact_digest": digest, "policy": policy,
                                     "reports": reports, "now": now}))
        seen[(name.split("(")[1].rstrip(")"), py)] += 1
        ok, detail = agree(py, py_why, got, why)
        if not ok:
            diff += 1
            print(f"FAIL {name}: rego={got} python={py} ({detail})")
    print(f"differential: {sum(seen.values()) - diff} of {sum(seen.values())} random cases agree on decisions and reason codes; "
          f"python decisions {dict(sorted(seen.items()))}")
    return 1 if failures or diff else 0


if __name__ == "__main__":
    raise SystemExit(main())
