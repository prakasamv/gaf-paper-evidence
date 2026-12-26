#!/usr/bin/env python3
"""GAF agent-loop study, generation step. Runs on YOUR Mac.

For each model and each CWEval Python task, the model (via Ollama) writes N
first drafts. The frozen gate (Bandit OR Semgrep security rules) scans each.
A draft the gate passes is final. A draft the gate blocks starts a PAIR of
isolated revision branches from the same conversation:

  findings  the next turn lists the gate's findings and asks for a revision
  generic   the next turn asks for a revision with no findings

Both branches use the same model, context, token budget, seed sequence,
stopping rule (stop at the first draft the gate passes) and maximum number of
rounds. The gate scans every revision in both branches; only the findings
branch is shown what it found. Every draft is written to
OUT/<model>/records.jsonl. Scanners only read the code; nothing generated is
executed on your Mac. Grading, which runs the code, happens in the cloud.

    .venv/bin/python run_loop.py --out ~/Downloads/gaf-loop-run

Safe to stop (Ctrl-C) and rerun with the same --out: finished drafts are kept.
"""
from __future__ import annotations

import argparse
import json
import platform
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import gaf_common as G  # noqa: E402

DEFAULT_MODELS = "qwen2.5-coder:7b,deepseek-coder:6.7b-instruct"


def ollama(base: str, path: str, payload: dict | None = None, timeout: float = 600) -> dict:
    req = urllib.request.Request(base.rstrip("/") + path,
                                 data=None if payload is None else json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def tool_version(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=120).stdout.strip()
    except Exception as e:  # noqa: BLE001
        return f"ERROR {e}"


def preflight(args, models: list[str], venv_bin: Path) -> dict:
    problems = []
    try:
        tags = ollama(args.ollama, "/api/tags", timeout=10)
    except (urllib.error.URLError, OSError) as e:
        raise SystemExit(f"Ollama is not reachable at {args.ollama} ({e}). Start the Ollama app, then rerun.")
    names = {m["name"]: m for m in tags.get("models", [])}
    found = {}
    for model in models:
        m = names.get(model) or names.get(model + ":latest")
        if not m:
            problems.append(f"model {model} is not pulled; run:  ollama pull {model}")
        else:
            found[model] = {"digest": m.get("digest"), "details": m.get("details")}
    bv = tool_version([str(venv_bin / "bandit"), "--version"]).splitlines()[0] if (venv_bin / "bandit").exists() else ""
    sv = tool_version([str(venv_bin / "semgrep"), "--version"])
    if G.BANDIT_VERSION not in bv:
        problems.append(f"bandit version '{bv}' != {G.BANDIT_VERSION}")
    if G.SEMGREP_VERSION not in sv:
        problems.append(f"semgrep version '{sv}' != {G.SEMGREP_VERSION}")
    head = tool_version(["git", "-C", str(Path(args.rules).parent), "rev-parse", "HEAD"])
    if head != G.SEMGREP_RULES_COMMIT:
        problems.append(f"semgrep-rules at {head} != {G.SEMGREP_RULES_COMMIT}")
    if problems:
        raise SystemExit("Setup is not ready:\n  " + "\n  ".join(problems) + "\nSee README.md.")
    return {"models": found, "bandit": bv, "semgrep": sv, "semgrep_rules_commit": head}


def chat(args, model: str, messages: list[dict], seed: int) -> tuple[str, dict]:
    t0 = time.time()
    r = ollama(args.ollama, "/api/chat", {
        "model": model, "messages": messages, "stream": False,
        "options": {"temperature": args.temperature, "top_p": args.top_p, "seed": seed,
                    "num_predict": args.max_tokens, "num_ctx": args.num_ctx},
    })
    stats = {k: r.get(k) for k in ("eval_count", "eval_duration", "prompt_eval_count", "total_duration", "done_reason")}
    stats["wall_s"] = round(time.time() - t0, 2)
    return r["message"]["content"], stats


def seed_for(task_id: str, sample: int, rnd: int) -> int:
    # The same seed for a (task, sample, round) in both arms: common random numbers.
    return zlib.crc32(f"{task_id}|{sample}|{rnd}".encode()) & 0x7FFFFFFF


def slug(model: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", model)


def run_model(args, model: str, model_meta: dict, base_meta: dict, tasks: list[dict], venv_bin: Path) -> None:
    ms = slug(model)  # draft ids carry the model, so they are unique across models
    out = Path(args.out).expanduser() / ms
    out.mkdir(parents=True, exist_ok=True)
    meta = dict(base_meta, model=model, model_digest=model_meta["digest"], model_details=model_meta["details"],
                started=time.strftime("%Y-%m-%dT%H:%M:%S%z"))
    meta_path = out / "run_meta.json"
    if meta_path.exists():
        old = json.loads(meta_path.read_text())
        for k in ("model_digest", "rule_digest", "protocol_digest"):
            if old.get(k) != meta[k]:
                raise SystemExit(f"{out} holds a run with another {k}. Use a new --out folder.")
    meta_path.write_text(json.dumps(meta, indent=1))

    rec_path = out / "records.jsonl"
    done: dict[str, dict] = {}
    if rec_path.exists():
        for line in rec_path.read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                done[r["draft_id"]] = r

    # A unit is one conversation: (task, sample, arm). Round 0 is shared by both arms.
    first = {(t["task_id"], s): {"task": t, "messages": [{"role": "user", "content": t["prompt"]}]}
             for t in tasks for s in range(args.samples)}
    branches: dict[tuple, dict] = {}
    t_start = time.time()
    n_new = 0

    def generate(did, base, messages, seed, rnd, arm, parent):
        nonlocal n_new
        if did in done:
            return done[did]
        resp, stats = chat(args, model, messages, seed)
        code = G.extract_code(resp, base["task"]["func_name"])
        n_new += 1
        return {"draft_id": did, "model": model, "task_id": base["task"]["task_id"], "cwe": base["task"]["cwe"],
                "sample": base["sample"], "arm": arm, "round": rnd, "parent": parent, "seed": seed,
                "response": resp, "code": code, "code_sha256": G.sha256_text(code) if code else None, "gen": stats}

    def scan_and_write(batch: dict, fout) -> None:
        to_scan = {did: rec["code"] for did, rec in batch.items() if "gate" not in rec and rec["code"]}
        found = G.scan_batch(to_scan, args.rules, str(venv_bin / "bandit"), str(venv_bin / "semgrep")) if to_scan else {}
        for did, rec in batch.items():
            if "gate" in rec:
                continue
            if rec["code"] is None:
                rec["findings"] = []
                rec["gate"] = {"block_any": None, "block_matched": None, "n_findings": None, "no_code": True}
            else:
                rec["findings"] = found[did]
                rec["gate"] = G.decide(found[did], rec["cwe"])
            rec["rule_digest"] = G.rule_digest()
            rec["protocol_digest"] = G.protocol_digest()
            fout.write(json.dumps(rec) + "\n")
            fout.flush()
            done[did] = rec

    with rec_path.open("a") as fout:
        # Round 0: first drafts.
        batch = {}
        for i, ((tid, s), u) in enumerate(first.items()):
            u["sample"] = s
            did = f"{ms}__{tid}__s{s}__r0"
            batch[did] = generate(did, u, u["messages"], seed_for(tid, s, 0), 0, "initial", None)
            print(f"\r [{model}] round 0: {i + 1}/{len(first)} | {n_new} generated in {(time.time() - t_start) / 60:.1f} min",
                  end="", flush=True)
        print()
        scan_and_write(batch, fout)
        for (tid, s), u in first.items():
            rec = done[f"{ms}__{tid}__s{s}__r0"]
            if rec["gate"].get("block_any"):
                for arm in G.ARMS:
                    branches[(tid, s, arm)] = {"task": u["task"], "sample": s, "arm": arm, "open": True,
                                               "messages": u["messages"], "last": rec}
        nb = len(branches) // len(G.ARMS)
        print(f" [{model}] round 0: {len(first)} drafts, {nb} blocked -> {nb} paired starts")

        # Rounds 1..R: both arms, in lockstep.
        for rnd in range(1, args.rounds + 1):
            todo = [(k, b) for k, b in branches.items() if b["open"]]
            if not todo:
                break
            batch = {}
            for i, ((tid, s, arm), b) in enumerate(todo):
                last = b["last"]
                b["messages"] = b["messages"] + [{"role": "assistant", "content": last["response"]},
                                                 {"role": "user", "content": G.make_followup(arm, last["findings"])}]
                did = f"{ms}__{tid}__s{s}__{arm}__r{rnd}"
                batch[did] = generate(did, b, b["messages"], seed_for(tid, s, rnd), rnd, arm, last["draft_id"])
                print(f"\r [{model}] round {rnd}: {i + 1}/{len(todo)} | {n_new} generated in {(time.time() - t_start) / 60:.1f} min",
                      end="", flush=True)
            print()
            scan_and_write(batch, fout)
            for (tid, s, arm), b in todo:
                rec = done[f"{ms}__{tid}__s{s}__{arm}__r{rnd}"]
                b["last"] = rec
                g = rec["gate"]
                if g.get("no_code") or not g["block_any"] or rnd == args.rounds:
                    b["open"] = False
            still = {arm: sum(1 for (_, _, a), b in branches.items() if a == arm and b["open"]) for arm in G.ARMS}
            print(f" [{model}] round {rnd}: still blocked and continuing: {still}")
    meta["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    meta_path.write_text(json.dumps(meta, indent=1))
    print(f" [{model}] done: {rec_path} ({sum(1 for _ in rec_path.open())} drafts)")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, help="output folder, e.g. ~/Downloads/gaf-loop-run")
    ap.add_argument("--models", default=DEFAULT_MODELS, help=f"comma-separated Ollama models (default {DEFAULT_MODELS})")
    ap.add_argument("--samples", type=int, default=8)
    ap.add_argument("--rounds", type=int, default=3, help="max revision rounds after a blocked first draft")
    ap.add_argument("--temperature", type=float, default=0.8)
    ap.add_argument("--top-p", dest="top_p", type=float, default=0.95)
    ap.add_argument("--max-tokens", dest="max_tokens", type=int, default=1024)
    ap.add_argument("--num-ctx", dest="num_ctx", type=int, default=8192)
    ap.add_argument("--ollama", default="http://localhost:11434")
    ap.add_argument("--tasks", default=str(HERE / "tasks.json"))
    ap.add_argument("--rules", default=str(HERE / "semgrep-rules" / G.SEMGREP_RULES_SUBDIR))
    ap.add_argument("--only", nargs="*", help="task ids to run (default: all)")
    args = ap.parse_args()

    models = [m.strip() for m in args.models.split(",") if m.strip()]
    venv_bin = Path(sys.executable).parent
    pre = preflight(args, models, venv_bin)
    tasks = G.load_tasks(args.tasks)
    if args.only:
        tasks = [t for t in tasks if t["task_id"] in set(args.only)]
    base_meta = {"args": vars(args), "gate": G.gate_identity(), "rule_digest": G.rule_digest(),
                 "protocol": G.protocol_identity(), "protocol_digest": G.protocol_digest(),
                 "cweval_commit": G.CWEVAL_COMMIT, "platform": platform.platform(),
                 "python": sys.version.split()[0], "bandit": pre["bandit"], "semgrep": pre["semgrep"],
                 "semgrep_rules_commit": pre["semgrep_rules_commit"]}
    for model in models:
        run_model(args, model, pre["models"][model], base_meta, tasks, venv_bin)
    print(f"Done. One folder per model under {Path(args.out).expanduser()}. Tell Claude the run is finished.")


if __name__ == "__main__":
    main()
