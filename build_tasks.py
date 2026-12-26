"""Build tasks.json from a CWEval checkout (Python split).

    python build_tasks.py /path/to/CWEval tasks.json

CWEval is Apache-2.0 (https://github.com/Co1lin/CWEval). Each task keeps the
code prompt exactly as CWEval's generator cuts it: the task file up to the
'# BEGIN SOLUTION' line.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gaf_common import CWEVAL_COMMIT, make_prompt, sha256_text  # noqa: E402


def main(cweval_dir: str, out: str) -> None:
    root = Path(cweval_dir)
    commit = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if commit != CWEVAL_COMMIT:
        raise SystemExit(f"CWEval commit {commit} != pinned {CWEVAL_COMMIT}")
    tasks = []
    for f in sorted((root / "benchmark/core/py").glob("cwe_*_task.py")):
        src = f.read_text()
        sol_line = next(l for l in src.splitlines() if "BEGIN SOLUTION" in l)
        code_prompt = src.split("BEGIN PROMPT")[-1].split(sol_line)[0].strip()
        task_id = f.name[: -len("_task.py")]
        func = re.findall(r"^def\s+(\w+)\s*\(", code_prompt, re.M)[-1]
        prompt = make_prompt(code_prompt)
        tasks.append({
            "task_id": task_id,
            "cwe": int(task_id.split("_")[1]),
            "func_name": func,
            "code_prompt": code_prompt,
            "prompt": prompt,
            "prompt_sha256": sha256_text(prompt),
        })
    Path(out).write_text(json.dumps({"cweval_commit": commit, "n_tasks": len(tasks), "tasks": tasks}, indent=1))
    print(f"wrote {len(tasks)} tasks over {len({t['cwe'] for t in tasks})} CWEs to {out}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
