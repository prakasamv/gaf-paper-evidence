#!/usr/bin/env bash
# One-time setup on your Mac for the GAF gate-in-the-loop pilot.
#   bash setup_mac.sh
# Creates .venv with the pinned scanners and fetches the pinned semgrep-rules.
# Installs nothing system-wide. Delete this folder to undo everything.
set -euo pipefail
cd "$(dirname "$0")"

RULES_COMMIT=bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3
PY="${PYTHON:-python3}"

if ! "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
  echo "Need Python 3.10 or newer (found: $("$PY" --version 2>&1))."
  echo "Install one, e.g.  brew install python@3.12  then run:  PYTHON=python3.12 bash setup_mac.sh"
  exit 1
fi

echo "[1/3] Creating .venv with pinned scanners (bandit 1.9.4, semgrep 1.79.0)"
"$PY" -m venv .venv
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -r requirements-mac.txt

echo "[2/3] Fetching semgrep-rules at ${RULES_COMMIT:0:7}"
if [ ! -d semgrep-rules/.git ]; then
  mkdir -p semgrep-rules
  git -C semgrep-rules init -q
  git -C semgrep-rules remote add origin https://github.com/semgrep/semgrep-rules.git
fi
git -C semgrep-rules fetch -q --depth 1 origin "$RULES_COMMIT"
git -C semgrep-rules checkout -q FETCH_HEAD

echo "[3/3] Checking Ollama"
if command -v ollama >/dev/null 2>&1; then
  echo "  ollama found: $(ollama --version 2>/dev/null | head -1)"
  echo "  If you have not pulled the models yet:  ollama pull qwen2.5-coder:7b && ollama pull deepseek-coder:6.7b-instruct"
else
  echo "  Ollama not found. Install it from https://ollama.com/download, open it once, then:"
  echo "    ollama pull qwen2.5-coder:7b && ollama pull deepseek-coder:6.7b-instruct"
fi
echo
echo "Setup done. Start the run with:"
echo "  .venv/bin/python run_loop.py --out ~/Downloads/gaf-loop-run"
