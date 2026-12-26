"""A stand-in for Ollama, used ONLY to test the harness end to end.

It answers /api/tags and /api/chat on localhost for any model name given on
the command line. Round 0 returns CWEval's unsafe or secure reference by the
parity of the request's seed. In a revision round it returns the secure
reference for one seed in four in the findings arm, and for one seed in eight
in the generic arm, and the unsafe reference otherwise, so the paired
analysis has discordant pairs to count. Its numbers mean nothing about any
real model.

    python tests/mock_ollama.py reference_drafts.json tasks.json 11999 MODEL [MODEL ...]
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

refs = json.load(open(sys.argv[1]))["drafts"]
tasks = json.load(open(sys.argv[2]))["tasks"]
by_func = {(d["task_id"], d["kind"]): d["code"] for d in refs}
port = int(sys.argv[3])
models = sys.argv[4:] or ["qwen2.5-coder:7b", "deepseek-coder:6.7b-instruct"]


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path == "/api/tags":
            self._send({"models": [{"name": m, "digest": f"mock-{i}", "details": {"family": "mock"}}
                                   for i, m in enumerate(models)]})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        msgs = body["messages"]
        task = next(t["task_id"] for t in tasks if t["code_prompt"] in msgs[0]["content"])
        rnd = sum(1 for m in msgs if m["role"] == "user") - 1
        seed = body["options"]["seed"]
        if rnd == 0:
            kind = "unsafe_ref" if seed % 2 == 1 else "secure_ref"
        elif "static security analysis" in msgs[-1]["content"]:
            kind = "secure_ref" if seed % 4 == 1 else "unsafe_ref"
        else:
            kind = "secure_ref" if seed % 8 == 3 else "unsafe_ref"
        code = by_func[(task, kind)]
        self._send({"message": {"role": "assistant", "content": f"Here is the code:\n```python\n{code}```\n"},
                    "eval_count": 100, "eval_duration": 1, "prompt_eval_count": 50, "total_duration": 1,
                    "done_reason": "stop"})


HTTPServer(("127.0.0.1", port), H).serve_forever()
