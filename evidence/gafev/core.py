"""Shared helpers: canonical hashing, atomic writes, CSV, time, findings."""
from __future__ import annotations

import base64
import csv
import hashlib
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SCOPE_KEYS = ("language", "repo_family", "agent_model", "feedback_mode", "scan_unit")
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
SCAI_TYPE = "https://in-toto.io/attestation/scai/v0.3"


class Refusal(SystemExit):
    """A check failed: the command stops with a non-zero exit and says why."""

    def __init__(self, *problems: str):
        self.problems = list(problems)
        super().__init__("refused:\n  " + "\n  ".join(problems))


def canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def sha(obj) -> str:
    return "sha256:" + hashlib.sha256(canon(obj).encode()).hexdigest()


def file_sha(path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load(path):
    return json.loads(Path(path).read_text())


def write_atomic(path, text: str):
    """Write the whole file or nothing: a crash leaves the previous version in place."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix="." + path.name + ".")
    with os.fdopen(fd, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def dump(obj, path):
    write_atomic(path, json.dumps(obj, indent=1) + "\n")


def read_csv(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def write_csv(rows, path, fields=None):
    fields = fields or (list(rows[0].keys()) if rows else ["empty"])
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def yes(v) -> bool:
    return str(v).strip().lower() in ("1", "yes", "y", "true")


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def ts(s: str) -> datetime:
    return datetime.fromisoformat(str(s).replace("Z", "+00:00"))


def iso(d: datetime) -> str:
    return d.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def cwe_num(c) -> int:
    return int(str(c).upper().replace("CWE-", ""))


def parse_findings(s) -> list[dict]:
    """'tool:rule:cwe1,cwe2;...' (the supplement's decisions format) -> finding dicts."""
    out = []
    for f in str(s or "").split(";"):
        if not f.strip():
            continue
        parts = f.split(":")
        out.append({"tool": parts[0], "rule_id": ":".join(parts[1:-1]),
                    "cwes": [int(x) for x in parts[-1].split(",") if x.strip().isdigit()]})
    return out


def statement(subject_name: str, subject_sha256: str, predicate_type: str, predicate: dict) -> dict:
    return {"_type": STATEMENT_TYPE, "subject": [{"name": subject_name, "digest": {"sha256": subject_sha256}}],
            "predicateType": predicate_type, "predicate": predicate}


def envelope_payload(path) -> dict:
    """Decode a DSSE envelope as written by `cosign verify-attestation --output-file` or `cosign attest`.

    This only decodes; the signature itself is checked by cosign in the protected deployment job (see
    evidence/deploy/). An envelope without signatures is refused here."""
    env = load(path)
    if env.get("payloadType") != "application/vnd.in-toto+json":
        raise Refusal(f"{Path(path).name}: not an in-toto DSSE envelope")
    if not env.get("signatures"):
        raise Refusal(f"{Path(path).name}: envelope carries no signature")
    st = json.loads(base64.b64decode(env["payload"]))
    if st.get("_type") != STATEMENT_TYPE:
        raise Refusal(f"{Path(path).name}: payload is not an in-toto Statement v1")
    return st


def make_envelope(st: dict, keyid: str = "unsigned-test") -> dict:
    """For tests and dry runs only: wrap a statement the way cosign does. The signature is a placeholder."""
    return {"payloadType": "application/vnd.in-toto+json",
            "payload": base64.b64encode(canon(st).encode()).decode(),
            "signatures": [{"keyid": keyid, "sig": "placeholder"}]}
