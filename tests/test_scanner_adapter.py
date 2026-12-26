"""Scanner failures must never be treated as clean drafts."""

import importlib.util
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import gaf_common as G  # noqa: E402


def bandit_output(results=None):
    return {"results": results or [], "errors": [], "metrics": {"./d00000.py": {}, "_totals": {}}}


def semgrep_output(results=None):
    return {"results": results or [], "errors": [], "paths": {"scanned": ["d00000.py"]}, "skipped_rules": []}


def response(output, rc=0):
    return rc, json.dumps(output), ""


def scan_with(bandit, semgrep):
    with patch.object(G, "_run", side_effect=[bandit, semgrep]):
        return G.scan_batch({"sample": "value = 1\n"}, "/unused")


class ScannerAdapterTests(unittest.TestCase):
    def test_scanner_failures_and_reported_errors_fail_closed(self):
        broken_bandit = bandit_output()
        broken_bandit["errors"] = [{"reason": "parse error"}]
        broken_semgrep = semgrep_output()
        broken_semgrep["errors"] = [{"message": "rule error"}]
        cases = [
            ("bandit exit", response(bandit_output(), 2), response(semgrep_output())),
            ("semgrep exit", response(bandit_output()), response(semgrep_output(), 2)),
            ("bandit errors", response(broken_bandit), response(semgrep_output())),
            ("semgrep errors", response(bandit_output()), response(broken_semgrep)),
            ("bandit malformed", (0, "{", ""), response(semgrep_output())),
            ("semgrep malformed", response(bandit_output()), (0, "{", "")),
            ("bandit exit 1 without findings", response(bandit_output(), 1), response(semgrep_output())),
        ]
        for name, bandit, semgrep in cases:
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                scan_with(bandit, semgrep)

    def test_incomplete_or_skipped_targets_fail_closed(self):
        missing_bandit = bandit_output()
        missing_bandit["metrics"] = {"_totals": {}}
        missing_semgrep = semgrep_output()
        missing_semgrep["paths"]["scanned"] = []
        skipped_semgrep = semgrep_output()
        skipped_semgrep["paths"]["skipped"] = [{"path": "d00000.py", "reason": "parse error"}]
        skipped_rule = semgrep_output()
        skipped_rule["skipped_rules"] = [{"rule_id": "python.security.test"}]
        missing_rule_status = semgrep_output()
        del missing_rule_status["skipped_rules"]
        duplicate_semgrep = semgrep_output()
        duplicate_semgrep["paths"]["scanned"].append("d00000.py")
        missing_results = semgrep_output()
        del missing_results["results"]
        cases = [
            ("bandit missing target", response(missing_bandit), response(semgrep_output())),
            ("semgrep missing target", response(bandit_output()), response(missing_semgrep)),
            ("semgrep skipped target", response(bandit_output()), response(skipped_semgrep)),
            ("semgrep skipped rule", response(bandit_output()), response(skipped_rule)),
            ("semgrep missing rule status", response(bandit_output()), response(missing_rule_status)),
            ("semgrep duplicate target", response(bandit_output()), response(duplicate_semgrep)),
            ("semgrep missing results", response(bandit_output()), response(missing_results)),
        ]
        for name, bandit, semgrep in cases:
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                scan_with(bandit, semgrep)

    def test_unknown_finding_target_and_missing_severity_fail_closed(self):
        for filename in ("other.py", "../other/d00000.py"):
            finding = {"filename": filename, "issue_severity": "LOW", "issue_confidence": "LOW",
                       "test_id": "B000"}
            with self.subTest(filename=filename), self.assertRaises(RuntimeError):
                scan_with(response(bandit_output([finding]), 1), response(semgrep_output()))
        finding = {"path": "d00000.py", "check_id": "python.security.test",
                   "extra": {}, "start": {"line": 1}}
        with self.assertRaises(RuntimeError):
            scan_with(response(bandit_output()), response(semgrep_output([finding])))
        finding["path"] = "../other/d00000.py"
        finding["extra"]["severity"] = "ERROR"
        with self.assertRaises(RuntimeError):
            scan_with(response(bandit_output()), response(semgrep_output([finding])))

    def test_complete_clean_scans_are_accepted(self):
        self.assertEqual(scan_with(response(bandit_output()), response(semgrep_output())),
                         {"sample": []})
        with patch.object(G, "_run") as scanner:
            self.assertEqual(G.scan_batch({}, "/unused"), {})
            scanner.assert_not_called()

    def test_bandit_exit_one_with_findings_preserves_decisions(self):
        bandit = {"filename": "./d00000.py", "issue_severity": "HIGH", "issue_confidence": "HIGH",
                  "test_id": "B001", "issue_cwe": {"id": 78}, "line_number": 3, "issue_text": "unsafe"}
        semgrep = {"path": "d00000.py", "check_id": "python.test.security.injection",
                   "extra": {"severity": "ERROR", "metadata": {"cwe": ["CWE-78"]}, "message": "unsafe"},
                   "start": {"line": 2}}
        findings = scan_with(response(bandit_output([bandit]), 1),
                             response(semgrep_output([semgrep])))["sample"]
        self.assertEqual([f["tool"] for f in findings], ["semgrep", "bandit"])
        self.assertEqual(G.decide(findings, 78),
                         {"block_any": True, "block_matched": True, "n_findings": 2})

    def test_rule_identity_binds_adapter_but_not_prompt(self):
        source = (ROOT / "gaf_common.py").read_text(encoding="utf-8")
        original_digest = G.rule_digest()
        prompt = ("Synthetic template: {code_prompt}", "Synthetic instruction")
        self.assertNotEqual(
            original_digest,
            "sha256:8172a38ccf5e31fcbc670d5d40811d7ef67c64763274ef043d2f80b1503f3cb8",
        )

        def variant(old, new):
            changed = source.replace(old, new, 1)
            self.assertNotEqual(changed, source)
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp, "gaf_variant.py")
                path.write_text(changed, encoding="utf-8")
                spec = importlib.util.spec_from_file_location("gaf_variant", path)
                self.assertIsNotNone(spec)
                self.assertIsNotNone(spec.loader)
                module = importlib.util.module_from_spec(spec)
                sys.modules[spec.name] = module
                try:
                    spec.loader.exec_module(module)
                    with patch.object(module, "load_study_prompt", return_value=prompt):
                        return module.rule_digest(), module.protocol_digest()
                finally:
                    del sys.modules[spec.name]

        adapter_digest, _ = variant('"""Scan many drafts at once.', '"""Changed adapter: scan many drafts.')
        helper_digest, _ = variant("if rc not in allowed_codes:", "if rc not in allowed_codes:  # changed")
        prompt_digest, changed_protocol = variant(
            "A static security analysis of your implementation reported these findings:",
            "A static analysis reported these findings:",
        )
        self.assertNotEqual(adapter_digest, original_digest)
        self.assertNotEqual(helper_digest, original_digest)
        self.assertEqual(prompt_digest, original_digest)
        with patch.object(G, "load_study_prompt", return_value=prompt):
            self.assertNotEqual(changed_protocol, G.protocol_digest())


class StudyPromptTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "prompt.json"
        environment = patch.dict(os.environ, {"GAF_DIRECT_PROMPT_FILE": str(self.path)})
        environment.start()
        self.addCleanup(environment.stop)
        self.instruction = "Synthetic Python instruction: "
        pin = patch.object(
            G, "PYTHON_INSTRUCTION_SHA256",
            hashlib.sha256(self.instruction.encode("utf-8")).hexdigest(),
        )
        pin.start()
        self.addCleanup(pin.stop)
        G.load_study_prompt.cache_clear()
        self.addCleanup(G.load_study_prompt.cache_clear)

    def write_prompt(self, template="Synthetic {lang}: {lang_instr}{code_prompt}", instruction=None):
        self.path.write_text(json.dumps({
            "direct_prompt": template,
            "lang_instr_py": self.instruction if instruction is None else instruction,
        }), encoding="utf-8")

    def test_external_prompt_is_frozen_for_the_process(self):
        self.write_prompt()
        original_digest = G.protocol_digest()
        self.assertEqual(G.make_prompt("example"), "Synthetic py: Synthetic Python instruction: example")
        self.write_prompt("Changed {lang}: {lang_instr}{code_prompt}")
        self.assertEqual(G.protocol_digest(), original_digest)
        G.load_study_prompt.cache_clear()
        self.assertNotEqual(G.protocol_digest(), original_digest)

    def test_default_path_is_used_without_an_override(self):
        self.path = self.path.with_name(".gaf-direct-prompt.json")
        self.write_prompt()
        with patch.dict(os.environ):
            os.environ.pop("GAF_DIRECT_PROMPT_FILE", None)
            with patch.object(G, "__file__", str(self.path.parent / "gaf_common.py")):
                self.assertIn("example", G.make_prompt("example"))

    def test_missing_prompt_does_not_prevent_gate_identity(self):
        self.assertTrue(G.rule_digest().startswith("sha256:"))
        with self.assertRaisesRegex(RuntimeError, "Cannot load study prompt"):
            G.protocol_digest()

    def test_invalid_prompt_inputs_fail_explicitly(self):
        cases = [
            ("malformed JSON", "{", RuntimeError),
            ("wrong schema", "[]", ValueError),
            ("missing placeholder", json.dumps({
                "direct_prompt": "No task placeholder", "lang_instr_py": self.instruction,
            }), ValueError),
            ("escaped placeholder", json.dumps({
                "direct_prompt": "{{code_prompt}}", "lang_instr_py": self.instruction,
            }), ValueError),
            ("invalid template", json.dumps({
                "direct_prompt": "{code_prompt} {", "lang_instr_py": self.instruction,
            }), ValueError),
            ("changed instruction", json.dumps({
                "direct_prompt": "{code_prompt}", "lang_instr_py": "Different instruction",
            }), ValueError),
        ]
        for name, content, error in cases:
            with self.subTest(name=name):
                self.path.write_text(content, encoding="utf-8")
                G.load_study_prompt.cache_clear()
                with self.assertRaises(error):
                    G.make_prompt("example")

    def test_tasks_must_match_the_active_prompt(self):
        self.write_prompt()
        tasks_path = self.path.with_name("tasks.json")
        task = {"task_id": "example", "code_prompt": "sample", "prompt": G.make_prompt("sample")}
        tasks_path.write_text(json.dumps({"tasks": [task]}), encoding="utf-8")
        self.assertEqual(G.load_tasks(tasks_path), [task])
        task["prompt"] = "stale task prompt"
        tasks_path.write_text(json.dumps({"tasks": [task]}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "inconsistent with the active study protocol"):
            G.load_tasks(tasks_path)


if __name__ == "__main__":
    unittest.main()
