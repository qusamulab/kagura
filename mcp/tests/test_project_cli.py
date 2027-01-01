"""Exercise the public CLI without loading LLVM or the MCP SDK."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from jsonschema import Draft202012Validator

from kagura_mcp.policy import catalog, config_diff, generate_config, validate_config

ROOT = Path(__file__).resolve().parents[2]


class ProjectCLI(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.cwd = Path(temp.name)

    def cli(self, *args, status=0, entry="tools/kagura.py"):
        result = subprocess.run([sys.executable, "-S", ROOT / entry, *args],
                                capture_output=True, text=True, cwd=self.cwd, timeout=30)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        return result.stdout

    def test_init_preserves_files_and_rejects_bad_profiles(self):
        self.cli("init")
        path = self.cwd / "kagura.json"
        before = path.read_bytes()
        self.assertEqual(json.loads(before), generate_config()["config"])
        self.cli("init", "--profile", "FAST", status=1)
        self.assertEqual(path.read_bytes(), before)
        self.cli("init", "--profile", "bad", "-o", "bad.json", status=1)
        self.assertFalse((self.cwd / "bad.json").exists())

    def test_schema_covers_catalog_layers_bounds_and_typos(self):
        schema = json.loads(self.cli("schema"))
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        for profile in catalog()["profiles"]:
            validator.validate(generate_config(profile)["config"])
        for policy in [{"flavors": {"qa": {"profile": "fast", "passes": {"str-aes": True}}}},
                       {"passes": {"dwarf": "strip"}}, {"tuning": {"seed": 2**63 - 1}},
                       {"tuning": {"bcf-prob": 101}}, {"tuning": {"seed": 2**63}},
                       {"flavors": {"release": {"audit_out": "bad"}}},
                       {"protect": ["a,b"]}, {"passes": {"strr": True}}]:
            self.assertEqual(validator.is_valid(policy), validate_config(policy)["valid"], policy)
        self.cli("schema", "-o", "schema.json", entry="scripts/cli/kagura-cli.py")
        self.assertEqual(schema, json.loads((self.cwd / "schema.json").read_bytes()))

    def test_diff_normalization_and_invalid_inputs(self):
        self.assertEqual(config_diff({"passes": {"str-aes": True}, "profile": "fast"},
                                     {"passes": {"str_aes": True}, "profile": "FAST"}), [])
        (self.cwd / "a").write_text('{"flavors":{"a/b":{"tuning":{"seed":1}}},"protect":["f"]}')
        (self.cwd / "b").write_text('{"flavors":{"a/b":{"tuning":{"seed":2}}},"audit_out":"log"}')
        self.assertEqual(json.loads(self.cli("config-diff", "a", "b")), [
            {"path": "/audit_out", "after": "log"},
            {"path": "/flavors/a~1b/tuning/seed", "before": 1, "after": 2},
            {"path": "/protect", "before": ["f"]}])
        for bad in ('{"bad":true}', '{"passes":{"str":true,"str":false}}',
                    '{"passes":{"str_aes":false,"str-aes":true}}'):
            (self.cwd / "b").write_text(bad)
            self.cli("config-diff", "a", "b", status=1)

    def test_audit_check_enforces_require_rules(self):
        (self.cwd / "gate.json").write_text(json.dumps(
            {"passes": {"custom_guard": True},
             "require": [{"match": "pay_*", "passes": ["custom_guard"]}]}))

        def audit(status):
            return json.dumps({"module": "pay.c", "functions": [],
                "pass_results": [{"name": "pay_charge", "pass": "kagura-custom-guard",
                                  "scope": "function", "status": status}]}) + "\n"

        (self.cwd / "ok.jsonl").write_text(audit("changed"))
        report = json.loads(self.cli("audit-check", "gate.json", "--log", "ok.jsonl", entry="scripts/cli/kagura-cli.py"))
        self.assertTrue(report["ok"], report)

        (self.cwd / "gap.jsonl").write_text(audit("unchanged"))
        gap = json.loads(self.cli("audit-check", "gate.json", "--log", "gap.jsonl", status=1, entry="scripts/cli/kagura-cli.py"))
        self.assertEqual(gap["rules"][0]["gaps"][0]["function"], "pay_charge")

        # A pattern that matched nothing in the audit is a gap, not a silent pass.
        (self.cwd / "empty.jsonl").write_text(audit("changed").replace("pay_charge", "other"))
        miss = json.loads(self.cli("audit-check", "gate.json", "--log", "empty.jsonl", status=1, entry="scripts/cli/kagura-cli.py"))
        self.assertIsNone(miss["rules"][0]["gaps"][0]["function"])

        # An invalid policy fails before any coverage is computed.
        (self.cwd / "bad.json").write_text('{"require": [{"match": "x", "passes": ["nope"]}]}')
        self.cli("audit-check", "bad.json", "--log", "ok.jsonl", status=1, entry="scripts/cli/kagura-cli.py")

    def test_doctor_reports_policy_errors_even_without_llvm(self):
        (self.cwd / "bad.json").write_text('{"passes":{"unknown":true}}')
        result = json.loads(self.cli("doctor", "--config", "bad.json", status=1))
        self.assertFalse(result["config"]["valid"])
        self.assertIn("compiler_driver_ready", result)

    def test_report_escapes_input_and_tracks_failures(self):
        binary = self.cwd / "binary"
        binary.write_bytes(b"abc")
        junit = self.cwd / "tests.xml"
        junit.write_text('<testsuite><testcase name="&lt;script&gt;"/>'
                         '<testcase name="ignored"><skipped/></testcase></testsuite>')
        args = ["build-report", "--binary", "binary", "--junit", "tests.xml",
                "--history", "history", "--label", "<build>", "--elapsed-ms"]
        self.cli(*args, "12")
        report = self.cwd / "build-report.html"
        self.assertIn("&lt;script&gt;", report.read_text(encoding="utf-8"))
        junit.write_text('<testsuites><testsuite><testcase name="bad"><error/></testcase>'
                         '</testsuite></testsuites>')
        self.cli(*args, "7", status=1)
        page = report.read_text(encoding="utf-8")
        self.assertIn("-5 ms", page)
        self.assertNotIn("<build>", page)
        history = [json.loads(line) for line in (self.cwd / "history").read_bytes().splitlines()]
        self.assertEqual([r["failed"] for r in history], [0, 1])
        self.assertEqual(history[0]["skipped"], 1)
        self.assertEqual(history[0]["bytes"], 3)
        self.cli(*args, "5", "-o", "binary", status=1)
        self.assertEqual(binary.read_bytes(), b"abc")
        junit.write_text("<testsuite/>")
        self.cli(*args, "0", status=1)
        self.assertEqual(report.read_text(encoding="utf-8"), page)
