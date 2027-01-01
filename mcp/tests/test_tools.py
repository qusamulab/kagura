"""Policy correctness, scoped inspection, CLI compatibility and real stdio MCP."""

import asyncio
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from kagura_mcp.binary import BinaryInfo, structured_report
from kagura_mcp.inspection import Workspace, doctor
from kagura_mcp.policy import catalog, generate_config, load_config, validate_config

REPO = Path(__file__).resolve().parents[2]


class PolicyTests(unittest.TestCase):
    def test_profiles_match_shipped_integration_files(self):
        for name, preset in catalog()["profiles"].items():
            shipped = json.loads((REPO / "integration/profiles" / f"{name.lower()}.json").read_text())
            self.assertEqual(preset, {k: shipped[k] for k in ("passes", "tuning")})
            self.assertEqual(generate_config(name)["config"]["passes"], shipped["passes"])
            self.assertTrue(validate_config(shipped)["valid"])

    def test_current_opt_in_passes_are_available(self):
        passes = {key: True for key in ("string-split", "cse-break", "bbcheck", "elt", "telemetry")}
        cfg = generate_config("CUSTOM", passes=passes)["config"]
        self.assertTrue(cfg["passes"]["cse_break"])
        self.assertNotIn("tuning", cfg)

    def test_explicit_false_overrides_profile(self):
        cfg = generate_config("balanced", passes={"anti-debug": False}, tuning={"seed": 0})["config"]
        self.assertFalse(cfg["passes"]["anti_debug"])
        self.assertEqual(cfg["tuning"]["seed"], 0)

    def test_cli_only_and_unknown_root_keys_are_errors(self):
        for cfg in ({"audit": True}, {"build_id": "a"}, {"seed": 12}, {"allow": ["foo"]},
                    {"passes": {"vtp": True}}, {"tuning": {"typo": 12}}):
            with self.subTest(config=cfg):
                self.assertFalse(validate_config(cfg)["valid"])
        self.assertIn("-kagura-audit", validate_config({"audit": True})["errors"][0]["message"])

    def test_wrong_types_and_ranges_fail(self):
        for cfg in ([], {"passes": []}, {"passes": {"str": 1}}, {"passes": {"dwarf": "bad"}},
                    {"tuning": {"seed": True}}, {"tuning": {"seed": -1}},
                    {"tuning": {"seed": 2**63}}, {"tuning": {"bcf_prob": 101}},
                    {"tuning": {"bcf_iter": 2**32}}, {"string": {"aggressive": 1}},
                    {"profile": "TYPO"}, {"denylist": "test_*"}, {"protect": ["a,b"]}):
            with self.subTest(config=cfg):
                self.assertFalse(validate_config(cfg)["valid"])

    def test_valid_flavors_and_dwarf(self):
        cfg = {"profile": "custom", "passes": {"dwarf": "strip", "str-aes": True},
               "flavors": {"release": {"tuning": {"seed": 42}, "string": {"aggressive": True}}},
               "audit_out": "logs/audit.json"}
        self.assertTrue(validate_config(cfg)["valid"])

    def test_invalid_unused_flavors_are_checked(self):
        for flavor in (False, {"flavors": {}}, {"audit_out": "a"}, {"passes": {"bogus": True}}):
            self.assertFalse(validate_config({"flavors": {"unused": flavor}})["valid"])

    def test_duplicate_alias_and_literal_keys_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            load_config('{"passes":{},"passes":{}}')
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            generate_config(passes={"str-aes": True, "str_aes": False})
        self.assertFalse(validate_config({"tuning": {"bcf-prob": 1, "bcf_prob": 2}})["valid"])

    def test_non_json_constants_rejected(self):
        with self.assertRaises(ValueError):
            load_config('{"seed":NaN}')

    def test_scoped_policy_and_flavor_validation(self):
        result = generate_config("CUSTOM", passes={"str_aes": True},
                                 aggressive_strings=True, scoped_strings=True)
        self.assertEqual(result["config"]["string"], {"aggressive": True, "scoped": True})
        self.assertTrue(validate_config(result["config"])["valid"])
        self.assertTrue(any("persistent" in note for note in result["notes"]))
        self.assertTrue(validate_config({"flavors": {"release": {"string": {"scoped": False}}}})["valid"])
        for value in (1, "true", None, []):
            self.assertFalse(validate_config({"string": {"scoped": value}})["valid"])
        self.assertFalse(validate_config({"string": {"scope": True}})["valid"])

    def test_invalid_generation_never_produces_policy(self):
        with self.assertRaises(ValueError):
            generate_config("TYPO")
        with self.assertRaises(ValueError):
            generate_config(passes={"typo": True})


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.workspace = Workspace(self.root)

    def test_doctor_requires_matching_supported_toolchain_and_driver(self):
        directory = self.root / "build/bin"
        directory.mkdir(parents=True)
        for name in ("clang", "kagura-opt", "kagura"):
            (directory / name).touch()

        def version(args, **kwargs):
            compiler = Path(args[0]).name == "clang"
            output = clang_version if compiler else "LLVM version 21.1.0"
            return subprocess.CompletedProcess(args, 0, output, "")

        with patch("kagura_mcp.inspection.shutil.which", return_value=None), \
                patch("kagura_mcp.inspection.subprocess.run", side_effect=version):
            for clang_version, expected in (("clang version 21.1.0", True),
                                            ("clang version 22.0.0", False),
                                            ("Apple clang version 21.0.0", False),
                                            ("unrecognized", False)):
                result = doctor(self.workspace, llvm_bin=directory)
                self.assertEqual(result["compiler_driver_ready"], expected, result)
            (directory / "kagura").unlink()
            clang_version = "clang version 21.1.0"
            self.assertFalse(doctor(self.workspace, llvm_bin=directory)["compiler_driver_ready"])

    def test_paths_cannot_escape(self):
        with tempfile.TemporaryDirectory() as other:
            secret = Path(other) / "outside.json"
            secret.write_text("{}")
            with self.assertRaisesRegex(ValueError, "inside"):
                self.workspace.file(str(secret))
            if os.name != "nt":
                (self.root / "link.json").symlink_to(secret)
                with self.assertRaisesRegex(ValueError, "inside"):
                    self.workspace.file("link.json")

    def test_size_limit_and_directory_rejected(self):
        (self.root / "large.json").write_text("12345")
        with self.assertRaisesRegex(ValueError, "limit"):
            self.workspace.file("large.json", 4)
        with self.assertRaisesRegex(ValueError, "regular"):
            self.workspace.file(".")

    def test_file_validation_reports_parse_errors(self):
        (self.root / "broken.json").write_text('{"passes":')
        self.assertFalse(self.workspace.validate("broken.json")["valid"])

    def test_structured_binary_metrics_and_bounded_samples(self):
        a = BinaryInfo("a", 10, {"text": 8}, {"a", "b"}, {"a"}, ["hello"])
        b = BinaryInfo("b", 15, {"text": 12}, {"c"}, set(), [])
        result = structured_report(a, b, limit=1)
        self.assertEqual(result["metrics"]["size_bytes"]["percent"], 50)
        self.assertEqual(result["removed_symbols"], {"count": 2, "sample": ["a"]})

    @unittest.skipIf(os.name == "nt", "Native POSIX tool integration")
    def test_native_binary_comparison(self):
        compiler = shutil.which("clang") or shutil.which("cc")
        if not compiler or not all(shutil.which(x) for x in ("nm", "size", "strings")):
            self.skipTest("Compiler and binary inspection tools not installed")
        (self.root / "main.c").write_text('int main(void) { return 0; }\n')
        subprocess.run([compiler, str(self.root / "main.c"), "-o", str(self.root / "app")], check=True,
                       capture_output=True, timeout=30)
        report = self.workspace.compare("app", "app")
        self.assertEqual(report["metrics"]["size_bytes"]["delta"], 0)
        self.assertEqual(report["added_symbols"]["count"], 0)


class CLITests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(REPO / "scripts/cli/kagura-cli.py"), *args],
                              capture_output=True, text=True, timeout=10)

    def test_audit_view_reports_bad_lines_and_keeps_reading(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "audit.json"
            record = {"module": "a.c", "functions": [{"name": "f", "passes": ["sub"]}]}
            path.write_text("[]\n" + json.dumps(record) + "\n")
            result = self.run_cli("audit-view", "--log", str(path), "--sort-passes")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f"{path}:1:", result.stderr)
            self.assertIn("{'sub': 1}", result.stdout)

    def test_audit_json_matches_workspace_and_signals_partial_results(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "audit.json"
            record = {"module": "app.c", "build_id": "ci", "functions": [],
                      "pass_results": [{"pass": "kagura-sub", "scope": "function",
                                        "name": "same", "status": "unchanged"}]}
            path.write_text(json.dumps(record) + "\n{broken\n" + json.dumps(record) + "\n")
            result = self.run_cli("audit-view", "--log", str(path), "--results", "--json",
                                  "--function", "sam", "--build-id", "ci", "--status", "unchanged",
                                  "--offset", "1", "--limit", "1")
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stderr, "")
            expected = Workspace(Path(temp)).audit("audit.json", function="sam", build_id="ci",
                                                    results=True, status="unchanged", offset=1, limit=1)
            self.assertEqual(json.loads(result.stdout), expected)
            self.assertEqual(expected["result_entries"], 2)
            self.assertEqual(expected["errors"][0]["line"], 2)

    def test_audit_text_results_and_legacy_records(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "audit.json"
            legacy = {"module": "app.c", "functions": []}
            result = {"pass": "kagura-sub", "scope": "function", "name": "f", "status": "changed"}
            path.write_text(json.dumps(legacy) + "\n" + json.dumps({**legacy, "pass_results": [result]}))
            run = self.run_cli("audit-view", "--log", str(path), "--results")
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("unavailable", run.stdout)
            self.assertIn("kagura-sub  function f", run.stdout)
            self.assertIn("Pass results: 1  Module records: 2", run.stdout)

    def test_audit_rejects_incompatible_flags(self):
        for args in (("--status", "changed"), ("--limit", "1"), ("--json", "--limit", "0"),
                     ("--json", "--sort-passes")):
            with self.subTest(args=args):
                run = self.run_cli("audit-view", *args)
                self.assertNotEqual(run.returncode, 0)
                self.assertNotIn("No such file", run.stderr)

    def test_symmap_view_reads_legacy_maps_and_arrays(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "symbols.json"
            entries = [{"original": "app", "obfuscated": "renamed"}]
            for contents in (entries, {"app": "renamed"}, {"symbols": entries}):
                with self.subTest(contents=contents):
                    path.write_text(json.dumps(contents, indent=2))
                    result = self.run_cli("symmap-view", "--map", str(path), "--filter", "app")
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("renamed", result.stdout)
                    self.assertIn("Total: 1 symbol(s)", result.stdout)

    def test_config_gen_emits_only_effective_policy_settings(self):
        result = self.run_cli("config-gen", "--profile", "FAST", "--seed", "0", "--allow", "pay*",
                              "--deny", "test_*", "--audit", "--audit-out", "audit.json",
                              "--symmap", "--symmap-out", "symbols.json", "--build-id", "release",
                              "--dwarf", "strip")
        self.assertEqual(result.returncode, 0, result.stderr)
        config = json.loads(result.stdout)
        self.assertTrue(validate_config(config)["valid"])
        self.assertTrue(config["passes"]["anti_debug"])
        self.assertEqual(config["allowlist"], ["pay*"])
        self.assertEqual(config["denylist"], ["test_*"])
        self.assertEqual(config["tuning"]["seed"], 0)
        for flag in ("-kagura-audit", "-kagura-symmap", "-kagura-build-id=release"):
            self.assertIn(flag, result.stderr)

    def test_cli_generates_both_string_modes(self):
        result = self.run_cli("config-gen", "--profile", "CUSTOM", "--passes", "str-aes",
                              "--aggressive-strings", "--scoped-strings")
        self.assertEqual(result.returncode, 0, result.stderr)
        config = json.loads(result.stdout)
        self.assertEqual(config["string"], {"aggressive": True, "scoped": True})
        self.assertTrue(validate_config(config)["valid"])

    def test_unknown_pass_does_not_write_output(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "policy.json"
            result = self.run_cli("config-gen", "--passes", "typo", "-o", str(output))
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(output.exists())

    def test_check_exit_codes_without_llvm(self):
        with tempfile.TemporaryDirectory() as temp:
            policy = Path(temp) / "policy.json"
            for text, code in (('{"profile":"FAST"}', 0), ('{"audit":true}', 1), ('{bad', 1)):
                policy.write_text(text)
                result = self.run_cli("config-check", str(policy))
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertEqual(json.loads(result.stdout)["valid"], code == 0)


class MCPStdioTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_client_discovers_and_calls_tools(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "policy.json").write_text('{"profile":"FAST"}')
            (Path(temp) / "audit.json").write_text(json.dumps({
                "module": "payment.c", "build_id": "release",
                "functions": [{"name": "pay", "passes": ["str"]}],
                "pass_results": [{"name": "check", "pass": "kagura-str",
                                  "scope": "function", "status": "unchanged"}]
            }) + "\n")
            parameters = StdioServerParameters(command=sys.executable, args=[
                "-m", "kagura_mcp.server", "--workspace", temp,
            ])
            async with stdio_client(parameters) as (read, write):
                async with ClientSession(read, write) as session:
                    await asyncio.wait_for(session.initialize(), 20)
                    listed = await session.list_tools()
                    self.assertEqual({tool.name for tool in listed.tools}, {
                        "doctor", "list_passes", "generate_config", "validate_config",
                        "inspect_audit", "check_coverage", "compare_binaries",
                    })
                    generation = next(t for t in listed.tools if t.name == "generate_config")
                    self.assertIn("scoped_strings", generation.inputSchema["properties"])
                    self.assertTrue(all(tool.annotations.readOnlyHint for tool in listed.tools))
                    for name, args in (
                        ("doctor", {}),
                        ("list_passes", {}),
                        ("generate_config", {"profile": "FAST", "passes": {"anti_debug": False}}),
                        ("validate_config", {"path": "policy.json"}),
                        ("inspect_audit", {"path": "audit.json"}),
                    ):
                        response = await session.call_tool(name, args)
                        self.assertFalse(response.isError, response)
                        self.assertIsInstance(response.structuredContent, dict)
                    audit = await session.call_tool("inspect_audit", {
                        "path": "audit.json", "results": True, "build_id": "release",
                        "status": "unchanged", "function": "check",
                    })
                    self.assertFalse(audit.isError, audit)
                    self.assertEqual(audit.structuredContent["status_counts"], {"unchanged": 1})
                    self.assertEqual(audit.structuredContent["pass_results"][0]["name"], "check")
                    scoped = await session.call_tool("generate_config", {"profile": "CUSTOM",
                        "passes": {"str_aes": True}, "scoped_strings": True})
                    self.assertTrue(scoped.structuredContent["config"]["string"]["scoped"])
                    (Path(temp) / "gate.json").write_text(json.dumps({
                        "require": [{"match": "pay*", "passes": ["str"]}]}))
                    (Path(temp) / "covered.jsonl").write_text(json.dumps({
                        "module": "payment.c", "functions": [],
                        "pass_results": [{"name": "pay", "pass": "kagura-str",
                                          "scope": "function", "status": "changed"}]}) + "\n")
                    covered = await session.call_tool("check_coverage",
                        {"config": "gate.json", "audit": "covered.jsonl"})
                    self.assertTrue(covered.structuredContent["ok"], covered.structuredContent)
                    gap = await session.call_tool("check_coverage",
                        {"config": "gate.json", "audit": "audit.json"})
                    self.assertFalse(gap.structuredContent["ok"])
                    invalid = await session.call_tool("validate_config", {"config": {"passes": {"typo": True}}})
                    self.assertFalse(invalid.structuredContent["valid"])
                    rejected = await session.call_tool("validate_config", {})
                    self.assertTrue(rejected.isError)
                    missing = await session.call_tool("compare_binaries", {"baseline": "missing", "obfuscated": "missing"})
                    self.assertTrue(missing.isError)


if __name__ == "__main__":
    unittest.main()
