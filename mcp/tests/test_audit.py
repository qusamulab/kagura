"""Filtering, pagination and diagnostics for compiler audit logs."""

import json
from pathlib import Path
import tempfile
import unittest

from kagura_mcp.inspection import Workspace


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.workspace = Workspace(self.root)

    def test_jsonl_pagination_filters_and_malformed_records(self):
        records = [
            {"module": "payment.c", "functions": [{"name": "pay", "passes": ["str", "fla"]},
                                                     {"name": "verify", "passes": ["str"]}]},
            {"module": "ui.c", "functions": [{"name": "draw", "passes": ["str"]}]},
        ]
        (self.root / "audit.json").write_text("\n".join(json.dumps(r) for r in records) +
                                               '\n{broken\n{"module":"bad","functions":[null]}\n')
        first = self.workspace.audit("audit.json", module="payment", limit=1)
        self.assertFalse(first["complete"])
        self.assertEqual(first["error_count"], 2)
        self.assertEqual([e["line"] for e in first["errors"]], [3, 4])
        self.assertEqual(first["pass_counts"], {"str": 2, "fla": 1})
        self.assertEqual(first["next_offset"], 1)
        second = self.workspace.audit("audit.json", module="payment", offset=1, limit=1)
        self.assertEqual(second["functions"][0]["name"], "verify")
        self.assertIsNone(second["next_offset"])
        filtered = self.workspace.audit("audit.json", function="draw")
        self.assertEqual(filtered["function_entries"], 1)

    def test_audit_pages_count_matches_after_invalid_utf8(self):
        functions = [{"name": f"work_{i}", "passes": ["sub"]} for i in range(4)]
        record = json.dumps({"module": "mod", "functions": functions}).encode()
        (self.root / "audit.json").write_bytes(record + b"\n\xff\n" + record + b"\n")
        page = self.workspace.audit("audit.json", offset=3, limit=2)
        self.assertEqual([f["name"] for f in page["functions"]], ["work_3", "work_0"])
        self.assertEqual(page["next_offset"], 5)
        self.assertEqual(page["function_entries"], 8)
        self.assertEqual(page["pass_counts"], {"sub": 8})
        self.assertEqual(page["error_count"], 1)
        self.assertEqual(page["errors"][0]["line"], 2)
        beyond = self.workspace.audit("audit.json", offset=20)
        self.assertEqual(beyond["functions"], [])
        self.assertIsNone(beyond["next_offset"])

    def test_audit_error_details_are_bounded(self):
        (self.root / "audit.json").write_text("null\n" * 80)
        result = self.workspace.audit("audit.json")
        self.assertEqual(result["error_count"], 80)
        self.assertEqual(len(result["errors"]), 50)

    def test_invalid_pagination_rejected(self):
        for options in ({"offset": -1}, {"limit": 0}, {"limit": 501}):
            with self.assertRaises(ValueError):
                self.workspace.audit("missing", **options)

    def write_records(self, *records):
        (self.root / "audit.json").write_text("".join(json.dumps(r) + "\n" for r in records))

    def test_results_keep_scopes_separate_and_page_across_modules(self):
        result = {"pass": "kagura-str", "scope": "function", "name": "pay", "status": "changed"}
        record = {"module": "pay.c", "build_id": "ci-1",
                  "functions": [{"name": "pay", "passes": ["str"]}],
                  "pass_results": [result, {**result, "scope": "module", "name": "pay.c"}]}
        other = {"module": "lib.c", "build_id": "ci-1", "functions": [],
                 "pass_results": [{**result, "name": "payment", "status": "unchanged"}]}
        self.write_records(record, {**record, "build_id": "ci-10"}, other)

        page = self.workspace.audit("audit.json", results=True, build_id="ci-1", limit=1, offset=1)
        self.assertTrue(page["complete"])
        self.assertEqual(page["record_count"], 2)
        self.assertEqual(page["result_entries"], 3)
        self.assertEqual(page["pass_counts"], {"kagura-str": 3})
        self.assertEqual(page["status_counts"], {"changed": 2, "unchanged": 1})
        self.assertEqual(page["scope_counts"], {"function": 2, "module": 1})
        self.assertEqual(page["next_offset"], 2)
        self.assertEqual(page["pass_results"], [{"module": "pay.c", "build_id": "ci-1",
                                                  **record["pass_results"][1]}])
        filtered = self.workspace.audit("audit.json", build_id="ci-1", results=True, function="pay")
        self.assertEqual([r["name"] for r in filtered["pass_results"]], ["pay", "payment"])
        unchanged = self.workspace.audit("audit.json", module="lib", results=True, status="unchanged")
        self.assertEqual(unchanged["pass_results"][0]["name"], "payment")
        self.assertIsNone(unchanged["next_offset"])
        default = self.workspace.audit("audit.json", build_id="ci-1")
        self.assertEqual(default["pass_counts"], {"str": 1})
        self.assertNotIn("pass_results", default)

    def test_missing_results_differ_from_empty_results(self):
        legacy = {"module": "a", "functions": [{"name": "f", "passes": ["str"]}]}
        self.write_records(legacy, {**legacy, "build_id": "", "pass_results": []})
        report = self.workspace.audit("audit.json", build_id="", results=True)
        self.assertTrue(report["complete"])
        self.assertEqual(report["records_without_results"], 1)
        self.assertEqual(report["record_count"], 2)
        self.assertEqual(report["pass_results"], [])
        self.assertEqual(report["status_counts"], {})

    def test_malformed_results_skip_whole_line_and_resume(self):
        result = {"name": "f", "pass": "kagura-sub", "scope": "function", "status": "changed"}
        record = {"module": "m", "functions": [], "pass_results": [result]}
        bad = [None, [None], [result, {**result, "pass": 1}], [{**result, "name": []}],
               [{**result, "scope": "file"}], [{**result, "status": "skipped"}]]
        self.write_records(*({**record, "pass_results": value} for value in bad),
                           {**record, "build_id": 7}, record)
        report = self.workspace.audit("audit.json", results=True)
        self.assertFalse(report["complete"])
        self.assertEqual([e["line"] for e in report["errors"]], list(range(1, 8)))
        self.assertIn("pass_results[1].pass", report["errors"][2]["message"])
        self.assertEqual(report["result_entries"], 1)
        self.assertEqual(self.workspace.audit("audit.json")["error_count"], 1)

    def test_status_requires_results_and_known_value(self):
        with self.assertRaisesRegex(ValueError, "requires"):
            self.workspace.audit("missing", status="unchanged")
        with self.assertRaisesRegex(ValueError, "status"):
            self.workspace.audit("missing", results=True, status="unknown")
