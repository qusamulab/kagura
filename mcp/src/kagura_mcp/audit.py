"""Streaming audit views shared by the CLI and the read-only MCP server."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Literal

from .reports import audit_records


@dataclass(frozen=True)
class AuditQuery:
    module: str = ""
    function: str = ""
    build_id: str | None = None
    results: bool = False
    status: Literal["changed", "unchanged"] | None = None
    offset: int = 0
    limit: int = 100

    def __post_init__(self):
        if self.offset < 0 or not 1 <= self.limit <= 500:
            raise ValueError("offset must be >= 0 and limit must be in [1, 500].")
        if self.status is not None and not self.results:
            raise ValueError("The status filter requires the pass results view.")
        if self.status not in (None, "changed", "unchanged"):
            raise ValueError("Expected status changed or unchanged.")

    def _matches(self, item: dict) -> bool:
        if self.function:
            if self.results and item["scope"] != "function":
                return False
            if self.function not in item["name"]:
                return False
        return self.status is None or self.status == item["status"]

    def records(self, stream: BinaryIO, on_error: Callable[[int, str], None]
                ) -> Iterator[tuple[dict, list[dict]]]:
        """Yield each matching module and its selected entries in file order, before paging."""
        key = "pass_results" if self.results else "functions"
        for record in audit_records(stream, on_error, validate_results=self.results):
            if self.module not in record["module"]:
                continue
            if self.build_id is not None and self.build_id != record.get("build_id", ""):
                continue
            items = record.get(key, [])
            if self.function or self.status:
                items = [item for item in items if self._matches(item)]
            yield record, items

    def page(self, source: Path) -> dict:
        """Count all selected entries, retaining only the requested page and first 50 errors."""
        rows, errors = [], []
        passes, statuses, scopes = Counter(), Counter(), Counter()
        records = total = missing_results = total_errors = 0
        end = self.offset + self.limit

        def record_error(line, message):
            nonlocal total_errors
            total_errors += 1
            if len(errors) < 50:
                errors.append({"line": line, "message": message})

        fields = ("pass", "scope", "name", "status") if self.results else ("name", "passes")
        with source.open("rb") as stream:
            for record, items in self.records(stream, record_error):
                records += 1
                if self.results and "pass_results" not in record:
                    missing_results += 1
                for item in items:
                    if self.results:
                        passes[item["pass"]] += 1
                        statuses[item["status"]] += 1
                        scopes[item["scope"]] += 1
                    else:
                        passes.update(item["passes"])
                    if self.offset <= total < end:
                        rows.append({"module": record["module"], "build_id": record.get("build_id", ""),
                                     **{key: item[key] for key in fields}})
                    total += 1

        report = {"path": str(source), "complete": not total_errors,
                  "record_count": records, "pass_counts": dict(passes),
                  "next_offset": end if end < total else None,
                  "error_count": total_errors, "errors": errors}
        if self.results:
            return {**report, "result_entries": total, "pass_results": rows,
                    "status_counts": dict(statuses), "scope_counts": dict(scopes),
                    "records_without_results": missing_results,
                    "notes": ["Counts include each observed scope separately, including repeated builds.",
                              "Unchanged can mean excluded, unsupported or no eligible transformation.",
                              "Changed IR alone does not establish protection strength."]}
        return {**report, "function_entries": total, "functions": rows,
                "notes": ["Only metadata-marked functions appear; absence is not proof a function is unprotected.",
                          "Counts are log entries; appended builds can repeat a function."]}
