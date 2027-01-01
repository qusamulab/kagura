"""Coverage gate: verify an audit log proves a policy's `require` rules.

The compiler ignores the `require` key — it is a post-build CI gate, not a
compile setting. A rule names a function-name glob and the passes that must
have *changed* each matching function. This reads the audit log the build
wrote (`-kagura-audit`) and fails when a required pass did not observably
transform a matching function, which is the silent-downgrade failure the gate
exists to catch.

Matching is deliberately evaluated over functions the audit actually recorded.
A rule that matches no audited function is reported as a gap: an empty match is
almost always a stale pattern or a translation unit built without the plugin,
and treating it as a pass would defeat the gate.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from .reports import audit_records


def _cli_name(pass_key: str) -> str:
    """Policy pass key ("str_aes") -> audit CLI name ("kagura-str-aes")."""
    return "kagura-" + pass_key.replace("_", "-")


def _glob_match(name: str, pattern: str) -> bool:
    if pattern.endswith("*"):
        return name.startswith(pattern[:-1])
    return name == pattern


def check_coverage(require_rules: list[dict], audit_path: Path) -> dict:
    """Return a structured coverage report. `ok` is false if any rule has gaps.

    `changed[function]` is the set of CLI pass names that reported `changed`
    for that function at function scope; `observed` is every function name the
    audit recorded at function scope with any status. Matching a rule's glob
    against `observed` (not just `changed`) is what lets a function that a
    required pass left `unchanged` surface as a gap instead of vanishing.
    """
    changed: dict[str, set[str]] = defaultdict(set)
    observed: set[str] = set()
    errors: list[dict] = []

    def record_error(line, message):
        errors.append({"line": line, "message": message})

    with audit_path.open("rb") as stream:
        for record in audit_records(stream, record_error, validate_results=True):
            for item in record.get("pass_results", []):
                if item["scope"] != "function":
                    continue
                observed.add(item["name"])
                if item["status"] == "changed":
                    changed[item["name"]].add(item["pass"])

    rules = []
    ok = True
    for rule in require_rules:
        pattern = rule["match"]
        required = [_cli_name(p) for p in rule["passes"]]
        matched = sorted(fn for fn in observed if _glob_match(fn, pattern))
        gaps = []
        if not matched:
            gaps.append({"function": None, "missing": required,
                         "reason": "no audited function matched this pattern"})
        else:
            for fn in matched:
                missing = [p for p in required if p not in changed.get(fn, ())]
                if missing:
                    gaps.append({"function": fn, "missing": missing,
                                 "reason": "required pass did not change this function"})
        if gaps:
            ok = False
        rules.append({"match": pattern, "passes": rule["passes"],
                      "matched_functions": matched, "gaps": gaps})

    return {"path": str(audit_path), "ok": ok and not errors,
            "rules": rules, "errors": errors,
            "notes": [
                "Coverage is evaluated over functions the audit recorded; a build "
                "without -kagura-audit, or a translation unit compiled without the "
                "plugin, produces no evidence and reads as a gap.",
                "A 'changed' result means the pass transformed the function's IR; "
                "it is not a measure of protection strength."]}
