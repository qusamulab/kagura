#!/usr/bin/env python3
"""
kagura-cli.py — Kagura configuration generator and audit log viewer.

Usage:
  kagura-cli.py config-gen [--profile PROFILE] [--passes PASS,...] \
                            [--protect PATTERN,...] [--deny PATTERN,...] \
                            [--allow PATTERN,...] [-o OUTPUT.json]

  kagura-cli.py audit-view [--log AUDIT.json] [--module FILTER] [--function FILTER]
                           [--build-id ID] [--results [--status changed|unchanged]]
                           [--sort-passes | --json [--offset N] [--limit N]]

  kagura-cli.py symmap-view [--map SYMBOLS.json] [--filter PATTERN]

Sub-commands
------------
config-gen    Generate a kagura.json policy file from the shared registry.
config-check  Lint a policy without compiling or loading LLVM.
audit-view    Pretty-print / filter the audit log produced by -kagura-audit.
symmap-view   Pretty-print / filter the symbol map produced by -kagura-symmap.
"""

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

# Use the source checkout's shared library without requiring the MCP SDK.
# Installed users can import the same library from the kagura-mcp wheel.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "mcp" / "src"))
from kagura_mcp.audit import AuditQuery
from kagura_mcp.policy import generate_config, load_config, validate_config
from kagura_mcp.reports import symbol_pairs


def cmd_config_gen(args):
    def patterns(value):
        return [p.strip() for p in value.split(",")] if value is not None else None

    if args.audit_out and not args.audit:
        raise ValueError("--audit-out requires --audit")
    if args.symmap_out and not args.symmap:
        raise ValueError("--symmap-out requires --symmap")
    passes = {p.strip(): True for p in args.passes.split(",")} if args.passes else {}
    if args.dwarf:
        passes["dwarf"] = args.dwarf
    result = generate_config(
        profile=args.profile or "CUSTOM", passes=passes,
        tuning={"seed": int(args.seed)} if args.seed is not None else None,
        protect=patterns(args.protect), denylist=patterns(args.deny), allowlist=patterns(args.allow),
        aggressive_strings=args.aggressive_strings, scoped_strings=args.scoped_strings,
    )
    cfg = result["config"]
    flags = []
    if args.build_id:
        flags.append("-kagura-build-id=" + args.build_id)
    if args.audit:
        flags.append("-kagura-audit")
        if args.audit_out:
            cfg["audit_out"] = args.audit_out
    if args.symmap:
        flags.append("-kagura-symmap")
        if args.symmap_out:
            flags.append("-kagura-symmap-out=" + args.symmap_out)
    text = json.dumps(cfg, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
        print(f"Config written to {args.output}")
    else:
        print(text)
    if flags:
        print("Additional compiler flags (these cannot be enabled in JSON): " +
              json.dumps(flags), file=sys.stderr)
    for note in result["notes"]:
        print(note, file=sys.stderr)


def cmd_config_check(args):
    try:
        result = validate_config(load_config(Path(args.config).read_text(encoding="utf-8")))
    except (ValueError, UnicodeError) as exc:
        result = {"valid": False, "errors": [{"path": "$", "message": str(exc)}]}
    print(json.dumps(result, indent=2))
    return 0 if result["valid"] else 1

# ── Sub-command: audit-view ───────────────────────────────────────────────────

def print_audit_record(record, items, results, sort_passes):
    try:
        ts = datetime.fromtimestamp(record["timestamp"], timezone.utc)
        time_text = ts.strftime("%Y-%m-%d %H:%M:%S UTC")
    except (KeyError, ValueError, OSError, OverflowError, TypeError):
        time_text = "unknown"
    print(f"\n{'='*60}")
    print(f"Module   : {record['module']}")
    print(f"Time     : {time_text}")
    if record.get("build_id"):
        print(f"Build ID : {record['build_id']}")
    if results and "pass_results" not in record:
        print("Results  : unavailable (no pass_results field)")
        return
    label = "Results  " if results else "Functions"
    print(f"{label}: {len(items)}")
    if sort_passes:
        counts = (Counter(item["pass"] for item in items) if results else
                  Counter(p for item in items for p in item["passes"]))
        print(f"Passes   : {dict(counts.most_common())}")
    elif results:
        for item in items:
            print(f"  {item['status']:<9} {item['pass']}  {item['scope']} {item['name']}")
    else:
        for fn in items:
            print(f"  {fn['name']} → [{', '.join(fn['passes'])}]")


def cmd_audit_view(args):
    log_path = Path(args.log or "kagura_audit.json")
    if not args.json and (args.offset is not None or args.limit is not None):
        raise ValueError("--offset and --limit require --json")
    if args.status and not args.results:
        raise ValueError("--status requires --results")
    query = AuditQuery(module=args.module, function=args.function, build_id=args.build_id,
                       results=args.results, status=args.status, offset=args.offset or 0,
                       limit=100 if args.limit is None else args.limit)
    if args.json:
        report = query.page(log_path.resolve())
        print(json.dumps(report, indent=2))
        return 0 if report["complete"] else 1

    def report_error(line, message):
        print(f"{log_path}:{line}: {message}", file=sys.stderr)

    total = records = 0
    with log_path.open("rb") as stream:
        for record, items in query.records(stream, report_error):
            records += 1
            total += len(items)
            print_audit_record(record, items, args.results, args.sort_passes)

    if args.results:
        print(f"\nPass results: {total}  Module records: {records}")
    else:
        print(f"\nTotal: {total} function entries across {records} module records")


def cmd_symmap_view(args):
    map_path = Path(args.map or "kagura_symbols.json")
    with map_path.open(encoding="utf-8") as stream:
        print(f"{'Original':<50} {'Obfuscated'}")
        print("-" * 80)
        total = 0
        for original, obfuscated in symbol_pairs(stream):
            if args.filter and args.filter not in original and args.filter not in obfuscated:
                continue
            print(f"{original:<50} {obfuscated}")
            total += 1
        print(f"\nTotal: {total} symbol(s)")

# ── Argument parsing ──────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Kagura CLI — config generator and report viewer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command")

    # config-gen
    cg = sub.add_parser("config-gen", help="Generate kagura.json policy file")
    cg.add_argument("--profile", help="Preset profile: FAST | BALANCED | STRONG")
    cg.add_argument("--passes",  help="Comma-separated list of passes to enable")
    cg.add_argument("--protect", help="Comma-separated force-protect patterns")
    cg.add_argument("--deny",    help="Comma-separated denylist patterns")
    cg.add_argument("--allow",   help="Comma-separated allowlist patterns")
    cg.add_argument("--build-id", dest="build_id", help="Build ID string")
    cg.add_argument("--seed",    help="PRNG seed (integer)")
    cg.add_argument("--audit",   action="store_true", help="Enable audit log")
    cg.add_argument("--audit-out", dest="audit_out", help="Audit log output path")
    cg.add_argument("--symmap",  action="store_true", help="Enable symbol map")
    cg.add_argument("--symmap-out", dest="symmap_out", help="Symbol map output path")
    cg.add_argument("--dwarf",   choices=["keep","strip","obfuscate"], help="DWARF mode")
    cg.add_argument("--aggressive-strings", action="store_true", help="Protect short/format/startup strings")
    cg.add_argument("--scoped-strings", action="store_true", help="Wipe per-call plaintext when lifetime permits")
    cg.add_argument("-o", "--output", help="Output path (default: stdout)")

    cc = sub.add_parser("config-check", help="Validate a policy without LLVM or compilation")
    cc.add_argument("config", help="Policy JSON file")

    # audit-view
    av = sub.add_parser("audit-view", help="View kagura audit log")
    av.add_argument("--log",    help="Audit log path (default: kagura_audit.json)")
    av.add_argument("--module", default="", help="Match a module name substring")
    av.add_argument("--function", default="", help="Match a function name substring")
    av.add_argument("--build-id", help="Match the exact build ID")
    av.add_argument("--results", action="store_true", help="Show observed pass results, including unchanged")
    av.add_argument("--status", choices=("changed", "unchanged"), help="Filter --results by status")
    output = av.add_mutually_exclusive_group()
    output.add_argument("--sort-passes", action="store_true", help="Show pass frequency by module")
    output.add_argument("--json", action="store_true", help="Print a JSON page with totals for all matches")
    av.add_argument("--offset", type=int, help="First entry in the JSON page (default 0)")
    av.add_argument("--limit", type=int, help="JSON page size, 1 to 500 (default 100)")

    # symmap-view
    sv = sub.add_parser("symmap-view", help="View kagura symbol map")
    sv.add_argument("--map",    help="Symbol map path (default: kagura_symbols.json)")
    sv.add_argument("--filter", help="Filter by name substring")

    args = parser.parse_args()

    if args.command == "config-check":
        return cmd_config_check(args)
    if args.command == "config-gen":
        cmd_config_gen(args)
    elif args.command == "audit-view":
        return cmd_audit_view(args)
    elif args.command == "symmap-view":
        cmd_symmap_view(args)
    else:
        parser.print_help()

if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
