"""Readers for the compiler's per-translation-unit reports."""

from collections.abc import Callable, Iterator
import json
from typing import BinaryIO, TextIO

from .policy import load_config


def _audit_record(line: bytes) -> dict:
    record = load_config(line.decode("utf-8"))
    if not isinstance(record, dict) or not isinstance(record.get("module"), str):
        raise ValueError("Expected a record with a module string.")
    if not isinstance(record.get("build_id", ""), str):
        raise ValueError("Expected a build_id string.")
    functions = record.get("functions")
    if not isinstance(functions, list):
        raise ValueError("Expected a functions array.")
    for item in functions:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise ValueError("Expected a function with a name string.")
        passes = item.get("passes")
        if not isinstance(passes, list) or not all(isinstance(p, str) for p in passes):
            raise ValueError("Expected function passes to be an array of strings.")
    return record


def _validate_results(results: object) -> None:
    if not isinstance(results, list):
        raise ValueError("Expected a pass_results array.")
    for index, item in enumerate(results):
        where = f"pass_results[{index}]"
        if not isinstance(item, dict):
            raise ValueError(f"Expected an object at {where}.")
        for key in ("pass", "name"):
            if not isinstance(item.get(key), str):
                raise ValueError(f"Expected a string at {where}.{key}.")
        if item.get("scope") not in ("function", "module"):
            raise ValueError(f"Expected function or module at {where}.scope.")
        if item.get("status") not in ("changed", "unchanged"):
            raise ValueError(f"Expected changed or unchanged at {where}.status.")


def audit_records(stream: BinaryIO, on_error: Callable[[int, str], None], *,
                  validate_results: bool = False) -> Iterator[dict]:
    for number, line in enumerate(stream, 1):
        if not line.strip():
            continue
        try:
            record = _audit_record(line)
            # Legacy records predate pass_results. Keep the function view usable
            # independently of the optional result schema.
            if validate_results and "pass_results" in record:
                _validate_results(record["pass_results"])
        except (ValueError, RecursionError) as exc:
            on_error(number, str(exc))
            continue
        yield record


def _symbol_records(stream: TextIO) -> Iterator[object]:
    for first in stream:
        if first.strip():
            break
    else:
        return

    try:
        record = json.loads(first)
    except json.JSONDecodeError:
        # Older standalone maps can be a single pretty-printed JSON document.
        stream.seek(0)
        yield json.load(stream)
        return

    yield record
    for line in stream:
        if line.strip():
            yield json.loads(line)


def symbol_pairs(stream: TextIO) -> Iterator[tuple[str, str]]:
    for record in _symbol_records(stream):
        symbols = record.get("symbols", record) if isinstance(record, dict) else record
        if isinstance(symbols, dict):
            for original, obfuscated in symbols.items():
                if not isinstance(obfuscated, str):
                    raise ValueError("Expected the symbol mapping to contain string values.")
                yield original, obfuscated
        elif isinstance(symbols, list):
            for item in symbols:
                if not isinstance(item, dict):
                    raise ValueError("Expected a symbol object.")
                original, obfuscated = item.get("original", "?"), item.get("obfuscated", "?")
                if not isinstance(original, str) or not isinstance(obfuscated, str):
                    raise ValueError("Expected string symbol names.")
                yield original, obfuscated
        else:
            raise ValueError("Expected a symbol map object or array.")
