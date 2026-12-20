"""Self-contained build reports from a binary and CTest's JUnit output."""
from collections import Counter
from datetime import datetime, timezone
from html import escape
from itertools import combinations
import json
from xml.etree import ElementTree

from .policy import load_config


def test_rows(path):
    try:
        root = ElementTree.parse(path)
    except ElementTree.ParseError as exc:
        raise ValueError(f"Invalid JUnit XML: {exc}") from exc
    rows = []
    for case in root.iter("testcase"):
        status = "passed"
        if case.find("failure") is not None or case.find("error") is not None:
            status = "failed"
        elif case.find("skipped") is not None or case.get("status") in ("disabled", "notrun"):
            status = "skipped"
        rows.append((case.get("name", "(unnamed)"), status, case.get("time", "—")))
    if not rows:
        raise ValueError("No test cases in JUnit report")
    return rows


def read_history(path):
    if not path or not path.exists():
        return []
    entries = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        entry = load_config(line)
        if (not isinstance(entry, dict) or not isinstance(entry.get("label"), str)
                or any(type(entry.get(k)) is not int or entry[k] < 0
                       for k in ("elapsed_ms", "bytes", "passed", "failed", "skipped"))):
            raise ValueError(f"Invalid history entry on line {number}")
        entries.append(entry)
    return entries


def render(entries, tests, binary):
    latest = entries[-1]
    previous = entries[-2] if len(entries) > 1 else None

    def metric(key, label, unit):
        delta = ""
        if previous:
            change = latest[key] - previous[key]
            delta = f"<small>{change:+,} {unit} vs previous</small>"
        return f"<div>{label}<strong>{latest[key]:,} {unit}</strong>{delta}</div>"

    peaks = {key: max(1, max(e[key] for e in entries)) for key in ("elapsed_ms", "bytes")}

    def bar(entry, key):
        value = entry[key]
        return f'<td>{value:,}<meter value="{value}" max="{peaks[key]}"></meter></td>'

    history = "".join(
        f"<tr><td>{escape(e['label'])}</td>{bar(e, 'elapsed_ms')}{bar(e, 'bytes')}"
        f"<td>{e['passed']}</td><td>{e['failed']}</td><td>{e['skipped']}</td></tr>"
        for e in reversed(entries))
    cases = "".join(
        f'<tr><td>{escape(name)}</td><td class="{status}">{status}</td><td>{escape(time)}</td></tr>'
        for name, status, time in sorted(tests, key=lambda row: row[1]))
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kagura build report</title>
<style>
body{{font:16px/1.5 system-ui;color:#192c43;background:#f3f6fa;max-width:960px;margin:auto;padding:4vw}}
header{{color:#215c92;font-weight:700;letter-spacing:.1em}}h1{{overflow-wrap:anywhere}}
section{{display:flex;gap:1rem;flex-wrap:wrap}}div,article{{background:white;border-radius:.6rem;padding:1rem}}
div{{flex:1;min-width:12rem}}strong,small{{display:block}}strong{{font-size:1.5rem}}small{{color:#50637c}}
article{{overflow:auto}}table{{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}}
td,th{{text-align:right;padding:.55rem;border-bottom:1px solid #dee6f0}}
td:first-child,th:first-child{{text-align:left;overflow-wrap:anywhere}}
meter{{display:block;width:100%;height:.6rem}}
.failed{{color:#ae2331;font-weight:bold}}.passed{{color:#087452}}
</style>
<header>KAGURA / BUILD REPORT</header><h1>{escape(latest['label'])}</h1>
<p>{escape(binary)}</p><section>{metric('elapsed_ms', 'Build time', 'ms')}
{metric('bytes', 'Binary size', 'B')}
<div>Tests<strong>{latest['passed']} passed</strong>{latest['failed']} failed · {latest['skipped']} skipped</div></section>
<h2>Build history</h2><article><table><thead><tr><th>Build</th><th>Time (ms)</th><th>Size (B)</th>
<th>Passed</th><th>Failed</th><th>Skipped</th></tr></thead><tbody>{history}</tbody></table></article>
<h2>Test results</h2>
<label>Find a test <input type="search" id="filter"></label>
<article><table id="results"><thead><tr><th>Test</th><th>Result</th><th>Seconds</th></tr></thead>
<tbody>{cases}</tbody></table></article>
<script>
const filter = document.getElementById("filter");
filter.addEventListener("input", () => {{
  const term = filter.value.toLowerCase();
  for (const row of document.querySelectorAll("#results tbody tr"))
    row.hidden = !row.textContent.toLowerCase().includes(term);
}});
</script></html>
"""


def build_report(args):
    paths = [args.binary, args.junit, args.output]
    if args.history:
        paths.append(args.history)
    if any(a.resolve() == b.resolve() or (a.exists() and b.exists() and a.samefile(b))
           for a, b in combinations(paths, 2)):
        raise ValueError("Use distinct input, output and history paths")
    if args.elapsed_ms < 0 or not args.binary.is_file():
        raise ValueError("Expected a nonnegative duration and a binary file")
    rows = test_rows(args.junit)
    counts = Counter(status for _, status, _ in rows)
    entry = {"label": args.label or datetime.now(timezone.utc).isoformat(),
             "elapsed_ms": args.elapsed_ms, "bytes": args.binary.stat().st_size,
             **{k: counts[k] for k in ("passed", "failed", "skipped")}}
    entries = read_history(args.history)
    args.output.write_text(render([*entries, entry], rows, args.binary.name), encoding="utf-8")
    if args.history:
        with args.history.open("ab+") as stream:
            if stream.tell():
                stream.seek(-1, 2)
                if stream.read(1) != b"\n":
                    stream.write(b"\n")
            stream.write((json.dumps(entry) + "\n").encode())
    print(f"Wrote {args.output}")
    return int(bool(counts["failed"]))
