from __future__ import annotations

import hashlib
import json
import sys

import click
from rich.console import Console
from rich.table import Table

from .core.models import SEVERITY_ORDER
from .core.scanner import scan_sync
from .reporters import to_json, to_markdown, to_sarif_json

console = Console()


def _severity_rank(s: str) -> int:
    return SEVERITY_ORDER.index(s)


@click.group()
@click.version_option("0.1.0", prog_name="canary")
def main():
    """Canary — risk scanner for MCP servers."""


@main.command()
@click.argument("target")
@click.option("--transport", "-t", default=None, help="stdio | sse | http (auto-detected)")
@click.option("--format", "fmt", default="markdown", type=click.Choice(["markdown", "json", "sarif"]))
@click.option("--fail-on", default="high", type=click.Choice(SEVERITY_ORDER + ["none"]), help="Exit non-zero at this severity or above")
@click.option("--out", "-o", default=None, help="Write report to file")
@click.option("--manifest", default=None, help="Pin file; fail if tool set drifted")
def scan(target, transport, fmt, fail_on, out, manifest):
    """Scan an MCP server (command or URL)."""
    console.print(f"[bold]Canary scanning[/bold] {target}")
    try:
        result = scan_sync(target, transport)
    except Exception as e:
        console.print(f"[red]scan failed:[/red] {e}")
        raise SystemExit(2)

    if fmt == "markdown":
        report = to_markdown(result)
    elif fmt == "json":
        report = to_json(result)
    else:
        report = to_sarif_json(result)

    if out:
        with open(out, "w") as f:
            f.write(report)
        console.print(f"wrote {out}")
    else:
        console.print(report)

    # manifest pin check
    if manifest:
        try:
            with open(manifest) as f:
                pinned = json.load(f)
        except FileNotFoundError:
            console.print(f"[red]manifest not found:[/red] {manifest}")
            raise SystemExit(2)
        current = _tool_fingerprint(result)
        if pinned.get("fingerprint") != current:
            console.print("[red]DRIFT:[/red] tool set changed since manifest was pinned.")
            console.print(f"  pinned:   {pinned.get('fingerprint')}")
            console.print(f"  current:  {current}")
            raise SystemExit(3)

    # fail-on
    if fail_on != "none":
        threshold = _severity_rank(fail_on)
        bad = [f for f in result.findings if _severity_rank(f.severity.value) >= threshold]
        if bad:
            console.print(f"[red]FAIL:[/red] {len(bad)} finding(s) at/above {fail_on}")
            raise SystemExit(1)
    console.print(f"[green]verdict: {result.verdict}[/green] (score {result.risk_score})")


def _tool_fingerprint(result) -> str:
    payload = sorted((t.name, json.dumps(t.input_schema, sort_keys=True), t.description) for t in result.tools)
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


@main.command()
@click.argument("target")
@click.option("--transport", "-t", default=None)
@click.option("--out", "-o", default="canary.manifest.json")
def pin(target, transport, out):
    """Scan and write a pin manifest (fingerprint of the tool set)."""
    result = scan_sync(target, transport)
    fp = _tool_fingerprint(result)
    with open(out, "w") as f:
        json.dump({"target": target, "transport": result.transport, "fingerprint": fp,
                   "tools": [t.name for t in result.tools], "scanned_at": result.scanned_at}, f, indent=2)
    console.print(f"pinned {len(result.tools)} tools -> {out} ({fp[:12]})")


@main.command()
@click.argument("a")
@click.argument("b")
def diff(a, b):
    """Diff two scan JSON files."""
    with open(a) as f:
        ra = json.load(f)
    with open(b) as f:
        rb = json.load(f)
    ta = {t["name"]: t for t in ra["tools"]}
    tb = {t["name"]: t for t in rb["tools"]}
    added = sorted(set(tb) - set(ta))
    removed = sorted(set(ta) - set(tb))
    changed = sorted(n for n in (set(ta) & set(tb)) if ta[n].get("input_schema") != tb[n].get("input_schema") or ta[n].get("description") != tb[n].get("description"))
    table = Table(title="Canary diff")
    table.add_column("Change")
    table.add_column("Tool")
    for n in added:
        table.add_row("[green]+ added[/green]", n)
    for n in removed:
        table.add_row("[red]- removed[/red]", n)
    for n in changed:
        table.add_row("[yellow]~ changed[/yellow]", n)
    if not (added or removed or changed):
        console.print("no tool-set changes")
        return
    console.print(table)


@main.command()
@click.argument("target")
@click.option("--transport", "-t", default=None)
def tools(target, transport):
    """List tools exposed by a server (no analysis)."""
    result = scan_sync(target, transport)
    for t in result.tools:
        console.print(f"[bold]{t.name}[/bold]  {t.description[:60]}")


if __name__ == "__main__":
    main()