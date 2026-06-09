"""Rich terminal output and markdown export for IOC enrichment results."""

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich import box

from utils.ioc_detector import IOCType
from utils.models import APIResult

console = Console()

_VERDICT_COLOR = {
    "MALICIOUS": "bold red",
    "SUSPICIOUS": "bold yellow",
    "BENIGN": "bold green",
    "UNKNOWN": "dim white",
}

_VERDICT_ICON = {
    "MALICIOUS": "[bold red]  MALICIOUS [/bold red]",
    "SUSPICIOUS": "[bold yellow]  SUSPICIOUS [/bold yellow]",
    "BENIGN": "[bold green]  BENIGN [/bold green]",
    "UNKNOWN": "[dim]  UNKNOWN [/dim]",
}


# ── verdict aggregation ───────────────────────────────────────────────────────

def calculate_final_verdict(results: List[APIResult]) -> Tuple[str, str]:
    malicious: List[str] = []
    suspicious: List[str] = []

    for r in results:
        if r.skipped or not r.success:
            continue
        if r.verdict == "MALICIOUS":
            malicious.append(f"{r.source} ({r.key_signal})")
        elif r.verdict == "SUSPICIOUS":
            suspicious.append(f"{r.source} ({r.key_signal})")

    if malicious:
        return "MALICIOUS", "High-confidence malicious indicators: " + "; ".join(malicious)
    if suspicious:
        return "SUSPICIOUS", "Suspicious indicators detected: " + "; ".join(suspicious)
    return "BENIGN", "No significant threat indicators found across all queried sources."


# ── per-source detail tables ──────────────────────────────────────────────────

def _kv_table(rows: List[Tuple[str, str]], title: str = "") -> Table:
    t = Table(show_header=False, box=box.SIMPLE, padding=(0, 1), expand=False)
    t.add_column("key", style="bold cyan", no_wrap=True)
    t.add_column("value", style="white")
    for k, v in rows:
        t.add_row(k, str(v) if v is not None else "N/A")
    return t


def _render_vt(result: APIResult, ioc_type: IOCType) -> Panel:
    d = result.data
    if ioc_type == IOCType.IPV4:
        rows = [
            ("Detection ratio", f"{d.get('malicious', 0)}/{d.get('total', 0)} engines"),
            ("Suspicious",      str(d.get("suspicious", 0))),
            ("Harmless",        str(d.get("harmless", 0))),
            ("Country",         d.get("country", "N/A")),
            ("AS Owner",        d.get("as_owner", "N/A")),
            ("Network",         d.get("network", "N/A")),
            ("Last analysis",   d.get("last_analysis_date", "N/A")),
        ]
    else:
        rows = [
            ("Detection ratio",    f"{d.get('malicious', 0)}/{d.get('total', 0)} engines"),
            ("Suspicious",         str(d.get("suspicious", 0))),
            ("File name",          d.get("meaningful_name", "N/A")),
            ("File type",          d.get("type_description", "N/A")),
            ("Size",               f"{d.get('size', 0):,} bytes"),
            ("MD5",                d.get("md5", "N/A")),
            ("SHA1",               d.get("sha1", "N/A")),
            ("SHA256",             d.get("sha256", "N/A")),
            ("First seen",         d.get("first_submission_date", "N/A")),
            ("Last analysis",      d.get("last_analysis_date", "N/A")),
        ]
    color = _VERDICT_COLOR.get(result.verdict, "white")
    verdict_line = Text(f"  Verdict: {result.verdict}", style=color)
    tbl = _kv_table(rows)
    return Panel(
        _stack(tbl, verdict_line),
        title="[bold blue]VirusTotal[/bold blue]",
        border_style="blue",
    )


def _render_abuseipdb(result: APIResult) -> Panel:
    d = result.data
    rows = [
        ("Confidence score",   f"{d.get('confidence_score', 0)}%"),
        ("ISP",                d.get("isp", "N/A")),
        ("Usage type",         d.get("usage_type", "N/A")),
        ("Domain",             d.get("domain", "N/A")),
        ("Country",            f"{d.get('country_name', 'N/A')} ({d.get('country_code', '?')})"),
        ("Total reports",      str(d.get("total_reports", 0))),
        ("Distinct reporters", str(d.get("num_distinct_users", 0))),
        ("Last reported",      d.get("last_reported_at", "Never")),
        ("Whitelisted",        str(d.get("is_whitelisted", False))),
        ("Tor exit node",      str(d.get("is_tor", False))),
    ]
    color = _VERDICT_COLOR.get(result.verdict, "white")
    verdict_line = Text(f"  Verdict: {result.verdict}", style=color)
    tbl = _kv_table(rows)
    return Panel(
        _stack(tbl, verdict_line),
        title="[bold magenta]AbuseIPDB[/bold magenta]",
        border_style="magenta",
    )


def _render_shodan(result: APIResult) -> Panel:
    d = result.data
    ports = ", ".join(str(p) for p in d.get("ports", [])) or "None"
    hostnames = ", ".join(d.get("hostnames", [])) or "None"
    tags = ", ".join(d.get("tags", [])) or "None"
    vulns = ", ".join(d.get("vulns", [])) or "None"

    rows = [
        ("Organization",  d.get("org", "N/A")),
        ("Country",       d.get("country_name", "N/A")),
        ("ISP",           d.get("isp", "N/A")),
        ("OS",            d.get("os", "Unknown")),
        ("Open ports",    ports),
        ("Hostnames",     hostnames),
        ("Tags",          tags),
        ("CVEs",          vulns),
    ]

    services = d.get("services", [])
    if services:
        svc_tbl = Table(show_header=True, box=box.SIMPLE_HEAVY, padding=(0, 1), expand=False)
        svc_tbl.add_column("Port", style="cyan", no_wrap=True)
        svc_tbl.add_column("Protocol", style="white")
        svc_tbl.add_column("Module", style="white")
        svc_tbl.add_column("Banner (truncated)", style="dim white", no_wrap=False)
        for svc in services:
            svc_tbl.add_row(
                str(svc.get("port", "")),
                svc.get("transport", "tcp"),
                svc.get("module", ""),
                (svc.get("banner") or "").replace("\n", " ")[:80],
            )
    else:
        svc_tbl = None

    color = _VERDICT_COLOR.get(result.verdict, "white")
    verdict_line = Text(f"  Verdict: {result.verdict}", style=color)
    items = [_kv_table(rows), verdict_line]
    if svc_tbl:
        items.insert(1, svc_tbl)
    return Panel(
        _stack(*items),
        title="[bold cyan]Shodan[/bold cyan]",
        border_style="cyan",
    )


def _render_otx(result: APIResult) -> Panel:
    d = result.data
    families = ", ".join(d.get("malware_families", [])) or "None identified"
    tags = ", ".join(d.get("all_tags", [])[:10]) or "None"
    reputation = d.get("reputation", "N/A")

    rows = [
        ("Pulse count",       str(d.get("pulse_count", 0))),
        ("Malware families",  families),
        ("Top tags",          tags),
        ("Reputation score",  str(reputation)),
    ]

    pulses = d.get("pulses", [])
    if pulses:
        p_tbl = Table(show_header=True, box=box.SIMPLE_HEAVY, padding=(0, 1), expand=False)
        p_tbl.add_column("#", style="dim", width=3)
        p_tbl.add_column("Pulse name", style="white")
        p_tbl.add_column("Tags", style="dim white")
        for i, p in enumerate(pulses, 1):
            p_tbl.add_row(
                str(i),
                p.get("name", ""),
                ", ".join(p.get("tags", []))[:60],
            )
    else:
        p_tbl = None

    color = _VERDICT_COLOR.get(result.verdict, "white")
    verdict_line = Text(f"  Verdict: {result.verdict}", style=color)
    items = [_kv_table(rows), verdict_line]
    if p_tbl:
        items.insert(1, p_tbl)
    return Panel(
        _stack(*items),
        title="[bold yellow]AlienVault OTX[/bold yellow]",
        border_style="yellow",
    )


def _render_skipped(result: APIResult) -> Panel:
    msg = Text(f"  {result.key_signal or 'Source skipped'}", style="dim italic")
    color = "dim"
    return Panel(msg, title=f"[dim]{result.source}[/dim]", border_style=color)


def _render_error(result: APIResult) -> Panel:
    msg = Text(f"  Error: {result.error or 'Unknown error'}", style="red italic")
    return Panel(msg, title=f"[red]{result.source}[/red]", border_style="red")


# ── layout helpers ────────────────────────────────────────────────────────────

class _Stacked:
    def __init__(self, *items):
        self.items = items

    def __rich_console__(self, console, options):
        for item in self.items:
            yield item


def _stack(*items) -> _Stacked:
    return _Stacked(*items)


# ── summary table ─────────────────────────────────────────────────────────────

def _summary_table(results: List[APIResult], final_verdict: str) -> Table:
    t = Table(title="Summary", box=box.ROUNDED, expand=False, show_lines=True)
    t.add_column("Source",     style="bold white", no_wrap=True)
    t.add_column("Status",     no_wrap=True)
    t.add_column("Verdict",    no_wrap=True)
    t.add_column("Key Signal", style="white")

    for r in results:
        if r.skipped:
            status = "[dim]SKIPPED[/dim]"
            verdict_text = "[dim]—[/dim]"
            signal = r.key_signal
        elif not r.success:
            status = "[red]ERROR[/red]"
            verdict_text = "[dim]—[/dim]"
            signal = r.error or ""
        else:
            status = "[green]OK[/green]"
            color = _VERDICT_COLOR.get(r.verdict, "white")
            verdict_text = f"[{color}]{r.verdict}[/{color}]"
            signal = r.key_signal
        t.add_row(r.source, status, verdict_text, signal)

    color = _VERDICT_COLOR.get(final_verdict, "white")
    t.caption = f"Final Verdict: [{color}]{final_verdict}[/{color}]"
    return t


# ── public: terminal rendering ────────────────────────────────────────────────

def print_report(
    ioc: str,
    ioc_type: IOCType,
    results: List[APIResult],
    scan_time: datetime,
) -> None:
    final_verdict, reasoning = calculate_final_verdict(results)

    header_tbl = Table(show_header=False, box=None, padding=(0, 2))
    header_tbl.add_column("k", style="bold dim")
    header_tbl.add_column("v", style="bold white")
    header_tbl.add_row("IOC", ioc)
    header_tbl.add_row("Type", ioc_type.value)
    header_tbl.add_row("Scan Time", scan_time.strftime("%Y-%m-%d %H:%M:%S UTC"))
    console.print(Panel(header_tbl, title="[bold white]IOC Enrichment Report[/bold white]",
                        border_style="white"))

    result_map = {r.source: r for r in results}

    vt = result_map.get("VirusTotal")
    if vt:
        if vt.skipped:
            console.print(_render_skipped(vt))
        elif not vt.success:
            console.print(_render_error(vt))
        else:
            console.print(_render_vt(vt, ioc_type))

    ab = result_map.get("AbuseIPDB")
    if ab:
        if ab.skipped:
            console.print(_render_skipped(ab))
        elif not ab.success:
            console.print(_render_error(ab))
        else:
            console.print(_render_abuseipdb(ab))

    sh = result_map.get("Shodan")
    if sh:
        if sh.skipped:
            console.print(_render_skipped(sh))
        elif not sh.success:
            console.print(_render_error(sh))
        else:
            console.print(_render_shodan(sh))

    otx = result_map.get("AlienVault OTX")
    if otx:
        if otx.skipped:
            console.print(_render_skipped(otx))
        elif not otx.success:
            console.print(_render_error(otx))
        else:
            console.print(_render_otx(otx))

    console.print(_summary_table(results, final_verdict))

    color = _VERDICT_COLOR.get(final_verdict, "white")
    verdict_panel = Panel(
        f"[{color}]{_VERDICT_ICON[final_verdict]}[/{color}]\n\n[italic]{reasoning}[/italic]",
        title="[bold white]Final Assessment[/bold white]",
        border_style=color.replace("bold ", ""),
        expand=False,
    )
    console.print(verdict_panel)


# ── markdown helpers ──────────────────────────────────────────────────────────

def _md_verdict_badge(verdict: str) -> str:
    return f"**{verdict}**"


def _md_kv(rows: List[Tuple[str, str]]) -> str:
    lines = ["| Field | Value |", "|-------|-------|"]
    for k, v in rows:
        lines.append(f"| {k} | {v} |")
    return "\n".join(lines)


def _md_vt(result: APIResult, ioc_type: IOCType) -> str:
    d = result.data
    if ioc_type == IOCType.IPV4:
        rows = [
            ("Detection ratio", f"{d.get('malicious', 0)}/{d.get('total', 0)} engines"),
            ("Suspicious",      str(d.get("suspicious", 0))),
            ("Harmless",        str(d.get("harmless", 0))),
            ("Country",         d.get("country", "N/A")),
            ("AS Owner",        d.get("as_owner", "N/A")),
            ("Network",         d.get("network", "N/A")),
            ("Last analysis",   d.get("last_analysis_date", "N/A")),
        ]
    else:
        rows = [
            ("Detection ratio",  f"{d.get('malicious', 0)}/{d.get('total', 0)} engines"),
            ("File name",        d.get("meaningful_name", "N/A")),
            ("File type",        d.get("type_description", "N/A")),
            ("Size",             f"{d.get('size', 0):,} bytes"),
            ("MD5",              d.get("md5", "N/A")),
            ("SHA1",             d.get("sha1", "N/A")),
            ("SHA256",           d.get("sha256", "N/A")),
            ("First seen",       d.get("first_submission_date", "N/A")),
            ("Last analysis",    d.get("last_analysis_date", "N/A")),
        ]
    return f"## VirusTotal\n\n{_md_kv(rows)}\n\n**Verdict:** {_md_verdict_badge(result.verdict)}"


def _md_abuseipdb(result: APIResult) -> str:
    d = result.data
    rows = [
        ("Confidence score",   f"{d.get('confidence_score', 0)}%"),
        ("ISP",                d.get("isp", "N/A")),
        ("Usage type",         d.get("usage_type", "N/A")),
        ("Domain",             d.get("domain", "N/A")),
        ("Country",            f"{d.get('country_name', 'N/A')} ({d.get('country_code', '?')})"),
        ("Total reports",      str(d.get("total_reports", 0))),
        ("Distinct reporters", str(d.get("num_distinct_users", 0))),
        ("Last reported",      d.get("last_reported_at", "Never")),
        ("Whitelisted",        str(d.get("is_whitelisted", False))),
        ("Tor exit node",      str(d.get("is_tor", False))),
    ]
    return f"## AbuseIPDB\n\n{_md_kv(rows)}\n\n**Verdict:** {_md_verdict_badge(result.verdict)}"


def _md_shodan(result: APIResult) -> str:
    d = result.data
    ports = ", ".join(str(p) for p in d.get("ports", [])) or "None"
    rows = [
        ("Organization",  d.get("org", "N/A")),
        ("Country",       d.get("country_name", "N/A")),
        ("ISP",           d.get("isp", "N/A")),
        ("OS",            d.get("os", "Unknown")),
        ("Open ports",    ports),
        ("Hostnames",     ", ".join(d.get("hostnames", [])) or "None"),
        ("Tags",          ", ".join(d.get("tags", [])) or "None"),
        ("CVEs",          ", ".join(d.get("vulns", [])) or "None"),
    ]
    services = d.get("services", [])
    svc_lines = ["| Port | Protocol | Module | Banner |", "|------|----------|--------|--------|"]
    for s in services:
        banner = (s.get("banner") or "").replace("\n", " ")[:80]
        svc_lines.append(f"| {s.get('port', '')} | {s.get('transport', 'tcp')} | {s.get('module', '')} | {banner} |")
    svc_table = "\n".join(svc_lines) if services else "_No service data_"
    return (
        f"## Shodan\n\n{_md_kv(rows)}\n\n"
        f"### Services\n\n{svc_table}\n\n"
        f"**Verdict:** {_md_verdict_badge(result.verdict)}"
    )


def _md_otx(result: APIResult) -> str:
    d = result.data
    families = ", ".join(d.get("malware_families", [])) or "None identified"
    tags = ", ".join(d.get("all_tags", [])[:10]) or "None"
    rows = [
        ("Pulse count",      str(d.get("pulse_count", 0))),
        ("Malware families", families),
        ("Top tags",         tags),
        ("Reputation score", str(d.get("reputation", "N/A"))),
    ]
    pulses = d.get("pulses", [])
    pulse_lines = ["| # | Pulse Name | Tags |", "|---|------------|------|"]
    for i, p in enumerate(pulses, 1):
        pulse_lines.append(
            f"| {i} | {p.get('name', '')} | {', '.join(p.get('tags', []))[:60]} |"
        )
    pulse_table = "\n".join(pulse_lines) if pulses else "_No pulses found_"
    return (
        f"## AlienVault OTX\n\n{_md_kv(rows)}\n\n"
        f"### Pulses (top 5)\n\n{pulse_table}\n\n"
        f"**Verdict:** {_md_verdict_badge(result.verdict)}"
    )


# ── public: markdown generation ───────────────────────────────────────────────

def generate_markdown(
    ioc: str,
    ioc_type: IOCType,
    results: List[APIResult],
    scan_time: datetime,
) -> str:
    """Return the full markdown report as a string (does not write to disk)."""
    final_verdict, reasoning = calculate_final_verdict(results)
    result_map = {r.source: r for r in results}

    sections = [
        "# IOC Enrichment Report",
        "",
        "| Field | Value |",
        "|-------|-------|",
        f"| **IOC** | `{ioc}` |",
        f"| **Type** | {ioc_type.value} |",
        f"| **Scan Time** | {scan_time.strftime('%Y-%m-%d %H:%M:%S UTC')} |",
        "",
        "---",
        "",
    ]

    for source, render_fn in [
        ("VirusTotal",     lambda r: _md_vt(r, ioc_type)),
        ("AbuseIPDB",      _md_abuseipdb),
        ("Shodan",         _md_shodan),
        ("AlienVault OTX", _md_otx),
    ]:
        r = result_map.get(source)
        if r is None:
            continue
        if r.skipped:
            sections.append(f"## {source}\n\n_Skipped: {r.key_signal}_\n\n---\n")
        elif not r.success:
            sections.append(f"## {source}\n\n_Error: {r.error}_\n\n---\n")
        else:
            sections.append(render_fn(r) + "\n\n---\n")

    summary_rows = [
        "| Source | Status | Verdict | Key Signal |",
        "|--------|--------|---------|------------|",
    ]
    for r in results:
        status = "SKIPPED" if r.skipped else ("ERROR" if not r.success else "OK")
        verdict = "—" if (r.skipped or not r.success) else r.verdict
        signal = r.key_signal or ("skipped" if r.skipped else "")
        summary_rows.append(f"| {r.source} | {status} | {verdict} | {signal} |")

    sections.append("## Summary\n")
    sections.append("\n".join(summary_rows))
    sections.append(f"\n## Final Verdict: {final_verdict}\n")
    sections.append(f"**Reasoning:** {reasoning}")

    return "\n".join(sections)


def export_markdown(
    ioc: str,
    ioc_type: IOCType,
    results: List[APIResult],
    scan_time: datetime,
    output_dir: str = "reports",
) -> Optional[str]:
    """Generate markdown and write it to output_dir. Returns the file path."""
    content = generate_markdown(ioc, ioc_type, results, scan_time)
    safe_ioc = ioc.replace("/", "_")
    timestamp = scan_time.strftime("%Y%m%d_%H%M%S")
    filename = f"report_{safe_ioc}_{timestamp}.md"
    filepath = Path(output_dir) / filename

    try:
        filepath.parent.mkdir(parents=True, exist_ok=True)
        filepath.write_text(content, encoding="utf-8")
        return str(filepath)
    except OSError as exc:
        console.print(f"[red]Could not write report: {exc}[/red]")
        return None
