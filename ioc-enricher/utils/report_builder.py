"""Rich terminal output and markdown export for IOC enrichment results."""

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from utils.ioc_detector import IOCType
from utils.models import APIResult

console = Console()

_VERDICT_COLOR = {
    "MALICIOUS":  "bold red",
    "SUSPICIOUS": "bold yellow",
    "BENIGN":     "bold green",
    "UNKNOWN":    "dim white",
}
_VERDICT_ICON = {
    "MALICIOUS":  "[bold red]  MALICIOUS [/bold red]",
    "SUSPICIOUS": "[bold yellow]  SUSPICIOUS [/bold yellow]",
    "BENIGN":     "[bold green]  BENIGN [/bold green]",
    "UNKNOWN":    "[dim]  UNKNOWN [/dim]",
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


# ── rich rendering helpers ────────────────────────────────────────────────────

def _kv(rows: List[Tuple[str, str]]) -> Table:
    t = Table(show_header=False, box=box.SIMPLE, padding=(0, 1), expand=False)
    t.add_column("k", style="bold cyan", no_wrap=True)
    t.add_column("v", style="white")
    for k, v in rows:
        t.add_row(k, str(v) if v is not None else "N/A")
    return t


class _Stacked:
    def __init__(self, *items):
        self.items = items
    def __rich_console__(self, console, options):
        for item in self.items:
            yield item


def _stack(*items) -> _Stacked:
    return _Stacked(*items)


def _verdict_line(verdict: str) -> Text:
    return Text(f"  Verdict: {verdict}", style=_VERDICT_COLOR.get(verdict, "white"))


# ── per-source terminal panels ────────────────────────────────────────────────

def _panel_vt_ip(r: APIResult) -> Panel:
    d = r.data
    rows = [
        ("Detection ratio", f"{d.get('malicious',0)}/{d.get('total',0)} engines"),
        ("Suspicious",      str(d.get("suspicious", 0))),
        ("Harmless",        str(d.get("harmless", 0))),
        ("Country",         d.get("country", "N/A")),
        ("AS Owner",        d.get("as_owner", "N/A")),
        ("Network",         d.get("network", "N/A")),
        ("Last analysis",   d.get("last_analysis_date", "N/A")),
    ]
    return Panel(_stack(_kv(rows), _verdict_line(r.verdict)),
                 title="[bold blue]VirusTotal[/bold blue]", border_style="blue")


def _panel_vt_hash(r: APIResult) -> Panel:
    d = r.data
    rows = [
        ("Detection ratio",   f"{d.get('malicious',0)}/{d.get('total',0)} engines"),
        ("Suspicious",        str(d.get("suspicious", 0))),
        ("File name",         d.get("meaningful_name", "N/A")),
        ("File type",         d.get("type_description", "N/A")),
        ("Size",              f"{d.get('size',0):,} bytes"),
        ("MD5",               d.get("md5",    "N/A")),
        ("SHA1",              d.get("sha1",   "N/A")),
        ("SHA256",            d.get("sha256", "N/A")),
        ("First seen",        d.get("first_submission_date", "N/A")),
        ("Last analysis",     d.get("last_analysis_date",    "N/A")),
    ]
    return Panel(_stack(_kv(rows), _verdict_line(r.verdict)),
                 title="[bold blue]VirusTotal[/bold blue]", border_style="blue")


def _panel_vt_url(r: APIResult) -> Panel:
    d = r.data
    rows = [
        ("Detection ratio", f"{d.get('malicious',0)}/{d.get('total',0)} engines"),
        ("Reputation",      str(d.get("reputation", 0))),
        ("Categories",      ", ".join(d.get("categories", [])) or "None"),
        ("Final URL",       d.get("last_final_url", "N/A")),
        ("Page title",      d.get("title", "N/A")),
        ("Last analysis",   d.get("last_analysis_date", "N/A")),
    ]
    return Panel(_stack(_kv(rows), _verdict_line(r.verdict)),
                 title="[bold blue]VirusTotal (URL)[/bold blue]", border_style="blue")


def _panel_abuseipdb(r: APIResult) -> Panel:
    d = r.data
    rows = [
        ("Confidence score",   f"{d.get('confidence_score', 0)}%"),
        ("ISP",                d.get("isp", "N/A")),
        ("Usage type",         d.get("usage_type", "N/A")),
        ("Domain",             d.get("domain", "N/A")),
        ("Country",            f"{d.get('country_name','N/A')} ({d.get('country_code','?')})"),
        ("Total reports",      str(d.get("total_reports", 0))),
        ("Distinct reporters", str(d.get("num_distinct_users", 0))),
        ("Last reported",      d.get("last_reported_at", "Never")),
        ("Whitelisted",        str(d.get("is_whitelisted", False))),
        ("Tor exit node",      str(d.get("is_tor", False))),
    ]
    return Panel(_stack(_kv(rows), _verdict_line(r.verdict)),
                 title="[bold magenta]AbuseIPDB[/bold magenta]", border_style="magenta")


def _panel_shodan(r: APIResult) -> Panel:
    d = r.data
    rows = [
        ("Organization", d.get("org", "N/A")),
        ("Country",      d.get("country_name", "N/A")),
        ("ISP",          d.get("isp", "N/A")),
        ("OS",           d.get("os", "Unknown")),
        ("Open ports",   ", ".join(str(p) for p in d.get("ports", [])) or "None"),
        ("Hostnames",    ", ".join(d.get("hostnames", [])) or "None"),
        ("Tags",         ", ".join(d.get("tags", [])) or "None"),
        ("CVEs",         ", ".join(d.get("vulns", [])) or "None"),
    ]
    services = d.get("services", [])
    svc_tbl = None
    if services:
        svc_tbl = Table(show_header=True, box=box.SIMPLE_HEAVY, padding=(0,1), expand=False)
        svc_tbl.add_column("Port", style="cyan", no_wrap=True)
        svc_tbl.add_column("Proto"); svc_tbl.add_column("Module")
        svc_tbl.add_column("Banner", style="dim white")
        for s in services:
            svc_tbl.add_row(str(s.get("port","")), s.get("transport","tcp"),
                            s.get("module",""), (s.get("banner") or "").replace("\n"," ")[:80])
    items = [_kv(rows), _verdict_line(r.verdict)]
    if svc_tbl:
        items.insert(1, svc_tbl)
    return Panel(_stack(*items), title="[bold cyan]Shodan[/bold cyan]", border_style="cyan")


def _panel_otx(r: APIResult) -> Panel:
    d = r.data
    rows = [
        ("Pulse count",       str(d.get("pulse_count", 0))),
        ("Malware families",  ", ".join(d.get("malware_families", [])) or "None"),
        ("Top tags",          ", ".join(d.get("all_tags", [])[:10]) or "None"),
        ("Reputation score",  str(d.get("reputation", "N/A"))),
    ]
    pulses = d.get("pulses", [])
    p_tbl = None
    if pulses:
        p_tbl = Table(show_header=True, box=box.SIMPLE_HEAVY, padding=(0,1), expand=False)
        p_tbl.add_column("#", style="dim", width=3)
        p_tbl.add_column("Pulse name", style="white")
        p_tbl.add_column("Tags", style="dim white")
        for i, p in enumerate(pulses, 1):
            p_tbl.add_row(str(i), p.get("name",""), ", ".join(p.get("tags",[]))[:60])
    items = [_kv(rows), _verdict_line(r.verdict)]
    if p_tbl:
        items.insert(1, p_tbl)
    return Panel(_stack(*items), title="[bold yellow]AlienVault OTX[/bold yellow]", border_style="yellow")


def _panel_urlscan(r: APIResult) -> Panel:
    d = r.data
    rows = [
        ("Page title",        d.get("page_title", "N/A")),
        ("Final URL",         d.get("final_url", "N/A")),
        ("Server",            d.get("server", "N/A")),
        ("HTTP status",       str(d.get("status", 0))),
        ("Verdict score",     f"{d.get('verdict_score',0)}/100"),
        ("Malicious verdict", str(d.get("malicious", False))),
        ("Categories",        ", ".join(d.get("categories", [])) or "None"),
        ("Technologies",      ", ".join(d.get("technologies", [])) or "None"),
        ("Country",           d.get("country", "N/A")),
        ("ASN",               d.get("asn", "N/A")),
        ("Contacted IPs",     ", ".join(d.get("contacted_ips", [])[:5]) or "None"),
        ("Contacted domains", ", ".join(d.get("contacted_domains", [])[:5]) or "None"),
    ]
    return Panel(_stack(_kv(rows), _verdict_line(r.verdict)),
                 title="[bold green]URLScan.io[/bold green]", border_style="green")


def _panel_domain_age(r: APIResult) -> Panel:
    d = r.data
    age = d.get("age_days")
    rows = [
        ("Domain",      d.get("domain", "N/A")),
        ("Age (days)",  str(age) if age is not None else "Unknown"),
        ("Status",      "Recently registered (< 30 days)" if (age is not None and age < 30) else "Established"),
    ]
    return Panel(_stack(_kv(rows), _verdict_line(r.verdict)),
                 title="[bold white]Domain Age[/bold white]", border_style="white")


def _panel_skipped(r: APIResult) -> Panel:
    return Panel(Text(f"  {r.key_signal or 'Source skipped'}", style="dim italic"),
                 title=f"[dim]{r.source}[/dim]", border_style="dim")


def _panel_error(r: APIResult) -> Panel:
    return Panel(Text(f"  Error: {r.error or 'Unknown'}", style="red italic"),
                 title=f"[red]{r.source}[/red]", border_style="red")


def _render_source(r: APIResult, ioc_type: IOCType) -> Panel:
    if r.skipped:
        return _panel_skipped(r)
    if not r.success:
        return _panel_error(r)
    match r.source:
        case "VirusTotal":
            if ioc_type == IOCType.URL:
                return _panel_vt_url(r)
            elif ioc_type == IOCType.IPV4:
                return _panel_vt_ip(r)
            else:
                return _panel_vt_hash(r)
        case "AbuseIPDB":
            return _panel_abuseipdb(r)
        case "Shodan":
            return _panel_shodan(r)
        case "AlienVault OTX":
            return _panel_otx(r)
        case "URLScan.io":
            return _panel_urlscan(r)
        case "Domain Age":
            return _panel_domain_age(r)
        case _:
            rows = [(k, str(v)) for k, v in r.data.items() if isinstance(v, (str, int, float, bool))]
            return Panel(_stack(_kv(rows[:10]), _verdict_line(r.verdict)),
                         title=f"[white]{r.source}[/white]", border_style="white")


# ── summary table ─────────────────────────────────────────────────────────────

def _summary_table(results: List[APIResult], final_verdict: str) -> Table:
    t = Table(title="Summary", box=box.ROUNDED, expand=False, show_lines=True)
    t.add_column("Source",     style="bold white", no_wrap=True)
    t.add_column("Status",     no_wrap=True)
    t.add_column("Verdict",    no_wrap=True)
    t.add_column("Key Signal", style="white")
    for r in results:
        if r.skipped:
            status, vt, sig = "[dim]SKIPPED[/dim]", "[dim]—[/dim]", r.key_signal
        elif not r.success:
            status, vt, sig = "[red]ERROR[/red]", "[dim]—[/dim]", r.error or ""
        else:
            status = "[green]OK[/green]"
            c = _VERDICT_COLOR.get(r.verdict, "white")
            vt, sig = f"[{c}]{r.verdict}[/{c}]", r.key_signal
        t.add_row(r.source, status, vt, sig)
    c = _VERDICT_COLOR.get(final_verdict, "white")
    t.caption = f"Final Verdict: [{c}]{final_verdict}[/{c}]"
    return t


# ── public: terminal ──────────────────────────────────────────────────────────

def print_report(
    ioc: str,
    ioc_type: IOCType,
    results: List[APIResult],
    scan_time: datetime,
) -> None:
    final_verdict, reasoning = calculate_final_verdict(results)

    hdr = Table(show_header=False, box=None, padding=(0, 2))
    hdr.add_column("k", style="bold dim")
    hdr.add_column("v", style="bold white")
    hdr.add_row("IOC",       ioc)
    hdr.add_row("Type",      ioc_type.value)
    hdr.add_row("Scan Time", scan_time.strftime("%Y-%m-%d %H:%M:%S UTC"))
    console.print(Panel(hdr, title="[bold white]IOC Enrichment Report[/bold white]",
                        border_style="white"))

    for r in results:
        console.print(_render_source(r, ioc_type))

    console.print(_summary_table(results, final_verdict))

    c = _VERDICT_COLOR.get(final_verdict, "white")
    console.print(Panel(
        f"[{c}]{_VERDICT_ICON[final_verdict]}[/{c}]\n\n[italic]{reasoning}[/italic]",
        title="[bold white]Final Assessment[/bold white]",
        border_style=c.replace("bold ", ""), expand=False,
    ))


# ── markdown helpers ──────────────────────────────────────────────────────────

def _md_kv(rows: List[Tuple[str, str]]) -> str:
    lines = ["| Field | Value |", "|-------|-------|"]
    lines += [f"| {k} | {v} |" for k, v in rows]
    return "\n".join(lines)


def _md_vt(r: APIResult, ioc_type: IOCType) -> str:
    d = r.data
    if ioc_type == IOCType.URL:
        rows = [
            ("Detection ratio", f"{d.get('malicious',0)}/{d.get('total',0)} engines"),
            ("Reputation",      str(d.get("reputation", 0))),
            ("Categories",      ", ".join(d.get("categories", [])) or "None"),
            ("Final URL",       d.get("last_final_url", "N/A")),
            ("Page title",      d.get("title", "N/A")),
            ("Last analysis",   d.get("last_analysis_date", "N/A")),
        ]
    elif ioc_type == IOCType.IPV4:
        rows = [
            ("Detection ratio", f"{d.get('malicious',0)}/{d.get('total',0)} engines"),
            ("Country",         d.get("country", "N/A")),
            ("AS Owner",        d.get("as_owner", "N/A")),
            ("Network",         d.get("network", "N/A")),
            ("Last analysis",   d.get("last_analysis_date", "N/A")),
        ]
    else:
        rows = [
            ("Detection ratio",  f"{d.get('malicious',0)}/{d.get('total',0)} engines"),
            ("File name",        d.get("meaningful_name", "N/A")),
            ("File type",        d.get("type_description", "N/A")),
            ("Size",             f"{d.get('size',0):,} bytes"),
            ("MD5",              d.get("md5", "N/A")),
            ("SHA1",             d.get("sha1", "N/A")),
            ("SHA256",           d.get("sha256", "N/A")),
            ("First seen",       d.get("first_submission_date", "N/A")),
            ("Last analysis",    d.get("last_analysis_date", "N/A")),
        ]
    return f"## VirusTotal\n\n{_md_kv(rows)}\n\n**Verdict:** **{r.verdict}**"


def _md_abuseipdb(r: APIResult) -> str:
    d = r.data
    rows = [
        ("Confidence score",   f"{d.get('confidence_score',0)}%"),
        ("ISP",                d.get("isp", "N/A")),
        ("Usage type",         d.get("usage_type", "N/A")),
        ("Country",            f"{d.get('country_name','N/A')} ({d.get('country_code','?')})"),
        ("Total reports",      str(d.get("total_reports", 0))),
        ("Tor exit node",      str(d.get("is_tor", False))),
    ]
    return f"## AbuseIPDB\n\n{_md_kv(rows)}\n\n**Verdict:** **{r.verdict}**"


def _md_shodan(r: APIResult) -> str:
    d = r.data
    ports = ", ".join(str(p) for p in d.get("ports", [])) or "None"
    rows = [
        ("Organization", d.get("org", "N/A")),
        ("Country",      d.get("country_name", "N/A")),
        ("Open ports",   ports),
        ("Tags",         ", ".join(d.get("tags", [])) or "None"),
        ("CVEs",         ", ".join(d.get("vulns", [])) or "None"),
    ]
    services = d.get("services", [])
    svc = "\n".join([
        "| Port | Proto | Module | Banner |", "|------|-------|--------|--------|",
    ] + [f"| {s.get('port','')} | {s.get('transport','tcp')} | {s.get('module','')} | {(s.get('banner') or '').replace(chr(10),' ')[:80]} |"
         for s in services]) if services else "_No service data_"
    return f"## Shodan\n\n{_md_kv(rows)}\n\n### Services\n\n{svc}\n\n**Verdict:** **{r.verdict}**"


def _md_otx(r: APIResult) -> str:
    d = r.data
    rows = [
        ("Pulse count",      str(d.get("pulse_count", 0))),
        ("Malware families", ", ".join(d.get("malware_families", [])) or "None"),
        ("Top tags",         ", ".join(d.get("all_tags", [])[:10]) or "None"),
    ]
    pulses = d.get("pulses", [])
    plines = ["| # | Pulse | Tags |", "|---|-------|------|"]
    plines += [f"| {i} | {p.get('name','')} | {', '.join(p.get('tags',[]))[:60]} |"
               for i, p in enumerate(pulses, 1)]
    pt = "\n".join(plines) if pulses else "_No pulses_"
    return f"## AlienVault OTX\n\n{_md_kv(rows)}\n\n### Pulses\n\n{pt}\n\n**Verdict:** **{r.verdict}**"


def _md_urlscan(r: APIResult) -> str:
    d = r.data
    rows = [
        ("Page title",        d.get("page_title", "N/A")),
        ("Final URL",         d.get("final_url", "N/A")),
        ("Verdict score",     f"{d.get('verdict_score',0)}/100"),
        ("Malicious verdict", str(d.get("malicious", False))),
        ("Categories",        ", ".join(d.get("categories", [])) or "None"),
        ("Technologies",      ", ".join(d.get("technologies", [])) or "None"),
        ("Contacted IPs",     ", ".join(d.get("contacted_ips", [])[:5]) or "None"),
        ("Contacted domains", ", ".join(d.get("contacted_domains", [])[:5]) or "None"),
    ]
    return f"## URLScan.io\n\n{_md_kv(rows)}\n\n**Verdict:** **{r.verdict}**"


def _md_domain_age(r: APIResult) -> str:
    d = r.data
    rows = [
        ("Domain",     d.get("domain", "N/A")),
        ("Age (days)", str(d.get("age_days", "Unknown"))),
    ]
    return f"## Domain Age\n\n{_md_kv(rows)}\n\n**Verdict:** **{r.verdict}**"


def _md_source(r: APIResult, ioc_type: IOCType) -> str:
    if r.skipped:
        return f"## {r.source}\n\n_Skipped: {r.key_signal}_"
    if not r.success:
        return f"## {r.source}\n\n_Error: {r.error}_"
    match r.source:
        case "VirusTotal":     return _md_vt(r, ioc_type)
        case "AbuseIPDB":      return _md_abuseipdb(r)
        case "Shodan":         return _md_shodan(r)
        case "AlienVault OTX": return _md_otx(r)
        case "URLScan.io":     return _md_urlscan(r)
        case "Domain Age":     return _md_domain_age(r)
        case _:
            rows = [(k, str(v)) for k, v in r.data.items() if isinstance(v, (str, int, float, bool))]
            return f"## {r.source}\n\n{_md_kv(rows[:10])}\n\n**Verdict:** **{r.verdict}**"


# ── public: markdown ──────────────────────────────────────────────────────────

def generate_markdown(
    ioc: str,
    ioc_type: IOCType,
    results: List[APIResult],
    scan_time: datetime,
    artifact_enrichments: Optional[List[Dict[str, Any]]] = None,
) -> str:
    """Return the full markdown report as a string."""
    final_verdict, reasoning = calculate_final_verdict(results)

    sections: List[str] = [
        "# IOC Enrichment Report", "",
        "| Field | Value |", "|-------|-------|",
        f"| **IOC** | `{ioc}` |",
        f"| **Type** | {ioc_type.value} |",
        f"| **Scan Time** | {scan_time.strftime('%Y-%m-%d %H:%M:%S UTC')} |",
        "", "---", "",
    ]

    for r in results:
        sections.append(_md_source(r, ioc_type) + "\n\n---\n")

    # Summary table
    summary_rows = ["| Source | Status | Verdict | Key Signal |", "|--------|--------|---------|------------|"]
    for r in results:
        status  = "SKIPPED" if r.skipped else ("ERROR" if not r.success else "OK")
        verdict = "—" if (r.skipped or not r.success) else r.verdict
        signal  = r.key_signal or ""
        summary_rows.append(f"| {r.source} | {status} | {verdict} | {signal} |")

    sections.append("## Summary\n\n" + "\n".join(summary_rows))
    sections.append(f"\n## Final Verdict: {final_verdict}\n\n**Reasoning:** {reasoning}")

    # Artifact enrichments (URL IOC only)
    if artifact_enrichments:
        sections.append("\n\n---\n\n## Extracted Artifacts\n")
        art_table = ["| Artifact | Type | Verdict | Key Signal |", "|----------|------|---------|------------|"]
        for ae in artifact_enrichments:
            art_table.append(
                f"| `{ae.get('value','')}` | {ae.get('ioc_type','')} | "
                f"{ae.get('final_verdict','')} | {ae.get('reasoning','')[:80]} |"
            )
        sections.append("\n".join(art_table))

        for ae in artifact_enrichments:
            sections.append(f"\n### Artifact: `{ae.get('value','')}`\n")
            sections.append(f"**Type:** {ae.get('ioc_type','')}  \n**Context:** {ae.get('context','')}\n")
            for r_dict in ae.get("results", []):
                src = r_dict.get("source", "")
                v   = r_dict.get("verdict", "UNKNOWN")
                sig = r_dict.get("key_signal", "")
                skip = r_dict.get("skipped", False)
                err  = r_dict.get("error", "")
                if skip:
                    sections.append(f"- **{src}**: SKIPPED — {sig}")
                elif err:
                    sections.append(f"- **{src}**: ERROR — {err}")
                else:
                    sections.append(f"- **{src}**: {v} — {sig}")

    return "\n".join(sections)


def export_markdown(
    ioc: str,
    ioc_type: IOCType,
    results: List[APIResult],
    scan_time: datetime,
    output_dir: str = "reports",
    artifact_enrichments: Optional[List[Dict[str, Any]]] = None,
) -> Optional[str]:
    content = generate_markdown(ioc, ioc_type, results, scan_time, artifact_enrichments)
    safe_ioc = ioc.replace("/", "_").replace(":", "_").replace("?", "_")[:80]
    timestamp = scan_time.strftime("%Y%m%d_%H%M%S")
    filepath = Path(output_dir) / f"report_{safe_ioc}_{timestamp}.md"
    try:
        filepath.parent.mkdir(parents=True, exist_ok=True)
        filepath.write_text(content, encoding="utf-8")
        return str(filepath)
    except OSError as exc:
        console.print(f"[red]Could not write report: {exc}[/red]")
        return None
