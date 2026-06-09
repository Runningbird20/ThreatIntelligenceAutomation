#!/usr/bin/env python3
"""IOC Enrichment Tool — queries VirusTotal, AbuseIPDB, Shodan, and OTX in parallel."""

import argparse
import asyncio
import sys
from datetime import datetime, timezone
from pathlib import Path

import aiohttp
from dotenv import load_dotenv
from rich.console import Console

from integrations import abuseipdb, otx, shodan, virustotal
from utils.ioc_detector import IOCType, detect_ioc_type
from utils.models import APIResult
from utils.report_builder import export_markdown, print_report

console = Console()


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="ioc-enricher",
        description="Cyber Threat Intelligence IOC Enrichment Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py --ioc 8.8.8.8
  python main.py --ioc d41d8cd98f00b204e9800998ecf8427e
  python main.py --ioc 185.220.101.34 --mock
  python main.py --ioc e3b0c44298fc1c149afbf4c8996fb924 --no-export
        """,
    )
    parser.add_argument(
        "--ioc", required=True,
        help="IPv4 address or file hash (MD5 / SHA1 / SHA256) to investigate",
    )
    parser.add_argument(
        "--mock", action="store_true",
        help="Return realistic mock data — no API keys required (demo / offline mode)",
    )
    parser.add_argument(
        "--no-export", action="store_true",
        help="Skip writing the markdown report file",
    )
    parser.add_argument(
        "--output-dir", default="reports",
        help="Directory for markdown reports (default: reports/)",
    )
    parser.add_argument(
        "--env-file", default=".env",
        help="Path to .env file containing API keys (default: .env)",
    )
    return parser.parse_args()


async def _run_enrichment(
    ioc: str,
    ioc_type: IOCType,
    mock: bool,
) -> list[APIResult]:
    async with aiohttp.ClientSession() as session:
        tasks = [
            virustotal.enrich(session, ioc, ioc_type, mock=mock),
            abuseipdb.enrich(session, ioc, ioc_type, mock=mock),
            shodan.enrich(session, ioc, ioc_type, mock=mock),
            otx.enrich(session, ioc, ioc_type, mock=mock),
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)

    # Wrap any unexpected exceptions as failed APIResult objects
    cleaned: list[APIResult] = []
    sources = ["VirusTotal", "AbuseIPDB", "Shodan", "AlienVault OTX"]
    for i, r in enumerate(results):
        if isinstance(r, APIResult):
            cleaned.append(r)
        else:
            cleaned.append(APIResult(
                source=sources[i], success=False,
                error=str(r), verdict="UNKNOWN", key_signal="Unhandled exception",
            ))
    return cleaned


def main() -> None:
    args = _parse_args()

    # Load environment variables
    env_path = Path(args.env_file)
    if env_path.exists():
        load_dotenv(env_path)
    elif not args.mock:
        console.print(
            f"[yellow]Warning:[/yellow] {args.env_file} not found. "
            "API keys will be read from the environment, or sources will be skipped.\n"
            "Run with [bold]--mock[/bold] for a keyless demo."
        )

    ioc = args.ioc.strip()
    ioc_type = detect_ioc_type(ioc)

    if ioc_type == IOCType.UNKNOWN:
        console.print(
            f"[red]Error:[/red] '{ioc}' is not a recognised IOC.\n"
            "Accepted formats: IPv4 address, MD5 (32 chars), SHA1 (40 chars), SHA256 (64 chars)."
        )
        sys.exit(1)

    mode_label = " [bold yellow](MOCK MODE)[/bold yellow]" if args.mock else ""
    console.print(
        f"\n[bold white]Querying {ioc_type.value}[/bold white] "
        f"[bold cyan]{ioc}[/bold cyan]{mode_label}\n"
    )

    scan_time = datetime.now(timezone.utc)

    try:
        results = asyncio.run(_run_enrichment(ioc, ioc_type, mock=args.mock))
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted.[/yellow]")
        sys.exit(0)

    print_report(ioc, ioc_type, results, scan_time)

    if not args.no_export:
        path = export_markdown(ioc, ioc_type, results, scan_time, output_dir=args.output_dir)
        if path:
            console.print(f"\n[dim]Report saved →[/dim] [bold white]{path}[/bold white]\n")


if __name__ == "__main__":
    main()
