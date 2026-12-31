"""Command-line interface for ThreatLens."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from threatlens.analyzer import analyze_files
from threatlens.enrichment import build_providers
from threatlens.io_handler import write_csv_report, write_json_report
from threatlens.logging_config import configure_logging
from threatlens.models import ThreatLensReport


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threatlens",
        description=(
            "ThreatLens: Validate, normalize, deduplicate, correlate, and score IOCs "
            "with transparent distinction between syntax validity and maliciousness."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser(
        "analyze",
        help="Analyze indicators from one or more TXT or CSV files.",
    )
    analyze.add_argument(
        "-i",
        "--input",
        dest="inputs",
        nargs="+",
        required=True,
        help="Input TXT or CSV file path(s).",
    )
    analyze.add_argument(
        "--csv-column",
        default=None,
        help="Explicit CSV column name holding indicators (auto-detected if omitted).",
    )
    analyze.add_argument(
        "--json-out",
        default=None,
        help="Output path for the full JSON report.",
    )
    analyze.add_argument(
        "--csv-out",
        default=None,
        help="Output path for the flat CSV summary report.",
    )
    analyze.add_argument(
        "--enrich",
        nargs="*",
        default=[],
        help=(
            "Optional external providers to query (choices: virustotal, abuseipdb). "
            "Requires API keys in environment variables."
        ),
    )
    analyze.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        help="Logging verbosity level (default: INFO).",
    )
    analyze.add_argument(
        "--json-logs",
        action="store_true",
        help="Emit structured JSON log lines to stderr.",
    )
    return parser


def _print_summary(report: ThreatLensReport) -> None:
    s = report.summary
    print(f"ThreatLens v{report.version} - Analysis Summary")
    print("=" * 48)
    print(f"Raw inputs:          {s['total_raw_inputs']}")
    print(f"Unique indicators:   {s['unique_indicators']}")
    print(f"Duplicates merged:   {s['duplicates_merged']}")
    print(f"Valid syntax:        {s['valid_indicators']}")
    print(f"Invalid syntax:      {s['invalid_indicators']}")
    print(f"Defanged inputs:     {s['defanged_inputs']}")
    print(f"Correlation groups:  {s['correlation_groups']}")
    print(f"By type:             {s['by_type']}")
    print(f"By verdict:          {s['by_verdict']}")
    print(f"By risk band:        {s['by_risk_band']}")
    print("-" * 48)
    print(
        "[Note] Triage scoring only - verify indicators against authoritative intel "
        "before blocking."
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning process exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(level=args.log_level, json_format=args.json_logs)

    if args.command == "analyze":
        try:
            providers = build_providers(args.enrich) if args.enrich else []
            input_paths = [Path(p) for p in args.inputs]
            report = analyze_files(
                input_paths,
                csv_column=args.csv_column,
                providers=providers,
            )
            if args.json_out:
                out_json = Path(args.json_out)
                write_json_report(report, out_json)
                logger.info(
                    "Wrote JSON report",
                    extra={"event": "report_written", "context": {"path": str(out_json)}},
                )
            if args.csv_out:
                out_csv = Path(args.csv_out)
                write_csv_report(report, out_csv)
                logger.info(
                    "Wrote CSV report",
                    extra={"event": "report_written", "context": {"path": str(out_csv)}},
                )
            _print_summary(report)
            return 0
        except (FileNotFoundError, ValueError, OSError) as exc:
            logger.error(
                "Analysis failed: %s",
                exc,
                extra={"event": "analysis_error"},
            )
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    return 1
