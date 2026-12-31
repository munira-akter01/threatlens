"""File ingestion (TXT/CSV) and report export (JSON/CSV) for ThreatLens."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from threatlens.models import ThreatLensReport
from threatlens.normalizer import RawIndicatorInput

_DEFAULT_INDICATOR_COLUMNS = ("indicator", "ioc", "value", "observable")


def load_txt_indicators(path: Path) -> list[RawIndicatorInput]:
    """Read indicators from a plain-text file (one entry per line)."""
    entries: list[RawIndicatorInput] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_no, raw_line in enumerate(handle, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            entries.append(
                RawIndicatorInput(
                    value=stripped,
                    source=path.name,
                    line_number=line_no,
                )
            )
    return entries


def load_csv_indicators(
    path: Path,
    indicator_column: str | None = None,
) -> list[RawIndicatorInput]:
    """Read indicators and optional metadata columns from a CSV file."""
    entries: list[RawIndicatorInput] = []
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            return entries

        field_map = {name.strip().lower(): name for name in reader.fieldnames}
        target_col: str | None = None
        if indicator_column:
            target_col = field_map.get(indicator_column.strip().lower())
            if target_col is None:
                raise ValueError(
                    f"Column {indicator_column!r} not found in {path.name}. "
                    f"Available columns: {', '.join(reader.fieldnames)}"
                )
        else:
            for candidate in _DEFAULT_INDICATOR_COLUMNS:
                if candidate in field_map:
                    target_col = field_map[candidate]
                    break
            if target_col is None:
                raise ValueError(
                    f"Could not auto-detect indicator column in {path.name}. "
                    f"Specify --csv-column. Found: {', '.join(reader.fieldnames)}"
                )

        source_col = field_map.get("source")
        tag_col = field_map.get("tags") or field_map.get("tag")
        note_col = field_map.get("note") or field_map.get("notes")

        for row_num, row in enumerate(reader, start=2):
            raw_val = (row.get(target_col) or "").strip()
            if not raw_val:
                continue
            row_source = (row.get(source_col) or path.name).strip() if source_col else path.name
            raw_tags = (row.get(tag_col) or "").strip() if tag_col else ""
            tags = tuple(t.strip() for t in raw_tags.split(";") if t.strip())
            note = (row.get(note_col) or "").strip() if note_col else ""
            entries.append(
                RawIndicatorInput(
                    value=raw_val,
                    source=row_source or path.name,
                    line_number=row_num,
                    tags=tags,
                    note=note,
                )
            )
    return entries


def load_indicators_from_path(
    path: Path,
    csv_column: str | None = None,
) -> list[RawIndicatorInput]:
    """Load raw indicators from a TXT or CSV file based on suffix."""
    if not path.exists():
        raise FileNotFoundError(f"Input file not found: {path}")
    suffix = path.suffix.lower()
    if suffix == ".csv":
        return load_csv_indicators(path, indicator_column=csv_column)
    if suffix in {".txt", ".ioc", ".log", ""}:
        return load_txt_indicators(path)
    raise ValueError(f"Unsupported input format: {path.suffix!r} (expected .txt or .csv)")


def write_json_report(report: ThreatLensReport, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(report.to_dict(), handle, indent=2)
        handle.write("\n")


def write_csv_report(report: ThreatLensReport, path: Path) -> None:
    """Write a flat analyst-friendly CSV summary of analyzed indicators."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "normalized_value",
        "ioc_type",
        "validation_status",
        "validation_reason",
        "was_defanged",
        "occurrence_count",
        "sources",
        "contextual_score",
        "risk_band",
        "maliciousness_verdict",
        "verdict_basis",
        "signal_codes",
        "correlation_ids",
    ]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for rec in report.indicators:
            risk = rec.risk
            sources = ";".join(sorted({occ.source for occ in rec.sources}))
            signal_codes = ";".join(sig.code for sig in risk.signals) if risk else ""
            writer.writerow(
                {
                    "normalized_value": rec.normalized_value,
                    "ioc_type": rec.ioc_type.value,
                    "validation_status": rec.validation_status.value,
                    "validation_reason": rec.validation_reason,
                    "was_defanged": str(rec.was_defanged).lower(),
                    "occurrence_count": rec.occurrence_count,
                    "sources": sources,
                    "contextual_score": risk.contextual_score if risk else 0,
                    "risk_band": risk.risk_band if risk else "unknown",
                    "maliciousness_verdict": risk.verdict.value if risk else "unknown",
                    "verdict_basis": risk.verdict_basis if risk else "",
                    "signal_codes": signal_codes,
                    "correlation_ids": ";".join(rec.correlation_ids),
                }
            )
