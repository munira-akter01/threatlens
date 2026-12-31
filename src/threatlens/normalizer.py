"""Normalization and deduplication pipeline for raw indicators."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from threatlens.models import IOCRecord, SourceOccurrence
from threatlens.validators import classify_and_validate, refang_indicator


@dataclass(slots=True)
class RawIndicatorInput:
    """Raw indicator entry before normalization and deduplication."""

    value: str
    source: str = "inline"
    line_number: int | None = None
    tags: tuple[str, ...] = ()
    note: str = ""


def normalize_and_deduplicate(items: Iterable[RawIndicatorInput]) -> tuple[list[IOCRecord], int]:
    """Refang, validate, normalize, and deduplicate indicator inputs.

    Deduplication is keyed on ``(ioc_type, normalized_value)`` while preserving
    all provenance occurrences for correlation and auditability.

    Args:
        items: Raw indicator entries.

    Returns:
        Tuple of ``(unique_records, total_raw_count)``.
    """
    records_by_key: dict[tuple[str, str], IOCRecord] = {}
    total_raw = 0

    for item in items:
        raw_val = item.value.strip()
        if not raw_val:
            continue
        total_raw += 1

        refanged, was_defanged = refang_indicator(raw_val)
        result = classify_and_validate(refanged)
        key = (result.ioc_type.value, result.normalized_value)

        occurrence = SourceOccurrence(
            source=item.source,
            line_number=item.line_number,
            raw_value=raw_val,
            tags=list(item.tags),
            note=item.note,
        )

        existing = records_by_key.get(key)
        if existing is not None:
            existing.occurrence_count += 1
            existing.was_defanged = existing.was_defanged or was_defanged
            existing.sources.append(occurrence)
            continue

        records_by_key[key] = IOCRecord(
            raw_input=raw_val,
            normalized_value=result.normalized_value,
            ioc_type=result.ioc_type,
            validation_status=result.validation_status,
            validation_reason=result.validation_reason,
            was_defanged=was_defanged,
            attributes=result.attributes,
            occurrence_count=1,
            sources=[occurrence],
        )

    return list(records_by_key.values()), total_raw
