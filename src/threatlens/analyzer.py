"""High-level analysis orchestration for ThreatLens."""

from __future__ import annotations

import logging
from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

from threatlens.correlator import correlate_indicators
from threatlens.enrichment import ThreatIntelProvider
from threatlens.io_handler import load_indicators_from_path
from threatlens.models import ThreatLensReport, ValidationStatus
from threatlens.normalizer import RawIndicatorInput, normalize_and_deduplicate
from threatlens.scorer import score_indicator

logger = logging.getLogger("threatlens.analyzer")

_TOOL_VERSION = "1.0.0"
_DISCLAIMER = (
    "Indicator syntax validation and contextual risk scores support triage only "
    "and do NOT confirm maliciousness. Verdicts remain 'unknown' or "
    "'non_routable_reserved' unless corroborated by authoritative threat intelligence "
    "or direct investigation."
)


def analyze_indicators(
    items: Iterable[RawIndicatorInput],
    providers: list[ThreatIntelProvider] | None = None,
) -> ThreatLensReport:
    """Run the full ThreatLens pipeline over raw indicator entries.

    Steps:
      1. Refang, classify, validate, normalize, and deduplicate.
      2. Optionally enrich validated indicators with configured providers.
      3. Correlate indicators by URL host, parent domain, and provenance.
      4. Score contextual triage risk and assign evidence-backed verdict.
      5. Assemble summary statistics and report object.
    """
    records, total_raw = normalize_and_deduplicate(items)
    logger.info(
        "Normalized indicators",
        extra={
            "event": "normalize_complete",
            "context": {"total_raw": total_raw, "unique_count": len(records)},
        },
    )

    active_providers = providers or []
    for rec in records:
        for provider in active_providers:
            result = provider.enrich(rec)
            rec.enrichment.append(result)
            logger.debug(
                "Enrichment result",
                extra={
                    "event": "enrichment",
                    "context": {
                        "provider": provider.name,
                        "indicator": rec.normalized_value,
                        "status": result.status,
                    },
                },
            )

    correlations = correlate_indicators(records)

    for rec in records:
        rec.risk = score_indicator(rec)

    records.sort(
        key=lambda r: (
            -(r.risk.contextual_score if r.risk else 0),
            r.ioc_type.value,
            r.normalized_value,
        )
    )

    type_counts = Counter(r.ioc_type.value for r in records)
    valid_count = sum(1 for r in records if r.validation_status == ValidationStatus.VALID)
    invalid_count = len(records) - valid_count
    verdict_counts = Counter(r.risk.verdict.value for r in records if r.risk)
    band_counts = Counter(r.risk.risk_band for r in records if r.risk)

    summary = {
        "total_raw_inputs": total_raw,
        "unique_indicators": len(records),
        "duplicates_merged": total_raw - len(records),
        "valid_indicators": valid_count,
        "invalid_indicators": invalid_count,
        "defanged_inputs": sum(1 for r in records if r.was_defanged),
        "correlation_groups": len(correlations),
        "by_type": dict(sorted(type_counts.items())),
        "by_verdict": dict(sorted(verdict_counts.items())),
        "by_risk_band": dict(sorted(band_counts.items())),
        "enrichment_providers": [p.name for p in active_providers],
    }

    return ThreatLensReport(
        tool="ThreatLens",
        version=_TOOL_VERSION,
        generated_at=datetime.now(UTC).isoformat(),
        disclaimer=_DISCLAIMER,
        summary=summary,
        indicators=records,
        correlations=correlations,
    )


def analyze_files(
    paths: Iterable[Path],
    csv_column: str | None = None,
    providers: list[ThreatIntelProvider] | None = None,
) -> ThreatLensReport:
    """Load indicators from one or more TXT/CSV files and analyze them."""
    all_items: list[RawIndicatorInput] = []
    for path in paths:
        loaded = load_indicators_from_path(path, csv_column=csv_column)
        logger.info(
            "Loaded input file",
            extra={
                "event": "file_loaded",
                "context": {"file": str(path), "count": len(loaded)},
            },
        )
        all_items.extend(loaded)
    return analyze_indicators(all_items, providers=providers)
