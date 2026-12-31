"""Unit tests for normalization, correlation, and explainable risk scoring."""

from threatlens.analyzer import analyze_indicators
from threatlens.models import EnrichmentResult, MaliciousnessVerdict, ValidationStatus
from threatlens.normalizer import RawIndicatorInput
from threatlens.scorer import score_indicator


def test_deduplication_and_correlation() -> None:
    items = [
        RawIndicatorInput(value="EXAMPLE.COM", source="feed-a", line_number=1),
        RawIndicatorInput(value="example[.]com", source="feed-b", line_number=2),
        RawIndicatorInput(value="https://example.com/login", source="feed-a", line_number=3),
        RawIndicatorInput(value="https://example.com/reset", source="feed-b", line_number=4),
        RawIndicatorInput(value="sub.example.com", source="feed-a", line_number=5),
    ]
    report = analyze_indicators(items)
    assert report.summary["total_raw_inputs"] == 5
    assert report.summary["unique_indicators"] == 4
    assert report.summary["duplicates_merged"] == 1

    relationships = {g.relationship for g in report.correlations}
    assert "url_resolves_to_indicator" in relationships
    assert "shared_url_hostname" in relationships
    assert "shared_parent_domain" in relationships
    assert "cross_source_recurrence" in relationships


def test_validation_never_equals_malicious_verdict() -> None:
    report = analyze_indicators(
        [
            RawIndicatorInput(value="hxxp://192.0.2.10:8080/login/payload.exe", source="s1"),
            RawIndicatorInput(value="192.0.2.10", source="s1"),
            RawIndicatorInput(value="not-valid", source="s1"),
        ]
    )
    by_val = {r.normalized_value: r for r in report.indicators}

    url_rec = by_val["http://192.0.2.10:8080/login/payload.exe"]
    assert url_rec.validation_status == ValidationStatus.VALID
    assert url_rec.risk is not None
    assert url_rec.risk.contextual_score >= 40
    assert url_rec.risk.verdict == MaliciousnessVerdict.UNKNOWN

    ip_rec = by_val["192.0.2.10"]
    assert ip_rec.risk is not None
    assert ip_rec.risk.verdict == MaliciousnessVerdict.NON_ROUTABLE_RESERVED

    bad_rec = by_val["not-valid"]
    assert bad_rec.validation_status == ValidationStatus.INVALID
    assert bad_rec.risk is not None
    assert bad_rec.risk.verdict == MaliciousnessVerdict.UNKNOWN
    assert bad_rec.risk.contextual_score == 0


def test_enrichment_drives_verdict() -> None:
    report = analyze_indicators([RawIndicatorInput(value="example.org", source="s1")])
    rec = report.indicators[0]
    rec.enrichment.append(
        EnrichmentResult(
            provider="virustotal",
            status="ok",
            malicious_count=5,
            suspicious_count=1,
            total_engines=70,
            summary="malicious=5, suspicious=1, total_engines=70",
        )
    )
    risk = score_indicator(rec)
    assert risk.verdict == MaliciousnessVerdict.LIKELY_MALICIOUS
    assert any("VIRUSTOTAL_MALICIOUS" in s.code for s in risk.signals)
