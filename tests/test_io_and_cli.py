"""Unit tests for file IO, CLI, logging, and mocked enrichment providers."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from threatlens.cli import main
from threatlens.enrichment import AbuseIPDBProvider, VirusTotalProvider, build_providers
from threatlens.models import IOCType, ValidationStatus
from threatlens.normalizer import RawIndicatorInput, normalize_and_deduplicate


def test_cli_end_to_end_exports(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    txt_file = tmp_path / "iocs.txt"
    txt_file.write_text("# comment\n192.0.2.1\nhxxps://example[.]com/login\n", encoding="utf-8")

    csv_file = tmp_path / "iocs.csv"
    csv_file.write_text(
        "indicator,source,tags,note\n192.0.2.1,siem,test,dup\n", encoding="utf-8"
    )

    json_out = tmp_path / "report.json"
    csv_out = tmp_path / "report.csv"

    code = main(
        [
            "analyze",
            "--input",
            str(txt_file),
            str(csv_file),
            "--json-out",
            str(json_out),
            "--csv-out",
            str(csv_out),
            "--json-logs",
        ]
    )
    assert code == 0
    assert json_out.exists()
    assert csv_out.exists()

    payload = json.loads(json_out.read_text(encoding="utf-8"))
    assert payload["tool"] == "ThreatLens"
    assert payload["summary"]["duplicates_merged"] == 1

    with csv_out.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 2
    assert "maliciousness_verdict" in rows[0]

    captured = capsys.readouterr()
    assert "ThreatLens" in captured.out


def test_cli_missing_file_returns_nonzero(tmp_path: Path) -> None:
    code = main(["analyze", "--input", str(tmp_path / "missing.txt")])
    assert code == 2


def test_enrichment_unconfigured_never_calls_network() -> None:
    records, _ = normalize_and_deduplicate([RawIndicatorInput(value="192.0.2.5")])
    vt = VirusTotalProvider(api_key="")
    abuse = AbuseIPDBProvider(api_key="")
    assert vt.enrich(records[0]).status == "not_configured"
    assert abuse.enrich(records[0]).status == "not_configured"


def test_virustotal_provider_mocked_ok() -> None:
    records, _ = normalize_and_deduplicate([RawIndicatorInput(value="example.com")])
    rec = records[0]
    assert rec.ioc_type == IOCType.DOMAIN
    assert rec.validation_status == ValidationStatus.VALID

    fake_response = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": 0, "suspicious": 2, "harmless": 60}
            }
        }
    }
    provider = VirusTotalProvider(api_key="test-placeholder")
    with patch("threatlens.enrichment._http_get_json", return_value=fake_response):
        result = provider.enrich(rec)

    assert result.status == "ok"
    assert result.malicious_count == 0
    assert result.suspicious_count == 2
    assert result.total_engines == 62


def test_abuseipdb_rejects_domain() -> None:
    records, _ = normalize_and_deduplicate([RawIndicatorInput(value="example.com")])
    abuse = AbuseIPDBProvider(api_key="test-placeholder")
    assert abuse.enrich(records[0]).status == "unsupported"


def test_unknown_provider_raises() -> None:
    with pytest.raises(ValueError, match="Unknown threat intel provider"):
        build_providers(["nonexistent"])
