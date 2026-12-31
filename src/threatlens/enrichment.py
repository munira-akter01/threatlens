"""Optional, opt-in threat intelligence API enrichment providers.

No external network request is ever performed unless explicitly enabled by the
caller AND the corresponding API key environment variable is configured.
"""

from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from typing import Any

from threatlens.models import EnrichmentResult, IOCRecord, IOCType, ValidationStatus


def _http_get_json(url: str, headers: dict[str, str], timeout: float = 10.0) -> dict[str, Any]:
    """Perform a safe HTTPS GET request and decode a JSON response."""
    if not url.startswith("https://"):
        raise ValueError("Refusing non-HTTPS threat intelligence endpoint URL.")
    request = urllib.request.Request(url, headers=headers, method="GET")  # noqa: S310
    # HTTPS scheme is strictly enforced above.
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310  # nosec B310
        body = response.read().decode("utf-8")
    data = json.loads(body)
    if not isinstance(data, dict):
        raise ValueError("Expected JSON object from threat intelligence API.")
    return data


class ThreatIntelProvider(ABC):
    """Abstract base class for pluggable threat intelligence providers."""

    name: str

    @abstractmethod
    def is_configured(self) -> bool: ...

    @abstractmethod
    def enrich(self, record: IOCRecord) -> EnrichmentResult: ...


class VirusTotalProvider(ThreatIntelProvider):
    """Optional VirusTotal API v3 lookup using ``VT_API_KEY`` env var."""

    name = "virustotal"

    def __init__(self, api_key: str | None = None, timeout: float = 10.0) -> None:
        self._api_key = api_key if api_key is not None else os.environ.get("VT_API_KEY", "")
        self._timeout = timeout

    def is_configured(self) -> bool:
        return bool(self._api_key.strip())

    def _endpoint_for(self, record: IOCRecord) -> tuple[str, str] | None:
        val = record.normalized_value
        if record.ioc_type in {IOCType.IPV4, IOCType.IPV6}:
            return (
                f"https://www.virustotal.com/api/v3/ip_addresses/{val}",
                f"https://www.virustotal.com/gui/ip-address/{val}",
            )
        if record.ioc_type == IOCType.DOMAIN:
            return (
                f"https://www.virustotal.com/api/v3/domains/{val}",
                f"https://www.virustotal.com/gui/domain/{val}",
            )
        if record.ioc_type == IOCType.URL:
            url_id = base64.urlsafe_b64encode(val.encode("utf-8")).decode("ascii").rstrip("=")
            return (
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                f"https://www.virustotal.com/gui/url/{url_id}",
            )
        if record.ioc_type in {IOCType.MD5, IOCType.SHA1, IOCType.SHA256}:
            return (
                f"https://www.virustotal.com/api/v3/files/{val}",
                f"https://www.virustotal.com/gui/file/{val}",
            )
        return None

    def enrich(self, record: IOCRecord) -> EnrichmentResult:
        if record.validation_status != ValidationStatus.VALID:
            return EnrichmentResult(
                provider=self.name,
                status="unsupported",
                summary="Skipped invalid indicator.",
            )
        if not self.is_configured():
            return EnrichmentResult(
                provider=self.name,
                status="not_configured",
                summary="Set VT_API_KEY environment variable to enable VirusTotal lookups.",
            )
        endpoint = self._endpoint_for(record)
        if endpoint is None:
            return EnrichmentResult(
                provider=self.name,
                status="unsupported",
                summary=f"Unsupported IOC type: {record.ioc_type.value}",
            )
        api_url, gui_url = endpoint
        try:
            payload = _http_get_json(
                api_url,
                headers={"x-apikey": self._api_key, "Accept": "application/json"},
                timeout=self._timeout,
            )
            stats = payload.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            mal = int(stats.get("malicious", 0))
            susp = int(stats.get("suspicious", 0))
            total = sum(int(v) for v in stats.values() if isinstance(v, (int, float)))
            return EnrichmentResult(
                provider=self.name,
                status="ok",
                malicious_count=mal,
                suspicious_count=susp,
                total_engines=total,
                summary=f"malicious={mal}, suspicious={susp}, total_engines={total}",
                reference_url=gui_url,
            )
        except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
            return EnrichmentResult(
                provider=self.name,
                status="error",
                summary=f"Lookup failed: {exc}",
                reference_url=gui_url,
            )


class AbuseIPDBProvider(ThreatIntelProvider):
    """Optional AbuseIPDB v2 IP reputation lookup using ``ABUSEIPDB_API_KEY``."""

    name = "abuseipdb"

    def __init__(self, api_key: str | None = None, timeout: float = 10.0) -> None:
        self._api_key = (
            api_key if api_key is not None else os.environ.get("ABUSEIPDB_API_KEY", "")
        )
        self._timeout = timeout

    def is_configured(self) -> bool:
        return bool(self._api_key.strip())

    def enrich(self, record: IOCRecord) -> EnrichmentResult:
        if record.validation_status != ValidationStatus.VALID:
            return EnrichmentResult(
                provider=self.name,
                status="unsupported",
                summary="Skipped invalid indicator.",
            )
        if record.ioc_type not in {IOCType.IPV4, IOCType.IPV6}:
            return EnrichmentResult(
                provider=self.name,
                status="unsupported",
                summary="AbuseIPDB supports IPv4 and IPv6 indicators only.",
            )
        if not self.is_configured():
            return EnrichmentResult(
                provider=self.name,
                status="not_configured",
                summary="Set ABUSEIPDB_API_KEY environment variable to enable AbuseIPDB lookups.",
            )
        api_url = (
            "https://api.abuseipdb.com/api/v2/check"
            f"?ipAddress={record.normalized_value}&maxAgeInDays=90"
        )
        gui_url = f"https://www.abuseipdb.com/check/{record.normalized_value}"
        try:
            payload = _http_get_json(
                api_url,
                headers={"Key": self._api_key, "Accept": "application/json"},
                timeout=self._timeout,
            )
            data = payload.get("data", {})
            confidence = int(data.get("abuseConfidenceScore", 0))
            reports = int(data.get("totalReports", 0))
            mal = 1 if confidence >= 50 else 0
            susp = 1 if 15 <= confidence < 50 else 0
            return EnrichmentResult(
                provider=self.name,
                status="ok",
                malicious_count=mal,
                suspicious_count=susp,
                total_engines=1,
                summary=f"abuse_confidence={confidence}%, total_reports={reports}",
                reference_url=gui_url,
            )
        except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
            return EnrichmentResult(
                provider=self.name,
                status="error",
                summary=f"Lookup failed: {exc}",
                reference_url=gui_url,
            )


def build_providers(names: list[str]) -> list[ThreatIntelProvider]:
    """Instantiate requested enrichment providers by name."""
    registry: dict[str, type[ThreatIntelProvider]] = {
        "virustotal": VirusTotalProvider,
        "abuseipdb": AbuseIPDBProvider,
    }
    providers: list[ThreatIntelProvider] = []
    for raw_name in names:
        key = raw_name.strip().lower()
        cls = registry.get(key)
        if cls is None:
            raise ValueError(
                f"Unknown threat intel provider: {raw_name!r}. "
                f"Available: {', '.join(sorted(registry))}"
            )
        providers.append(cls())
    return providers
