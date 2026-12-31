"""Data models for ThreatLens IOC analysis reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class IOCType(StrEnum):
    """Supported indicator of compromise (IOC) categories."""

    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    UNKNOWN = "unknown"


class ValidationStatus(StrEnum):
    """Syntactic/structural validation result (NOT a maliciousness verdict)."""

    VALID = "valid"
    INVALID = "invalid"


class MaliciousnessVerdict(StrEnum):
    """Evidence-backed maliciousness verdict.

    Syntax validation alone NEVER produces a malicious verdict. Without
    corroboration from an external threat intelligence source, the verdict
    remains ``UNKNOWN`` or ``NON_ROUTABLE_RESERVED``.
    """

    UNKNOWN = "unknown"
    LIKELY_MALICIOUS = "likely_malicious"
    SUSPICIOUS_EXTERNAL = "suspicious_external"
    NO_DETECTIONS_REPORTED = "no_detections_reported"
    NON_ROUTABLE_RESERVED = "non_routable_reserved"


@dataclass(slots=True)
class SourceOccurrence:
    """Provenance record for a single sighting of an indicator in input data."""

    source: str
    line_number: int | None = None
    raw_value: str = ""
    tags: list[str] = field(default_factory=list)
    note: str = ""


@dataclass(slots=True)
class RiskSignal:
    """An individual explainable factor contributing to a contextual risk score."""

    code: str
    points: int
    description: str


@dataclass(slots=True)
class RiskAssessment:
    """Explainable contextual risk score distinct from confirmed maliciousness."""

    contextual_score: int
    risk_band: str
    verdict: MaliciousnessVerdict
    verdict_basis: str
    signals: list[RiskSignal] = field(default_factory=list)


@dataclass(slots=True)
class EnrichmentResult:
    """Outcome of an optional external threat intelligence lookup."""

    provider: str
    status: str  # skipped, not_configured, ok, error, unsupported
    malicious_count: int | None = None
    suspicious_count: int | None = None
    total_engines: int | None = None
    summary: str = ""
    reference_url: str = ""


@dataclass(slots=True)
class IOCRecord:
    """Normalized, validated, scored, and correlated IOC record."""

    raw_input: str
    normalized_value: str
    ioc_type: IOCType
    validation_status: ValidationStatus
    validation_reason: str
    was_defanged: bool = False
    attributes: dict[str, Any] = field(default_factory=dict)
    occurrence_count: int = 1
    sources: list[SourceOccurrence] = field(default_factory=list)
    risk: RiskAssessment | None = None
    enrichment: list[EnrichmentResult] = field(default_factory=list)
    correlation_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize record into JSON-friendly dictionary."""
        data = asdict(self)
        data["ioc_type"] = self.ioc_type.value
        data["validation_status"] = self.validation_status.value
        if self.risk is not None:
            data["risk"]["verdict"] = self.risk.verdict.value
        return data


@dataclass(slots=True)
class CorrelationGroup:
    """Group of related indicators linked by shared infrastructure or provenance."""

    correlation_id: str
    relationship: str
    anchor: str
    members: list[str]
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ThreatLensReport:
    """Complete ThreatLens analysis output."""

    tool: str
    version: str
    generated_at: str
    disclaimer: str
    summary: dict[str, Any]
    indicators: list[IOCRecord]
    correlations: list[CorrelationGroup]

    def to_dict(self) -> dict[str, Any]:
        """Serialize full report into JSON-friendly dictionary."""
        return {
            "tool": self.tool,
            "version": self.version,
            "generated_at": self.generated_at,
            "disclaimer": self.disclaimer,
            "summary": self.summary,
            "indicators": [record.to_dict() for record in self.indicators],
            "correlations": [group.to_dict() for group in self.correlations],
        }
