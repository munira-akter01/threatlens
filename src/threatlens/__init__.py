"""ThreatLens — Threat Intelligence and IOC Analysis Platform."""

from threatlens.analyzer import analyze_files, analyze_indicators
from threatlens.models import (
    CorrelationGroup,
    EnrichmentResult,
    IOCRecord,
    MaliciousnessVerdict,
    RiskAssessment,
    ThreatLensReport,
    ValidationStatus,
)

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "analyze_files",
    "analyze_indicators",
    "CorrelationGroup",
    "EnrichmentResult",
    "IOCRecord",
    "MaliciousnessVerdict",
    "RiskAssessment",
    "ThreatLensReport",
    "ValidationStatus",
]
