"""Explainable contextual risk scoring for ThreatLens.

IMPORTANT: Contextual risk heuristics prioritize analyst triage only. They DO NOT
prove that an indicator is malicious. Maliciousness verdicts require corroboration
from authoritative external threat intelligence or direct investigative evidence.
"""

from __future__ import annotations

import re

from threatlens.models import (
    IOCRecord,
    IOCType,
    MaliciousnessVerdict,
    RiskAssessment,
    RiskSignal,
    ValidationStatus,
)

# Heuristic keyword markers often reviewed during phishing/malware triage.
_SUSPICIOUS_PATH_RE = re.compile(
    r"(login|signin|verify|account|update|password|invoice|payload|dropper|\.exe|\.ps1|\.sh|\.zip)",
    re.IGNORECASE,
)


def _score_to_band(score: int) -> str:
    if score >= 70:
        return "high_triage_priority"
    if score >= 40:
        return "medium_triage_priority"
    if score >= 15:
        return "low_triage_priority"
    return "informational"


def score_indicator(record: IOCRecord) -> RiskAssessment:
    """Compute an explainable contextual risk score and evidence-backed verdict.

    Args:
        record: Normalized, validated, optionally enriched IOC record.

    Returns:
        ``RiskAssessment`` separating contextual triage score from verdict.
    """
    signals: list[RiskSignal] = []

    if record.validation_status == ValidationStatus.INVALID:
        return RiskAssessment(
            contextual_score=0,
            risk_band="invalid_syntax",
            verdict=MaliciousnessVerdict.UNKNOWN,
            verdict_basis=(
                "Indicator failed syntax validation; no maliciousness verdict can be assigned."
            ),
            signals=[
                RiskSignal(
                    code="INVALID_SYNTAX",
                    points=0,
                    description=record.validation_reason,
                )
            ],
        )

    score = 0
    attrs = record.attributes

    # Structural context signals (triage heuristics, NOT proof of malice)
    if record.was_defanged:
        score += 10
        signals.append(
            RiskSignal(
                code="DEFANGED_INPUT",
                points=10,
                description="Indicator arrived defanged (common in threat reports/phishing notes).",
            )
        )

    distinct_sources = {occ.source for occ in record.sources}
    if len(distinct_sources) >= 2:
        pts = min(20, 10 * (len(distinct_sources) - 1))
        score += pts
        signals.append(
            RiskSignal(
                code="CROSS_SOURCE_RECURRENCE",
                points=pts,
                description=(
                    f"Seen across {len(distinct_sources)} distinct input sources."
                ),
            )
        )

    if record.ioc_type in {IOCType.IPV4, IOCType.IPV6}:
        if attrs.get("is_documentation") or attrs.get("is_loopback") or attrs.get("is_private"):
            signals.append(
                RiskSignal(
                    code="NON_ROUTABLE_SCOPE",
                    points=0,
                    description=(
                        f"IP scope is {attrs.get('scope')!r} "
                        "(not globally routable on the internet)."
                    ),
                )
            )
        else:
            score += 5
            signals.append(
                RiskSignal(
                    code="GLOBALLY_ROUTABLE_IP",
                    points=5,
                    description=(
                        "Publicly routable IP address; verify context via threat intel/logs."
                    ),
                )
            )

    elif record.ioc_type == IOCType.DOMAIN:
        if attrs.get("has_punycode"):
            score += 20
            signals.append(
                RiskSignal(
                    code="PUNYCODE_LABEL",
                    points=20,
                    description="Contains xn-- punycode label; review for homograph impersonation.",
                )
            )
        depth = int(attrs.get("subdomain_depth", 0))
        if depth >= 3:
            score += 15
            signals.append(
                RiskSignal(
                    code="DEEP_SUBDOMAIN",
                    points=15,
                    description=f"Subdomain depth is {depth}; often warrants closer review.",
                )
            )
        if attrs.get("is_reserved_example_domain"):
            signals.append(
                RiskSignal(
                    code="RFC_EXAMPLE_DOMAIN",
                    points=0,
                    description=(
                        "Reserved RFC example/test domain used for documentation or testing."
                    ),
                )
            )

    elif record.ioc_type == IOCType.URL:
        if attrs.get("scheme") == "http":
            score += 10
            signals.append(
                RiskSignal(
                    code="UNENCRYPTED_HTTP",
                    points=10,
                    description="Uses plaintext HTTP rather than HTTPS.",
                )
            )
        if attrs.get("host_is_ip"):
            score += 20
            signals.append(
                RiskSignal(
                    code="IP_LITERAL_URL",
                    points=20,
                    description="URL targets an IP literal directly instead of a domain name.",
                )
            )
        if attrs.get("has_non_standard_port"):
            score += 10
            signals.append(
                RiskSignal(
                    code="NON_STANDARD_PORT",
                    points=10,
                    description=f"Uses non-standard port {attrs.get('port')}.",
                )
            )
        if attrs.get("has_userinfo"):
            score += 20
            signals.append(
                RiskSignal(
                    code="URL_USERINFO_PRESENT",
                    points=20,
                    description="URL includes embedded userinfo (@), a common obfuscation trick.",
                )
            )
        if attrs.get("domain_has_punycode"):
            score += 20
            signals.append(
                RiskSignal(
                    code="PUNYCODE_HOSTNAME",
                    points=20,
                    description="URL hostname contains xn-- punycode label.",
                )
            )
        path = str(attrs.get("path", ""))
        if _SUSPICIOUS_PATH_RE.search(path):
            score += 15
            signals.append(
                RiskSignal(
                    code="HIGH_INTEREST_URL_PATH",
                    points=15,
                    description="URL path contains credential, delivery, or executable keywords.",
                )
            )

    elif record.ioc_type in {IOCType.MD5, IOCType.SHA1}:
        score += 5
        signals.append(
            RiskSignal(
                code="LEGACY_HASH_FORMAT",
                points=5,
                description=(
                    f"{record.ioc_type.value.upper()} is a legacy hash algorithm; "
                    "prefer SHA256 for reliable correlation."
                ),
            )
        )

    # Corroboration from optional external threat intelligence providers
    total_malicious = 0
    total_suspicious = 0
    any_ok = False
    for enrichment in record.enrichment:
        if enrichment.status == "ok":
            any_ok = True
            mal = enrichment.malicious_count or 0
            susp = enrichment.suspicious_count or 0
            total_malicious += mal
            total_suspicious += susp
            if mal > 0:
                pts = min(50, 15 + mal * 5)
                score += pts
                signals.append(
                    RiskSignal(
                        code=f"ENRICHMENT_{enrichment.provider.upper()}_MALICIOUS",
                        points=pts,
                        description=(
                            f"{enrichment.provider} reported {mal} malicious detection(s)."
                        ),
                    )
                )
            elif susp > 0:
                pts = min(25, 10 + susp * 5)
                score += pts
                signals.append(
                    RiskSignal(
                        code=f"ENRICHMENT_{enrichment.provider.upper()}_SUSPICIOUS",
                        points=pts,
                        description=(
                            f"{enrichment.provider} reported {susp} suspicious detection(s)."
                        ),
                    )
                )

    bounded_score = max(0, min(100, score))

    # Determine evidence-backed maliciousness verdict (distinct from triage score)
    if any_ok:
        if total_malicious > 0:
            verdict = MaliciousnessVerdict.LIKELY_MALICIOUS
            basis = (
                f"External threat intelligence reported {total_malicious} malicious "
                "detection(s). Verify context before blocking."
            )
        elif total_suspicious > 0:
            verdict = MaliciousnessVerdict.SUSPICIOUS_EXTERNAL
            basis = (
                f"External threat intelligence reported {total_suspicious} suspicious "
                "flag(s), with zero confirmed malicious detections."
            )
        else:
            verdict = MaliciousnessVerdict.NO_DETECTIONS_REPORTED
            basis = (
                "Queried threat intelligence providers reported no malicious detections "
                "at lookup time (absence of detections does not guarantee safety)."
            )
    elif record.ioc_type in {IOCType.IPV4, IOCType.IPV6} and (
        attrs.get("is_documentation")
        or attrs.get("is_loopback")
        or attrs.get("is_private")
        or attrs.get("is_reserved")
    ):
        verdict = MaliciousnessVerdict.NON_ROUTABLE_RESERVED
        basis = (
            f"Address falls in a non-routable/reserved scope ({attrs.get('scope')}); "
            "no external maliciousness claim applies."
        )
    else:
        verdict = MaliciousnessVerdict.UNKNOWN
        basis = (
            "Offline validation and heuristic scoring only. Indicator syntax validity "
            "does NOT establish maliciousness without corroborating intelligence."
        )

    return RiskAssessment(
        contextual_score=bounded_score,
        risk_band=_score_to_band(bounded_score),
        verdict=verdict,
        verdict_basis=basis,
        signals=signals,
    )
