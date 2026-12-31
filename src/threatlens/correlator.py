"""Cross-indicator correlation engine for ThreatLens."""

from __future__ import annotations

from collections import defaultdict

from threatlens.models import CorrelationGroup, IOCRecord, IOCType, ValidationStatus


def correlate_indicators(records: list[IOCRecord]) -> list[CorrelationGroup]:
    """Identify structural and provenance relationships across indicators.

    Correlation rules:
      1. URL -> Hostname/IP match with standalone DOMAIN/IPv4/IPv6 IOCs.
      2. Shared registered-domain apex across multiple DOMAIN/URL records.
      3. Multi-source recurrence (indicator observed in >= 2 distinct input sources).
      4. Shared URL hostname across multiple URL records.

    Args:
        records: Deduplicated IOC records.

    Returns:
        List of ``CorrelationGroup`` objects. Each linked ``IOCRecord`` also
        receives the corresponding ``correlation_id``.
    """
    valid_records = [r for r in records if r.validation_status == ValidationStatus.VALID]
    record_map: dict[str, IOCRecord] = {r.normalized_value: r for r in valid_records}

    groups: list[CorrelationGroup] = []
    counter = 0

    def _add_group(relationship: str, anchor: str, members: list[str], explanation: str) -> None:
        nonlocal counter
        unique_members = sorted(set(members))
        if len(unique_members) < 2:
            return
        counter += 1
        cid = f"CORR-{counter:03d}"
        groups.append(
            CorrelationGroup(
                correlation_id=cid,
                relationship=relationship,
                anchor=anchor,
                members=unique_members,
                explanation=explanation,
            )
        )
        for member in unique_members:
            rec = record_map.get(member)
            if rec is not None and cid not in rec.correlation_ids:
                rec.correlation_ids.append(cid)

    # 1. URL host -> standalone domain/IP IOC
    for rec in valid_records:
        if rec.ioc_type == IOCType.URL:
            host = str(rec.attributes.get("hostname", "")).lower()
            if host and host in record_map:
                _add_group(
                    relationship="url_resolves_to_indicator",
                    anchor=host,
                    members=[rec.normalized_value, host],
                    explanation=(
                        f"URL {rec.normalized_value} references host {host}, "
                        "which also appears as a standalone indicator."
                    ),
                )

    # 2. Shared URL hostname across multiple URLs
    urls_by_host: dict[str, list[str]] = defaultdict(list)
    for rec in valid_records:
        if rec.ioc_type == IOCType.URL:
            host = str(rec.attributes.get("hostname", "")).lower()
            if host:
                urls_by_host[host].append(rec.normalized_value)
    for host, urls in sorted(urls_by_host.items()):
        if len(set(urls)) >= 2:
            _add_group(
                relationship="shared_url_hostname",
                anchor=host,
                members=urls,
                explanation=f"Multiple URLs share the hostname {host}.",
            )

    # 3. Shared apex / registered domain guess across domains and URLs
    by_apex: dict[str, list[str]] = defaultdict(list)
    for rec in valid_records:
        if rec.ioc_type == IOCType.DOMAIN:
            apex = str(rec.attributes.get("registered_domain_guess", ""))
            if apex:
                by_apex[apex].append(rec.normalized_value)
        elif rec.ioc_type == IOCType.URL and not rec.attributes.get("host_is_ip"):
            apex = str(rec.attributes.get("domain_registered_domain_guess", ""))
            if apex:
                by_apex[apex].append(rec.normalized_value)
    for apex, members in sorted(by_apex.items()):
        unique_members = sorted(set(members))
        if len(unique_members) >= 2:
            _add_group(
                relationship="shared_parent_domain",
                anchor=apex,
                members=unique_members,
                explanation=(
                    f"Indicators share the apparent parent domain {apex} "
                    "(heuristic two-label grouping; verify public suffix before attribution)."
                ),
            )

    # 4. Multi-source recurrence group (per indicator)
    for rec in valid_records:
        distinct_sources = sorted({occ.source for occ in rec.sources})
        if len(distinct_sources) >= 2:
            counter += 1
            cid = f"CORR-{counter:03d}"
            groups.append(
                CorrelationGroup(
                    correlation_id=cid,
                    relationship="cross_source_recurrence",
                    anchor=rec.normalized_value,
                    members=[rec.normalized_value],
                    explanation=(
                        f"Indicator appeared across {len(distinct_sources)} distinct sources: "
                        f"{', '.join(distinct_sources)}."
                    ),
                )
            )
            rec.correlation_ids.append(cid)

    return groups
