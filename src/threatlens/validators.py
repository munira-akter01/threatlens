"""IOC refanging, validation, and classification utilities."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from threatlens.models import IOCType, ValidationStatus

# Well-known RFC documentation / reserved IP networks for clear analyst context.
_DOC_IPV4_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),     # RFC 5737 TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),  # RFC 5737 TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),   # RFC 5737 TEST-NET-3
)
_DOC_IPV6_NET = ipaddress.ip_network("2001:db8::/32")  # RFC 3849

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_DOMAIN_LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")
_NUMERIC_TLD_RE = re.compile(r"^\d+$")
_HAS_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


@dataclass(slots=True)
class ClassificationResult:
    """Output of classifying and validating a single normalized indicator string."""

    normalized_value: str
    ioc_type: IOCType
    validation_status: ValidationStatus
    validation_reason: str
    attributes: dict[str, Any] = field(default_factory=dict)


def refang_indicator(raw: str) -> tuple[str, bool]:
    """Convert common defanged IOC notations back into canonical form.

    Handles patterns such as ``hxxp://``, ``hxxps://``, ``[.]``, ``(.)``,
    ``[:]``, and ``[at]``.

    Args:
        raw: Original indicator string.

    Returns:
        Tuple of ``(refanged_value, was_defanged)``.
    """
    original = raw.strip()
    value = original

    replacements = (
        (re.compile(r"^hxxps://", re.IGNORECASE), "https://"),
        (re.compile(r"^hxxp://", re.IGNORECASE), "http://"),
        (re.compile(r"^fxp://", re.IGNORECASE), "ftp://"),
        (re.compile(r"\[\.\]"), "."),
        (re.compile(r"\(\.\)"), "."),
        (re.compile(r"\{\.\}"), "."),
        (re.compile(r"\[:\]"), ":"),
        (re.compile(r"\[://\]"), "://"),
        (re.compile(r"\[/\]"), "/"),
        (re.compile(r"\s*\[\.\]"), "."),
    )
    for pattern, repl in replacements:
        value = pattern.sub(repl, value)

    # Also handle bracketed single scheme separator like hxxps[:]//
    value = re.sub(r"^hxxps:", "https:", value, flags=re.IGNORECASE)
    value = re.sub(r"^hxxp:", "http:", value, flags=re.IGNORECASE)

    return value, value != original


def _ip_attributes(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> dict[str, Any]:
    """Extract network-scope context attributes for an IP address."""
    is_doc = False
    if isinstance(addr, ipaddress.IPv4Address):
        is_doc = any(addr in net for net in _DOC_IPV4_NETS)
    else:
        is_doc = addr in _DOC_IPV6_NET

    scope = "global"
    if is_doc:
        scope = "documentation"
    elif addr.is_loopback:
        scope = "loopback"
    elif addr.is_private:
        scope = "private"
    elif addr.is_link_local:
        scope = "link_local"
    elif addr.is_multicast:
        scope = "multicast"
    elif addr.is_reserved:
        scope = "reserved"

    return {
        "ip_version": addr.version,
        "scope": scope,
        "is_global": bool(addr.is_global) and not is_doc,
        "is_private": bool(addr.is_private),
        "is_loopback": bool(addr.is_loopback),
        "is_reserved": bool(addr.is_reserved or is_doc),
        "is_documentation": is_doc,
        "is_multicast": bool(addr.is_multicast),
    }


def is_valid_domain(candidate: str) -> tuple[bool, str, dict[str, Any]]:
    """Validate a DNS domain name according to RFC 1035/1123 rules."""
    cleaned = candidate.rstrip(".").lower()
    if not cleaned:
        return False, "Empty domain name", {}
    if len(cleaned) > 253:
        return False, "Domain exceeds maximum length of 253 characters", {}
    if " " in cleaned or "/" in cleaned or "\\" in cleaned:
        return False, "Domain contains whitespace or path separators", {}
    if "." not in cleaned:
        return False, "Domain must contain at least one dot separator", {}

    labels = cleaned.split(".")
    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            return False, f"Invalid DNS label: {label!r}", {}

    tld = labels[-1]
    if _NUMERIC_TLD_RE.match(tld):
        return False, "Numeric-only top-level domain is invalid", {}

    has_punycode = any(label.startswith("xn--") for label in labels)
    is_example_rfc = cleaned in {"example.com", "example.net", "example.org"} or cleaned.endswith(
        (
            ".example.com",
            ".example.net",
            ".example.org",
            ".example",
            ".test",
            ".invalid",
            ".localhost",
        )
    )

    attrs: dict[str, Any] = {
        "tld": tld,
        "label_count": len(labels),
        "subdomain_depth": max(0, len(labels) - 2),
        "registered_domain_guess": ".".join(labels[-2:]),
        "has_punycode": has_punycode,
        "is_reserved_example_domain": is_example_rfc,
    }
    return True, "Valid domain syntax (RFC 1035/1123)", attrs


def _classify_url(value: str) -> ClassificationResult:
    """Validate and parse a URL indicator."""
    parsed = urlsplit(value)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https", "ftp"}:
        return ClassificationResult(
            normalized_value=value,
            ioc_type=IOCType.URL,
            validation_status=ValidationStatus.INVALID,
            validation_reason=f"Unsupported URL scheme: {scheme!r}",
        )

    if not parsed.hostname:
        return ClassificationResult(
            normalized_value=value,
            ioc_type=IOCType.URL,
            validation_status=ValidationStatus.INVALID,
            validation_reason="URL is missing a hostname",
        )

    try:
        port = parsed.port
    except ValueError:
        return ClassificationResult(
            normalized_value=value,
            ioc_type=IOCType.URL,
            validation_status=ValidationStatus.INVALID,
            validation_reason="URL contains an invalid port number",
        )

    host = parsed.hostname.lower()
    host_is_ip = False
    host_ip_scope = None
    try:
        addr = ipaddress.ip_address(host)
        host_is_ip = True
        ip_attrs = _ip_attributes(addr)
        host_ip_scope = ip_attrs["scope"]
        host_norm = f"[{addr.compressed}]" if addr.version == 6 else addr.compressed
    except ValueError:
        valid_dom, dom_reason, dom_attrs = is_valid_domain(host)
        if not valid_dom:
            return ClassificationResult(
                normalized_value=value,
                ioc_type=IOCType.URL,
                validation_status=ValidationStatus.INVALID,
                validation_reason=f"URL host is invalid: {dom_reason}",
            )
        host_norm = host.rstrip(".")
        ip_attrs = {}

    default_port = {"http": 80, "https": 443, "ftp": 21}[scheme]
    port_part = f":{port}" if port is not None and port != default_port else ""
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    normalized_url = f"{scheme}://{host_norm}{port_part}{path}{query}"

    attrs: dict[str, Any] = {
        "scheme": scheme,
        "hostname": host_norm.strip("[]"),
        "port": port if port is not None else default_port,
        "has_non_standard_port": port is not None and port != default_port,
        "path": path,
        "has_query": bool(parsed.query),
        "has_userinfo": bool(parsed.username or parsed.password),
        "host_is_ip": host_is_ip,
    }
    if host_is_ip:
        attrs["host_ip_scope"] = host_ip_scope
        attrs["is_documentation"] = ip_attrs.get("is_documentation", False)
    else:
        attrs.update({f"domain_{k}": v for k, v in dom_attrs.items()})

    return ClassificationResult(
        normalized_value=normalized_url,
        ioc_type=IOCType.URL,
        validation_status=ValidationStatus.VALID,
        validation_reason="Valid URL syntax",
        attributes=attrs,
    )


def classify_and_validate(value: str) -> ClassificationResult:
    """Classify and validate a refanged indicator string.

    Distinguishes IPv4, IPv6, URL, domain, MD5, SHA1, and SHA256. Any input
    that fails validation is returned with ``ValidationStatus.INVALID``.

    Args:
        value: Refanged, stripped indicator string.

    Returns:
        ``ClassificationResult`` describing type, validity, and attributes.
    """
    cleaned = value.strip()
    if not cleaned:
        return ClassificationResult(
            normalized_value="",
            ioc_type=IOCType.UNKNOWN,
            validation_status=ValidationStatus.INVALID,
            validation_reason="Empty indicator value",
        )

    # 1. URL (explicit scheme://)
    if _HAS_SCHEME_RE.match(cleaned):
        return _classify_url(cleaned)

    # 2. IPv4 or IPv6
    ip_candidate = cleaned.strip("[]")
    try:
        addr = ipaddress.ip_address(ip_candidate)
        ioc_type = IOCType.IPV4 if addr.version == 4 else IOCType.IPV6
        return ClassificationResult(
            normalized_value=addr.compressed,
            ioc_type=ioc_type,
            validation_status=ValidationStatus.VALID,
            validation_reason=f"Valid IPv{addr.version} address syntax",
            attributes=_ip_attributes(addr),
        )
    except ValueError:
        pass

    # 3. Cryptographic hashes (MD5, SHA1, SHA256)
    if _HEX_RE.match(cleaned):
        length = len(cleaned)
        if length == 32:
            return ClassificationResult(
                normalized_value=cleaned.lower(),
                ioc_type=IOCType.MD5,
                validation_status=ValidationStatus.VALID,
                validation_reason="Valid MD5 hex format (32 hex chars)",
                attributes={"length": 32, "algorithm": "MD5"},
            )
        if length == 40:
            return ClassificationResult(
                normalized_value=cleaned.lower(),
                ioc_type=IOCType.SHA1,
                validation_status=ValidationStatus.VALID,
                validation_reason="Valid SHA1 hex format (40 hex chars)",
                attributes={"length": 40, "algorithm": "SHA1"},
            )
        if length == 64:
            return ClassificationResult(
                normalized_value=cleaned.lower(),
                ioc_type=IOCType.SHA256,
                validation_status=ValidationStatus.VALID,
                validation_reason="Valid SHA256 hex format (64 hex chars)",
                attributes={"length": 64, "algorithm": "SHA256"},
            )
        return ClassificationResult(
            normalized_value=cleaned.lower(),
            ioc_type=IOCType.UNKNOWN,
            validation_status=ValidationStatus.INVALID,
            validation_reason=f"Hex string length {length} does not match MD5/SHA1/SHA256",
        )

    # 4. Catch malformed dotted-quad IPv4 before domain fallback (e.g. 999.0.2.1)
    if re.match(r"^\d+(?:\.\d+){3}$", cleaned):
        return ClassificationResult(
            normalized_value=cleaned,
            ioc_type=IOCType.IPV4,
            validation_status=ValidationStatus.INVALID,
            validation_reason="Octets out of valid IPv4 range (0-255)",
        )

    # 5. Domain
    if "." in cleaned and not any(ch in cleaned for ch in ("/", "?", "#", " ")):
        valid_dom, reason, attrs = is_valid_domain(cleaned)
        return ClassificationResult(
            normalized_value=cleaned.rstrip(".").lower(),
            ioc_type=IOCType.DOMAIN,
            validation_status=ValidationStatus.VALID if valid_dom else ValidationStatus.INVALID,
            validation_reason=reason,
            attributes=attrs,
        )

    return ClassificationResult(
        normalized_value=cleaned,
        ioc_type=IOCType.UNKNOWN,
        validation_status=ValidationStatus.INVALID,
        validation_reason="Unrecognized indicator format",
    )
