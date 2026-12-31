"""Unit tests for ThreatLens validators and refanging."""

from threatlens.models import IOCType, ValidationStatus
from threatlens.validators import classify_and_validate, refang_indicator


def test_refang_common_patterns() -> None:
    value, changed = refang_indicator("hxxps://login[.]example[.]com[:]/test")
    assert changed is True
    assert value == "https://login.example.com:/test"

    plain, unchanged = refang_indicator("example.com")
    assert unchanged is False
    assert plain == "example.com"


def test_ipv4_validation_and_scope() -> None:
    res = classify_and_validate("192.0.2.15")
    assert res.ioc_type == IOCType.IPV4
    assert res.validation_status == ValidationStatus.VALID
    assert res.attributes["is_documentation"] is True
    assert res.attributes["is_global"] is False

    bad = classify_and_validate("999.0.2.1")
    assert bad.ioc_type == IOCType.IPV4
    assert bad.validation_status == ValidationStatus.INVALID


def test_ipv6_normalization() -> None:
    res = classify_and_validate("2001:0db8:0000:0000:0000:0000:0000:0001")
    assert res.ioc_type == IOCType.IPV6
    assert res.validation_status == ValidationStatus.VALID
    assert res.normalized_value == "2001:db8::1"
    assert res.attributes["is_documentation"] is True


def test_domain_and_url_classification() -> None:
    dom = classify_and_validate("SUB.EXAMPLE.COM.")
    assert dom.ioc_type == IOCType.DOMAIN
    assert dom.validation_status == ValidationStatus.VALID
    assert dom.normalized_value == "sub.example.com"
    assert dom.attributes["subdomain_depth"] == 1

    url = classify_and_validate("http://192.0.2.10:8080/login")
    assert url.ioc_type == IOCType.URL
    assert url.validation_status == ValidationStatus.VALID
    assert url.attributes["host_is_ip"] is True
    assert url.attributes["has_non_standard_port"] is True

    bad_url = classify_and_validate("http://example.com:99999/test")
    assert bad_url.validation_status == ValidationStatus.INVALID


def test_hash_identification() -> None:
    md5 = classify_and_validate("D41D8CD98F00B204E9800998ECF8427E")
    assert md5.ioc_type == IOCType.MD5
    assert md5.validation_status == ValidationStatus.VALID
    assert md5.normalized_value == "d41d8cd98f00b204e9800998ecf8427e"

    sha1 = classify_and_validate("da39a3ee5e6b4b0d3255bfef95601890afd80709")
    assert sha1.ioc_type == IOCType.SHA1
    assert sha1.validation_status == ValidationStatus.VALID

    sha256 = classify_and_validate(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert sha256.ioc_type == IOCType.SHA256
    assert sha256.validation_status == ValidationStatus.VALID

    bad_hex = classify_and_validate("abcdef12345")
    assert bad_hex.ioc_type == IOCType.UNKNOWN
    assert bad_hex.validation_status == ValidationStatus.INVALID
