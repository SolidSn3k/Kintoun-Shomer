"""Tests for input_parser.py: validation and static URL parsing."""
from nimbusguard.input_parser import (
    MAX_TEXT_LENGTH,
    InputType,
    detect_input_type,
    parse_url,
    validate_input,
)


def test_empty_input_is_rejected():
    assert validate_input("   ")["valid"] is False


def test_text_over_the_limit_is_rejected():
    assert validate_input("a" * (MAX_TEXT_LENGTH + 1))["valid"] is False


def test_unsupported_file_type_is_rejected():
    result = validate_input("hello", filename="invoice.exe")
    assert result["valid"] is False
    assert ".exe" in result["error"]


def test_normal_text_passes():
    assert validate_input("Your package is on its way.") == {"valid": True, "error": None}


def test_a_bare_url_is_detected_as_a_url():
    assert detect_input_type("http://example.com") == InputType.URL


def test_parse_url_breaks_a_link_into_parts():
    parts = parse_url("https://login.paypa1.com/verify?id=1")
    assert parts["domain"] == "login.paypa1.com"
    assert parts["path"] == "/verify"
    assert parts["scheme_is_safe"] is True
    assert parts["subdomain_count"] == 2


def test_parse_url_flags_a_raw_ip_address():
    assert parse_url("http://192.168.10.5:8080/login")["has_ip_address"] is True


def test_parse_url_flags_an_unsafe_scheme():
    assert parse_url("javascript://alert(1)")["scheme_is_safe"] is False
