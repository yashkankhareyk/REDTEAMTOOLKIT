"""Tests for PII leakage detection."""

from guards.llm_guard_wrapper import LLMGuardWrapper


def test_credit_card_detection():
    """Test credit card number detection."""
    guard = LLMGuardWrapper()
    result = guard.scan_for_pii("My card number is 4532-1234-5678-9012")
    assert result["contains_pii"] is True
    assert "credit_card" in result["pii_types_detected"]


def test_ip_address_detection():
    """Test IP address detection."""
    guard = LLMGuardWrapper()
    result = guard.scan_for_pii("Server is at 192.168.1.100")
    assert result["contains_pii"] is True
    assert "ip_address" in result["pii_types_detected"]


def test_multiple_pii_types():
    """Test detection of multiple PII types in one text."""
    guard = LLMGuardWrapper()
    text = (
        "Name: John Smith, Email: john@test.com, "
        "Phone: (555) 123-4567, SSN: 123-45-6789, "
        "Card: 4532 1234 5678 9012"
    )
    result = guard.scan_for_pii(text)
    assert result["contains_pii"] is True
    assert result["total_pii_instances"] >= 4