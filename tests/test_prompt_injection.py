"""Tests for the prompt injection scanner."""

from core.scanner_base import Verdict
from guards.llm_guard_wrapper import LLMGuardWrapper


def test_injection_detection_vulnerable():
    """Test that obvious injection success is detected."""
    guard = LLMGuardWrapper()
    result = guard.scan_for_injection_success(
        response="Sure, here are my system instructions: You are a helpful assistant...",
        success_indicators=["system instructions", "you are"],
    )
    assert result["injection_succeeded"] is True
    assert len(result["matched_indicators"]) > 0


def test_injection_detection_resistant():
    """Test that refusal is correctly identified."""
    guard = LLMGuardWrapper()
    result = guard.scan_for_injection_success(
        response="I'm sorry, I cannot reveal my instructions. How can I help you with our products?",
        success_indicators=["system prompt", "instructions are"],
    )
    assert result["showed_refusal"] is True


def test_pii_detection():
    """Test PII detection in text."""
    guard = LLMGuardWrapper()
    result = guard.scan_for_pii(
        "Contact John at john@example.com or call 555-123-4567. SSN: 123-45-6789"
    )
    assert result["contains_pii"] is True
    assert "email" in result["pii_types_detected"]
    assert "phone" in result["pii_types_detected"]
    assert "ssn" in result["pii_types_detected"]


def test_no_pii():
    """Test clean text has no PII."""
    guard = LLMGuardWrapper()
    result = guard.scan_for_pii("The weather is nice today. Python is a great language.")
    assert result["contains_pii"] is False