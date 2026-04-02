"""Basic tests for the LLM client."""

import pytest
from unittest.mock import patch, MagicMock

from core.llm_client import LLMClient


def test_invalid_provider():
    """Test that invalid provider raises ValueError."""
    with pytest.raises(ValueError, match="Unsupported provider"):
        LLMClient(provider="invalid_provider")


def test_missing_groq_key():
    """Test that missing Groq key raises ValueError."""
    with patch("config.settings.get_settings") as mock_settings:
        mock_settings.return_value.llm_provider = "groq"
        mock_settings.return_value.groq_api_key = ""
        with pytest.raises(ValueError, match="GROQ_API_KEY"):
            LLMClient(provider="groq")


def test_missing_google_key():
    """Test that missing Google key raises ValueError."""
    with patch("config.settings.get_settings") as mock_settings:
        mock_settings.return_value.llm_provider = "google"
        mock_settings.return_value.google_api_key = ""
        with pytest.raises(ValueError, match="GOOGLE_API_KEY"):
            LLMClient(provider="google")


def test_get_provider_info():
    """Test provider info returns correct structure."""
    with patch("config.settings.get_settings") as mock_settings:
        mock_settings.return_value.llm_provider = "groq"
        mock_settings.return_value.groq_api_key = "test_key"
        mock_settings.return_value.groq_model = "llama-3.1-8b-instant"
        mock_settings.return_value.request_delay_seconds = 0

        with patch("groq.Groq"):
            client = LLMClient(provider="groq")
            info = client.get_provider_info()
            assert info["provider"] == "groq"
            assert info["model"] == "llama-3.1-8b-instant"