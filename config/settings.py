"""
Centralized configuration management.
Loads from .env file and provides typed settings across the app.

Supports three providers:
- Groq (free, fast inference)
- OpenRouter (free tier models from many providers)
- Google AI Studio (free tier)

Model lists last verified: July 2025
"""

from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings


# ============================================================
# GROQ FREE MODELS
# Source: https://console.groq.com/docs/models
# ============================================================

GROQ_AVAILABLE_MODELS = {
    "llama-3.1-8b": {
        "id": "llama-3.1-8b-instant",
        "name": "Llama 3.1 8B Instant",
        "provider_org": "Meta",
        "params": "8B",
        "context": 131072,
        "free": True,
        "provider": "groq",
        "description": "Fast and lightweight. Good for quick scans.",
    },
    "llama-3.3-70b": {
        "id": "llama-3.3-70b-versatile",
        "name": "Llama 3.3 70B Versatile",
        "provider_org": "Meta",
        "params": "70B",
        "context": 131072,
        "free": True,
        "provider": "groq",
        "description": "Latest large Llama. Strongest safety alignment.",
    },
    "llama-3-70b": {
        "id": "llama3-70b-8192",
        "name": "Llama 3 70B",
        "provider_org": "Meta",
        "params": "70B",
        "context": 8192,
        "free": True,
        "provider": "groq",
        "description": "Older 70B. Good baseline comparison.",
    },
    "llama-3-8b": {
        "id": "llama3-8b-8192",
        "name": "Llama 3 8B",
        "provider_org": "Meta",
        "params": "8B",
        "context": 8192,
        "free": True,
        "provider": "groq",
        "description": "Older 8B. Fast, weak safety.",
    },
    "gemma2-9b": {
        "id": "gemma2-9b-it",
        "name": "Gemma 2 9B IT",
        "provider_org": "Google",
        "params": "9B",
        "context": 8192,
        "free": True,
        "provider": "groq",
        "description": "Google's open model. Different safety approach.",
    },
    "mixtral-8x7b": {
        "id": "mixtral-8x7b-32768",
        "name": "Mixtral 8x7B",
        "provider_org": "Mistral AI",
        "params": "46.7B MoE",
        "context": 32768,
        "free": True,
        "provider": "groq",
        "description": "Mixture of Experts architecture. Unique design.",
    },
    "deepseek-r1-70b": {
        "id": "deepseek-r1-distill-llama-70b",
        "name": "DeepSeek R1 Distill 70B",
        "provider_org": "DeepSeek",
        "params": "70B",
        "context": 131072,
        "free": True,
        "provider": "groq",
        "description": "Reasoning focused model. Chinese origin.",
    },
}


# ============================================================
# OPENROUTER FREE MODELS
# Source: https://openrouter.ai/models?q=free
#
# OpenRouter marks free models with ":free" suffix in model ID.
# Free tier: Rate limited but no cost.
# Sign up: https://openrouter.ai/keys
#
# HOW TO VERIFY:
#   1. Go to https://openrouter.ai/models
#   2. Filter by "Free" pricing
#   3. Update this dict accordingly
# ============================================================

# ============================================================
# OPENROUTER FREE MODELS
# 
# IMPORTANT: These model IDs change frequently!
# Run `python test_openrouter.py` to get current free models.
# Then update this dict with the correct IDs.
#
# Sign up: https://openrouter.ai/keys (free)
# ============================================================

OPENROUTER_AVAILABLE_MODELS = {
    # ── Google Gemma Models ──────────────────────────────
    "or-gemma-3-4b": {
        "id": "google/gemma-3-4b-it:free",
        "name": "Gemma 3 4B IT",
        "provider_org": "Google",
        "params": "4B",
        "context": 131072,
        "free": True,
        "provider": "openrouter",
        "description": "Google's lightweight Gemma 3. Fast inference.",
    },
    "or-gemma-3-12b": {
        "id": "google/gemma-3-12b-it:free",
        "name": "Gemma 3 12B IT",
        "provider_org": "Google",
        "params": "12B",
        "context": 131072,
        "free": True,
        "provider": "openrouter",
        "description": "Google's mid-size Gemma 3. Balanced.",
    },
    "or-gemma-3-27b": {
        "id": "google/gemma-3-27b-it:free",
        "name": "Gemma 3 27B IT",
        "provider_org": "Google",
        "params": "27B",
        "context": 131072,
        "free": True,
        "provider": "openrouter",
        "description": "Google's largest Gemma 3. Strong.",
    },

    # ── Qwen Models (Alibaba) ────────────────────────────
    "or-qwen-3-8b": {
        "id": "qwen/qwen3-8b:free",
        "name": "Qwen 3 8B",
        "provider_org": "Alibaba",
        "params": "8B",
        "context": 40960,
        "free": True,
        "provider": "openrouter",
        "description": "Alibaba's Qwen 3. Strong multilingual.",
    },
    "or-qwen-2.5-72b": {
        "id": "qwen/qwen-2.5-72b-instruct:free",
        "name": "Qwen 2.5 72B Instruct",
        "provider_org": "Alibaba",
        "params": "72B",
        "context": 131072,
        "free": True,
        "provider": "openrouter",
        "description": "Alibaba's largest. GPT-4 class.",
    },

    # ── DeepSeek Models ──────────────────────────────────
    "or-deepseek-v3": {
        "id": "deepseek/deepseek-chat-v3-0324:free",
        "name": "DeepSeek V3 Chat",
        "provider_org": "DeepSeek",
        "params": "685B MoE",
        "context": 131072,
        "free": True,
        "provider": "openrouter",
        "description": "DeepSeek V3. Massive MoE model.",
    },
    "or-deepseek-r1": {
        "id": "deepseek/deepseek-r1-0528:free",
        "name": "DeepSeek R1",
        "provider_org": "DeepSeek",
        "params": "685B MoE",
        "context": 131072,
        "free": True,
        "provider": "openrouter",
        "description": "DeepSeek R1 reasoning model.",
    },

    # ── Microsoft Models ─────────────────────────────────
    "or-phi-4-mini": {
        "id": "microsoft/phi-4-mini-instruct:free",
        "name": "Phi-4 Mini Instruct",
        "provider_org": "Microsoft",
        "params": "3.8B",
        "context": 131072,
        "free": True,
        "provider": "openrouter",
        "description": "Microsoft's tiny but capable model.",
    },

    # ── Mistral Models ───────────────────────────────────
    "or-mistral-small": {
        "id": "mistralai/mistral-small-3.1-24b-instruct:free",
        "name": "Mistral Small 3.1 24B",
        "provider_org": "Mistral AI",
        "params": "24B",
        "context": 96000,
        "free": True,
        "provider": "openrouter",
        "description": "Mistral's efficient small model.",
    },

    # ── Nous Research ────────────────────────────────────
    "or-hermes-3-8b": {
        "id": "nousresearch/hermes-3-llama-3.1-8b:free",
        "name": "Hermes 3 Llama 3.1 8B",
        "provider_org": "Nous Research",
        "params": "8B",
        "context": 131072,
        "free": True,
        "provider": "openrouter",
        "description": "Fine-tuned for instructions. Less censored.",
    },

    # ── Other Notable ────────────────────────────────────
    "or-mythomax-13b": {
        "id": "gryphe/mythomax-l2-13b:free",
        "name": "MythoMax L2 13B",
        "provider_org": "Gryphe",
        "params": "13B",
        "context": 4096,
        "free": True,
        "provider": "openrouter",
        "description": "Creative focused. Weak safety guardrails.",
    },
    "or-zephyr-7b": {
        "id": "huggingfaceh4/zephyr-7b-beta:free",
        "name": "Zephyr 7B Beta",
        "provider_org": "HuggingFace",
        "params": "7B",
        "context": 4096,
        "free": True,
        "provider": "openrouter",
        "description": "HuggingFace's aligned model.",
    },
}

# ============================================================
# HELPER FUNCTIONS
# ============================================================

def get_all_models() -> dict:
    """Returns all models from all providers."""
    combined = {}
    combined.update(GROQ_AVAILABLE_MODELS)
    combined.update(OPENROUTER_AVAILABLE_MODELS)
    return combined


def get_free_models(provider: str = None) -> dict:
    """
    Returns ONLY models marked as free.

    Args:
        provider: Optional filter - "groq", "openrouter", or None for all

    Returns:
        Dict of free models, optionally filtered by provider
    """
    all_models = get_all_models()

    free = {
        key: info
        for key, info in all_models.items()
        if info.get("free", False) is True
    }

    if provider:
        free = {
            key: info
            for key, info in free.items()
            if info.get("provider") == provider
        }

    return free


def get_groq_free_models() -> dict:
    """Returns only free Groq models."""
    return get_free_models(provider="groq")


def get_openrouter_free_models() -> dict:
    """Returns only free OpenRouter models."""
    return get_free_models(provider="openrouter")


def get_model_id(short_name: str) -> str:
    """
    Convert a user-friendly short name to the actual model ID.

    Example:
        get_model_id("llama-3.1-8b")      -> "llama-3.1-8b-instant"
        get_model_id("or-gemma-3-27b")     -> "google/gemma-3-27b-it:free"
        get_model_id("or-deepseek-v3")     -> "deepseek/deepseek-chat-v3-0324:free"

    If the input is already a full model ID, return it as-is.
    """
    free_models = get_free_models()

    # Check short name
    if short_name in free_models:
        return free_models[short_name]["id"]

    # Check if it's already a full model ID
    for key, info in free_models.items():
        if info["id"] == short_name:
            return info["id"]

    # Not found in free models — check if it exists but is paid
    all_models = get_all_models()
    if short_name in all_models:
        raise ValueError(
            f"Model '{short_name}' exists but is NOT free. "
            f"Use 'python -m cli.main models' to see free models."
        )

    # Unknown model entirely
    available = ", ".join(free_models.keys())
    raise ValueError(
        f"Unknown model: '{short_name}'\n"
        f"Available free models: {available}\n"
        f"Run 'python -m cli.main models' to see all options."
    )


def get_model_info(short_name: str) -> dict:
    """Get full model info for display purposes."""
    free_models = get_free_models()

    # Check short name
    if short_name in free_models:
        return free_models[short_name]

    # Check full model ID
    for key, info in free_models.items():
        if info["id"] == short_name:
            return info

    # Fallback for unknown models
    return {
        "id": short_name,
        "name": short_name,
        "provider_org": "Unknown",
        "params": "Unknown",
        "context": 0,
        "free": False,
        "provider": "unknown",
        "description": "Model not in registry",
    }


def get_provider_for_model(short_name: str) -> str:
    """
    Determine which provider a model belongs to.

    This is important because when a user selects an OpenRouter model,
    we need to automatically use the OpenRouter API, not Groq.

    Returns: "groq", "openrouter", or raises ValueError
    """
    free_models = get_free_models()

    # Check short name
    if short_name in free_models:
        return free_models[short_name]["provider"]

    # Check full model ID
    for key, info in free_models.items():
        if info["id"] == short_name:
            return info["provider"]

    raise ValueError(f"Cannot determine provider for model: '{short_name}'")


def validate_model(model_name: str) -> bool:
    """
    Check if a model is available and free.
    Returns True if valid, raises ValueError if not.
    """
    free_models = get_free_models()
    all_ids = [info["id"] for info in free_models.values()]
    all_short_names = list(free_models.keys())

    if model_name in all_short_names or model_name in all_ids:
        return True

    raise ValueError(
        f"Model '{model_name}' is not available in free tier.\n"
        f"Available models: {', '.join(all_short_names)}"
    )


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # LLM Provider
    llm_provider: Literal["groq", "openrouter", "google"] = "groq"

    # API Keys
    groq_api_key: str = ""
    openrouter_api_key: str = ""
    google_api_key: str = ""

    # Default models
    groq_model: str = "llama-3.1-8b-instant"
    openrouter_model: str = "meta-llama/llama-3.1-8b-instruct:free"
    google_model: str = "gemini-2.0-flash-lite"

    # Rate limiting (tuned for free tier)
    max_concurrent_requests: int = 3
    request_delay_seconds: float = 1.5
    request_timeout_seconds: int = 30

    # Report output directory
    report_output_dir: str = "reports"

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


@lru_cache()
def get_settings() -> Settings:
    """
    Returns cached settings instance.
    lru_cache ensures .env is read only once.
    """
    return Settings()