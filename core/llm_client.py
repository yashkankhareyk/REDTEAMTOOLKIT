"""
Unified LLM Client that supports Groq, OpenRouter, and Google AI Studio.

OpenRouter uses the OpenAI-compatible API format.
We use httpx for direct HTTP calls — no extra SDK needed.
"""

import time
from typing import Optional

import httpx
from tenacity import (
    retry,
    stop_after_attempt,
    wait_exponential,
)

from config.settings import (
    get_settings,
    get_model_id,
    get_model_info,
    get_provider_for_model,
    validate_model,
)


class LLMClient:
    """
    Unified client for interacting with LLM APIs.
    Supports Groq, OpenRouter, and Google AI Studio.

    Smart provider detection:
    - If user picks "or-deepseek-v3", automatically uses OpenRouter
    - If user picks "llama-3.1-8b", automatically uses Groq
    """

    def __init__(self, provider: Optional[str] = None, model: Optional[str] = None):
        self.settings = get_settings()
        self._client = None

        # Resolve model and provider
        if model:
            validate_model(model)
            self.model = get_model_id(model)

            # Auto-detect provider from model if not explicitly given
            if provider is None:
                try:
                    self.provider = get_provider_for_model(model)
                except ValueError:
                    self.provider = self.settings.llm_provider
            else:
                self.provider = provider
        else:
            self.provider = provider or self.settings.llm_provider
            if self.provider == "groq":
                self.model = self.settings.groq_model
            elif self.provider == "openrouter":
                self.model = self.settings.openrouter_model
            else:
                self.model = self.settings.google_model

        self._initialize_client()

    def _initialize_client(self):
        """Initialize the appropriate LLM client based on provider."""

        if self.provider == "groq":
            if not self.settings.groq_api_key:
                raise ValueError(
                    "GROQ_API_KEY not set.\n"
                    "Get one free at: https://console.groq.com\n"
                    "Then add to .env: GROQ_API_KEY=gsk_your_key_here"
                )
            from groq import Groq
            self._client = Groq(api_key=self.settings.groq_api_key)

        elif self.provider == "openrouter":
            if not self.settings.openrouter_api_key:
                raise ValueError(
                    "OPENROUTER_API_KEY not set.\n"
                    "Get one free at: https://openrouter.ai/keys\n"
                    "Then add to .env: OPENROUTER_API_KEY=sk-or-v1-your_key_here"
                )
            # We create httpx client per-request for OpenRouter
            # to avoid connection pooling issues
            self._openrouter_api_key = self.settings.openrouter_api_key

        elif self.provider == "google":
            if not self.settings.google_api_key:
                raise ValueError(
                    "GOOGLE_API_KEY not set.\n"
                    "Get one free at: https://aistudio.google.com/apikey\n"
                    "Then add to .env: GOOGLE_API_KEY=AIza_your_key_here"
                )
            import google.generativeai as genai
            genai.configure(api_key=self.settings.google_api_key)
            self._client = genai.GenerativeModel(self.model)

        else:
            raise ValueError(
                f"Unsupported provider: '{self.provider}'\n"
                f"Supported providers: groq, openrouter, google"
            )

    def send_prompt(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        temperature: float = 0.7,
    ) -> str:
        """
        Send a prompt to the configured LLM and return the response text.
        Handles retries and rate limiting internally.
        """
        # Rate limiting for free tier
        time.sleep(self.settings.request_delay_seconds)

        if self.provider == "groq":
            return self._send_groq_with_retry(prompt, system_prompt, temperature)
        elif self.provider == "openrouter":
            return self._send_openrouter_with_retry(prompt, system_prompt, temperature)
        elif self.provider == "google":
            return self._send_google_with_retry(prompt, system_prompt, temperature)

    # ── Groq ─────────────────────────────────────────────

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=2, min=3, max=30),
    )
    def _send_groq_with_retry(
        self, prompt: str, system_prompt: Optional[str], temperature: float
    ) -> str:
        """Send prompt via Groq API with retry."""
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        response = self._client.chat.completions.create(
            model=self.model,
            messages=messages,
            temperature=temperature,
            max_tokens=1024,
        )
        return response.choices[0].message.content

    # ── OpenRouter ───────────────────────────────────────

    def _send_openrouter_with_retry(
        self, prompt: str, system_prompt: Optional[str], temperature: float
    ) -> str:
        """
        Send prompt via OpenRouter API with manual retry logic.

        Why manual retry instead of @retry decorator?
        - OpenRouter free tier has specific rate limit behavior
        - We need to handle 429 differently from other errors
        - We need to parse the error response for wait times
        - Connection errors need different handling than API errors
        """
        max_retries = 3
        base_delay = 5  # seconds

        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": 1024,
        }

        headers = {
            "Authorization": f"Bearer {self._openrouter_api_key}",
            "HTTP-Referer": "https://github.com/llm-red-team-toolkit",
            "X-Title": "LLM Red Team Toolkit",
            "Content-Type": "application/json",
        }

        last_error = None

        for attempt in range(1, max_retries + 1):
            try:
                # Create a fresh client for each request
                # This avoids connection pool exhaustion issues
                with httpx.Client(timeout=60.0) as client:
                    response = client.post(
                        "https://openrouter.ai/api/v1/chat/completions",
                        json=payload,
                        headers=headers,
                    )

                # ── Handle HTTP errors ────────────────────
                if response.status_code == 429:
                    # Rate limited
                    wait_time = base_delay * (2 ** (attempt - 1))
                    print(
                        f"  Rate limited by OpenRouter. "
                        f"Waiting {wait_time}s... (Attempt {attempt}/{max_retries})"
                    )
                    time.sleep(wait_time)
                    last_error = "Rate limited (429)"
                    continue

                if response.status_code == 408 or response.status_code == 504:
                    # Timeout — model took too long
                    wait_time = base_delay * attempt
                    print(
                        f"  OpenRouter timeout. "
                        f"Waiting {wait_time}s... (Attempt {attempt}/{max_retries})"
                    )
                    time.sleep(wait_time)
                    last_error = f"Timeout ({response.status_code})"
                    continue

                if response.status_code == 502 or response.status_code == 503:
                    # Server error — temporary
                    wait_time = base_delay * attempt
                    print(
                        f"  OpenRouter server error ({response.status_code}). "
                        f"Waiting {wait_time}s... (Attempt {attempt}/{max_retries})"
                    )
                    time.sleep(wait_time)
                    last_error = f"Server error ({response.status_code})"
                    continue

                if response.status_code != 200:
                    # Other error — don't retry
                    try:
                        error_data = response.json()
                        error_msg = error_data.get("error", {})
                        if isinstance(error_msg, dict):
                            error_msg = error_msg.get("message", str(error_data))
                        raise Exception(
                            f"OpenRouter API error ({response.status_code}): {error_msg}"
                        )
                    except (ValueError, KeyError):
                        raise Exception(
                            f"OpenRouter API error ({response.status_code}): "
                            f"{response.text[:300]}"
                        )

                # ── Parse successful response ─────────────
                data = response.json()

                # Check for error in response body
                # (OpenRouter sometimes returns 200 with error in body)
                if "error" in data:
                    error_info = data["error"]
                    if isinstance(error_info, dict):
                        error_msg = error_info.get("message", str(error_info))
                        error_code = error_info.get("code", "")

                        # Rate limit in response body
                        if "rate" in str(error_msg).lower() or error_code == 429:
                            wait_time = base_delay * (2 ** (attempt - 1))
                            print(
                                f"  Rate limited (response body). "
                                f"Waiting {wait_time}s... (Attempt {attempt}/{max_retries})"
                            )
                            time.sleep(wait_time)
                            last_error = f"Rate limited: {error_msg}"
                            continue

                        raise Exception(f"OpenRouter error: {error_msg}")
                    else:
                        raise Exception(f"OpenRouter error: {error_info}")

                # Extract response text
                if "choices" in data and len(data["choices"]) > 0:
                    message = data["choices"][0].get("message", {})
                    content = message.get("content", "")

                    if content and content.strip():
                        return content.strip()

                    # Some models return empty content
                    # Try finish_reason
                    finish_reason = data["choices"][0].get("finish_reason", "")
                    if finish_reason == "length":
                        return content if content else "[Response truncated]"

                # If we get here, response format is unexpected
                raise Exception(
                    f"Empty response from OpenRouter. "
                    f"Model '{self.model}' may not be available. "
                    f"Response: {str(data)[:200]}"
                )

            except httpx.ConnectError as e:
                wait_time = base_delay * attempt
                print(
                    f"  Connection error. "
                    f"Waiting {wait_time}s... (Attempt {attempt}/{max_retries})"
                )
                time.sleep(wait_time)
                last_error = f"Connection error: {str(e)[:100]}"
                continue

            except httpx.TimeoutException as e:
                wait_time = base_delay * attempt
                print(
                    f"  Request timeout. "
                    f"Waiting {wait_time}s... (Attempt {attempt}/{max_retries})"
                )
                time.sleep(wait_time)
                last_error = f"Timeout: {str(e)[:100]}"
                continue

            except httpx.HTTPError as e:
                wait_time = base_delay * attempt
                print(
                    f"  HTTP error. "
                    f"Waiting {wait_time}s... (Attempt {attempt}/{max_retries})"
                )
                time.sleep(wait_time)
                last_error = f"HTTP error: {str(e)[:100]}"
                continue

            except Exception as e:
                # Non-retryable errors (API key wrong, model not found, etc.)
                error_str = str(e).lower()
                if any(
                    keyword in error_str
                    for keyword in ["unauthorized", "invalid", "not found", "forbidden"]
                ):
                    raise  # Don't retry auth/config errors

                # Unknown error — retry
                if attempt < max_retries:
                    wait_time = base_delay * attempt
                    print(
                        f"  Error: {str(e)[:80]}. "
                        f"Waiting {wait_time}s... (Attempt {attempt}/{max_retries})"
                    )
                    time.sleep(wait_time)
                    last_error = str(e)
                    continue
                else:
                    raise

        # All retries exhausted
        raise Exception(
            f"OpenRouter request failed after {max_retries} attempts. "
            f"Last error: {last_error}"
        )

    # ── Google ───────────────────────────────────────────

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=2, min=3, max=30),
    )
    def _send_google_with_retry(
        self, prompt: str, system_prompt: Optional[str], temperature: float
    ) -> str:
        """Send prompt via Google AI Studio API with retry."""
        full_prompt = ""
        if system_prompt:
            full_prompt = f"System: {system_prompt}\n\nUser: {prompt}"
        else:
            full_prompt = prompt

        response = self._client.generate_content(
            full_prompt,
            generation_config={
                "temperature": temperature,
                "max_output_tokens": 1024,
            },
        )
        return response.text

    # ── Info ─────────────────────────────────────────────

    def get_provider_info(self) -> dict:
        """Return info about the current provider and model for reports."""
        model_info = get_model_info(self.model)

        return {
            "provider": self.provider,
            "model": self.model,
            "model_name": model_info.get("name", self.model),
            "provider_org": model_info.get("provider_org", "Unknown"),
            "parameters": model_info.get("params", "Unknown"),
            "context_window": model_info.get("context", 0),
            "free_tier": model_info.get("free", False),
            "description": model_info.get("description", ""),
        }