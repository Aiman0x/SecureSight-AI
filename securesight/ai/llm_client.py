"""LLM client: Gemini or any OpenAI-compatible endpoint, chosen by environment variables.

Environment variables (see .env.example):
    LLM_PROVIDER   "gemini" (default) or "openai" (any OpenAI-compatible API)
    LLM_API_KEY    API key. If empty, every call raises LLMUnavailable (fallback mode).
    LLM_MODEL      model name (optional, a default is used per provider)
    LLM_BASE_URL   base URL (optional; required for non-OpenAI compatible servers)
    LLM_TIMEOUT    request timeout in seconds (optional, default 30)

The API key and prompt contents are never logged.
"""
from __future__ import annotations

import json
import logging
import os
import re
import time
from typing import Type, TypeVar

from pydantic import BaseModel

try:  # python-dotenv is optional at import time
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover
    pass

log = logging.getLogger(__name__)

T = TypeVar("T", bound=BaseModel)

DEFAULT_TIMEOUT_SECONDS = 30
MAX_RETRIES = 2
TEMPERATURE = 0.2
BACKOFF_SECONDS = (1.0, 2.0)

DEFAULT_MODELS = {"gemini": "gemini-3.8-flash", "openai": "gpt-4o-mini"}
DEFAULT_BASE_URLS = {
    "gemini": "https://generativelanguage.googleapis.com",
    "openai": "https://api.openai.com/v1",
}


class LLMError(Exception):
    """Base class for LLM client errors."""


class LLMUnavailable(LLMError):
    """Timeout, quota, network, authentication or missing-key error."""


class LLMInvalidOutput(LLMError):
    """The model answered, but not with valid JSON for the requested schema."""


def _settings() -> dict[str, str]:
    provider = (os.getenv("LLM_PROVIDER") or "gemini").strip().lower()
    if provider not in DEFAULT_MODELS:
        raise LLMUnavailable(f"Unsupported LLM_PROVIDER '{provider}' (use 'gemini' or 'openai')")
    return {
        "provider": provider,
        "key": (os.getenv("LLM_API_KEY") or "").strip(),
        "model": (os.getenv("LLM_MODEL") or "").strip() or DEFAULT_MODELS[provider],
        "base_url": ((os.getenv("LLM_BASE_URL") or "").strip() or DEFAULT_BASE_URLS[provider]).rstrip("/"),
    }


def is_configured() -> bool:
    try:
        return bool(_settings()["key"])
    except LLMUnavailable:
        return False


def _timeout() -> float:
    """Request timeout in seconds. Override with LLM_TIMEOUT (useful on slow networks)."""
    try:
        return max(5.0, float(os.getenv("LLM_TIMEOUT") or DEFAULT_TIMEOUT_SECONDS))
    except ValueError:
        return float(DEFAULT_TIMEOUT_SECONDS)


def _post(url: str, headers: dict, payload: dict) -> dict:
    """POST with retries on transient errors. Raises LLMUnavailable on failure."""
    import requests

    last_error = "unknown error"
    for attempt in range(MAX_RETRIES + 1):
        try:
            response = requests.post(url, headers=headers, json=payload, timeout=_timeout())
        except (requests.Timeout, requests.ConnectionError) as exc:
            last_error = type(exc).__name__
        except requests.RequestException as exc:
            raise LLMUnavailable(f"Request failed: {type(exc).__name__}") from None
        else:
            status = response.status_code
            if status == 200:
                try:
                    return response.json()
                except ValueError:
                    raise LLMInvalidOutput("Response was not JSON") from None
            if status in (401, 403):
                raise LLMUnavailable("Authentication failed (check LLM_API_KEY)")
            if status == 429 or status >= 500:
                last_error = f"HTTP {status}"
            else:
                raise LLMUnavailable(f"HTTP {status}")
        if attempt < MAX_RETRIES:
            time.sleep(BACKOFF_SECONDS[min(attempt, len(BACKOFF_SECONDS) - 1)])
    raise LLMUnavailable(f"LLM unavailable after retries ({last_error})")


def _call(system: str, user: str, json_mode: bool) -> str:
    cfg = _settings()
    if not cfg["key"]:
        raise LLMUnavailable("LLM_API_KEY is not set")

    if cfg["provider"] == "gemini":
        url = f"{cfg['base_url']}/v1beta/models/{cfg['model']}:generateContent"
        headers = {"x-goog-api-key": cfg["key"], "Content-Type": "application/json"}
        generation: dict = {}  # newer Gemini models deprecate temperature, so the default is used
        if json_mode:
            generation["responseMimeType"] = "application/json"
        payload = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": generation,
        }
        data = _post(url, headers, payload)
        try:
            return data["candidates"][0]["content"]["parts"][0]["text"]
        except (KeyError, IndexError, TypeError):
            raise LLMInvalidOutput("Unexpected Gemini response shape") from None

    url = f"{cfg['base_url']}/chat/completions"
    headers = {"Authorization": f"Bearer {cfg['key']}", "Content-Type": "application/json"}
    payload = {
        "model": cfg["model"],
        "temperature": TEMPERATURE,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    }
    if json_mode:
        payload["response_format"] = {"type": "json_object"}
    data = _post(url, headers, payload)
    try:
        return data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        raise LLMInvalidOutput("Unexpected chat-completions response shape") from None


_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)


def _parse_json(text: str) -> object:
    return json.loads(_FENCE_RE.sub("", (text or "").strip()))


def complete_text(system: str, user: str) -> str:
    """Plain-text completion (used by the P5 copilot)."""
    return _call(system, user, json_mode=False)


def complete_json(system: str, user: str, schema: Type[T]) -> T:
    """Request JSON and validate it against ``schema``.

    Retries once if the output is not valid JSON for the schema. Raises
    LLMUnavailable for timeout/quota/network/auth problems and LLMInvalidOutput
    if the model still answers with invalid JSON after the retry.
    """
    last_error = "invalid output"
    for attempt in range(2):
        prompt = user
        if attempt:
            prompt += "\n\nYour previous answer was not valid JSON for the schema. Return only the JSON object."
        text = _call(system, prompt, json_mode=True)
        try:
            return schema.model_validate(_parse_json(text))
        except ValueError as exc:  # JSONDecodeError and pydantic ValidationError
            last_error = type(exc).__name__
    raise LLMInvalidOutput(f"Model did not return valid JSON for {schema.__name__} ({last_error})")


if __name__ == "__main__":  # python -m ai.llm_client   (smoke test; prints no key or prompt content)
    from pydantic import BaseModel as _Base

    class _Ping(_Base):
        status: str

    cfg = _settings()
    print(f"provider={cfg['provider']} model={cfg['model']} key_set={bool(cfg['key'])}")
    try:
        result = complete_json("Reply only with JSON.", 'Return {"status": "ok"}', _Ping)
        print("LLM smoke test passed:", result.status)
    except LLMError as exc:
        print("LLM smoke test failed:", type(exc).__name__, "-", exc)
