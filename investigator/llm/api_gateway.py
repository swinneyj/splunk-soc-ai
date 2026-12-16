"""API Gateway API provider for the approved internal LLM gateway.

API Gateway exposes model-specific endpoints. This adapter supports the three shapes
listed in the SOC Platform model catalog:

- OpenAI Responses: ``POST .../server/openai/v1/responses``
- Anthropic Messages: ``POST .../server/anthropic/v1/messages``
- OpenAI Chat Completions: ``POST .../v1/chat/completions``

Only redacted JSON is sent. The adapter never logs payloads or API keys.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

DEFAULT_GATEWAY_OPENAI_URL = ""
DEFAULT_GATEWAY_ANTHROPIC_URL = ""
DEFAULT_GATEWAY_MODEL = "gpt-5.4"
DEFAULT_GATEWAY_ANTHROPIC_MODEL = "claude-sonnet-5"
DEFAULT_TIMEOUT = int(os.environ.get("LLM_GATEWAY_TIMEOUT_SECONDS", "60"))
API_KEY_ENV_VARS = (
    "LLM_GATEWAY_API_KEY",
    "LLM_TEST_API_KEY",
    "GEMINI_API_KEY",
    "GENAI_API_KEY",
    "OPENAI_API_KEY",
)


class ApiGatewayError(RuntimeError):
    """Raised when the API Gateway endpoint cannot return a planner decision."""


def _sanitize_key(raw: str) -> str:
    key = (raw or "").strip()
    if len(key) >= 2 and key[0] == key[-1] and key[0] in {'"', "'"}:
        key = key[1:-1].strip()
    if key.lower().startswith("bearer "):
        key = key[7:].strip()
    return key


def _first_configured_key() -> tuple[str, str]:
    for name in API_KEY_ENV_VARS:
        key = _sanitize_key(os.environ.get(name) or "")
        if key:
            return name, key
    return "", ""


def api_gateway_configured() -> bool:
    """True when API Gateway is explicitly configured in this process."""
    return bool(_sanitize_key(os.environ.get("LLM_GATEWAY_ENDPOINT_URL") or "") and _first_configured_key()[1])


def _env_stripped(name: str) -> str:
    return (os.environ.get(name) or "").strip().strip('"').strip("'")


def _urlopen(request: urllib.request.Request, timeout: int = DEFAULT_TIMEOUT):
    return urllib.request.urlopen(request, timeout=timeout)


@dataclass(frozen=True)
class ApiGatewayConfig:
    api_key: str
    model: str = DEFAULT_GATEWAY_MODEL
    endpoint_url: str = DEFAULT_GATEWAY_OPENAI_URL
    timeout_seconds: int = DEFAULT_TIMEOUT
    api_style: str = "auto"
    auth_mode: str = "auto"
    max_tokens: int = 4096

    @classmethod
    def from_env(cls) -> "ApiGatewayConfig":
        _, api_key = _first_configured_key()
        if not api_key:
            raise ApiGatewayError(
                "LLM_GATEWAY_API_KEY is not configured. Set it in this process, "
                "or run with INVESTIGATOR_LLM_PROVIDER=mock."
            )
        endpoint = _env_stripped("LLM_GATEWAY_ENDPOINT_URL")
        model = _env_stripped("LLM_GATEWAY_MODEL")
        style = (_env_stripped("LLM_GATEWAY_API_STYLE") or "auto").lower() or "auto"
        if not endpoint:
            raise ApiGatewayError(
                "LLM_GATEWAY_ENDPOINT_URL is not configured. Set it in this process, "
                "or run with INVESTIGATOR_LLM_PROVIDER=mock."
            )
        if not model:
            model = DEFAULT_GATEWAY_ANTHROPIC_MODEL if "anthropic" in endpoint.lower() else DEFAULT_GATEWAY_MODEL
        return cls(
            api_key=api_key,
            model=model,
            endpoint_url=endpoint,
            timeout_seconds=int(os.environ.get("LLM_GATEWAY_TIMEOUT_SECONDS", str(DEFAULT_TIMEOUT))),
            api_style=style,
            auth_mode=(_env_stripped("LLM_GATEWAY_AUTH_MODE") or "auto").lower() or "auto",
            max_tokens=int(os.environ.get("LLM_GATEWAY_MAX_TOKENS", "4096")),
        )

    def resolved_style(self) -> str:
        style = self.api_style
        if style in {"anthropic", "messages", "anthropic_messages", "anthropic-messages"}:
            return "anthropic_messages"
        if style in {"openai_responses", "responses", "openai-responses"}:
            return "openai_responses"
        if style in {"openai", "chat", "chat_completions", "chat-completions"}:
            return "openai_chat"
        url = self.endpoint_url.lower()
        if "/messages" in url or "anthropic" in url:
            return "anthropic_messages"
        if "/responses" in url:
            return "openai_responses"
        return "openai_chat"

    def resolved_auth(self) -> str:
        mode = self.auth_mode
        if mode in {"bearer", "authorization"}:
            return "bearer"
        if mode in {"x-api-key", "x_api_key"}:
            return "x-api-key"
        if mode in {"api-key", "api_key", "apikey"}:
            return "api-key"
        return "x-api-key" if self.resolved_style() == "anthropic_messages" else "bearer"


def _request_headers(config: ApiGatewayConfig) -> dict[str, str]:
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    auth = config.resolved_auth()
    if auth == "bearer":
        headers["Authorization"] = f"Bearer {config.api_key}"
    elif auth == "x-api-key":
        headers["x-api-key"] = config.api_key
    else:
        headers["api-key"] = config.api_key
    if config.resolved_style() == "anthropic_messages":
        headers["anthropic-version"] = "2023-06-01"
    return headers


def _request_body(config: ApiGatewayConfig, system: str, user: str) -> dict[str, Any]:
    style = config.resolved_style()
    if style == "anthropic_messages":
        return {
            "model": config.model,
            "max_tokens": config.max_tokens,
            "temperature": 0,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
    if style == "openai_responses":
        return {
            "model": config.model,
            "instructions": system,
            "input": user,
            "temperature": 0,
        }
    return {
        "model": config.model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "temperature": 0,
    }


def _extract_text(payload: dict[str, Any]) -> str:
    if isinstance(payload.get("output_text"), str) and payload["output_text"].strip():
        return payload["output_text"]
    if isinstance(payload.get("content"), list):
        parts = [str(item.get("text") or "") for item in payload["content"] if isinstance(item, dict)]
        text = "".join(parts).strip()
        if text:
            return text
    if isinstance(payload.get("output"), list):
        parts: list[str] = []
        for item in payload["output"]:
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("content"), list):
                for part in item["content"]:
                    if isinstance(part, dict) and part.get("type") in {"output_text", "text"}:
                        parts.append(str(part.get("text") or ""))
        text = "".join(parts).strip()
        if text:
            return text
    choices = payload.get("choices")
    if isinstance(choices, list) and choices:
        message = choices[0].get("message") if isinstance(choices[0], dict) else None
        if isinstance(message, dict) and isinstance(message.get("content"), str):
            return message["content"]
    raise ApiGatewayError("API Gateway response did not contain assistant text.")


def _extract_json(text: str) -> dict[str, Any]:
    cleaned = (text or "").strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.split("\n", 1)[-1]
        if cleaned.rstrip().endswith("```"):
            cleaned = cleaned.rstrip()[:-3]
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start < 0 or end <= start:
            raise ApiGatewayError("API Gateway response was not valid JSON.")
        try:
            parsed = json.loads(cleaned[start : end + 1])
        except json.JSONDecodeError as exc:
            raise ApiGatewayError("API Gateway response was not valid JSON.") from exc
    if not isinstance(parsed, dict):
        raise ApiGatewayError("API Gateway response JSON must be an object.")
    return parsed


class ApiGatewayProvider:
    name = "api_gateway"

    def __init__(self, config: ApiGatewayConfig | None = None) -> None:
        self.config = config or ApiGatewayConfig.from_env()

    def complete_json(self, system: str, user: str) -> dict[str, Any]:
        body = json.dumps(_request_body(self.config, system, user)).encode("utf-8")
        request = urllib.request.Request(
            self.config.endpoint_url,
            data=body,
            headers=_request_headers(self.config),
            method="POST",
        )
        last_error: Exception | None = None
        for attempt in range(1, 4):
            try:
                with _urlopen(request, timeout=self.config.timeout_seconds) as response:
                    raw = response.read().decode("utf-8", errors="replace")
                payload = json.loads(raw)
                return _extract_json(_extract_text(payload))
            except urllib.error.HTTPError as exc:
                last_error = exc
                if exc.code in {429, 500, 502, 503, 504} and attempt < 3:
                    time.sleep(attempt)
                    continue
                raise ApiGatewayError(f"API Gateway request failed with HTTP {exc.code}.") from exc
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
                last_error = exc
                if attempt < 3:
                    time.sleep(attempt)
                    continue
                raise ApiGatewayError(f"API Gateway request failed: {exc.__class__.__name__}.") from exc
        raise ApiGatewayError(f"API Gateway request failed: {last_error.__class__.__name__ if last_error else 'unknown error'}.")
