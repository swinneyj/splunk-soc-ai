"""Approved Gemini provider. Sends only redacted JSON. Never logs payloads.

Enterprise GenAI Gateway (https://genai-gateway.example.invalid):

- POST /v1/chat/completions  — planner calls (this client)
- GET  /v1/models            — smoke/auth check
- GET  /v1/models/{id}       — single-model lookup (no quota)

Google generateContent remains supported when GEMINI_ENDPOINT_URL points at
generativelanguage.googleapis.com or a :generateContent path.

Auth modes (GEMINI_AUTH_MODE):

- auto          — bearer for openai, x-goog-api-key for google
- bearer        — Authorization: Bearer <key>   (genai-gateway.example.invalid / Gateway)
- x-api-key     — x-api-key: <key>
- api-key       — api-key: <key>
- x-goog-api-key

Key env vars (first non-empty wins): LLM_TEST_API_KEY, GEMINI_API_KEY,
GENAI_API_KEY, GOOGLE_API_KEY, OPENAI_API_KEY.
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse, urlunparse


CLIENT_VERSION = "2026-12-15-genai-test-4"

DEFAULT_GENAI_MIL_URL = "https://genai-gateway.example.invalid/v1/chat/completions"
DEFAULT_GEMINI_URL = (
    "https://generativelanguage.googleapis.com/v1beta/models/"
    "{model}:generateContent"
)
DEFAULT_Gateway_MODEL = "gemini-3.8-flash-withtools"
DEFAULT_GOOGLE_MODEL = "gemini-2.5-flash"
DEFAULT_MODEL = DEFAULT_GOOGLE_MODEL
DEFAULT_TIMEOUT = int(os.environ.get("GEMINI_TIMEOUT_SECONDS", "120"))
API_KEY_ENV_VARS = (
    "GEMINI_API_KEY",
    "GENAI_API_KEY",
    "GOOGLE_API_KEY",
    "LLM_TEST_API_KEY",
)


class GeminiError(RuntimeError):
    """Raised when the Gemini endpoint cannot return a planner decision."""


def _sanitize_key(raw: str) -> str:
    key = (raw or "").strip()
    if len(key) >= 2 and key[0] == key[-1] and key[0] in {'"', "'"}:
        key = key[1:-1].strip()
    if key.lower().startswith("bearer "):
        key = key[7:].strip()
    if len(key) >= 2 and key[0] == key[-1] and key[0] in {'"', "'"}:
        key = key[1:-1].strip()
    return key


def _first_configured_key() -> tuple[str, str]:
    """Return (env_name, sanitized_key) or ('', '')."""
    for name in API_KEY_ENV_VARS:
        key = _sanitize_key(os.environ.get(name) or "")
        if key:
            return name, key
    return "", ""


def api_key_configured() -> bool:
    """True when a live Gateway/Gemini key is present in this process."""
    return bool(_first_configured_key()[1])


def _env_stripped(name: str) -> str:
    return (os.environ.get(name) or "").strip().strip('"').strip("'")


@dataclass(frozen=True)
class GeminiConfig:
    api_key: str
    model: str = DEFAULT_MODEL
    endpoint_url: str = ""
    timeout_seconds: int = DEFAULT_TIMEOUT
    api_style: str = "auto"
    auth_mode: str = "auto"
    thinking_effort: str = ""

    @classmethod
    def from_env(cls) -> "GeminiConfig":
        source, api_key = _first_configured_key()
        if not api_key:
            raise GeminiError(
                "LLM_TEST_API_KEY is not configured. Set it in this PowerShell window "
                "(the same variable that returned HTTP 200 from Invoke-WebRequest), "
                "or run with INVESTIGATOR_LLM_PROVIDER=mock."
            )
        endpoint = _env_stripped("GEMINI_ENDPOINT_URL")
        model = _env_stripped("GEMINI_MODEL")
        gatewayish = source == "LLM_TEST_API_KEY" or "genai-gateway.example.invalid" in endpoint.lower()
        if not endpoint and gatewayish:
            endpoint = DEFAULT_GENAI_MIL_URL
        if not model:
            model = DEFAULT_Gateway_MODEL if gatewayish or "genai-gateway.example.invalid" in endpoint.lower() else DEFAULT_GOOGLE_MODEL
        effort = _env_stripped("GEMINI_THINKING_EFFORT").lower()
        if effort not in {"low", "medium", "high"}:
            effort = ""
        return cls(
            api_key=api_key,
            model=model,
            endpoint_url=endpoint,
            timeout_seconds=int(os.environ.get("GEMINI_TIMEOUT_SECONDS", str(DEFAULT_TIMEOUT))),
            api_style=(_env_stripped("GEMINI_API_STYLE") or "auto").lower() or "auto",
            auth_mode=(_env_stripped("GEMINI_AUTH_MODE") or "auto").lower() or "auto",
            thinking_effort=effort,
        )

    def request_url(self) -> str:
        if self.endpoint_url:
            return self.endpoint_url
        return DEFAULT_GEMINI_URL.format(model=self.model)

    def resolved_style(self) -> str:
        style = self.api_style
        if style in {"openai", "chat", "chat_completions", "chat-completions"}:
            return "openai"
        if style in {"google", "generatecontent", "gemini"}:
            return "google"
        url = self.request_url().lower()
        if any(
            token in url
            for token in (
                "/chat/completions",
                "/v1/completions",
                "/v1/responses",
                "/v1/messages",
                "genai-gateway.example.invalid",
                "openai",
            )
        ):
            return "openai"
        if any(
            token in url
            for token in (
                "generatecontent",
                "generativelanguage.googleapis.com",
                "aiplatform.googleapis.com",
            )
        ):
            return "google"
        return "openai" if self.endpoint_url else "google"

    def resolved_auth(self) -> str:
        mode = self.auth_mode
        aliases = {
            "bearer": "bearer",
            "authorization": "bearer",
            "x-api-key": "x-api-key",
            "x_api_key": "x-api-key",
            "api-key": "api-key",
            "api_key": "api-key",
            "apikey": "api-key",
            "x-goog-api-key": "x-goog-api-key",
            "x_goog_api_key": "x-goog-api-key",
        }
        if mode in aliases:
            return aliases[mode]
        return "bearer" if self.resolved_style() == "openai" else "x-goog-api-key"

    def models_url(self) -> str:
        """Phase 0 GET /v1/models derived from the chat/completions URL."""
        parsed = urlparse(self.request_url())
        path = parsed.path.rstrip("/")
        replacements = (
            "/v1/chat/completions",
            "/v1beta/chat/completions",
            "/v1/completions",
            "/v1/responses",
            "/v1/messages",
            "/v1/embeddings",
        )
        lower = path.lower()
        for suffix in replacements:
            if lower.endswith(suffix):
                path = path[: -len(suffix)] + "/v1/models"
                break
        else:
            if lower.endswith("/v1"):
                path = path + "/models"
            elif "/v1/" in lower:
                idx = lower.find("/v1/")
                path = path[:idx] + "/v1/models"
            else:
                path = path.rsplit("/", 1)[0] + "/models" if "/" in path else "/v1/models"
        return urlunparse((parsed.scheme, parsed.netloc, path, "", "", ""))

    def model_metadata_url(self) -> str:
        return self.models_url().rstrip("/") + "/" + self.model.lstrip("/")

    def key_fingerprint(self) -> str:
        key = self.api_key
        if key.lower().startswith("http://") or key.lower().startswith("https://"):
            kind = "looks-like-url"
        elif key.startswith("AIza"):
            kind = "google-ai-studio"
        elif key.lower().startswith("sk-"):
            kind = "sk-prefix"
        else:
            kind = "opaque"
        return f"len={len(key)} kind={kind}"


class _KeepAuthRedirectHandler(urllib.request.HTTPRedirectHandler):
    """urllib strips Authorization on 3xx; genai-gateway.example.invalid 401s if that happens."""

    _AUTH_HEADERS = ("Authorization", "X-Api-Key", "Api-Key", "X-Goog-Api-Key")

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is None:
            return None
        for name in self._AUTH_HEADERS:
            value = req.get_header(name) or req.get_header(name.replace("-", "_"))
            if value:
                new.add_unredirected_header(name, value)
                new.add_header(name, value)
        return new


def _urlopen(request: urllib.request.Request, timeout: int):
    opener = urllib.request.build_opener(_KeepAuthRedirectHandler())
    return opener.open(request, timeout=timeout)


class GeminiProvider:
    name = "gemini"

    def __init__(self, config: GeminiConfig | None = None) -> None:
        self.config = config or GeminiConfig.from_env()
        self.last_usage: dict[str, Any] | None = None
        self.context_window: int | None = None
        self._context_window_checked = False

    def complete_json(self, system: str, user: str) -> dict[str, Any]:
        url = self.config.request_url()
        style = self.config.resolved_style()
        current_user = user
        effort = self.config.thinking_effort if self.config.thinking_effort in {"low", "medium", "high"} else ""
        last_exc: GeminiError | None = None
        for attempt in range(2):
            body = _request_body(style, self.config.model, system, current_user, thinking_effort=effort)
            request = urllib.request.Request(
                url,
                data=json.dumps(body).encode("utf-8"),
                method="POST",
                headers=_request_headers(self.config),
            )
            try:
                payload = _read_json(request, self.config)
            except GeminiError as exc:
                last_exc = exc
                msg_low = str(exc).lower()
                if attempt == 0 and effort and ("http 400" in msg_low or "http 422" in msg_low):
                    effort = ""
                    continue
                if attempt == 0 and "timed out" in msg_low:
                    continue
                raise
            self.last_usage = _extract_usage(payload)
            try:
                text = _extract_text(payload)
            except GeminiError as exc:
                last_exc = exc
                if attempt == 0 and "malformed_function_call" in str(exc):
                    current_user = (
                        user
                        + "\n\nIMPORTANT: Return ONLY a raw JSON object as plain text. "
                        "Do not emit any function call or tool call."
                    )
                    continue
                raise
            try:
                return _parse_json_response(text)
            except json.JSONDecodeError as exc:
                last_exc = GeminiError(
                    f"Gemini returned non-JSON planner output ({exc.msg} at line {exc.lineno} col {exc.colno})."
                )
                if attempt == 0:
                    current_user = (
                        user
                        + "\n\nIMPORTANT: Return ONLY a valid raw JSON object as plain text. "
                        "Escape all backslashes inside JSON strings as \\\\ (e.g. Windows paths and SPL regexes)."
                    )
                    continue
                raise last_exc from exc
        raise last_exc or GeminiError("Gemini request failed.")

    def fetch_context_window(self) -> int | None:
        if self._context_window_checked:
            return self.context_window
        self._context_window_checked = True
        for loader in (self.get_model, self.list_models):
            try:
                meta = loader()
            except Exception:
                continue
            cw = _extract_context_window(meta, self.config.model)
            if cw:
                self.context_window = cw
                return cw
        return None

    def list_models(self) -> dict[str, Any]:
        request = urllib.request.Request(
            self.config.models_url(),
            method="GET",
            headers=_request_headers(self.config, with_content_type=False),
        )
        return _read_json(request, self.config)

    def get_model(self) -> dict[str, Any]:
        request = urllib.request.Request(
            self.config.model_metadata_url(),
            method="GET",
            headers=_request_headers(self.config, with_content_type=False),
        )
        return _read_json(request, self.config)


def _read_json(request: urllib.request.Request, config: GeminiConfig) -> dict[str, Any]:
    try:
        with _urlopen(request, timeout=config.timeout_seconds) as response:
            raw = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        raise GeminiError(_http_error_message(config, exc)) from exc
    except TimeoutError as exc:
        raise GeminiError(f"Gemini request timed out after {config.timeout_seconds}s.") from exc
    except urllib.error.URLError as exc:
        raise GeminiError(f"Gemini endpoint is unreachable: {exc.reason}.") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise GeminiError("Gemini returned non-JSON.") from exc
    if not isinstance(payload, dict):
        raise GeminiError("Unexpected Gemini response schema.")
    return payload


def _request_headers(config: GeminiConfig, with_content_type: bool = True) -> dict[str, str]:
    headers = {
        "Accept": "application/json",
        "User-Agent": f"splunk-investigator/{CLIENT_VERSION}",
    }
    if with_content_type:
        headers["Content-Type"] = "application/json"
    auth = config.resolved_auth()
    if auth == "bearer":
        headers["Authorization"] = f"Bearer {config.api_key}"
    elif auth == "x-api-key":
        headers["x-api-key"] = config.api_key
    elif auth == "api-key":
        headers["api-key"] = config.api_key
    else:
        headers["x-goog-api-key"] = config.api_key
    org = os.environ.get("GEMINI_ORGANIZATION", "").strip()
    if org:
        headers["OpenAI-Organization"] = org
    extra = os.environ.get("GEMINI_EXTRA_HEADER", "").strip()
    if extra and ":" in extra:
        name, value = extra.split(":", 1)
        name = name.strip()
        if name.lower() not in {"authorization", "x-api-key", "api-key", "x-goog-api-key"}:
            headers[name] = value.strip()
    return headers


def _wants_json_response_format(style: str) -> bool:
    raw = os.environ.get("GEMINI_JSON_RESPONSE_FORMAT")
    if raw is not None and str(raw).strip() != "":
        return str(raw).strip().lower() not in {"0", "false", "no", "off"}
    # Gateway / Phase 0 chat/completions may 400 on response_format.
    return style != "openai"


def _request_body(
    style: str,
    model: str,
    system: str,
    user: str,
    *,
    thinking_effort: str = "",
) -> dict[str, Any]:
    if style == "openai":
        body: dict[str, Any] = {
            "model": model,
            "temperature": 0,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        if thinking_effort in {"low", "medium", "high"}:
            body["reasoning_effort"] = thinking_effort
        if _wants_json_response_format(style):
            body["response_format"] = {"type": "json_object"}
        max_tokens = os.environ.get("GEMINI_MAX_TOKENS", "").strip()
        if max_tokens.isdigit():
            body["max_tokens"] = int(max_tokens)
        return body
    gen_cfg: dict[str, Any] = {
        "temperature": 0,
        "responseMimeType": "application/json",
    }
    if thinking_effort in {"low", "medium", "high"}:
        gen_cfg["thinkingConfig"] = {
            "thinkingBudget": {"low": 1024, "medium": 4096, "high": 16384}[thinking_effort]
        }
    return {
        "systemInstruction": {"parts": [{"text": system}]},
        "contents": [{"role": "user", "parts": [{"text": user}]}],
        "generationConfig": gen_cfg,
    }


def _http_error_message(config: GeminiConfig, exc: urllib.error.HTTPError) -> str:
    if exc.code == 401:
        return (
            f"Gemini HTTP 401 Unauthorized ({CLIENT_VERSION}; "
            f"style={config.resolved_style()} auth={config.resolved_auth()} "
            f"{config.key_fingerprint()}). "
            "genai-gateway.example.invalid expects Authorization: Bearer <LLM_TEST_API_KEY> "
            "from THIS PowerShell window. A Google AI Studio key (AIza...) "
            "will 401. Confirm LLM_TEST_API_KEY is set here, then retry."
        )
    detail = ""
    try:
        raw = exc.read().decode("utf-8", errors="replace")[:240]
        lowered = raw.lower()
        if raw and "key" not in lowered and "token" not in lowered and "bearer" not in lowered:
            detail = f" Body: {raw}"
    except Exception:
        detail = ""
    if exc.code in {400, 404, 422}:
        return (
            f"Gemini request failed with HTTP {exc.code} "
            f"(model={config.model} style={config.resolved_style()})."
            f"{detail}"
        )
    return f"Gemini request failed with HTTP {exc.code}.{detail}"


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _extract_usage(payload: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(payload, dict):
        return None
    usage = payload.get("usage")
    if isinstance(usage, dict):
        prompt = _int_or_none(usage.get("prompt_tokens"))
        if prompt is None:
            prompt = _int_or_none(usage.get("input_tokens"))
        completion = _int_or_none(usage.get("completion_tokens"))
        if completion is None:
            completion = _int_or_none(usage.get("output_tokens"))
        total = _int_or_none(usage.get("total_tokens"))
        if total is None and prompt is not None and completion is not None:
            total = prompt + completion
        if prompt is not None or completion is not None or total is not None:
            out: dict[str, Any] = {
                "prompt_tokens": prompt or 0,
                "completion_tokens": completion or 0,
                "total_tokens": total if total is not None else ((prompt or 0) + (completion or 0)),
                "source": "api",
            }
            comp_details = usage.get("completion_tokens_details") or usage.get("output_tokens_details")
            if isinstance(comp_details, dict) and _int_or_none(comp_details.get("reasoning_tokens")) is not None:
                out["reasoning_tokens"] = _int_or_none(comp_details.get("reasoning_tokens"))
            prompt_details = usage.get("prompt_tokens_details") or usage.get("input_tokens_details")
            if isinstance(prompt_details, dict) and _int_or_none(prompt_details.get("cached_tokens")) is not None:
                out["cached_tokens"] = _int_or_none(prompt_details.get("cached_tokens"))
            return out
    meta = payload.get("usageMetadata")
    if isinstance(meta, dict):
        prompt = _int_or_none(meta.get("promptTokenCount"))
        completion = _int_or_none(meta.get("candidatesTokenCount"))
        total = _int_or_none(meta.get("totalTokenCount"))
        if prompt is not None or completion is not None or total is not None:
            out = {
                "prompt_tokens": prompt or 0,
                "completion_tokens": completion or 0,
                "total_tokens": total if total is not None else ((prompt or 0) + (completion or 0)),
                "source": "api",
            }
            thoughts = _int_or_none(meta.get("thoughtsTokenCount"))
            if thoughts is not None:
                out["reasoning_tokens"] = thoughts
            cached = _int_or_none(meta.get("cachedContentTokenCount"))
            if cached is not None:
                out["cached_tokens"] = cached
            return out
    return None


def _context_window_from_dict(entry: dict[str, Any]) -> int | None:
    for key in (
        "context_window",
        "context_length",
        "max_context_tokens",
        "max_input_tokens",
        "inputTokenLimit",
        "input_token_limit",
    ):
        val = _int_or_none(entry.get(key))
        if val and val > 0:
            return val
    return None


def _extract_context_window(payload: dict[str, Any], model_id: str = "") -> int | None:
    if not isinstance(payload, dict):
        return None
    direct = _context_window_from_dict(payload)
    if direct:
        return direct
    items = payload.get("data") if isinstance(payload.get("data"), list) else payload.get("models")
    if isinstance(items, list):
        target = model_id.strip().lower()
        for item in items:
            if not isinstance(item, dict):
                continue
            item_id = str(item.get("id") or item.get("name") or "").strip().lower()
            if target and item_id and (item_id == target or item_id.endswith("/" + target)):
                cw = _context_window_from_dict(item)
                if cw:
                    return cw
    return None


def _extract_text(payload: dict[str, Any]) -> str:
    text = _raw_text(payload)
    return _strip_json_fence(text)


def _part_text(part: Any) -> str:
    if isinstance(part, str):
        return part
    if not isinstance(part, dict):
        return ""
    text_val = part.get("text")
    if isinstance(text_val, dict):
        return str(text_val.get("value") or "")
    if text_val:
        return str(text_val)
    return str(part.get("output_text") or part.get("content") or "")


def _schema_diagnostic(payload: dict[str, Any]) -> str:
    keys = sorted(str(k) for k in payload.keys())[:10]
    parts = [f"keys={keys}"]
    choices = payload.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        c0 = choices[0]
        if c0.get("finish_reason") is not None:
            parts.append(f"finish_reason={c0.get('finish_reason')}")
        msg = c0.get("message")
        if isinstance(msg, dict):
            parts.append(f"message_keys={sorted(str(k) for k in msg.keys())[:10]}")
            if msg.get("refusal"):
                parts.append(f"refusal={str(msg.get('refusal'))[:120]}")
    candidates = payload.get("candidates")
    if isinstance(candidates, list) and candidates and isinstance(candidates[0], dict):
        cand0 = candidates[0]
        if cand0.get("finishReason") is not None:
            parts.append(f"finishReason={cand0.get('finishReason')}")
    return "; ".join(parts)


def _raw_text(payload: dict[str, Any]) -> str:
    if not isinstance(payload, dict):
        raise GeminiError("Unexpected Gemini response schema (non-dict payload).")
    err = payload.get("error")
    if err:
        if isinstance(err, dict):
            err_msg = str(err.get("message") or err.get("error") or err.get("code") or err)
        else:
            err_msg = str(err)
        lowered = err_msg.lower()
        if "key" in lowered or "token" in lowered or "bearer" in lowered:
            err_msg = "gateway returned an error payload (details scrubbed)"
        raise GeminiError(f"Gemini gateway error: {err_msg[:240]}")
    try:
        choice = payload["choices"][0]
        message = choice.get("message") if isinstance(choice, dict) else None
        if isinstance(message, dict):
            content = message.get("content")
            if isinstance(content, list):
                text = "".join(_part_text(part) for part in content).strip()
                if text:
                    return text
            if isinstance(content, str) and content.strip():
                return content.strip()
            parsed = message.get("parsed")
            if isinstance(parsed, dict):
                return json.dumps(parsed)
            tool_calls = message.get("tool_calls")
            if isinstance(tool_calls, list) and tool_calls and isinstance(tool_calls[0], dict):
                fn = tool_calls[0].get("function") or {}
                args = fn.get("arguments")
                if isinstance(args, str) and args.strip():
                    return args.strip()
                if isinstance(args, dict):
                    return json.dumps(args)
        if isinstance(choice, dict):
            choice_text = choice.get("text")
            if isinstance(choice_text, str) and choice_text.strip():
                return choice_text.strip()
            delta = choice.get("delta")
            if isinstance(delta, dict) and isinstance(delta.get("content"), str) and delta["content"].strip():
                return delta["content"].strip()
    except (KeyError, IndexError, TypeError):
        pass
    output_text = payload.get("output_text")
    if isinstance(output_text, str) and output_text.strip():
        return output_text.strip()
    try:
        output = payload.get("output")
        if isinstance(output, list):
            chunks = []
            for item in output:
                if not isinstance(item, dict):
                    continue
                for part in item.get("content") or []:
                    piece = _part_text(part)
                    if piece:
                        chunks.append(piece)
            text = "".join(chunks).strip()
            if text:
                return text
    except (KeyError, IndexError, TypeError):
        pass
    try:
        parts = payload["candidates"][0]["content"]["parts"]
        non_thought = [p for p in parts if isinstance(p, dict) and not p.get("thought")]
        target_parts = non_thought or parts
        chunks = [str(part.get("text", "")) for part in target_parts if isinstance(part, dict)]
        text = "".join(chunks).strip()
        if text:
            return text
    except (KeyError, IndexError, TypeError):
        pass
    for key in ("text", "response", "content", "result"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    raise GeminiError(f"Unexpected Gemini response schema ({_schema_diagnostic(payload)}).")


_JSON_ESCAPE_OR_BARE_RE = re.compile(r'\\(["\\/bfnrt]|u[0-9a-fA-F]{4})|\\')


def _repair_invalid_json_escapes(text: str) -> str:
    """Escape lone backslashes that are not valid JSON escape sequences (e.g. Windows paths, SPL regexes)."""
    return _JSON_ESCAPE_OR_BARE_RE.sub(
        lambda m: m.group(0) if m.group(1) is not None else r"\\",
        text,
    )


def _parse_json_response(text: str) -> Any:
    """Parse LLM JSON text, repairing invalid escapes and prose wrappers when needed."""
    cleaned = _strip_json_fence(text)
    candidates = [cleaned]
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start >= 0 and end > start and (start > 0 or end < len(cleaned) - 1):
        candidates.append(cleaned[start : end + 1])

    last_exc: json.JSONDecodeError | None = None
    for candidate in candidates:
        for variant in (candidate, _repair_invalid_json_escapes(candidate)):
            for strict in (True, False):
                try:
                    return json.loads(variant, strict=strict)
                except json.JSONDecodeError as exc:
                    last_exc = exc
    raise last_exc or json.JSONDecodeError("Expecting value", cleaned, 0)


def _strip_json_fence(text: str) -> str:
    stripped = text.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        stripped = "\n".join(lines).strip()
    return stripped


def _model_ids(payload: dict[str, Any]) -> list[str]:
    ids: list[str] = []
    data = payload.get("data") or payload.get("models") or []
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                ident = item.get("id") or item.get("name") or ""
                if ident:
                    ids.append(str(ident))
            elif item:
                ids.append(str(item))
    return ids


def diagnose() -> None:
    print(f"CLIENT_VERSION={CLIENT_VERSION}")
    print(f"file={__file__}")
    config = GeminiConfig.from_env()
    print(f"url={config.request_url()}")
    print(f"models_url={config.models_url()}")
    print(f"model={config.model}")
    print(f"style={config.resolved_style()}")
    print(f"auth={config.resolved_auth()}")
    print(f"key={config.key_fingerprint()}")
    if "looks-like-url" in config.key_fingerprint():
        raise GeminiError("GEMINI_API_KEY looks like a URL. That field is the portal key, not the endpoint.")
    if "google-ai-studio" in config.key_fingerprint():
        print("WARN: key looks like Google AI Studio (AIza...). genai-gateway.example.invalid will 401.")
    provider = GeminiProvider(config)
    if config.resolved_style() == "openai":
        print("step=GET /v1/models (optional)")
        try:
            catalog = provider.list_models()
            ids = _model_ids(catalog)
            print(f"models_visible={len(ids)}")
            if config.model in ids:
                print("configured_model_in_catalog=yes")
            elif ids:
                print("configured_model_in_catalog=no")
                print("catalog_sample=" + ",".join(ids[:8]))
        except GeminiError as exc:
            print(f"models_catalog_skipped={exc}")
    print("step=POST /v1/chat/completions")
    out = provider.complete_json(
        "Return JSON only. No markdown.",
        '{"instruction":"reply with {\\"ok\\":true,\\"source\\":\\"genai-test\\"}"}',
    )
    print("OK keys:", sorted(out.keys())[:8])
    print("OK sample:", json.dumps({k: out[k] for k in list(out)[:4]}))


if __name__ == "__main__":
    try:
        diagnose()
    except GeminiError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
