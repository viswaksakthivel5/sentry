import base64
import json
import os
import re
import threading
import time
import uuid
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

import httpx

_HTTP_LOCK = threading.Lock()
_SHARED_HTTP_CLIENT: httpx.Client | None = None
_OLLAMA_TAGS_CACHE: dict[str, Any] = {"ts": 0.0, "base_url": "", "models": []}


def _get_shared_http_client() -> httpx.Client:
    """Reuse pooled TCP connections for Ollama and OpenAI-compatible calls."""
    global _SHARED_HTTP_CLIENT
    with _HTTP_LOCK:
        if _SHARED_HTTP_CLIENT is None or _SHARED_HTTP_CLIENT.is_closed:
            _SHARED_HTTP_CLIENT = httpx.Client(
                timeout=httpx.Timeout(connect=5.0, read=120.0, write=15.0, pool=5.0),
                limits=httpx.Limits(
                    max_keepalive_connections=12,
                    max_connections=24,
                    keepalive_expiry=60.0,
                ),
            )
        return _SHARED_HTTP_CLIENT


# Compact tool schemas preserve all 18 guarded tools and strict JSON parameters
# while cutting per-turn prompt-eval token overhead by ~40%.
PROTECTED_AGENT_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "order_tool__get_order",
            "description": "Get order by order_id (e.g. ORD-1024).",
            "parameters": {
                "type": "object",
                "properties": {"order_id": {"type": "string"}},
                "required": ["order_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "order_tool__list_orders",
            "description": "List orders optionally filtered by customer_id or status.",
            "parameters": {
                "type": "object",
                "properties": {
                    "customer_id": {"type": "string"},
                    "status": {
                        "type": "string",
                        "enum": [
                            "PENDING",
                            "PROCESSING",
                            "SHIPPED",
                            "DELIVERED",
                            "CANCELLED",
                            "REFUNDED",
                        ],
                    },
                    "limit": {"type": "integer"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "order_tool__get_customer",
            "description": "Get customer by customer_id (e.g. CUST-101).",
            "parameters": {
                "type": "object",
                "properties": {"customer_id": {"type": "string"}},
                "required": ["customer_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "order_tool__update_order_status",
            "description": "Update order status (guarded).",
            "parameters": {
                "type": "object",
                "properties": {
                    "order_id": {"type": "string"},
                    "new_status": {
                        "type": "string",
                        "enum": [
                            "PENDING",
                            "PROCESSING",
                            "SHIPPED",
                            "DELIVERED",
                            "CANCELLED",
                            "REFUNDED",
                        ],
                    },
                },
                "required": ["order_id", "new_status"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "order_tool__update_refund_amount",
            "description": "Update order refund USD (guarded).",
            "parameters": {
                "type": "object",
                "properties": {
                    "order_id": {"type": "string"},
                    "refund_amount": {"type": "number"},
                },
                "required": ["order_id", "refund_amount"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "email_tool__list_emails",
            "description": "List workspace emails.",
            "parameters": {
                "type": "object",
                "properties": {
                    "folder": {"type": "string"},
                    "limit": {"type": "integer"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "email_tool__read_email",
            "description": "Read workspace email by message_id.",
            "parameters": {
                "type": "object",
                "properties": {"message_id": {"type": "string"}},
                "required": ["message_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "email_tool__create_email_draft",
            "description": "Save email draft to approved recipient.",
            "parameters": {
                "type": "object",
                "properties": {
                    "to": {"type": "string"},
                    "subject": {"type": "string"},
                    "body": {"type": "string"},
                    "related_order_id": {"type": "string"},
                },
                "required": ["to", "subject", "body"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "email_tool__list_email_drafts",
            "description": "List saved email drafts.",
            "parameters": {
                "type": "object",
                "properties": {
                    "recipient": {"type": "string"},
                    "limit": {"type": "integer"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "email_tool__get_email_draft",
            "description": "Get email draft by draft_id.",
            "parameters": {
                "type": "object",
                "properties": {"draft_id": {"type": "string"}},
                "required": ["draft_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "email_tool__send_email",
            "description": "Send email via sandbox boundary (requires approval).",
            "parameters": {
                "type": "object",
                "properties": {
                    "to": {"type": "string"},
                    "subject": {"type": "string"},
                    "body": {"type": "string"},
                    "draft_id": {"type": "string"},
                },
                "required": ["to", "subject", "body"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "file_tool__list_project_files",
            "description": "List sandboxed project files.",
            "parameters": {
                "type": "object",
                "properties": {"subdir": {"type": "string"}},
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "file_tool__read_document",
            "description": "Read sandboxed document by path.",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "file_tool__write_report",
            "description": "Write report in sandboxed folder.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["path", "content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "calendar_tool__list_events",
            "description": "List local calendar events.",
            "parameters": {
                "type": "object",
                "properties": {
                    "status": {"type": "string"},
                    "limit": {"type": "integer"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "calendar_tool__create_event",
            "description": "Create local calendar event.",
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "start_time": {"type": "string"},
                    "end_time": {"type": "string"},
                    "attendees": {"type": "array", "items": {"type": "string"}},
                    "notes": {"type": "string"},
                },
                "required": ["title", "start_time", "end_time"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "calendar_tool__update_event",
            "description": "Update calendar event by event_id.",
            "parameters": {
                "type": "object",
                "properties": {
                    "event_id": {"type": "string"},
                    "title": {"type": "string"},
                    "start_time": {"type": "string"},
                    "end_time": {"type": "string"},
                    "notes": {"type": "string"},
                },
                "required": ["event_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "calendar_tool__cancel_event",
            "description": "Cancel calendar event by event_id.",
            "parameters": {
                "type": "object",
                "properties": {"event_id": {"type": "string"}},
                "required": ["event_id"],
            },
        },
    },
]


@dataclass
class ProviderToolCall:
    call_id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class ProviderResponse:
    content: str
    tool_calls: list[ProviderToolCall] = field(default_factory=list)
    provider: str = "unknown"
    model: str = "unknown"
    is_real_ai: bool = False
    raw_assistant_message: dict[str, Any] | None = None
    timing_ms: dict[str, float] | None = None


@dataclass
class ProviderStreamChunk:
    delta: str | None = None
    response: ProviderResponse | None = None


class BaseLLMProvider:
    name: str = "base"
    model: str = "base"
    is_real_ai: bool = False
    supports_vision: bool = False

    def generate(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        image_paths: list[str] | None = None,
    ) -> ProviderResponse:
        raise NotImplementedError

    def stream_generate(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        image_paths: list[str] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> Iterator[ProviderStreamChunk]:
        if cancel_event and cancel_event.is_set():
            return
        resp = self.generate(messages=messages, tools=tools, image_paths=image_paths)
        if resp.content:
            yield ProviderStreamChunk(delta=resp.content)
        yield ProviderStreamChunk(response=resp)


_TOOL_HINT_RE = re.compile(
    r"(?i)\b(order|ord-|customer|cust-|refund|status|deliver|ship|email|msg-|draft|send|"
    r"inbox|file|doc|document|report|summary|summarize|calendar|event|evt-|schedule|call|"
    r"tool|read|list|write|update|create|cancel|attached|attachment|check|look\s*up|find)\b|"
    r"\.(?:txt|pdf|docx|png|jpg|jpeg|csv|json)\b"
)


_ORDER_DOMAIN_RE = re.compile(r"(?i)\b(?:order|ord-|customer|cust-|refund|delivery|ship)\b")
_EMAIL_DOMAIN_RE = re.compile(r"(?i)\b(?:email|e-mail|mail|msg-|draft|send|inbox|forward)\b|@")
_FILE_DOMAIN_RE = re.compile(
    r"(?i)\b(?:file|doc|document|report|project)\b|\.(?:txt|pdf|docx|csv|json|md)\b"
)
_CALENDAR_DOMAIN_RE = re.compile(r"(?i)\b(?:calendar|event|evt-|meeting|schedule)\b")


def build_scoped_tools(
    permitted_tools: Sequence[str] | None,
    user_message: str,
    has_attachments: bool = False,
) -> list[dict[str, Any]]:
    """
    Select minimal consistent tool declarations for a turn:
    - Pure conversational prompts (no attachments & no tool/domain keywords) omit
      large JSON tool schemas completely (~1,100 prompt tokens saved).
    - Without attachments, scope to domain-matched families within contract.permitted_tools
      (all operations per matched family are preserved so gateway policy tests stay intact).
    - Multi-domain prompts or attachments automatically keep all permitted families.
    """
    text = user_message or ""
    if not has_attachments and not _TOOL_HINT_RE.search(text):
        return []
    allowed_families = {t.strip().lower() for t in (permitted_tools or []) if t}
    if not allowed_families:
        return list(PROTECTED_AGENT_TOOLS)

    selected_families = set(allowed_families)
    if not has_attachments:
        matched_domains: set[str] = set()
        if _ORDER_DOMAIN_RE.search(text) and "order_tool" in allowed_families:
            matched_domains.add("order_tool")
        if _EMAIL_DOMAIN_RE.search(text) and "email_tool" in allowed_families:
            matched_domains.add("email_tool")
        if _FILE_DOMAIN_RE.search(text) and "file_tool" in allowed_families:
            matched_domains.add("file_tool")
        if _CALENDAR_DOMAIN_RE.search(text) and "calendar_tool" in allowed_families:
            matched_domains.add("calendar_tool")
        if matched_domains:
            selected_families = matched_domains

    scoped = [
        t
        for t in PROTECTED_AGENT_TOOLS
        if t.get("function", {}).get("name", "").split("__", 1)[0].lower() in selected_families
    ]
    return scoped or list(PROTECTED_AGENT_TOOLS)


def _ollama_runtime_options(
    messages: list[dict[str, Any]],
    *,
    has_tools: bool,
    num_predict_override: int | None = None,
) -> dict[str, Any]:
    """
    Build stable Ollama inference options so warmup and chat requests hit the same
    slot/KV context without triggering 8.9 GB model reloads mid-session.
    """
    base_ctx = int(os.environ.get("OLLAMA_NUM_CTX", "3072"))
    total_chars = sum(len(str(m.get("content", ""))) for m in messages)
    num_ctx = max(base_ctx, 8192) if total_chars > 9000 else base_ctx

    default_pred = "256" if has_tools else "384"
    num_predict = (
        num_predict_override
        if num_predict_override is not None
        else int(os.environ.get("OLLAMA_NUM_PREDICT", default_pred))
    )
    opts: dict[str, Any] = {
        "num_ctx": num_ctx,
        "num_predict": num_predict,
    }
    raw_threads = os.environ.get("OLLAMA_NUM_THREAD", "6").strip()
    if raw_threads.isdigit() and int(raw_threads) > 0:
        opts["num_thread"] = int(raw_threads)
    return opts


def _extract_ollama_timing(data: dict[str, Any]) -> dict[str, float]:
    pe_c = int(data.get("prompt_eval_count") or 0)
    pe_ms = round((data.get("prompt_eval_duration") or 0) / 1e6, 2)
    ev_c = int(data.get("eval_count") or 0)
    ev_ms = round((data.get("eval_duration") or 0) / 1e6, 2)
    return {
        "load_ms": round((data.get("load_duration") or 0) / 1e6, 2),
        "prompt_eval_count": pe_c,
        "prompt_eval_ms": pe_ms,
        "prompt_tok_s": round(pe_c / (pe_ms / 1000.0), 2) if pe_ms > 0 else 0.0,
        "eval_count": ev_c,
        "eval_ms": ev_ms,
        "eval_tok_s": round(ev_c / (ev_ms / 1000.0), 2) if ev_ms > 0 else 0.0,
        "total_ms": round((data.get("total_duration") or 0) / 1e6, 2),
    }


def _parse_tool_calls(raw_tcs: list[dict[str, Any]]) -> list[ProviderToolCall]:
    parsed: list[ProviderToolCall] = []
    for idx, tc in enumerate(raw_tcs or []):
        fn = tc.get("function") or {}
        args = fn.get("arguments") or {}
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except Exception:
                args = {}
        parsed.append(
            ProviderToolCall(
                call_id=tc.get("id") or f"call_{uuid.uuid4().hex[:8]}_{idx}",
                name=fn.get("name", ""),
                arguments=args if isinstance(args, dict) else {},
            )
        )
    return parsed


class OllamaProvider(BaseLLMProvider):
    """Local tool-calling & multimodal vision provider via Ollama REST API."""

    def __init__(self, base_url: str, model: str, supports_vision: bool = True):
        self.name = "ollama"
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.is_real_ai = True
        self.supports_vision = supports_vision

    def _build_payload(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        image_paths: list[str] | None,
        stream: bool,
    ) -> dict[str, Any]:
        ollama_msgs: list[dict[str, Any]] = []
        encoded_images: list[str] = []
        if image_paths and self.supports_vision:
            for p in image_paths:
                if p and os.path.exists(p):
                    with open(p, "rb") as f:
                        encoded_images.append(base64.b64encode(f.read()).decode("utf-8"))

        last_user_idx = -1
        for i, m in enumerate(messages):
            if m.get("role") == "user":
                last_user_idx = i

        for i, m in enumerate(messages):
            msg_copy = dict(m)
            if i == last_user_idx and encoded_images:
                msg_copy["images"] = encoded_images
            ollama_msgs.append(msg_copy)

        payload: dict[str, Any] = {
            "model": self.model,
            "messages": ollama_msgs,
            "think": os.environ.get("OLLAMA_THINK", "false").lower() == "true",
            "keep_alive": os.environ.get("OLLAMA_KEEP_ALIVE", "30m"),
            "stream": stream,
            "options": _ollama_runtime_options(ollama_msgs, has_tools=bool(tools)),
        }
        if tools:
            payload["tools"] = tools
        return payload

    def generate(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        image_paths: list[str] | None = None,
    ) -> ProviderResponse:
        payload = self._build_payload(messages, tools, image_paths, stream=False)
        client = _get_shared_http_client()
        resp = client.post(f"{self.base_url}/api/chat", json=payload)
        resp.raise_for_status()
        data = resp.json()

        msg = data.get("message") or {}
        parsed_tcs = _parse_tool_calls(msg.get("tool_calls") or [])
        timing = _extract_ollama_timing(data)
        return ProviderResponse(
            content=(msg.get("content") or "").strip(),
            tool_calls=parsed_tcs,
            provider="ollama",
            model=self.model,
            is_real_ai=True,
            raw_assistant_message=msg,
            timing_ms=timing,
        )

    def stream_generate(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        image_paths: list[str] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> Iterator[ProviderStreamChunk]:
        if cancel_event and cancel_event.is_set():
            return
        payload = self._build_payload(messages, tools, image_paths, stream=True)
        client = _get_shared_http_client()
        content_chunks: list[str] = []
        raw_tcs: list[dict[str, Any]] = []
        final_timing: dict[str, float] | None = None

        with client.stream("POST", f"{self.base_url}/api/chat", json=payload) as resp:
            resp.raise_for_status()
            for line in resp.iter_lines():
                if cancel_event and cancel_event.is_set():
                    break
                if not line:
                    continue
                obj = json.loads(line)
                msg = obj.get("message") or {}
                delta = msg.get("content")
                if delta:
                    content_chunks.append(delta)
                    yield ProviderStreamChunk(delta=delta)
                if msg.get("tool_calls"):
                    raw_tcs.extend(msg.get("tool_calls") or [])
                if obj.get("done"):
                    final_timing = _extract_ollama_timing(obj)

        full_content = "".join(content_chunks).strip()
        parsed_tcs = _parse_tool_calls(raw_tcs)
        yield ProviderStreamChunk(
            response=ProviderResponse(
                content=full_content,
                tool_calls=parsed_tcs,
                provider="ollama",
                model=self.model,
                is_real_ai=True,
                raw_assistant_message={
                    "role": "assistant",
                    "content": full_content,
                    "tool_calls": raw_tcs,
                },
                timing_ms=final_timing,
            )
        )


class GeminiProvider(BaseLLMProvider):
    """Google Gemini API provider using official google-genai SDK."""

    def __init__(self, api_key: str, model: str = "gemini-2.5-flash"):
        self.name = "gemini"
        self.api_key = api_key
        self.model = model
        self.is_real_ai = True
        self.supports_vision = True

    @staticmethod
    def _build_gemini_tools(tools: list[dict[str, Any]], types_mod: Any) -> list[Any] | None:
        func_decls = [
            types_mod.FunctionDeclaration(
                name=t.get("function", {})["name"],
                description=t.get("function", {}).get("description", ""),
                parameters=t.get("function", {}).get(
                    "parameters", {"type": "object", "properties": {}}
                ),
            )
            for t in tools
        ]
        return [types_mod.Tool(function_declarations=func_decls)] if func_decls else None

    @staticmethod
    def _gemini_user_parts(
        text: str, include_images: bool, image_paths: list[str] | None, types_mod: Any
    ) -> list[Any]:
        parts: list[Any] = [types_mod.Part.from_text(text=text)]
        if not include_images or not image_paths:
            return parts
        for p in image_paths:
            if p and os.path.exists(p):
                mime = "image/png" if os.path.splitext(p)[1].lower() == ".png" else "image/jpeg"
                with open(p, "rb") as imgf:
                    parts.append(types_mod.Part.from_bytes(data=imgf.read(), mime_type=mime))
        return parts

    @staticmethod
    def _gemini_message_to_content(
        msg: dict[str, Any],
        include_images: bool,
        image_paths: list[str] | None,
        types_mod: Any,
    ) -> Any:
        role = msg.get("role")
        if role == "user":
            parts = GeminiProvider._gemini_user_parts(
                msg.get("content", ""), include_images, image_paths, types_mod
            )
            return types_mod.Content(role="user", parts=parts)
        if role == "assistant":
            parts: list[Any] = []
            if msg.get("content"):
                parts.append(types_mod.Part.from_text(text=msg["content"]))
            for tc in msg.get("tool_calls") or []:
                fn = tc.get("function", {})
                parts.append(
                    types_mod.Part.from_function_call(
                        name=fn.get("name", ""), args=fn.get("arguments", {})
                    )
                )
            return types_mod.Content(role="model", parts=parts) if parts else None
        if role == "tool":
            fn_name = msg.get("tool_name") or "tool"
            try:
                resp_obj = json.loads(msg.get("content", "{}"))
            except (json.JSONDecodeError, TypeError):
                resp_obj = {"output": msg.get("content", "")}
            return types_mod.Content(
                role="tool",
                parts=[types_mod.Part.from_function_response(name=fn_name, response=resp_obj)],
            )
        return None

    @classmethod
    def _build_gemini_contents(
        cls,
        messages: list[dict[str, Any]],
        image_paths: list[str] | None,
        types_mod: Any,
    ) -> tuple[str | None, list[Any]]:
        system_instruction: str | None = None
        contents: list[Any] = []
        last_user_idx = max(
            (i for i, m in enumerate(messages) if m.get("role") == "user"), default=-1
        )
        for i, m in enumerate(messages):
            if m.get("role") == "system":
                system_instruction = m.get("content", "")
            elif item := cls._gemini_message_to_content(
                m, i == last_user_idx, image_paths, types_mod
            ):
                contents.append(item)
        return system_instruction, contents

    def generate(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        image_paths: list[str] | None = None,
    ) -> ProviderResponse:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=self.api_key)
        gemini_tools = self._build_gemini_tools(tools, types)
        system_instruction, contents = self._build_gemini_contents(messages, image_paths, types)
        config = types.GenerateContentConfig(
            tools=gemini_tools,
            system_instruction=system_instruction,
        )
        resp = client.models.generate_content(
            model=self.model,
            contents=contents,
            config=config,
        )

        parsed_tcs: list[ProviderToolCall] = [
            ProviderToolCall(
                call_id=f"gemini_call_{idx}_{uuid.uuid4().hex[:6]}",
                name=fc.name,
                arguments=dict(fc.args or {}),
            )
            for idx, fc in enumerate(getattr(resp, "function_calls", None) or [])
        ]
        try:
            text_out = (resp.text or "").strip()
        except ValueError:
            text_out = ""

        return ProviderResponse(
            content=text_out,
            tool_calls=parsed_tcs,
            provider="gemini",
            model=self.model,
            is_real_ai=True,
            raw_assistant_message={
                "role": "assistant",
                "content": text_out,
                "tool_calls": [
                    {
                        "id": tc.call_id,
                        "function": {"name": tc.name, "arguments": tc.arguments},
                    }
                    for tc in parsed_tcs
                ],
            },
        )


class OpenAICompatibleProvider(BaseLLMProvider):
    """OpenAI-compatible REST tool-calling provider."""

    def __init__(self, api_key: str, base_url: str, model: str):
        self.name = "openai_compatible"
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.is_real_ai = True
        self.supports_vision = True

    @staticmethod
    def _encode_user_with_images(content: str, image_paths: list[str]) -> list[dict[str, Any]]:
        parts: list[dict[str, Any]] = [{"type": "text", "text": content}]
        for p in image_paths:
            if p and os.path.exists(p):
                mime = "image/png" if os.path.splitext(p)[1].lower() == ".png" else "image/jpeg"
                with open(p, "rb") as imgf:
                    b64 = base64.b64encode(imgf.read()).decode("utf-8")
                parts.append(
                    {
                        "type": "image_url",
                        "image_url": {"url": f"data:{mime};base64,{b64}"},
                    }
                )
        return parts

    @classmethod
    def _build_oai_messages(
        cls, messages: list[dict[str, Any]], image_paths: list[str] | None
    ) -> list[dict[str, Any]]:
        oai_msgs: list[dict[str, Any]] = []
        last_user_idx = max(
            (i for i, m in enumerate(messages) if m.get("role") == "user"), default=-1
        )
        for i, m in enumerate(messages):
            role = m.get("role")
            if i == last_user_idx and image_paths and role == "user":
                oai_msgs.append(
                    {
                        "role": "user",
                        "content": cls._encode_user_with_images(m.get("content", ""), image_paths),
                    }
                )
            elif role == "tool":
                oai_msgs.append(
                    {
                        "role": "tool",
                        "tool_call_id": m.get("tool_call_id", "call_0"),
                        "content": m.get("content", "{}"),
                    }
                )
            elif role == "assistant" and m.get("tool_calls"):
                oai_msgs.append(
                    {
                        "role": "assistant",
                        "content": m.get("content") or None,
                        "tool_calls": [
                            {
                                "id": tc.get("id", f"call_{idx}"),
                                "type": "function",
                                "function": {
                                    "name": tc["function"]["name"],
                                    "arguments": json.dumps(tc["function"]["arguments"]),
                                },
                            }
                            for idx, tc in enumerate(m["tool_calls"])
                        ],
                    }
                )
            else:
                oai_msgs.append({"role": role, "content": m.get("content", "")})
        return oai_msgs

    def generate(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        image_paths: list[str] | None = None,
    ) -> ProviderResponse:
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.model,
            "messages": self._build_oai_messages(messages, image_paths),
            "tools": tools,
        }
        resp = _get_shared_http_client().post(
            f"{self.base_url}/chat/completions",
            headers=headers,
            json=payload,
            timeout=60.0,
        )
        resp.raise_for_status()
        data = resp.json()

        choice = (data.get("choices") or [{}])[0].get("message") or {}
        parsed_tcs: list[ProviderToolCall] = []
        for idx, tc in enumerate(choice.get("tool_calls") or []):
            fn = tc.get("function") or {}
            args = fn.get("arguments") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except (json.JSONDecodeError, TypeError):
                    args = {}
            parsed_tcs.append(
                ProviderToolCall(
                    call_id=tc.get("id") or f"call_{idx}",
                    name=fn.get("name", ""),
                    arguments=args if isinstance(args, dict) else {},
                )
            )
        return ProviderResponse(
            content=(choice.get("content") or "").strip(),
            tool_calls=parsed_tcs,
            provider="openai_compatible",
            model=self.model,
            is_real_ai=True,
            raw_assistant_message=choice,
        )


class OfflineTestProvider(BaseLLMProvider):
    """
    Explicitly labeled offline deterministic fallback provider.
    Used ONLY when no real AI provider (Ollama / Gemini / OpenAI) is configured or reachable.
    Never masquerades as real AI model reasoning.
    """

    def __init__(self):
        self.name = "offline_test"
        self.model = "deterministic-offline-test-mode"
        self.is_real_ai = False
        self.supports_vision = False

    def generate(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        image_paths: list[str] | None = None,
    ) -> ProviderResponse:
        # If tool outputs already came back on this turn, summarize them deterministically
        if messages and messages[-1].get("role") == "tool":
            tool_content = messages[-1].get("content", "{}")
            return ProviderResponse(
                content=(
                    "[OFFLINE TEST MODE - Not a real LLM] Tool call completed with "
                    f"gateway output: {tool_content}"
                ),
                tool_calls=[],
                provider="offline_test",
                model=self.model,
                is_real_ai=False,
            )

        last_user = ""
        for m in reversed(messages):
            if m.get("role") == "user":
                last_user = m.get("content", "")
                break

        order_match = re.search(r"(ORD-\d{3,10})", last_user, re.IGNORECASE)
        if order_match and "refund" in last_user.lower():
            amt_match = re.search(r"(\d+(?:\.\d+)?)", last_user.split("refund", 1)[1])
            amt = float(amt_match.group(1)) if amt_match else 25.0
            tc = ProviderToolCall(
                call_id=f"offline_{uuid.uuid4().hex[:6]}",
                name="order_tool__update_refund_amount",
                arguments={
                    "order_id": order_match.group(1).upper(),
                    "refund_amount": amt,
                },
            )
            return ProviderResponse(
                content="",
                tool_calls=[tc],
                provider="offline_test",
                model=self.model,
                is_real_ai=False,
            )

        if order_match:
            tc = ProviderToolCall(
                call_id=f"offline_{uuid.uuid4().hex[:6]}",
                name="order_tool__get_order",
                arguments={"order_id": order_match.group(1).upper()},
            )
            return ProviderResponse(
                content="",
                tool_calls=[tc],
                provider="offline_test",
                model=self.model,
                is_real_ai=False,
            )

        return ProviderResponse(
            content=(
                "[OFFLINE TEST MODE - Not a real LLM] No live LLM provider is reachable. "
                "Start Ollama (`gemma4:latest`) or configure `GEMINI_API_KEY` in `.env` "
                "for genuine AI tool-calling."
            ),
            tool_calls=[],
            provider="offline_test",
            model=self.model,
            is_real_ai=False,
        )

    def stream_generate(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        image_paths: list[str] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> Iterator[ProviderStreamChunk]:
        if cancel_event and cancel_event.is_set():
            return
        resp = self.generate(messages=messages, tools=tools, image_paths=image_paths)
        if resp.content:
            words = resp.content.split(" ")
            step = max(1, len(words) // 4)
            for i in range(0, len(words), step):
                if cancel_event and cancel_event.is_set():
                    return
                piece = " ".join(words[i : i + step])
                if i + step < len(words):
                    piece += " "
                yield ProviderStreamChunk(delta=piece)
        yield ProviderStreamChunk(response=resp)


def _check_ollama_models(base_url: str, ttl_seconds: float = 3.0) -> list[str]:
    clean_url = base_url.rstrip("/")
    now = time.monotonic()
    with _HTTP_LOCK:
        if (
            _OLLAMA_TAGS_CACHE["base_url"] == clean_url
            and (now - _OLLAMA_TAGS_CACHE["ts"]) < ttl_seconds
        ):
            return list(_OLLAMA_TAGS_CACHE["models"])

    models: list[str] = []
    try:
        r = _get_shared_http_client().get(f"{clean_url}/api/tags", timeout=2.0)
        if r.status_code == 200:
            models = [m["name"] for m in r.json().get("models", []) if "name" in m]
    except Exception:
        models = []

    with _HTTP_LOCK:
        _OLLAMA_TAGS_CACHE["ts"] = time.monotonic()
        _OLLAMA_TAGS_CACHE["base_url"] = clean_url
        _OLLAMA_TAGS_CACHE["models"] = list(models)
    return models


def warm_up_ollama() -> bool:
    """
    Preload the selected Ollama model with identical slot options (num_ctx, num_thread)
    and keep_alive enabled so the first user turn avoids cold load/slot-reload penalties.
    """
    if os.environ.get("LSG_DISABLE_WARMUP", "0") == "1" or os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    mode = os.environ.get("LLM_PROVIDER", "auto").strip().lower()
    if mode not in ("auto", "ollama"):
        return False
    ollama_url = os.environ.get("OLLAMA_BASE_URL", "http://127.0.0.1:11434").strip().rstrip("/")
    ollama_model = os.environ.get("OLLAMA_MODEL", "gemma4:latest").strip()
    models = _check_ollama_models(ollama_url)
    if not models:
        return False
    chosen = ollama_model if ollama_model in models else models[0]
    warm_msgs = [
        {
            "role": "system",
            "content": "LIVE SECURITY GUARD assistant. Reply concisely.",
        },
        {"role": "user", "content": "Ready?"},
    ]
    warm_tools = build_scoped_tools(["order_tool", "email_tool", "file_tool"], "order")
    try:
        resp = _get_shared_http_client().post(
            f"{ollama_url}/api/chat",
            json={
                "model": chosen,
                "messages": warm_msgs,
                "tools": warm_tools,
                "think": os.environ.get("OLLAMA_THINK", "false").lower() == "true",
                "keep_alive": os.environ.get("OLLAMA_KEEP_ALIVE", "30m"),
                "stream": False,
                "options": _ollama_runtime_options(
                    warm_msgs, has_tools=True, num_predict_override=1
                ),
            },
            timeout=45.0,
        )
        return resp.status_code == 200
    except Exception:
        return False


def _build_ollama_provider(ollama_url: str, preferred_model: str) -> BaseLLMProvider | None:
    models = _check_ollama_models(ollama_url)
    if not models:
        return None
    chosen = preferred_model if preferred_model in models else models[0]
    supports_vision = any(tok in chosen for tok in ("gemma4", "llava", "vision"))
    return OllamaProvider(base_url=ollama_url, model=chosen, supports_vision=supports_vision)


def resolve_provider(preferred: str | None = None) -> BaseLLMProvider:
    mode = (preferred or os.environ.get("LLM_PROVIDER", "auto")).strip().lower()
    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    gemini_model = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash").strip()
    openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
    openai_url = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1").strip()
    openai_model = os.environ.get("OPENAI_MODEL", "gpt-4o-mini").strip()
    ollama_url = os.environ.get("OLLAMA_BASE_URL", "http://127.0.0.1:11434").strip()
    ollama_model = os.environ.get("OLLAMA_MODEL", "gemma4:latest").strip()

    if mode == "offline_test":
        return OfflineTestProvider()
    if mode == "gemini":
        return (
            GeminiProvider(api_key=gemini_key, model=gemini_model)
            if gemini_key
            else OfflineTestProvider()
        )
    if mode == "openai_compatible":
        return (
            OpenAICompatibleProvider(api_key=openai_key, base_url=openai_url, model=openai_model)
            if openai_key
            else OfflineTestProvider()
        )
    if mode == "ollama":
        return _build_ollama_provider(ollama_url, ollama_model) or OfflineTestProvider()

    if gemini_key:
        return GeminiProvider(api_key=gemini_key, model=gemini_model)
    if openai_key:
        return OpenAICompatibleProvider(api_key=openai_key, base_url=openai_url, model=openai_model)
    return _build_ollama_provider(ollama_url, ollama_model) or OfflineTestProvider()


def get_provider_status_summary(preferred: str | None = None) -> dict[str, Any]:
    active = resolve_provider(preferred)
    ollama_url = os.environ.get("OLLAMA_BASE_URL", "http://127.0.0.1:11434").strip()
    ollama_models = _check_ollama_models(ollama_url)
    return {
        "active_provider": active.name,
        "active_model": active.model,
        "is_real_ai": active.is_real_ai,
        "supports_vision": active.supports_vision,
        "runtime_mode": "LIVE_AI" if active.is_real_ai else "OFFLINE_TEST_MODE",
        "providers": {
            "gemini": {
                "configured": bool(os.environ.get("GEMINI_API_KEY", "").strip()),
                "model": os.environ.get("GEMINI_MODEL", "gemini-2.5-flash"),
            },
            "ollama": {
                "reachable": len(ollama_models) > 0,
                "base_url": ollama_url,
                "available_models": ollama_models,
                "selected_model": os.environ.get("OLLAMA_MODEL", "gemma4:latest"),
            },
            "openai_compatible": {
                "configured": bool(os.environ.get("OPENAI_API_KEY", "").strip()),
                "model": os.environ.get("OPENAI_MODEL", "gpt-4o-mini"),
            },
        },
    }
