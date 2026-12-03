"""
Panoptext.Q Multi-Provider LLM Engine (Zero External Dependencies)

Supports all major cloud and on-premise LLM providers over pure Python stdlib HTTPS/HTTP:
- Google Gemini (Native REST API)
- OpenAI (GPT-4.1 / GPT-4o / o3 / o4 reasoning models)
- Anthropic Claude (Native Messages API)
- Azure OpenAI Service (Deployment endpoint + api-key + api-version)
- xAI Grok
- DeepSeek (Chat & Reasoner)
- Mistral AI
- Groq (LPU Ultra-Fast Inference)
- Cohere (Native v2 Chat API)
- Perplexity (Sonar)
- Together AI
- OpenRouter (Unified Gateway — 300+ models)
- Ollama (Local / On-Premise / Air-Gapped — no API key required)
- OpenAI-Compatible Custom Endpoint (vLLM, LM Studio, LocalAI, llama.cpp, LiteLLM, TGI)

Deterministic Guardrail:
All providers receive immutable deterministic telemetry and return strictly structured JSON
without ever modifying severity scores, confidence percentages, or cryptographic verdicts.
"""

import abc
import contextlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Callable, Optional


# ---------------------------------------------------------------------------
# Provider Catalog (Single Source of Truth for Backend + Frontend UI)
# ---------------------------------------------------------------------------
LLM_PROVIDER_CATALOG = [
    {
        "id": "gemini",
        "name": "Google Gemini",
        "group": "Cloud Flagship Providers",
        "protocol": "gemini",
        "default_model": "gemini-2.5-flash",
        "models": [
            "gemini-2.5-flash",
            "gemini-2.5-pro",
            "gemini-2.0-flash",
            "gemini-1.5-pro",
        ],
        "default_base_url": "https://generativelanguage.googleapis.com/v1beta",
        "requires_api_key": True,
        "requires_base_url": False,
        "requires_api_version": False,
        "key_label": "Google AI Studio API Key",
        "key_placeholder": "AIzaSy...",
        "key_hint": "Create a key in Google AI Studio. Stored securely on the server side.",
        "model_label": "Model ID",
        "description": "Direct Google Gemini REST API integration with native JSON output.",
    },
    {
        "id": "openai",
        "name": "OpenAI (GPT / o-Series)",
        "group": "Cloud Flagship Providers",
        "protocol": "openai",
        "default_model": "gpt-4.1-mini",
        "models": [
            "gpt-4.1",
            "gpt-4.1-mini",
            "gpt-4o",
            "gpt-4o-mini",
            "o3-mini",
            "o4-mini",
        ],
        "default_base_url": "https://api.openai.com/v1",
        "requires_api_key": True,
        "requires_base_url": False,
        "requires_api_version": False,
        "key_label": "OpenAI API Key",
        "key_placeholder": "sk-proj-... or sk-...",
        "key_hint": "Create a key at platform.openai.com. Supports GPT-4.1, GPT-4o, and o-series reasoning models.",
        "model_label": "Model ID",
        "description": "Official OpenAI Chat Completions API with automatic reasoning-model compatibility.",
    },
    {
        "id": "anthropic",
        "name": "Anthropic Claude",
        "group": "Cloud Flagship Providers",
        "protocol": "anthropic",
        "default_model": "claude-sonnet-4-20250514",
        "models": [
            "claude-sonnet-4-20250514",
            "claude-opus-4-20250514",
            "claude-3-7-sonnet-latest",
            "claude-3-5-sonnet-latest",
            "claude-3-5-haiku-latest",
        ],
        "default_base_url": "https://api.anthropic.com/v1",
        "requires_api_key": True,
        "requires_base_url": False,
        "requires_api_version": False,
        "key_label": "Anthropic API Key",
        "key_placeholder": "sk-ant-...",
        "key_hint": "Create a key at console.anthropic.com. Uses Anthropic Messages API (2023-06-01).",
        "model_label": "Model ID",
        "description": "Direct Anthropic Messages API integration for Claude 4 and Claude 3.5/3.7 models.",
    },
    {
        "id": "azure_openai",
        "name": "Azure OpenAI Service",
        "group": "Cloud Flagship Providers",
        "protocol": "azure_openai",
        "default_model": "gpt-4o",
        "models": [
            "gpt-4o",
            "gpt-4o-mini",
            "gpt-4.1",
            "gpt-4.1-mini",
            "o3-mini",
        ],
        "default_base_url": "https://YOUR-RESOURCE.openai.azure.com",
        "default_api_version": "2024-10-21",
        "requires_api_key": True,
        "requires_base_url": True,
        "requires_api_version": True,
        "key_label": "Azure OpenAI API Key",
        "key_placeholder": "Azure resource key...",
        "key_hint": "Enter your Azure OpenAI resource endpoint, deployment name, API version, and key.",
        "model_label": "Deployment Name",
        "description": "Enterprise Azure OpenAI deployment endpoint using api-key header authentication.",
    },
    {
        "id": "xai",
        "name": "xAI Grok",
        "group": "Cloud Flagship Providers",
        "protocol": "openai",
        "default_model": "grok-3-mini",
        "models": [
            "grok-3",
            "grok-3-mini",
            "grok-2-latest",
        ],
        "default_base_url": "https://api.x.ai/v1",
        "requires_api_key": True,
        "requires_base_url": False,
        "requires_api_version": False,
        "key_label": "xAI API Key",
        "key_placeholder": "xai-...",
        "key_hint": "Create a key at console.x.ai.",
        "model_label": "Model ID",
        "description": "xAI Grok cloud inference API.",
    },
    {
        "id": "deepseek",
        "name": "DeepSeek",
        "group": "High-Speed & Open-Weight Cloud APIs",
        "protocol": "openai",
        "default_model": "deepseek-chat",
        "models": [
            "deepseek-chat",
            "deepseek-reasoner",
        ],
        "default_base_url": "https://api.deepseek.com/v1",
        "requires_api_key": True,
        "requires_base_url": False,
        "requires_api_version": False,
        "key_label": "DeepSeek API Key",
        "key_placeholder": "sk-...",
        "key_hint": "Create a key at platform.deepseek.com. Supports DeepSeek-V3 and DeepSeek-R1.",
        "model_label": "Model ID",
        "description": "DeepSeek API with automatic reasoning-tag sanitization for DeepSeek-R1.",
    },
    {
        "id": "mistral",
        "name": "Mistral AI",
        "group": "High-Speed & Open-Weight Cloud APIs",
        "protocol": "openai",
        "default_model": "mistral-large-latest",
        "models": [
            "mistral-large-latest",
            "mistral-medium-latest",
            "mistral-small-latest",
            "codestral-latest",
        ],
        "default_base_url": "https://api.mistral.ai/v1",
        "requires_api_key": True,
        "requires_base_url": False,
        "requires_api_version": False,
        "key_label": "Mistral AI API Key",
        "key_placeholder": "Mistral API key...",
        "key_hint": "Create a key at console.mistral.ai (EU-hosted options available).",
        "model_label": "Model ID",
        "description": "Mistral AI La Plateforme REST API.",
    },
    {
        "id": "groq",
        "name": "Groq (Ultra-Fast LPU)",
        "group": "High-Speed & Open-Weight Cloud APIs",
        "protocol": "openai",
        "default_model": "llama-3.3-70b-versatile",
        "models": [
            "llama-3.3-70b-versatile",
            "llama-3.1-8b-instant",
            "deepseek-r1-distill-llama-70b",
            "qwen-qwq-32b",
            "mixtral-8x7b-32768",
        ],
        "default_base_url": "https://api.groq.com/openai/v1",
        "requires_api_key": True,
        "requires_base_url": False,
        "requires_api_version": False,
        "key_label": "Groq API Key",
        "key_placeholder": "gsk_...",
        "key_hint": "Create a key at console.groq.com for low-latency Llama, Qwen, and DeepSeek inference.",
        "model_label": "Model ID",
        "description": "Groq LPU low-latency inference engine for open-weight models.",
    },
    {
        "id": "cohere",
        "name": "Cohere (Command)",
        "group": "High-Speed & Open-Weight Cloud APIs",
        "protocol": "cohere",
        "default_model": "command-a-03-2025",
        "models": [
            "command-a-03-2025",
            "command-r-plus",
            "command-r",
        ],
        "default_base_url": "https://api.cohere.com/v2",
        "requires_api_key": True,
        "requires_base_url": False,
        "requires_api_version": False,
        "key_label": "Cohere API Key",
        "key_placeholder": "Cohere API key...",
        "key_hint": "Create a key at dashboard.cohere.com. Uses Cohere v2 Chat API.",
        "model_label": "Model ID",
        "description": "Cohere Enterprise Command family over native v2 Chat API.",
    },
    {
        "id": "perplexity",
        "name": "Perplexity (Sonar)",
        "group": "High-Speed & Open-Weight Cloud APIs",
        "protocol": "openai",
        "default_model": "sonar-pro",
        "models": [
            "sonar-pro",
            "sonar",
            "sonar-reasoning-pro",
        ],
        "default_base_url": "https://api.perplexity.ai",
        "requires_api_key": True,
        "requires_base_url": False,
        "requires_api_version": False,
        "key_label": "Perplexity API Key",
        "key_placeholder": "pplx-...",
        "key_hint": "Create a key at perplexity.ai/settings/api.",
        "model_label": "Model ID",
        "description": "Perplexity Sonar chat completions API.",
    },
    {
        "id": "together",
        "name": "Together AI",
        "group": "High-Speed & Open-Weight Cloud APIs",
        "protocol": "openai",
        "default_model": "meta-llama/Llama-3.3-70B-Instruct-Turbo",
        "models": [
            "meta-llama/Llama-3.3-70B-Instruct-Turbo",
            "Qwen/Qwen2.5-72B-Instruct-Turbo",
            "deepseek-ai/DeepSeek-V3",
            "mistralai/Mixtral-8x22B-Instruct-v0.1",
        ],
        "default_base_url": "https://api.together.xyz/v1",
        "requires_api_key": True,
        "requires_base_url": False,
        "requires_api_version": False,
        "key_label": "Together AI API Key",
        "key_placeholder": "Together API key...",
        "key_hint": "Create a key at api.together.xyz.",
        "model_label": "Model ID",
        "description": "Together AI serverless open-weight model inference.",
    },
    {
        "id": "openrouter",
        "name": "OpenRouter (Unified Gateway — 300+ Models)",
        "group": "High-Speed & Open-Weight Cloud APIs",
        "protocol": "openai",
        "default_model": "anthropic/claude-sonnet-4",
        "models": [
            "anthropic/claude-sonnet-4",
            "openai/gpt-4o",
            "google/gemini-2.5-flash",
            "meta-llama/llama-3.3-70b-instruct",
            "deepseek/deepseek-chat-v3-0324",
            "qwen/qwen-2.5-72b-instruct",
        ],
        "default_base_url": "https://openrouter.ai/api/v1",
        "requires_api_key": True,
        "requires_base_url": False,
        "requires_api_version": False,
        "key_label": "OpenRouter API Key",
        "key_placeholder": "sk-or-v1-...",
        "key_hint": "Single key to route across OpenAI, Anthropic, Google, Meta, DeepSeek, Qwen, and Mistral.",
        "model_label": "Model ID",
        "description": "Unified multi-model gateway via openrouter.ai.",
    },
    {
        "id": "ollama",
        "name": "Ollama (Local / On-Premise / Air-Gapped)",
        "group": "Local / On-Premise / Self-Hosted",
        "protocol": "ollama",
        "default_model": "llama3.3",
        "models": [
            "llama3.3",
            "llama3.1",
            "qwen2.5:14b",
            "mistral",
            "gemma3",
            "deepseek-r1:14b",
        ],
        "default_base_url": "http://127.0.0.1:11434",
        "requires_api_key": False,
        "requires_base_url": True,
        "requires_api_version": False,
        "key_label": "Bearer Token (Optional — Not Required for Local Ollama)",
        "key_placeholder": "Leave blank for local Ollama, or enter reverse-proxy token",
        "key_hint": "Ideal for air-gapped enterprise environments. Zero external data egress.",
        "model_label": "Ollama Model Tag",
        "description": "Native Ollama /api/chat integration for private on-premise LLMs.",
    },
    {
        "id": "openai_compatible",
        "name": "OpenAI-Compatible (vLLM / LM Studio / LocalAI / LiteLLM)",
        "group": "Local / On-Premise / Self-Hosted",
        "protocol": "openai",
        "default_model": "default",
        "models": [
            "default",
            "meta-llama/Meta-Llama-3.1-8B-Instruct",
            "Qwen/Qwen2.5-14B-Instruct",
            "mistralai/Mistral-7B-Instruct-v0.3",
        ],
        "default_base_url": "http://127.0.0.1:1234/v1",
        "requires_api_key": False,
        "requires_base_url": True,
        "requires_api_version": False,
        "key_label": "API Key / Bearer Token (Optional)",
        "key_placeholder": "Optional key (leave blank if local server requires no auth)",
        "key_hint": "Works with vLLM, LM Studio, LocalAI, llama.cpp server, LiteLLM proxy, Fireworks, or corporate gateways.",
        "model_label": "Model ID",
        "description": "Universal OpenAI Chat Completions compatible adapter for any custom endpoint.",
    },
]

PROVIDER_META_MAP = {p["id"]: p for p in LLM_PROVIDER_CATALOG}


def get_provider_meta(provider_id: str) -> dict:
    pid = (provider_id or "gemini").strip().lower()
    return PROVIDER_META_MAP.get(pid, PROVIDER_META_MAP["gemini"])


def validate_llm_base_url(url: str) -> str:
    """Validate and normalize an HTTP/HTTPS LLM API base URL."""
    cleaned = (url or "").strip().rstrip("/")
    if not cleaned:
        return ""
    if any(ch in cleaned for ch in ("\r", "\n", "\x00", " ", "\t")):
        raise ValueError("LLM Base URL contains invalid whitespace or control characters.")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("LLM Base URL must use http:// or https:// scheme.")
    if not parsed.netloc:
        raise ValueError("LLM Base URL must include a valid host.")
    return cleaned


def extract_json_object(raw_text: str) -> dict:
    """
    Robustly parse a JSON object from LLM text output.
    Handles <think>...</think> reasoning traces, ```json fences, and surrounding commentary.
    """
    if not raw_text or not isinstance(raw_text, str):
        raise ValueError("LLM returned an empty response.")

    cleaned = raw_text.strip()
    # Strip reasoning traces produced by DeepSeek-R1, QwQ, etc.
    cleaned = re.sub(r"<think>.*?</think>", "", cleaned, flags=re.S | re.I).strip()

    # Strip markdown code fences if present
    fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", cleaned, flags=re.I)
    if fence_match:
        cleaned = fence_match.group(1).strip()

    # Direct parse attempt
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        pass

    # Fallback: locate outermost JSON object braces
    first_brace = cleaned.find("{")
    last_brace = cleaned.rfind("}")
    if first_brace != -1 and last_brace > first_brace:
        candidate = cleaned[first_brace : last_brace + 1]
        parsed = json.loads(candidate)
        if isinstance(parsed, dict):
            return parsed

    raise ValueError("LLM output did not contain a valid JSON object.")


def _extract_http_error_message(err: urllib.error.HTTPError) -> str:
    err_msg = f"HTTP {err.code} ({err.reason})"
    try:
        raw_err = err.read().decode("utf-8", errors="replace")
        err_data = json.loads(raw_err)
        if isinstance(err_data, dict):
            if isinstance(err_data.get("error"), dict) and err_data["error"].get("message"):
                err_msg = f"HTTP {err.code}: {err_data['error']['message']}"
            elif isinstance(err_data.get("error"), str) and err_data["error"]:
                err_msg = f"HTTP {err.code}: {err_data['error']}"
            elif isinstance(err_data.get("message"), str) and err_data["message"]:
                err_msg = f"HTTP {err.code}: {err_data['message']}"
            elif isinstance(err_data.get("detail"), str) and err_data["detail"]:
                err_msg = f"HTTP {err.code}: {err_data['detail']}"
        elif raw_err.strip():
            err_msg = f"HTTP {err.code}: {raw_err.strip()[:220]}"
    except Exception:
        pass
    return err_msg


def _build_uncertain_prompt(finding_data: dict, template: str) -> str:
    target = finding_data.get("target") or f"{finding_data.get('host', finding_data.get('dst_ip', 'Unknown'))}:{finding_data.get('port', '')}"
    replacements = {
        "{target}": str(target),
        "{resolved_ip}": str(finding_data.get("resolved_ip") or finding_data.get("dst_ip") or finding_data.get("src_ip") or finding_data.get("host", "Unknown")),
        "{network_segment}": str(finding_data.get("network_segment") or "Undefined (Out of Topology)"),
        "{port}": str(finding_data.get("port", "-")),
        "{tls_version}": str(finding_data.get("tls_version") or finding_data.get("protocol", "Unknown")),
        "{predicted_service}": str(finding_data.get("predicted_service", "Unknown")),
        "{actual_service}": str(finding_data.get("actual_service", "Unverified")),
        "{dpi_signature}": str(finding_data.get("dpi_signature") or "Unmapped Target / No Match"),
        "{cipher_name}": str(finding_data.get("cipher_name", "Unknown")),
        "{kex_status}": str(finding_data.get("kex_status", "Unknown")),
        "{hndl_verdict}": str(finding_data.get("hndl_verdict") or "Undefined network segment and unverified packet stream"),
    }
    prompt_text = template
    for k, v in replacements.items():
        prompt_text = prompt_text.replace(k, v)
    return prompt_text


def _build_unmapped_packet_prompt(packet_data: dict) -> str:
    return f"""You are a Panoptext.Q Network Security and Cryptographic Risk Advisor.
The following TLS handshake packet was captured from an UNMAPPED source IP OUTSIDE the organization's registered Network Topology CIDR blocks.

Packet Details:
- Source IP: {packet_data.get('src_ip')}
- Target: {packet_data.get('dst_ip')}:{packet_data.get('port')}
- Protocol: {packet_data.get('protocol')}
- Cipher Suite: {packet_data.get('cipher_name')}
- Key Exchange: {packet_data.get('kex_status')}

STRICT RULES:
1. Provide a concise 2-3 sentence professional analyst assessment ('commentary') regarding enterprise network security, Shadow IT, and segmentation anomaly risks for this unmapped traffic.
2. Provide a concrete remediation or verification recommendation ('recommendation') for the network administrator.
3. NEVER ALTER THE VULNERABILITY SEVERITY SCORE.

Respond strictly in the following JSON format:
{{
  "commentary": "...",
  "recommendation": "..."
}}"""


def _default_noop_scope(timeout: float = 15.0):
    @contextlib.contextmanager
    def _cm():
        yield
    return _cm()


# ---------------------------------------------------------------------------
# Base LLM Provider Interface
# ---------------------------------------------------------------------------
class BaseLLMProvider(abc.ABC):
    def __init__(
        self,
        provider_id: str,
        api_key: str = "",
        model: str = "",
        temperature: float = 0.2,
        base_url: str = "",
        api_version: str = "",
        analyst_prompt: str = "",
        system_prompt: str = "",
        rate_limit_scope: Optional[Callable] = None,
    ):
        self.meta = get_provider_meta(provider_id)
        self.provider_id = self.meta["id"]
        self.provider_name = self.meta["name"]
        self.api_key = (api_key or "").strip()
        self.model = (model or self.meta["default_model"]).strip()
        raw_base = (base_url or "").strip() or self.meta["default_base_url"]
        self.base_url = validate_llm_base_url(raw_base)
        self.api_version = (api_version or self.meta.get("default_api_version") or "").strip()
        self.analyst_prompt = (analyst_prompt or "").strip()
        self.system_prompt = (system_prompt or "").strip()
        self._rate_limit_scope = rate_limit_scope or _default_noop_scope
        try:
            self.temperature = max(0.0, min(1.0, float(temperature)))
        except Exception:
            self.temperature = 0.2

    def is_ready(self) -> bool:
        """Returns True if provider has required credentials/endpoint configured."""
        if self.meta.get("requires_api_key", True) and not self.api_key:
            return False
        if self.meta.get("requires_base_url", False) and (not self.base_url or "YOUR-RESOURCE" in self.base_url):
            return False
        if not self.model:
            return False
        return True

    @abc.abstractmethod
    def _complete_text(
        self,
        user_prompt: str,
        system_prompt: str = "",
        max_tokens: int = 1200,
        expect_json: bool = True,
        timeout: float = 25.0,
        temperature: Optional[float] = None,
    ) -> str:
        """Send a single completion request and return the assistant text."""
        pass

    def test_connection(self) -> dict:
        if self.meta.get("requires_api_key", True) and not self.api_key:
            return {
                "success": False,
                "latency_ms": 0,
                "message": f"{self.provider_name} API key is not provided.",
                "model": self.model,
                "provider": self.provider_id,
            }
        if self.meta.get("requires_base_url", False) and (not self.base_url or "YOUR-RESOURCE" in self.base_url):
            return {
                "success": False,
                "latency_ms": 0,
                "message": f"Please enter a valid {self.provider_name} endpoint URL.",
                "model": self.model,
                "provider": self.provider_id,
            }

        t0 = time.time()
        try:
            text = self._complete_text(
                user_prompt='Panoptext.Q Security Gateway Health Check. Respond with JSON: {"status": "ok"}',
                system_prompt="You are a concise health-check responder. Return valid JSON only.",
                max_tokens=48,
                expect_json=True,
                timeout=14.0,
                temperature=0.0,
            )
            latency_ms = int((time.time() - t0) * 1000)
            if not text or not text.strip():
                return {
                    "success": False,
                    "latency_ms": latency_ms,
                    "message": f"{self.provider_name} returned an empty response.",
                    "model": self.model,
                    "provider": self.provider_id,
                }
            return {
                "success": True,
                "latency_ms": latency_ms,
                "message": f"{self.provider_name} connection successful ({self.model}). Response time: {latency_ms} ms",
                "model": self.model,
                "provider": self.provider_id,
            }
        except urllib.error.HTTPError as e:
            latency_ms = int((time.time() - t0) * 1000)
            return {
                "success": False,
                "latency_ms": latency_ms,
                "message": f"Connection error: {_extract_http_error_message(e)}",
                "model": self.model,
                "provider": self.provider_id,
            }
        except Exception as e:
            latency_ms = int((time.time() - t0) * 1000)
            return {
                "success": False,
                "latency_ms": latency_ms,
                "message": f"Network / Connection error: {str(e)}",
                "model": self.model,
                "provider": self.provider_id,
            }

    def generate_briefing(self, deterministic_input: dict) -> dict:
        if not self.is_ready():
            raise ValueError(f"{self.provider_name} is not fully configured (check API key and endpoint).")

        user_prompt = (
            f"Deterministic Scanning Engine Finding (Technical Data Must Never Be Altered):\n"
            f"{json.dumps(deterministic_input, ensure_ascii=False, indent=2)}\n\n"
            f"Please return a response strictly in the requested JSON schema."
        )
        raw_text = self._complete_text(
            user_prompt=user_prompt,
            system_prompt=self.system_prompt,
            max_tokens=1200,
            expect_json=True,
            timeout=25.0,
            temperature=self.temperature,
        )
        parsed = extract_json_object(raw_text)
        roadmap = parsed.get("remediation_roadmap", [])
        if isinstance(roadmap, str):
            roadmap = [roadmap]
        elif not isinstance(roadmap, list):
            roadmap = []
        return {
            "executive_summary": str(parsed.get("executive_summary", "")).strip(),
            "technical_analysis": str(parsed.get("technical_analysis", "")).strip(),
            "quantum_threat_perspective": str(parsed.get("quantum_threat_perspective", "")).strip(),
            "remediation_roadmap": roadmap,
        }

    def analyze_uncertain_finding(self, finding_data: dict) -> dict:
        if not self.is_ready():
            return {}
        prompt_text = _build_uncertain_prompt(finding_data, self.analyst_prompt)
        raw_text = self._complete_text(
            user_prompt=prompt_text,
            system_prompt="You are a Panoptext.Q cybersecurity analyst. Respond strictly with valid JSON containing 'commentary' and 'recommendation'.",
            max_tokens=600,
            expect_json=True,
            timeout=15.0,
            temperature=self.temperature,
        )
        parsed = extract_json_object(raw_text)
        return {
            "commentary": str(parsed.get("commentary", "")).strip(),
            "recommendation": str(parsed.get("recommendation", "")).strip(),
            "source": f"Artificial Intelligence ({self.provider_name} • {self.model})",
            "analyzed_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "is_ai": True,
            "status": "UNCERTAIN: Requires Analyst Review",
        }

    def interpret_unmapped_packet(self, packet_data: dict) -> dict:
        if not self.is_ready():
            return {}
        prompt_text = _build_unmapped_packet_prompt(packet_data)
        raw_text = self._complete_text(
            user_prompt=prompt_text,
            system_prompt="You are a Panoptext.Q network security advisor. Respond strictly with valid JSON containing 'commentary' and 'recommendation'.",
            max_tokens=450,
            expect_json=True,
            timeout=15.0,
            temperature=0.2,
        )
        parsed = extract_json_object(raw_text)
        return {
            "commentary": str(parsed.get("commentary", "")).strip(),
            "recommendation": str(parsed.get("recommendation", "")).strip(),
            "source": f"Artificial Intelligence ({self.provider_name} • {self.model})",
            "analyzed_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "is_ai": True,
        }


# ---------------------------------------------------------------------------
# 1. Google Gemini Native REST Provider
# ---------------------------------------------------------------------------
class GeminiLLMProvider(BaseLLMProvider):
    def _complete_text(
        self,
        user_prompt: str,
        system_prompt: str = "",
        max_tokens: int = 1200,
        expect_json: bool = True,
        timeout: float = 25.0,
        temperature: Optional[float] = None,
    ) -> str:
        temp = self.temperature if temperature is None else temperature
        combined_prompt = f"{system_prompt}\n\n{user_prompt}".strip() if system_prompt else user_prompt
        url = f"{self.base_url}/models/{urllib.parse.quote(self.model)}:generateContent?key={urllib.parse.quote(self.api_key)}"
        gen_cfg = {
            "temperature": temp,
            "maxOutputTokens": max_tokens,
        }
        if expect_json:
            gen_cfg["responseMimeType"] = "application/json"

        payload = {
            "contents": [{"role": "user", "parts": [{"text": combined_prompt}]}],
            "generationConfig": gen_cfg,
        }
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self._rate_limit_scope(timeout=timeout):
            with urllib.request.urlopen(req, timeout=timeout) as response:
                body = response.read().decode("utf-8")
        res_json = json.loads(body)
        candidates = res_json.get("candidates", [])
        if not candidates:
            raise ValueError("Gemini API responded, but no candidate content was found.")
        parts = candidates[0].get("content", {}).get("parts", [])
        if not parts:
            raise ValueError("Gemini API response part is empty.")
        return "".join(str(p.get("text", "")) for p in parts).strip()


# ---------------------------------------------------------------------------
# 2. OpenAI & OpenAI-Compatible Provider
#    (OpenAI, Azure OpenAI, xAI Grok, DeepSeek, Mistral, Groq, Perplexity,
#     Together AI, OpenRouter, vLLM, LM Studio, LocalAI, LiteLLM)
# ---------------------------------------------------------------------------
class OpenAICompatibleLLMProvider(BaseLLMProvider):
    @staticmethod
    def _is_reasoning_model(model_name: str) -> bool:
        m = (model_name or "").strip().lower()
        # Strip vendor prefix e.g. openai/o3-mini
        short = m.split("/")[-1]
        return (
            short.startswith("o1")
            or short.startswith("o3")
            or short.startswith("o4")
            or "deepseek-reasoner" in short
        )

    def _build_endpoint_and_headers(self):
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "PanoptextQ-PQC-Audit/2.0",
        }
        if self.provider_id == "azure_openai":
            api_ver = self.api_version or "2024-10-21"
            base = self.base_url.rstrip("/")
            if "/chat/completions" in base:
                url = base
            else:
                url = (
                    f"{base}/openai/deployments/{urllib.parse.quote(self.model)}"
                    f"/chat/completions?api-version={urllib.parse.quote(api_ver)}"
                )
            if self.api_key:
                headers["api-key"] = self.api_key
            return url, headers

        base = self.base_url.rstrip("/")
        if base.endswith("/chat/completions"):
            url = base
        else:
            url = f"{base}/chat/completions"

        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        if self.provider_id == "openrouter":
            headers["HTTP-Referer"] = "https://panoptext.q/local"
            headers["X-Title"] = "Panoptext.Q PQC Audit Platform"
        return url, headers

    def _send_chat_request(self, url: str, headers: dict, payload: dict, timeout: float) -> str:
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with self._rate_limit_scope(timeout=timeout):
            with urllib.request.urlopen(req, timeout=timeout) as response:
                body = response.read().decode("utf-8")
        res_json = json.loads(body)
        choices = res_json.get("choices", [])
        if not choices:
            raise ValueError(f"{self.provider_name} returned no choices.")
        msg = choices[0].get("message", {})
        content = msg.get("content", "")
        if isinstance(content, list):
            content = "".join(
                str(part.get("text", "")) if isinstance(part, dict) else str(part)
                for part in content
            )
        return str(content or "").strip()

    def _complete_text(
        self,
        user_prompt: str,
        system_prompt: str = "",
        max_tokens: int = 1200,
        expect_json: bool = True,
        timeout: float = 25.0,
        temperature: Optional[float] = None,
    ) -> str:
        temp = self.temperature if temperature is None else temperature
        url, headers = self._build_endpoint_and_headers()

        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": user_prompt})

        is_reasoning = self._is_reasoning_model(self.model)
        payload = {
            "messages": messages,
            "stream": False,
        }
        if self.provider_id != "azure_openai":
            payload["model"] = self.model

        if is_reasoning:
            # o1 / o3 / o4 / deepseek-reasoner use max_completion_tokens and reject temperature on OpenAI
            if self.provider_id in ("openai", "azure_openai"):
                payload["max_completion_tokens"] = max(256, max_tokens)
            else:
                payload["max_tokens"] = max(256, max_tokens)
        else:
            payload["temperature"] = temp
            payload["max_tokens"] = max_tokens

        # Perplexity Sonar and some reasoning/local endpoints reject response_format: json_object
        use_json_mode = (
            expect_json
            and not is_reasoning
            and self.provider_id not in ("perplexity",)
        )
        if use_json_mode:
            payload["response_format"] = {"type": "json_object"}

        try:
            return self._send_chat_request(url, headers, payload, timeout)
        except urllib.error.HTTPError as e:
            # Graceful retry without response_format if a custom/open-weight server rejects json_object
            if e.code == 400 and "response_format" in payload:
                payload.pop("response_format", None)
                return self._send_chat_request(url, headers, payload, timeout)
            raise


# ---------------------------------------------------------------------------
# 3. Anthropic Claude Native Messages API Provider
# ---------------------------------------------------------------------------
class AnthropicLLMProvider(BaseLLMProvider):
    ANTHROPIC_VERSION = "2023-06-01"

    def _complete_text(
        self,
        user_prompt: str,
        system_prompt: str = "",
        max_tokens: int = 1200,
        expect_json: bool = True,
        timeout: float = 25.0,
        temperature: Optional[float] = None,
    ) -> str:
        temp = self.temperature if temperature is None else temperature
        base = self.base_url.rstrip("/")
        url = base if base.endswith("/messages") else f"{base}/messages"

        payload = {
            "model": self.model,
            "max_tokens": max_tokens,
            "temperature": temp,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        if system_prompt:
            payload["system"] = system_prompt

        headers = {
            "Content-Type": "application/json",
            "x-api-key": self.api_key,
            "anthropic-version": self.ANTHROPIC_VERSION,
            "User-Agent": "PanoptextQ-PQC-Audit/2.0",
        }
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with self._rate_limit_scope(timeout=timeout):
            with urllib.request.urlopen(req, timeout=timeout) as response:
                body = response.read().decode("utf-8")
        res_json = json.loads(body)
        content_blocks = res_json.get("content", [])
        if not content_blocks:
            raise ValueError("Anthropic API returned no content blocks.")
        texts = [
            str(b.get("text", ""))
            for b in content_blocks
            if isinstance(b, dict) and b.get("type") == "text"
        ]
        return "\n".join(texts).strip()


# ---------------------------------------------------------------------------
# 4. Cohere Native v2 Chat API Provider
# ---------------------------------------------------------------------------
class CohereLLMProvider(BaseLLMProvider):
    def _complete_text(
        self,
        user_prompt: str,
        system_prompt: str = "",
        max_tokens: int = 1200,
        expect_json: bool = True,
        timeout: float = 25.0,
        temperature: Optional[float] = None,
    ) -> str:
        temp = self.temperature if temperature is None else temperature
        base = self.base_url.rstrip("/")
        url = base if base.endswith("/chat") else f"{base}/chat"

        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": user_prompt})

        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": temp,
            "max_tokens": max_tokens,
        }
        if expect_json:
            payload["response_format"] = {"type": "json_object"}

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
            "User-Agent": "PanoptextQ-PQC-Audit/2.0",
        }
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with self._rate_limit_scope(timeout=timeout):
            with urllib.request.urlopen(req, timeout=timeout) as response:
                body = response.read().decode("utf-8")
        res_json = json.loads(body)
        msg = res_json.get("message", {})
        content_blocks = msg.get("content", [])
        if isinstance(content_blocks, list):
            texts = [str(b.get("text", "")) for b in content_blocks if isinstance(b, dict)]
            return "\n".join(texts).strip()
        return str(content_blocks or "").strip()


# ---------------------------------------------------------------------------
# 5. Ollama Native Local / On-Premise Provider
# ---------------------------------------------------------------------------
class OllamaLLMProvider(BaseLLMProvider):
    def _complete_text(
        self,
        user_prompt: str,
        system_prompt: str = "",
        max_tokens: int = 1200,
        expect_json: bool = True,
        timeout: float = 45.0,
        temperature: Optional[float] = None,
    ) -> str:
        temp = self.temperature if temperature is None else temperature
        base = self.base_url.rstrip("/")
        url = base if base.endswith("/api/chat") else f"{base}/api/chat"

        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": user_prompt})

        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": {
                "temperature": temp,
                "num_predict": max_tokens,
            },
        }
        if expect_json:
            payload["format"] = "json"

        headers = {
            "Content-Type": "application/json",
            "User-Agent": "PanoptextQ-PQC-Audit/2.0",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with self._rate_limit_scope(timeout=timeout):
            with urllib.request.urlopen(req, timeout=timeout) as response:
                body = response.read().decode("utf-8")
        res_json = json.loads(body)
        msg = res_json.get("message", {})
        return str(msg.get("content", "") or res_json.get("response", "")).strip()


# ---------------------------------------------------------------------------
# Provider Factory
# ---------------------------------------------------------------------------
def create_llm_provider(
    config: dict,
    system_prompt: str = "",
    default_analyst_prompt: str = "",
    rate_limit_scope: Optional[Callable] = None,
) -> BaseLLMProvider:
    """Instantiate the appropriate BaseLLMProvider subclass from configuration."""
    cfg = config or {}
    provider_id = (cfg.get("provider") or "gemini").strip().lower()
    meta = get_provider_meta(provider_id)
    protocol = meta["protocol"]

    # Resolve per-provider stored key/base_url if not explicitly overridden
    provider_keys = cfg.get("provider_keys") if isinstance(cfg.get("provider_keys"), dict) else {}
    api_key = cfg.get("api_key")
    if not api_key and provider_id in provider_keys:
        api_key = provider_keys.get(provider_id, "")

    provider_base_urls = cfg.get("provider_base_urls") if isinstance(cfg.get("provider_base_urls"), dict) else {}
    base_url = cfg.get("base_url")
    if not base_url and provider_id in provider_base_urls:
        base_url = provider_base_urls.get(provider_id, "")

    model = (cfg.get("model") or meta["default_model"]).strip()
    temperature = cfg.get("temperature", 0.2)
    api_version = cfg.get("api_version") or meta.get("default_api_version", "")
    analyst_prompt = (cfg.get("analyst_prompt") or "").strip() or default_analyst_prompt

    kwargs = dict(
        provider_id=meta["id"],
        api_key=api_key or "",
        model=model,
        temperature=temperature,
        base_url=base_url or "",
        api_version=api_version,
        analyst_prompt=analyst_prompt,
        system_prompt=system_prompt,
        rate_limit_scope=rate_limit_scope,
    )

    if protocol == "gemini":
        return GeminiLLMProvider(**kwargs)
    if protocol == "anthropic":
        return AnthropicLLMProvider(**kwargs)
    if protocol == "cohere":
        return CohereLLMProvider(**kwargs)
    if protocol == "ollama":
        return OllamaLLMProvider(**kwargs)
    # "openai" & "azure_openai"
    return OpenAICompatibleLLMProvider(**kwargs)
