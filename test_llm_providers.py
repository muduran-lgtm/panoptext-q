import io
import json
import unittest
from unittest.mock import patch
import urllib.error

import llm_providers
import server


class _FakeHTTPResponse:
    def __init__(self, payload: dict):
        self._body = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class TestMultiProviderLLM(unittest.TestCase):
    def test_all_popular_providers_registered_and_instantiable(self):
        expected_ids = {
            "gemini",
            "openai",
            "anthropic",
            "azure_openai",
            "xai",
            "deepseek",
            "mistral",
            "groq",
            "cohere",
            "perplexity",
            "together",
            "openrouter",
            "ollama",
            "openai_compatible",
        }
        registered = set(llm_providers.PROVIDER_META_MAP.keys())
        self.assertTrue(expected_ids.issubset(registered))

        for pid in expected_ids:
            prov = llm_providers.create_llm_provider({
                "provider": pid,
                "api_key": "test-dummy-token-0000",
                "base_url": "https://example.internal/v1" if pid == "azure_openai" else "",
            })
            self.assertEqual(prov.provider_id, pid)
            self.assertTrue(prov.is_ready(), f"Provider {pid} should be ready")

    def test_local_providers_ready_without_api_key(self):
        ollama = llm_providers.create_llm_provider({"provider": "ollama", "model": "llama3.3", "api_key": ""})
        self.assertIsInstance(ollama, llm_providers.OllamaLLMProvider)
        self.assertTrue(ollama.is_ready())

        local_oai = llm_providers.create_llm_provider({
            "provider": "openai_compatible",
            "model": "qwen2.5",
            "base_url": "http://127.0.0.1:1234/v1",
            "api_key": "",
        })
        self.assertIsInstance(local_oai, llm_providers.OpenAICompatibleLLMProvider)
        self.assertTrue(local_oai.is_ready())

        # Cloud providers still require an API key
        openai_no_key = llm_providers.create_llm_provider({"provider": "openai", "api_key": ""})
        self.assertFalse(openai_no_key.is_ready())

    def test_url_validation_rejects_unsafe_schemes_and_control_chars(self):
        self.assertEqual(llm_providers.validate_llm_base_url("https://api.openai.com/v1/"), "https://api.openai.com/v1")
        self.assertEqual(llm_providers.validate_llm_base_url("http://127.0.0.1:11434"), "http://127.0.0.1:11434")
        for bad in ["file:///etc/passwd", "ftp://example.com", "javascript:alert(1)", "https://ok.com\nX-Inject: 1"]:
            with self.assertRaises(ValueError):
                llm_providers.validate_llm_base_url(bad)

    def test_extract_json_object_handles_think_tags_and_fences(self):
        raw = '<think>Analyzing TLS 1.3 handshake...</think>\n```json\n{"executive_summary":"OK","technical_analysis":"Tech","quantum_threat_perspective":"Q","remediation_roadmap":["Step 1"]}\n```'
        parsed = llm_providers.extract_json_object(raw)
        self.assertEqual(parsed["executive_summary"], "OK")
        self.assertEqual(parsed["remediation_roadmap"], ["Step 1"])

    @patch("urllib.request.urlopen")
    def test_openai_standard_and_reasoning_models(self, mock_urlopen):
        captured = []

        def fake_open(req, timeout=25):
            captured.append((req.full_url, dict(req.header_items()), json.loads(req.data.decode("utf-8"))))
            return _FakeHTTPResponse({
                "choices": [{
                    "message": {
                        "content": json.dumps({
                            "executive_summary": "OpenAI Summary",
                            "technical_analysis": "OpenAI Tech",
                            "quantum_threat_perspective": "HNDL Risk",
                            "remediation_roadmap": ["Enable ML-KEM"],
                        })
                    }
                }]
            })

        mock_urlopen.side_effect = fake_open

        # Standard GPT-4o
        p_std = llm_providers.create_llm_provider({"provider": "openai", "model": "gpt-4o", "api_key": "dummy-openai"})
        out = p_std.generate_briefing({"target": "example.com:443"})
        self.assertEqual(out["executive_summary"], "OpenAI Summary")
        url, hdrs, body = captured[-1]
        self.assertEqual(url, "https://api.openai.com/v1/chat/completions")
        self.assertEqual(hdrs.get("Authorization"), "Bearer dummy-openai")
        self.assertEqual(body.get("response_format"), {"type": "json_object"})
        self.assertIn("temperature", body)

        # Reasoning o3-mini (must use max_completion_tokens and omit temperature)
        p_o3 = llm_providers.create_llm_provider({"provider": "openai", "model": "o3-mini", "api_key": "dummy-openai"})
        p_o3.generate_briefing({"target": "example.com:443"})
        _, _, body_o3 = captured[-1]
        self.assertIn("max_completion_tokens", body_o3)
        self.assertNotIn("temperature", body_o3)
        self.assertNotIn("response_format", body_o3)

    @patch("urllib.request.urlopen")
    def test_anthropic_claude_messages_api(self, mock_urlopen):
        captured = []

        def fake_open(req, timeout=25):
            captured.append((req.full_url, dict(req.header_items()), json.loads(req.data.decode("utf-8"))))
            return _FakeHTTPResponse({
                "content": [{
                    "type": "text",
                    "text": json.dumps({"commentary": "Claude analyst note", "recommendation": "Inspect port"}),
                }]
            })

        mock_urlopen.side_effect = fake_open
        prov = llm_providers.create_llm_provider({
            "provider": "anthropic",
            "model": "claude-sonnet-4-20250514",
            "api_key": "dummy-ant",
            "analyst_prompt": "Analyze {target}",
        })
        res = prov.analyze_uncertain_finding({"target": "198.51.100.10:8080"})
        self.assertEqual(res["commentary"], "Claude analyst note")
        self.assertIn("Anthropic Claude", res["source"])
        url, hdrs, body = captured[-1]
        self.assertEqual(url, "https://api.anthropic.com/v1/messages")
        self.assertEqual(hdrs.get("X-api-key"), "dummy-ant")
        self.assertEqual(hdrs.get("Anthropic-version"), "2023-06-01")
        self.assertEqual(body["model"], "claude-sonnet-4-20250514")

    @patch("urllib.request.urlopen")
    def test_azure_openai_cohere_and_ollama_protocols(self, mock_urlopen):
        captured = []

        def fake_open(req, timeout=25):
            url = req.full_url
            captured.append((url, dict(req.header_items()), json.loads(req.data.decode("utf-8"))))
            if "/api/chat" in url:
                return _FakeHTTPResponse({"message": {"content": '{"status":"ok"}'}})
            if "cohere" in url:
                return _FakeHTTPResponse({"message": {"content": [{"type": "text", "text": '{"status":"ok"}'}]}})
            return _FakeHTTPResponse({"choices": [{"message": {"content": '{"status":"ok"}'}}]})

        mock_urlopen.side_effect = fake_open

        # Azure OpenAI
        az = llm_providers.create_llm_provider({
            "provider": "azure_openai",
            "model": "my-gpt4o-deploy",
            "base_url": "https://corp-ai.openai.azure.com",
            "api_version": "2024-10-21",
            "api_key": "dummy-az",
        })
        r_az = az.test_connection()
        self.assertTrue(r_az["success"])
        self.assertIn("/openai/deployments/my-gpt4o-deploy/chat/completions?api-version=2024-10-21", captured[-1][0])
        self.assertEqual(captured[-1][1].get("Api-key"), "dummy-az")

        # Cohere v2
        co = llm_providers.create_llm_provider({"provider": "cohere", "model": "command-a-03-2025", "api_key": "dummy-co"})
        r_co = co.test_connection()
        self.assertTrue(r_co["success"])
        self.assertEqual(captured[-1][0], "https://api.cohere.com/v2/chat")

        # Ollama local (no API key)
        ol = llm_providers.create_llm_provider({"provider": "ollama", "model": "llama3.3", "base_url": "http://127.0.0.1:11434"})
        r_ol = ol.test_connection()
        self.assertTrue(r_ol["success"])
        self.assertEqual(captured[-1][0], "http://127.0.0.1:11434/api/chat")
        self.assertNotIn("Authorization", captured[-1][1])

    @patch("urllib.request.urlopen")
    def test_openai_compatible_retries_without_json_object_on_400(self, mock_urlopen):
        calls = []

        def fake_open(req, timeout=25):
            body = json.loads(req.data.decode("utf-8"))
            calls.append(body)
            if "response_format" in body:
                raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, io.BytesIO(b'{"error":"json_object unsupported"}'))
            return _FakeHTTPResponse({"choices": [{"message": {"content": '{"status":"ok"}'}}]})

        mock_urlopen.side_effect = fake_open
        prov = llm_providers.create_llm_provider({
            "provider": "openai_compatible",
            "model": "local-llama",
            "base_url": "http://127.0.0.1:1234/v1",
        })
        res = prov.test_connection()
        self.assertTrue(res["success"])
        self.assertEqual(len(calls), 2)
        self.assertIn("response_format", calls[0])
        self.assertNotIn("response_format", calls[1])

    def test_server_get_llm_provider_and_public_config(self):
        cfg = {
            "enabled": True,
            "provider": "deepseek",
            "model": "deepseek-chat",
            "provider_keys": {"gemini": "gem-1234567890", "deepseek": "ds-abcdefghij"},
            "provider_base_urls": {"ollama": "http://127.0.0.1:11434"},
            "provider_models": {"deepseek": "deepseek-chat"},
        }
        prov = server.get_llm_provider(cfg)
        self.assertIsInstance(prov, llm_providers.OpenAICompatibleLLMProvider)
        self.assertEqual(prov.provider_id, "deepseek")
        self.assertEqual(prov.api_key, "ds-abcdefghij")

        pub = server._build_public_llm_config(cfg)
        self.assertEqual(pub["provider"], "deepseek")
        self.assertTrue(pub["has_key"])
        self.assertNotIn("ds-abcdefghij", json.dumps(pub))
        self.assertNotIn("gem-1234567890", json.dumps(pub))
        self.assertEqual(len(pub["providers"]), len(llm_providers.LLM_PROVIDER_CATALOG))

    def test_factory_clean_default_configs(self):
        """Ensure fresh-install default_configs ship with LLM disabled, zero tokens, and empty custom lists."""
        import os
        base = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(base, "default_configs", "llm_config.json"), "r", encoding="utf-8") as f:
            llm_cfg = json.load(f)
        self.assertFalse(llm_cfg["enabled"])
        self.assertEqual(llm_cfg["api_key"], "")
        self.assertEqual(llm_cfg.get("provider_keys", {}), {})

        with open(os.path.join(base, "default_configs", "scheduled_tasks.json"), "r", encoding="utf-8") as f:
            self.assertEqual(json.load(f), [])
        with open(os.path.join(base, "default_configs", "network_topology.json"), "r", encoding="utf-8") as f:
            self.assertEqual(json.load(f), [])
        with open(os.path.join(base, "default_configs", "scanned_assets.json"), "r", encoding="utf-8") as f:
            self.assertEqual(json.load(f), [])

        with open(os.path.join(base, "default_configs", "bgp_config.json"), "r", encoding="utf-8") as f:
            bgp_cfg = json.load(f)
        self.assertFalse(bgp_cfg["enabled"])
        self.assertEqual(bgp_cfg["monitored_prefixes"], [])

        with open(os.path.join(base, "default_configs", "ct_config.json"), "r", encoding="utf-8") as f:
            ct_cfg = json.load(f)
        self.assertFalse(ct_cfg["enabled"])
        self.assertEqual(ct_cfg["monitored_domains"], [])

        with open(os.path.join(base, "default_configs", "syslog_config.json"), "r", encoding="utf-8") as f:
            sys_cfg = json.load(f)
        self.assertFalse(sys_cfg["enabled"])
        self.assertEqual(sys_cfg["servers"], [])


if __name__ == "__main__":
    unittest.main()
