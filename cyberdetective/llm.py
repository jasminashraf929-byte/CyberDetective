"""LLM clients with one interface: available() and chat_json(system, user, agent).

    Ollama (default, local):   ollama pull qwen2.5:3b ; ollama serve   → http://localhost:11434
    OpenAI-compatible:         any /v1/chat/completions endpoint (OpenAI, Groq, OpenRouter, vLLM, LM Studio…)

The LLM only ever sees findings that agents already tied to evidence IDs, never raw
records. Every call is recorded in .calls for the UI and the report appendix. If a
client is unavailable or fails, callers fall back to rule-based reasoning.
"""
from __future__ import annotations

import json
import re
import time

import requests


class _Base:
    kind = "llm"

    def __init__(self, model: str, temperature: float = 0.2, timeout: int = 180):
        self.model, self.temperature, self.timeout = model, temperature, timeout
        self.calls: list[dict] = []

    @property
    def label(self) -> str:
        return f"{self.kind} · {self.model}"

    def _record(self, agent, user, content, seconds: float, error: str = "", **stats):
        """One entry per call: wall-clock seconds, token counts when the server reports them, and any error."""
        self.calls.append({"agent": agent, "model": self.model, "seconds": round(seconds, 1), "error": error,
                           **stats, "prompt": user[:6000], "response": content[:6000]})


class OllamaClient(_Base):
    kind = "Ollama"

    def __init__(self, model: str = "qwen2.5:3b", host: str = "http://localhost:11434",
                 temperature: float = 0.2, timeout: int = 180, num_ctx: int = 16384):
        super().__init__(model, temperature, timeout)
        self.host, self.num_ctx = host.rstrip("/"), num_ctx

    def available(self) -> tuple[bool, str]:
        try:
            r = requests.get(f"{self.host}/api/tags", timeout=3)
            r.raise_for_status()
            models = [m["name"] for m in r.json().get("models", [])]
            if not any(m == self.model or m.split(":")[0] == self.model.split(":")[0] for m in models):
                return False, f"Ollama is running but '{self.model}' is not pulled (have: {', '.join(models) or 'none'})"
            return True, f"Ollama OK — {self.model}"
        except Exception as e:  # noqa: BLE001
            return False, f"Ollama not reachable at {self.host} ({e.__class__.__name__})"

    def chat_json(self, system: str, user: str, agent: str = "") -> dict:
        payload = {"model": self.model, "stream": False, "format": "json",
                   "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
                   "options": {"temperature": self.temperature, "num_ctx": self.num_ctx, "seed": 7}}
        t0 = time.perf_counter()
        try:
            r = requests.post(f"{self.host}/api/chat", json=payload, timeout=self.timeout)
            r.raise_for_status()
            body = r.json()
        except Exception as e:  # noqa: BLE001
            self._record(agent, user, "", time.perf_counter() - t0, error=f"{e.__class__.__name__}: {str(e)[:120]}")
            raise
        content = body["message"]["content"]
        ns = 1e9
        self._record(agent, user, content, time.perf_counter() - t0,
                     load_s=round(body.get("load_duration", 0) / ns, 1),
                     prompt_tokens=body.get("prompt_eval_count", 0),
                     prompt_s=round(body.get("prompt_eval_duration", 0) / ns, 1),
                     output_tokens=body.get("eval_count", 0),
                     output_s=round(body.get("eval_duration", 0) / ns, 1))
        return parse_json(content)


class OpenAICompatClient(_Base):
    kind = "OpenAI-compatible"

    def __init__(self, model: str, base_url: str = "https://api.openai.com/v1", api_key: str = "",
                 temperature: float = 0.2, timeout: int = 180):
        super().__init__(model, temperature, timeout)
        self.base_url, self.api_key = base_url.rstrip("/"), api_key

    def _headers(self):
        return {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}

    def available(self) -> tuple[bool, str]:
        try:
            r = requests.get(f"{self.base_url}/models", headers=self._headers(), timeout=5)
            if r.status_code in (401, 403):
                return False, f"Endpoint {self.base_url} rejected the API key ({r.status_code})"
            r.raise_for_status()
            return True, f"Endpoint OK — {self.model}"
        except Exception as e:  # noqa: BLE001
            return False, f"Endpoint not reachable at {self.base_url} ({e.__class__.__name__})"

    def chat_json(self, system: str, user: str, agent: str = "") -> dict:
        payload = {"model": self.model, "temperature": self.temperature,
                   "response_format": {"type": "json_object"},
                   "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        t0 = time.perf_counter()
        r = requests.post(f"{self.base_url}/chat/completions", json=payload, headers=self._headers(),
                          timeout=self.timeout)
        if r.status_code == 400 and "response_format" in r.text:   # some servers lack JSON mode
            payload.pop("response_format")
            r = requests.post(f"{self.base_url}/chat/completions", json=payload, headers=self._headers(),
                              timeout=self.timeout)
        r.raise_for_status()
        body = r.json()
        content = body["choices"][0]["message"]["content"]
        usage = body.get("usage") or {}
        self._record(agent, user, content, time.perf_counter() - t0,
                     prompt_tokens=usage.get("prompt_tokens", 0), output_tokens=usage.get("completion_tokens", 0))
        return parse_json(content)


def make_llm(cfg: dict | None):
    """cfg: {"backend": "ollama"|"openai"|"none", "model", "host", "base_url", "api_key"}"""
    cfg = cfg or {}
    b = cfg.get("backend", "ollama")
    if b == "ollama":
        return OllamaClient(model=cfg.get("model") or "qwen2.5:3b", host=cfg.get("host") or "http://localhost:11434")
    if b == "openai":
        return OpenAICompatClient(model=cfg.get("model") or "gpt-4o-mini",
                                  base_url=cfg.get("base_url") or "https://api.openai.com/v1",
                                  api_key=cfg.get("api_key") or "")
    return None


def parse_json(text: str) -> dict:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", text, re.S)
        if m:
            return json.loads(m.group(0))
        raise
