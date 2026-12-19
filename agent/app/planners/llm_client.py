"""Shared, budget-enforced, redaction-safe LLM gateway for Voyshield agents."""

from __future__ import annotations

import importlib
import json
import os
import re
from typing import Any, Callable

from agent.app.safety.redactor import Redactor


def extract_json(text: str) -> Any:
    """Extract a JSON object or array from raw or markdown-fenced LLM output."""
    cleaned = re.sub(r"```(?:json)?", "", text).strip("` \n\r\t")
    if not cleaned:
        return None
    try:
        return json.loads(cleaned)
    except Exception:
        pass

    for open_ch, close_ch in (("[", "]"), ("{", "}")):
        start = cleaned.find(open_ch)
        end = cleaned.rfind(close_ch)
        if start != -1 and end > start:
            try:
                return json.loads(cleaned[start : end + 1])
            except Exception:
                continue
    return None


class LLMGateway:
    """Unified Gemini/OpenAI gateway with token budget, redaction, and fallback.

    When no API key is configured or the provider SDK is unavailable, ``generate``
    returns ``None`` so callers cleanly fall back to deterministic logic.
    """

    def __init__(
        self,
        *,
        provider: str | None = None,
        tier1_model: str | None = None,
        tier2_model: str | None = None,
        max_tokens_per_run: int | None = None,
        llm_generate: Callable[[str, str], str] | None = None,
        use_llm: bool | None = None,
    ) -> None:
        self.provider = (provider or os.getenv("LLM_PROVIDER", "")).strip().lower()
        default_t1 = "llama-3.1-8b-instant" if (self.provider == "groq" or os.getenv("GROQ_API_KEY")) else "gemini-2.5-flash"
        default_t2 = "llama-3.3-70b-versatile" if (self.provider == "groq" or os.getenv("GROQ_API_KEY")) else "gemini-2.5-pro"
        self.tier1_model = tier1_model or os.getenv("TIER1_MODEL") or default_t1
        self.tier2_model = tier2_model or os.getenv("TIER2_MODEL") or default_t2
        raw_cap = (
            max_tokens_per_run
            if max_tokens_per_run is not None
            else int(os.getenv("LLM_MAX_TOKENS_PER_RUN", "25000"))
        )
        self.max_tokens_per_run = max(0, int(raw_cap))
        self.llm_generate = llm_generate
        if use_llm is None:
            use_llm = bool(
                llm_generate is not None
                or os.getenv("GROQ_API_KEY")
                or os.getenv("GEMINI_API_KEY")
                or os.getenv("OPENAI_API_KEY")
            )
        self.use_llm = use_llm
        self.tokens_used = 0

    @property
    def has_budget(self) -> bool:
        return self.use_llm and self.tokens_used < self.max_tokens_per_run

    def generate(
        self,
        prompt: str,
        *,
        model: str | None = None,
        tier: int = 1,
    ) -> str | None:
        """Send a redacted prompt to the configured LLM within the token budget."""
        if not self.has_budget:
            return None

        chosen_model = model or (self.tier2_model if tier >= 2 else self.tier1_model)
        safe_prompt = Redactor.redact_text(prompt)

        try:
            if self.llm_generate is not None:
                raw = self.llm_generate(safe_prompt, chosen_model)
            else:
                raw = self._invoke_provider(safe_prompt, chosen_model)
        except Exception:
            return None

        if not raw:
            return None

        text = str(raw)
        estimated_tokens = max(1, (len(safe_prompt) + len(text)) // 4)
        remaining = self.max_tokens_per_run - self.tokens_used
        self.tokens_used += min(estimated_tokens, max(0, remaining))
        return text

    def generate_json(
        self,
        prompt: str,
        *,
        model: str | None = None,
        tier: int = 1,
    ) -> Any:
        """Call ``generate`` and parse the JSON response, or return ``None``."""
        text = self.generate(prompt, model=model, tier=tier)
        if not text:
            return None
        return extract_json(text)

    def _invoke_provider(self, prompt: str, model_name: str) -> str | None:
        """Invoke Groq, Gemini, or OpenAI dynamically if SDK and key are present."""
        groq_key = os.getenv("GROQ_API_KEY")
        gemini_key = os.getenv("GEMINI_API_KEY")
        openai_key = os.getenv("OPENAI_API_KEY")

        use_groq = bool(groq_key) and (
            self.provider == "groq" or (not self.provider) or (self.provider not in {"gemini", "openai"})
        )
        if use_groq and groq_key:
            try:
                module = importlib.import_module("groq")
                client = module.Groq(api_key=groq_key)
                response = client.chat.completions.create(
                    model=model_name,
                    messages=[{"role": "user", "content": prompt}],
                )
                return response.choices[0].message.content
            except Exception:
                try:
                    module = importlib.import_module("openai")
                    client = module.OpenAI(
                        api_key=groq_key,
                        base_url="https://api.groq.com/openai/v1",
                    )
                    response = client.chat.completions.create(
                        model=model_name,
                        messages=[{"role": "user", "content": prompt}],
                    )
                    return response.choices[0].message.content
                except Exception:
                    return None

        prefer_openai = self.provider == "openai" and bool(openai_key)

        if not prefer_openai and gemini_key:
            for mod_name in ("google.genai", "google.generativeai"):
                try:
                    module = importlib.import_module(mod_name)
                except Exception:
                    continue
                try:
                    if mod_name == "google.genai":
                        client = module.Client(api_key=gemini_key)
                        response = client.models.generate_content(
                            model=model_name, contents=prompt
                        )
                        return getattr(response, "text", None)
                    module.configure(api_key=gemini_key)
                    gen_model = module.GenerativeModel(model_name)
                    response = gen_model.generate_content(prompt)
                    return getattr(response, "text", None)
                except Exception:
                    return None

        if openai_key:
            try:
                module = importlib.import_module("openai")
                client = module.OpenAI(api_key=openai_key)
                response = client.chat.completions.create(
                    model=model_name,
                    messages=[{"role": "user", "content": prompt}],
                )
                return response.choices[0].message.content
            except Exception:
                return None

        return None
