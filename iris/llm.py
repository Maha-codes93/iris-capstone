"""GPT-4o client used by all three agents (design document: "planning to use GPT-4o").

One place configures the model so every framework uses the same GPT-4o:
  * LLMClient            OpenAI SDK, for structured extraction, narratives and P(True)
  * LLMClient.chat_model LangChain ChatOpenAI, for the Tree-of-Thoughts controller
  * LLMClient.crew_llm   CrewAI LLM, for the CrewAI agents

All three read OPENAI_API_KEY (and OPENAI_BASE_URL if set). With OpenRouter
(OPENAI_BASE_URL=https://openrouter.ai/api/v1, OPENAI_MODEL=openai/gpt-4o) the same
GPT-4o is reached through an OpenRouter key. Every call is
counted (calls, prompt and completion tokens) for the efficiency metrics.
Without a key, `available` is False and IRIS runs its rule-based fallback.
"""

from __future__ import annotations

import json
import math
import os
import threading
from typing import Dict, List, Optional

from .config import SETTINGS, Settings


class LLMUnavailable(RuntimeError):
    pass


class LLMClient:
    def __init__(self, settings: Settings = SETTINGS, client=None):
        self.settings = settings
        self.model = settings.openai_model
        self.calls = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.errors: List[str] = []
        self.simulate_failure = False      # used by the evaluation to test the fallback path
        self._lock = threading.Lock()
        self._client = client
        if self._client is None and settings.mode == "gpt4o":
            from openai import OpenAI

            self._client = OpenAI(max_retries=settings.llm_max_retries, timeout=settings.llm_timeout_s)

    # ------------------------------------------------------------------ status
    @property
    def available(self) -> bool:
        return self._client is not None and not self.simulate_failure

    @property
    def label(self) -> str:
        if self._client is None:
            return "rules fallback (no OPENAI_API_KEY)"
        return f"{self.model} ({self.provider_name})"

    @property
    def provider_name(self) -> str:
        base = os.getenv("OPENAI_BASE_URL", "")
        if "openrouter.ai" in base:
            return "via OpenRouter"
        return f"OpenAI-compatible, {base}" if base else "OpenAI"

    def usage(self) -> Dict[str, int]:
        return {"llm_calls": self.calls, "prompt_tokens": self.prompt_tokens,
                "completion_tokens": self.completion_tokens,
                "total_tokens": self.prompt_tokens + self.completion_tokens}

    def add_usage(self, prompt: int = 0, completion: int = 0, calls: int = 1) -> None:
        with self._lock:
            self.calls += calls
            self.prompt_tokens += int(prompt or 0)
            self.completion_tokens += int(completion or 0)

    # ------------------------------------------------------------------ raw calls
    def _create(self, **kwargs):
        if not self.available:
            raise LLMUnavailable("GPT-4o is not configured")
        try:
            resp = self._client.chat.completions.create(model=self.model, temperature=0, **kwargs)
        except Exception as exc:  # noqa: BLE001 - surfaced to the caller as a fallback reason
            self.errors.append(f"{type(exc).__name__}: {str(exc)[:200]}")
            raise LLMUnavailable(str(exc)) from exc
        u = getattr(resp, "usage", None)
        self.add_usage(getattr(u, "prompt_tokens", 0), getattr(u, "completion_tokens", 0))
        return resp

    def complete(self, system: str, user: str, max_tokens: int = 600, json_mode: bool = False) -> Optional[str]:
        """Return the model's text, or None if GPT-4o is unavailable or the call failed."""
        try:
            kwargs = dict(messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
                          max_tokens=max_tokens)
            if json_mode:
                kwargs["response_format"] = {"type": "json_object"}
            return self._create(**kwargs).choices[0].message.content
        except LLMUnavailable:
            return None

    def complete_json(self, system: str, user: str, max_tokens: int = 1200) -> Optional[dict]:
        text = self.complete(system, user, max_tokens=max_tokens, json_mode=True)
        if not text:
            return None
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            self.errors.append("model returned invalid JSON")
            return None

    def p_true(self, question: str, proposed_answer: str, samples: List[str]) -> Optional[float]:
        """P(True) self-evaluation (Kadavath et al., 2022), as in the design document.

        The other candidate explanations are shown as samples; the model answers
        (A) True or (B) False, and P(True) is read from the probabilities of its
        first answer token. Returns None if GPT-4o is unavailable.
        """
        listing = "\n".join(f"- {s}" for s in samples)
        prompt = (f"Question: {question}\n\nCandidate explanations that were considered:\n{listing}\n\n"
                  f"Proposed answer: {proposed_answer}\n\nIs the proposed answer true?\n(A) True\n(B) False\n"
                  "Answer with the single letter A or B.")
        try:
            resp = self._create(
                messages=[{"role": "system", "content": "[IRIS:PTRUE] You are a careful security analyst judging an explanation."},
                          {"role": "user", "content": prompt}],
                max_tokens=1, logprobs=True, top_logprobs=5)
        except LLMUnavailable:
            return None
        choice = resp.choices[0]
        probs = {"A": 0.0, "B": 0.0}
        try:
            for item in choice.logprobs.content[0].top_logprobs:
                tok = item.token.strip().strip("()").upper()
                if tok in probs:
                    probs[tok] += math.exp(item.logprob)
        except (AttributeError, IndexError, TypeError):
            pass
        if probs["A"] + probs["B"] > 0:
            return round(probs["A"] / (probs["A"] + probs["B"]), 3)
        text = (choice.message.content or "").strip().upper()
        return 0.75 if text.startswith("A") else 0.25 if text.startswith("B") else None

    # ------------------------------------------------------------------ framework adapters
    def chat_model(self, json_mode: bool = False):
        """LangChain ChatOpenAI bound to the same GPT-4o (used by the LCEL Tree-of-Thoughts controller)."""
        if not self.available:
            raise LLMUnavailable("GPT-4o is not configured")
        from langchain_openai import ChatOpenAI

        kwargs = {"model_kwargs": {"response_format": {"type": "json_object"}}} if json_mode else {}
        return ChatOpenAI(model=self.model, temperature=0, max_retries=self.settings.llm_max_retries,
                          timeout=self.settings.llm_timeout_s, **kwargs)

    def crew_llm(self):
        """CrewAI LLM bound to the same GPT-4o (used by the three CrewAI agents)."""
        if not self.available:
            raise LLMUnavailable("GPT-4o is not configured")
        from crewai import LLM

        kwargs = {"base_url": os.environ["OPENAI_BASE_URL"]} if os.getenv("OPENAI_BASE_URL") else {}
        # CrewAI reads "provider/model" and strips the provider prefix before calling the API.
        # OpenRouter needs the full name (e.g. "openai/gpt-4o"), so it is sent as "openai/openai/gpt-4o".
        model = f"openai/{self.model}" if "/" in self.model else self.model
        return LLM(model=model, temperature=0, api_key=os.getenv("OPENAI_API_KEY"), **kwargs)
