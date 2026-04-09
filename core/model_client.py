from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Any


class ModelClient:
    """Minimal model client with an Ollama backend and safe fallbacks."""

    _availability_cache: dict[tuple[str, str], bool] = {}

    def __init__(
        self,
        model_name: str,
        timeout: int = 120,
        enabled: bool = True,
        provider: str | None = None,
    ) -> None:
        self.model_name = model_name.strip()
        self.timeout = timeout
        self.provider = (provider or os.getenv("CYBER_LLM_PROVIDER", "ollama")).strip().lower()
        self.ollama_bin = os.getenv("CYBER_OLLAMA_BIN", "ollama")
        self.enabled = enabled and os.getenv("CYBER_DISABLE_MODELS", "0") != "1"

    def generate(self, prompt: str, system_prompt: str = "") -> str:
        full_prompt = prompt.strip()
        if system_prompt.strip():
            full_prompt = f"{system_prompt.strip()}\n\n{prompt.strip()}"

        if not self.enabled:
            return ""

        if self.provider != "ollama":
            return ""

        if not self.model_name:
            return ""

        if not self._model_available():
            return ""

        try:
            result = subprocess.run(
                [self.ollama_bin, "run", self.model_name, full_prompt],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout,
            )
        except FileNotFoundError:
            return ""
        except subprocess.TimeoutExpired:
            return ""

        if result.returncode != 0:
            return ""

        return (result.stdout or "").strip()

    def status(self) -> dict[str, Any]:
        if not self.enabled:
            return {
                "enabled": False,
                "provider": self.provider,
                "model": self.model_name,
                "available": False,
                "reason": "disabled",
            }

        if not self.model_name:
            return {
                "enabled": True,
                "provider": self.provider,
                "model": self.model_name,
                "available": False,
                "reason": "model-name-not-set",
            }

        if self.provider != "ollama":
            return {
                "enabled": True,
                "provider": self.provider,
                "model": self.model_name,
                "available": False,
                "reason": "unsupported-provider",
            }

        available = self._model_available()
        return {
            "enabled": True,
            "provider": self.provider,
            "model": self.model_name,
            "available": available,
            "reason": "ready" if available else "model-unavailable",
        }

    def _model_available(self) -> bool:
        if not self.model_name:
            return False

        cache_key = (self.ollama_bin, self.model_name)
        if cache_key in self._availability_cache:
            return self._availability_cache[cache_key]

        try:
            listed = subprocess.run(
                [self.ollama_bin, "list"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            self._availability_cache[cache_key] = False
            return False

        if listed.returncode != 0:
            self._availability_cache[cache_key] = False
            return False

        listing = (listed.stdout or "").lower()
        full = self.model_name.lower()
        short = full.split(":", 1)[0]

        available = full in listing or re.search(
            rf"^{re.escape(short)}(?::|\s)", listing, re.MULTILINE
        ) is not None
        self._availability_cache[cache_key] = available
        return available

    def generate_json(self, prompt: str, system_prompt: str = "") -> dict[str, Any] | None:
        raw = self.generate(prompt=prompt, system_prompt=system_prompt)
        if not raw:
            return None

        parsed = _extract_json(raw)
        if isinstance(parsed, dict):
            return parsed
        return None


def _extract_json(text: str) -> Any:
    fenced = re.search(r"```(?:json)?\s*(\{[\s\S]*?\})\s*```", text, re.IGNORECASE)
    candidate = fenced.group(1) if fenced else text

    start = candidate.find("{")
    end = candidate.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return None

    chunk = candidate[start : end + 1]
    try:
        return json.loads(chunk)
    except json.JSONDecodeError:
        return None
