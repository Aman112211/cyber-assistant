from __future__ import annotations

import json
import os
import runpy
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


ROLE_NAMES = ("planner", "coder", "analyst", "redteam")


def _default_models() -> dict[str, str]:
    return {
        "planner": "qwen3.5:4b",
        "coder": "qwen2.5-coder:7b",
        "analyst": "deepseek-coder:6.7b",
        "redteam": "qwen3.5-abliterated:9b",
    }


@dataclass
class ModelSettings:
    enable_models: bool = True
    provider: str = "ollama"
    ollama_bin: str = "ollama"
    timeout_seconds: int = 25
    embedding_model: str = "qllama/bge-small-en-v1.5:f16"
    models: dict[str, str] = field(default_factory=_default_models)
    source_file: str = "model_vars.py"
    load_error: str = ""


def load_model_settings(settings_file: str = "model_vars.py") -> ModelSettings:
    settings = ModelSettings(source_file=settings_file)
    path = Path(settings_file)

    if not path.exists():
        return settings

    try:
        namespace = runpy.run_path(str(path))
    except Exception as exc:  # pylint: disable=broad-except
        settings.load_error = f"{type(exc).__name__}: {exc}"
        return settings

    assignments = namespace.get("MODEL_ASSIGNMENTS", {})
    if isinstance(assignments, dict):
        for role in ROLE_NAMES:
            value = assignments.get(role)
            if isinstance(value, str) and value.strip():
                settings.models[role] = value.strip()

    role_vars = {
        "planner": "PLANNER_MODEL",
        "coder": "CODER_MODEL",
        "analyst": "ANALYST_MODEL",
        "redteam": "REDTEAM_MODEL",
    }
    for role, var_name in role_vars.items():
        value = namespace.get(var_name)
        if isinstance(value, str) and value.strip():
            settings.models[role] = value.strip()

    enable_models = namespace.get("ENABLE_MODELS")
    if isinstance(enable_models, bool):
        settings.enable_models = enable_models

    provider = namespace.get("LLM_PROVIDER")
    if isinstance(provider, str) and provider.strip():
        settings.provider = provider.strip()

    ollama_bin = namespace.get("OLLAMA_BIN")
    if isinstance(ollama_bin, str) and ollama_bin.strip():
        settings.ollama_bin = ollama_bin.strip()

    timeout_seconds = namespace.get("MODEL_TIMEOUT_SECONDS")
    if isinstance(timeout_seconds, int) and timeout_seconds > 0:
        settings.timeout_seconds = timeout_seconds

    embedding_model = namespace.get("EMBEDDING_MODEL")
    if isinstance(embedding_model, str) and embedding_model.strip():
        settings.embedding_model = embedding_model.strip()

    return settings


def apply_runtime_model_environment(settings: ModelSettings) -> None:
    # Keep existing environment as highest priority when already defined.
    os.environ.setdefault("CYBER_LLM_PROVIDER", settings.provider)
    os.environ.setdefault("CYBER_OLLAMA_BIN", settings.ollama_bin)
    os.environ.setdefault("CYBER_MODEL_TIMEOUT", str(settings.timeout_seconds))
    os.environ.setdefault("CYBER_MODEL_EMBEDDING", settings.embedding_model)


def set_role_model_assignment(
    settings_file: str,
    role: str,
    model_name: str,
) -> ModelSettings:
    normalized_role = role.strip().lower()
    if normalized_role not in ROLE_NAMES:
        allowed = ", ".join(ROLE_NAMES)
        raise ValueError(f"Invalid role '{role}'. Allowed roles: {allowed}")

    cleaned_model = model_name.strip()
    if not cleaned_model:
        raise ValueError("Model name cannot be empty.")

    settings = load_model_settings(settings_file)
    if settings.load_error:
        raise ValueError(
            f"Cannot update '{settings_file}' because it could not be parsed: {settings.load_error}"
        )

    settings.models[normalized_role] = cleaned_model
    save_model_settings(settings, settings_file)
    return settings


def set_embedding_model_assignment(
    settings_file: str,
    model_name: str,
) -> ModelSettings:
    cleaned_model = model_name.strip()
    if not cleaned_model:
        raise ValueError("Embedding model name cannot be empty.")

    settings = load_model_settings(settings_file)
    if settings.load_error:
        raise ValueError(
            f"Cannot update '{settings_file}' because it could not be parsed: {settings.load_error}"
        )

    settings.embedding_model = cleaned_model
    save_model_settings(settings, settings_file)
    return settings


def save_model_settings(settings: ModelSettings, settings_file: str | None = None) -> None:
    output_file = settings_file or settings.source_file
    path = Path(output_file)
    path.parent.mkdir(parents=True, exist_ok=True)

    models = _normalized_models(settings.models)
    lines = [
        '"""Model role assignment variables for Cyber Assistant.',
        "",
        "Edit this file to control which model is used for each agent role.",
        "You can change mappings at any time without modifying core source files.",
        '"""',
        "",
        "# Global model behavior",
        f"ENABLE_MODELS = {settings.enable_models}",
        f"LLM_PROVIDER = {json.dumps(settings.provider)}",
        f"OLLAMA_BIN = {json.dumps(settings.ollama_bin)}",
        f"MODEL_TIMEOUT_SECONDS = {settings.timeout_seconds}",
        f"EMBEDDING_MODEL = {json.dumps(settings.embedding_model)}",
        "",
        "# Primary role mapping (recommended)",
        "MODEL_ASSIGNMENTS = {",
    ]

    for role in ROLE_NAMES:
        lines.append(f"    {json.dumps(role)}: {json.dumps(models[role])},")

    lines.extend(
        [
            "}",
            "",
            "# Optional individual overrides (uncomment if preferred)",
            f"# PLANNER_MODEL = {json.dumps(models['planner'])}",
            f"# CODER_MODEL = {json.dumps(models['coder'])}",
            f"# ANALYST_MODEL = {json.dumps(models['analyst'])}",
            f"# REDTEAM_MODEL = {json.dumps(models['redteam'])}",
            f"# EMBEDDING_MODEL = {json.dumps(settings.embedding_model)}",
            "",
        ]
    )

    path.write_text("\n".join(lines), encoding="utf-8")


def check_ollama_model_available(
    model_name: str,
    ollama_bin: str = "ollama",
    timeout: int = 5,
) -> tuple[bool, str]:
    cleaned_model = model_name.strip()
    if not cleaned_model:
        return False, "model-name-not-set"

    try:
        listed = subprocess.run(
            [ollama_bin, "list"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except FileNotFoundError:
        return False, "ollama-not-found"
    except subprocess.TimeoutExpired:
        return False, "timeout"

    if listed.returncode != 0:
        return False, "list-failed"

    listing = (listed.stdout or "").lower()
    full = cleaned_model.lower()
    short = full.split(":", 1)[0]

    available = full in listing or any(
        line.startswith(f"{short}:") or line.startswith(f"{short} ")
        for line in listing.splitlines()
    )
    return available, "ready" if available else "model-unavailable"


def _normalized_models(models: dict[str, Any]) -> dict[str, str]:
    normalized = _default_models()
    for role in ROLE_NAMES:
        value = models.get(role)
        if isinstance(value, str) and value.strip():
            normalized[role] = value.strip()
    return normalized
