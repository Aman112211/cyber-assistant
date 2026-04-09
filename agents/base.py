from __future__ import annotations

import os

from core.model_client import ModelClient


class BaseAgent:
    def __init__(
        self,
        model_name: str,
        timeout: int | None = None,
        model_enabled: bool = True,
    ) -> None:
        self.model_name = model_name
        resolved_timeout = timeout if timeout is not None else int(
            os.getenv("CYBER_MODEL_TIMEOUT", "25")
        )
        self.client = ModelClient(
            model_name=model_name,
            timeout=resolved_timeout,
            enabled=model_enabled,
        )
