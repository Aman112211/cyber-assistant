"""Model role assignment variables for Cyber Assistant.

Edit this file to control which model is used for each agent role.
You can change mappings at any time without modifying core source files.
"""

# Global model behavior
ENABLE_MODELS = True
LLM_PROVIDER = "ollama"
OLLAMA_BIN = "ollama"
MODEL_TIMEOUT_SECONDS = 25
EMBEDDING_MODEL = "qllama/bge-small-en-v1.5:f16"

# Primary role mapping (recommended)
MODEL_ASSIGNMENTS = {
    "planner": "qwen3.5:4b",
    "coder": "qwen2.5-coder:7b",
    "analyst": "deepseek-coder:6.7b",
    "redteam": "huihui_ai/qwen3.5-abliterated:9b",
}

# Optional individual overrides (uncomment if preferred)
# PLANNER_MODEL = "qwen3.5:4b"
# CODER_MODEL = "qwen2.5-coder:7b"
# ANALYST_MODEL = "deepseek-coder:6.7b"
# REDTEAM_MODEL = "huihui_ai/qwen3.5-abliterated:9b"
# EMBEDDING_MODEL = "qllama/bge-small-en-v1.5:f16"
