from __future__ import annotations

import re
from typing import Any


class ObjdumpTool:
    name = "objdump"
    aliases = ["reverse", "disassembly"]

    @staticmethod
    def explain_use_case() -> str:
        return "Use objdump for quick binary metadata and disassembly inspection during reverse engineering."

    @staticmethod
    def generate_command(binary_path: str, mode: str = "headers") -> str:
        flags = {
            "headers": "-x",
            "symbols": "-t",
            "disasm": "-d",
        }
        return f"objdump {flags.get(mode, '-x')} {binary_path}".strip()

    @staticmethod
    def parse_output(output: str) -> dict[str, Any]:
        symbol_lines = [line.strip() for line in output.splitlines() if re.search(r"\b(main|win|system|strcpy|gets)\b", line)]
        summary = (
            f"Found {len(symbol_lines)} potentially interesting symbols/strings in objdump output."
            if symbol_lines
            else "No high-signal symbols parsed from objdump output."
        )
        return {
            "summary": summary,
            "interesting": symbol_lines[:50],
        }


class R2HelperTool:
    name = "r2"
    aliases = ["radare2", "rizin"]

    @staticmethod
    def explain_use_case() -> str:
        return "Use radare2 or rizin for deeper interactive reverse engineering and function-level analysis."

    @staticmethod
    def generate_command(binary_path: str) -> str:
        return f"r2 -A {binary_path}".strip()

    @staticmethod
    def parse_output(output: str) -> dict[str, Any]:
        functions = re.findall(r"\bfcn\.[^\s]+", output)
        summary = (
            f"Parsed {len(functions)} function labels from r2 output."
            if functions
            else "No function labels parsed from r2 output."
        )
        return {
            "summary": summary,
            "functions": functions[:50],
        }
