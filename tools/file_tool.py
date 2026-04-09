from __future__ import annotations

import re
from typing import Any


class StringsTool:
    name = "strings"
    aliases = ["string-extract", "binary-strings"]

    @staticmethod
    def explain_use_case() -> str:
        return "Use strings to extract human-readable content from binaries, firmware, and memory dumps."

    @staticmethod
    def generate_command(file_path: str, min_length: int = 4) -> str:
        return f"strings -n {min_length} {file_path}".strip()

    @staticmethod
    def parse_output(output: str) -> dict[str, Any]:
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        suspicious = [
            line
            for line in lines
            if re.search(r"(password|token|apikey|secret|flag\{|ctf\{)", line, re.IGNORECASE)
        ]
        summary = (
            f"Extracted {len(lines)} strings; {len(suspicious)} look security-relevant."
            if lines
            else "No strings parsed from output."
        )

        return {
            "summary": summary,
            "suspicious": suspicious[:40],
        }


class BinwalkTool:
    name = "binwalk"
    aliases = ["firmware-analysis"]

    @staticmethod
    def explain_use_case() -> str:
        return "Use binwalk to identify embedded files, compressed blobs, and firmware sections."

    @staticmethod
    def generate_command(file_path: str, extract: bool = False) -> str:
        if extract:
            return f"binwalk -e {file_path}".strip()
        return f"binwalk {file_path}".strip()

    @staticmethod
    def parse_output(output: str) -> dict[str, Any]:
        entries = [line.strip() for line in output.splitlines() if line.strip()]
        signatures = [line for line in entries if re.search(r"\b(0x[0-9a-fA-F]+|gzip|zip|squashfs|elf)\b", line)]
        summary = (
            f"Binwalk detected {len(signatures)} probable signatures."
            if signatures
            else "No known signatures parsed from binwalk output."
        )

        return {
            "summary": summary,
            "signatures": signatures[:40],
        }
