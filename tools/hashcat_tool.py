from __future__ import annotations

import re
from typing import Any


class HashcatTool:
    name = "hashcat"
    aliases = ["crack", "password-cracking"]

    @staticmethod
    def explain_use_case() -> str:
        return (
            "Use Hashcat to crack captured password hashes when you have legal "
            "authorization in CTF or sanctioned labs."
        )

    @staticmethod
    def generate_command(
        hash_file: str,
        wordlist: str,
        hash_mode: int = 0,
        attack_mode: int = 0,
        extra_flags: str = "",
    ) -> str:
        return (
            f"hashcat -m {hash_mode} -a {attack_mode} {hash_file} {wordlist} "
            f"--status --status-timer=10 {extra_flags}"
        ).strip()

    @staticmethod
    def parse_output(output: str) -> dict[str, Any]:
        recovered = ""
        rec_match = re.search(r"Recovered\.*:\s*(.+)", output)
        if rec_match:
            recovered = rec_match.group(1).strip()

        cracked_pairs: list[str] = []
        for line in output.splitlines():
            cleaned = line.strip()
            if not cleaned or cleaned.startswith("Session"):
                continue
            if ":" in cleaned and "hashcat" not in cleaned.lower() and "->" not in cleaned:
                cracked_pairs.append(cleaned)

        summary_parts: list[str] = []
        if recovered:
            summary_parts.append(f"Recovered: {recovered}")
        if cracked_pairs:
            summary_parts.append(f"Potential cracked entries: {len(cracked_pairs)}")

        summary = "; ".join(summary_parts) if summary_parts else "No cracked hashes parsed."

        return {
            "summary": summary,
            "recovered": recovered,
            "cracked": cracked_pairs[:20],
        }
