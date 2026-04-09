from __future__ import annotations

import re
from typing import Any


class DigTool:
    name = "dig"
    aliases = ["dns", "dns-dig"]

    @staticmethod
    def explain_use_case() -> str:
        return "Use dig to inspect DNS records (A, AAAA, MX, TXT, NS) and identify subdomain clues."

    @staticmethod
    def generate_command(target: str, record_type: str = "ANY") -> str:
        return f"dig {target} {record_type}".strip()

    @staticmethod
    def parse_output(output: str) -> dict[str, Any]:
        answers: list[str] = []
        in_answer = False
        for line in output.splitlines():
            if line.strip().startswith(";; ANSWER SECTION:"):
                in_answer = True
                continue
            if in_answer and line.strip().startswith(";;"):
                in_answer = False
            if in_answer and line.strip():
                answers.append(line.strip())

        summary = (
            f"dig returned {len(answers)} answer records."
            if answers
            else "No DNS answer records parsed from dig output."
        )

        return {
            "summary": summary,
            "records": answers[:50],
        }


class NslookupTool:
    name = "nslookup"
    aliases = ["dns-nslookup"]

    @staticmethod
    def explain_use_case() -> str:
        return "Use nslookup for simple DNS validation and hostname resolution on most operating systems."

    @staticmethod
    def generate_command(target: str, query_type: str = "A") -> str:
        return f"nslookup -type={query_type} {target}".strip()

    @staticmethod
    def parse_output(output: str) -> dict[str, Any]:
        addresses = re.findall(r"Address:\s*([^\s]+)", output)
        summary = (
            f"nslookup resolved {len(addresses)} addresses."
            if addresses
            else "No addresses parsed from nslookup output."
        )

        return {
            "summary": summary,
            "addresses": addresses,
        }
