from __future__ import annotations

import re
from typing import Any


class TsharkTool:
    name = "tshark"
    aliases = ["wireshark", "pcap"]

    @staticmethod
    def explain_use_case() -> str:
        return "Use tshark for CLI packet analysis, protocol statistics, and quick extraction from PCAP files."

    @staticmethod
    def generate_command(capture_file: str, display_filter: str = "") -> str:
        filter_part = f"-Y \"{display_filter}\"" if display_filter else ""
        return f"tshark -r {capture_file} {filter_part}".strip()

    @staticmethod
    def parse_output(output: str) -> dict[str, Any]:
        lines = [line for line in output.splitlines() if line.strip()]
        protocol_counter: dict[str, int] = {}

        for line in lines[:2000]:
            protocol_match = re.search(r"\b(TCP|UDP|HTTP|HTTPS|DNS|ICMP|SSH|FTP)\b", line, re.IGNORECASE)
            if protocol_match:
                proto = protocol_match.group(1).upper()
                protocol_counter[proto] = protocol_counter.get(proto, 0) + 1

        if protocol_counter:
            ranked = sorted(protocol_counter.items(), key=lambda item: item[1], reverse=True)
            top = ", ".join(f"{proto}:{count}" for proto, count in ranked[:5])
            summary = f"Parsed {len(lines)} packet lines. Top protocols: {top}"
        else:
            summary = f"Parsed {len(lines)} packet lines. No known protocol markers found."

        return {
            "summary": summary,
            "protocols": protocol_counter,
            "line_count": len(lines),
        }
