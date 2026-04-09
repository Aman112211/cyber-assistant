from __future__ import annotations

import re
from typing import Any


class NmapTool:
    name = "nmap"
    aliases = ["portscan", "network-scan"]

    @staticmethod
    def explain_use_case() -> str:
        return (
            "Use Nmap to discover hosts, open ports, service versions, and common "
            "misconfigurations before moving to exploitation."
        )

    @staticmethod
    def generate_command(target: str, profile: str = "default") -> str:
        profiles = {
            "default": "-sC -sV",
            "quick": "-T4 -F",
            "full": "-sC -sV -p-",
            "stealth": "-sS -Pn -T2",
            "udp": "-sU --top-ports 100",
        }
        flags = profiles.get(profile, profiles["default"])
        return f"nmap {flags} {target}".strip()

    @staticmethod
    def parse_output(output: str) -> dict[str, Any]:
        ports: list[dict[str, Any]] = []

        for match in re.finditer(
            r"^(\d+)/(tcp|udp)\s+open\s+([^\s]+)", output, re.MULTILINE
        ):
            ports.append(
                {
                    "port": int(match.group(1)),
                    "protocol": match.group(2),
                    "service": match.group(3),
                }
            )

        os_guess = ""
        os_match = re.search(r"OS details:\s*(.+)", output)
        if os_match:
            os_guess = os_match.group(1).strip()

        if not ports:
            summary = "No open ports parsed from Nmap output."
        else:
            open_ports = ", ".join(
                f"{item['port']}/{item['protocol']} ({item['service']})" for item in ports
            )
            summary = f"Open ports: {open_ports}"

        if os_guess:
            summary = f"{summary}. OS guess: {os_guess}"

        return {
            "summary": summary,
            "ports": ports,
            "os_guess": os_guess,
        }
