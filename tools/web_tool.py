from __future__ import annotations

import re
from typing import Any


class GobusterTool:
    name = "gobuster"
    aliases = ["dir-bruteforce", "web-dir"]

    @staticmethod
    def explain_use_case() -> str:
        return (
            "Use Gobuster for quick directory and file enumeration on web targets "
            "to find hidden routes and admin panels."
        )

    @staticmethod
    def generate_command(target: str, wordlist: str, extensions: str = "php,txt,html") -> str:
        return (
            f"gobuster dir -u {target} -w {wordlist} -t 50 -x {extensions} "
            "--no-error"
        )

    @staticmethod
    def parse_output(output: str) -> dict[str, Any]:
        paths: list[str] = []
        for line in output.splitlines():
            if line.strip().startswith("/"):
                paths.append(line.strip())

        summary = (
            f"Discovered {len(paths)} potential paths with Gobuster."
            if paths
            else "No paths discovered in Gobuster output."
        )

        return {
            "summary": summary,
            "paths": paths[:50],
        }


class FfufTool:
    name = "ffuf"
    aliases = ["fuzz", "content-discovery"]

    @staticmethod
    def explain_use_case() -> str:
        return (
            "Use ffuf for endpoint, parameter, and vhost fuzzing with flexible match and filter rules."
        )

    @staticmethod
    def generate_command(target: str, wordlist: str, extra_flags: str = "") -> str:
        target_with_fuzz = target if "FUZZ" in target else f"{target.rstrip('/')}/FUZZ"
        return (
            f"ffuf -u {target_with_fuzz} -w {wordlist} -mc all -fc 404 {extra_flags}"
        ).strip()

    @staticmethod
    def parse_output(output: str) -> dict[str, Any]:
        findings: list[str] = []
        for line in output.splitlines():
            if re.search(r"\[Status:\s*\d+", line):
                findings.append(line.strip())

        summary = (
            f"ffuf reported {len(findings)} interesting responses."
            if findings
            else "No interesting ffuf responses parsed."
        )

        return {
            "summary": summary,
            "responses": findings[:50],
        }


class BurpTool:
    name = "burpsuite"
    aliases = ["burp", "proxy"]

    @staticmethod
    def explain_use_case() -> str:
        return (
            "Use Burp Suite for manual web testing: intercept requests, replay payloads, "
            "and map attack surfaces through the proxy."
        )

    @staticmethod
    def generate_command() -> str:
        return "burpsuite"

    @staticmethod
    def proxy_guidance() -> str:
        return (
            "Set browser proxy to 127.0.0.1:8080, enable intercept, capture login/session "
            "flows, then send interesting requests to Repeater or Intruder."
        )

    @staticmethod
    def parse_output(output: str) -> dict[str, Any]:
        summary = "Burp Suite is primarily interactive; use proxy logs and manual observations."
        return {
            "summary": summary,
            "notes": [BurpTool.proxy_guidance()],
        }
