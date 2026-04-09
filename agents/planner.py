from __future__ import annotations

import re
from typing import Any

from .base import BaseAgent


class PlannerAgent(BaseAgent):
    """Breaks user goals into actionable steps and tool choices."""

    def build_plan(
        self,
        question: str,
        memory_context: dict[str, Any],
        target: str = "",
    ) -> dict[str, Any]:
        target = target or self._extract_target(question)
        system_prompt = (
            "You are a CTF planning assistant. Return concise JSON only. "
            "Prefer legal/authorized actions and practical command-ready steps."
        )
        prompt = (
            "Create a cybersecurity task plan as strict JSON with keys: "
            "goal (string), steps (array), safety_notes (array). "
            "Each step should include: id (int), description (string), tool (string), "
            "target (string), rationale (string).\n"
            f"Question: {question}\n"
            f"Target: {target}\n"
            f"Known context: {memory_context}\n"
            "Return valid JSON only."
        )

        model_plan = self.client.generate_json(prompt=prompt, system_prompt=system_prompt)
        if self._is_valid_plan(model_plan):
            return model_plan

        return self._fallback_plan(question=question, target=target, memory_context=memory_context)

    def suggest_next_step(self, memory_context: dict[str, Any], target: str = "") -> str:
        ports_map = memory_context.get("ports", {})
        hashes = memory_context.get("hashes", [])

        ports: list[str] = []
        if target and target in ports_map:
            ports = ports_map.get(target, [])
        else:
            for value in ports_map.values():
                ports.extend(value)

        if any(port.startswith("80/") or port.startswith("443/") for port in ports):
            return "HTTP/HTTPS detected. Prioritize web enumeration with Gobuster or ffuf."
        if any(port.startswith("22/") for port in ports):
            return "SSH detected. Check credential reuse and key exposure paths."
        if hashes:
            return "Hashes are available. Move to offline cracking with Hashcat."

        return "Continue with reconnaissance and service fingerprinting."

    @staticmethod
    def _extract_target(question: str) -> str:
        ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", question)
        if ip_match:
            return ip_match.group(0)

        host_match = re.search(
            r"\b(?!-)(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}\b", question
        )
        if host_match:
            return host_match.group(0)

        return ""

    @staticmethod
    def _is_valid_plan(plan: dict[str, Any] | None) -> bool:
        if not isinstance(plan, dict):
            return False
        steps = plan.get("steps")
        return isinstance(steps, list) and len(steps) > 0

    def _fallback_plan(
        self,
        question: str,
        target: str,
        memory_context: dict[str, Any],
    ) -> dict[str, Any]:
        default_target = target or "<target>"
        steps = [
            {
                "id": 1,
                "description": "Run initial service and port reconnaissance",
                "tool": "nmap",
                "target": default_target,
                "rationale": "Build attack surface map before exploitation.",
            },
            {
                "id": 2,
                "description": "Enumerate web content if HTTP service is found",
                "tool": "gobuster",
                "target": f"http://{default_target}" if target else "http://<target>",
                "rationale": "Hidden paths often contain CTF flags or admin panels.",
            },
            {
                "id": 3,
                "description": "Enumerate DNS records for additional hosts",
                "tool": "dig",
                "target": default_target,
                "rationale": "DNS records reveal subdomains and related infrastructure.",
            },
            {
                "id": 4,
                "description": "Analyze binaries/artifacts for credentials or exploit hints",
                "tool": "strings",
                "target": "challenge.bin",
                "rationale": "Local artifact triage can expose tokens, secrets, or flags.",
            },
        ]

        if "hash" in question.lower() or memory_context.get("hashes"):
            steps.append(
                {
                    "id": len(steps) + 1,
                    "description": "Attempt offline hash cracking",
                    "tool": "hashcat",
                    "target": "hashes.txt",
                    "rationale": "Recovered credentials can unlock lateral movement paths.",
                }
            )

        return {
            "goal": question,
            "steps": steps,
            "safety_notes": [
                "Run only against authorized targets.",
                "Confirm every command before execution.",
            ],
        }
