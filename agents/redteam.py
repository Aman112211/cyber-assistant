from __future__ import annotations

from typing import Any

from .base import BaseAgent


class RedTeamAgent(BaseAgent):
    """Generates unconventional but authorized CTF attack ideas."""

    def brainstorm(
        self,
        question: str,
        memory_context: dict[str, Any],
        target: str = "",
    ) -> list[str]:
        system_prompt = (
            "You are a creative red-team strategist for legal CTF labs. "
            "Return short actionable ideas only."
        )
        prompt = (
            "Provide 3 unconventional attack paths as JSON with key 'ideas' (array of strings).\n"
            f"Question: {question}\n"
            f"Target: {target}\n"
            f"Memory context: {memory_context}\n"
            "Keep each idea short and tactical."
        )

        model_json = self.client.generate_json(prompt=prompt, system_prompt=system_prompt)
        if isinstance(model_json, dict) and isinstance(model_json.get("ideas"), list):
            ideas = [str(item).strip() for item in model_json["ideas"] if str(item).strip()]
            if ideas:
                return ideas[:5]

        return self._fallback_ideas(memory_context=memory_context, target=target)

    @staticmethod
    def _fallback_ideas(memory_context: dict[str, Any], target: str) -> list[str]:
        ideas: list[str] = [
            "Chain low-severity misconfigurations instead of chasing one high-severity bug.",
            "Look for data format confusion (JSON/XML/base64) between endpoints and backend parsers.",
            "Treat every leaked artifact as a pivot source: usernames, hostnames, paths, and tokens.",
        ]

        ports_map = memory_context.get("ports", {})
        target_ports = ports_map.get(target, []) if target else []
        if any(port.startswith("80/") or port.startswith("443/") for port in target_ports):
            ideas.append("Probe for alternate virtual hosts and hidden admin paths on the same web service.")

        if memory_context.get("hashes"):
            ideas.append("Prioritize cracked hashes to test privilege boundaries and account reuse.")

        return ideas[:5]
