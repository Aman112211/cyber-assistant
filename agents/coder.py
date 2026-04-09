from __future__ import annotations

from typing import Any

from .base import BaseAgent
from tools.registry import ToolRegistry


class CoderAgent(BaseAgent):
    """Generates commands and retries failed executions with corrected syntax."""

    def generate_step_action(
        self,
        step: dict[str, Any],
        tool_registry: ToolRegistry,
        default_target: str = "",
    ) -> dict[str, Any]:
        description = str(step.get("description", "")).strip()
        tool_name = str(step.get("tool", "")).strip() or tool_registry.infer_tool_from_text(
            description
        )

        if not tool_name or not tool_registry.has_tool(tool_name):
            return {
                "type": "guidance",
                "tool": "",
                "command": "",
                "message": "No suitable tool found for this step. Analyst guidance recommended.",
            }

        target = str(step.get("target", "")).strip() or default_target
        kwargs = self._build_tool_kwargs(step=step, tool_name=tool_name, target=target)

        try:
            command = tool_registry.generate_command(tool_name, **kwargs)
        except Exception as exc:
            return {
                "type": "guidance",
                "tool": tool_name,
                "command": "",
                "message": f"Could not generate command: {exc}",
            }

        return {
            "type": "command",
            "tool": tool_name,
            "command": command,
            "use_case": tool_registry.explain_use_case(tool_name),
            "kwargs": kwargs,
        }

    def repair_command(
        self,
        failed_command: str,
        error_text: str,
        step: dict[str, Any],
        tool_registry: ToolRegistry,
    ) -> str:
        low_error = error_text.lower()
        low_command = failed_command.lower().strip()

        if "is not recognized" in low_error or "not found" in low_error:
            if low_command.startswith("dig "):
                target = step.get("target", "") or "<target>"
                return tool_registry.generate_command("nslookup", target=target, query_type="A")
            if low_command.startswith("gobuster "):
                target = step.get("target", "") or "http://<target>"
                wordlist = step.get("wordlist", "wordlists/common.txt")
                return tool_registry.generate_command("ffuf", target=target, wordlist=wordlist)

        system_prompt = (
            "You are a shell command fixer for CTF tooling. Return one corrected command only, "
            "without markdown and without explanations."
        )
        prompt = (
            f"Failed command: {failed_command}\n"
            f"Error output: {error_text}\n"
            f"Step context: {step}\n"
            "Return corrected command now."
        )
        candidate = self.client.generate(prompt=prompt, system_prompt=system_prompt).strip()
        if not candidate:
            return ""

        cleaned = candidate.splitlines()[0].strip().strip("`")
        if cleaned and cleaned != failed_command:
            return cleaned

        return ""

    @staticmethod
    def _build_tool_kwargs(step: dict[str, Any], tool_name: str, target: str) -> dict[str, Any]:
        kwargs: dict[str, Any] = {}

        if tool_name == "nmap":
            kwargs["target"] = target or "<target>"
            kwargs["profile"] = step.get("profile", "default")
            return kwargs

        if tool_name in {"gobuster", "ffuf"}:
            kwargs["target"] = target or "http://<target>"
            kwargs["wordlist"] = step.get("wordlist", "wordlists/common.txt")
            kwargs["extensions"] = step.get("extensions", "php,txt,html")
            kwargs["extra_flags"] = step.get("extra_flags", "")
            return kwargs

        if tool_name == "hashcat":
            kwargs["hash_file"] = step.get("hash_file", target or "hashes.txt")
            kwargs["wordlist"] = step.get("wordlist", "wordlists/rockyou.txt")
            kwargs["hash_mode"] = int(step.get("hash_mode", 0))
            kwargs["attack_mode"] = int(step.get("attack_mode", 0))
            kwargs["extra_flags"] = step.get("extra_flags", "")
            return kwargs

        if tool_name in {"dig", "nslookup"}:
            kwargs["target"] = target or "<target>"
            kwargs["record_type"] = step.get("record_type", "ANY")
            kwargs["query_type"] = step.get("query_type", "A")
            return kwargs

        if tool_name == "tshark":
            kwargs["capture_file"] = step.get("capture_file", target or "capture.pcap")
            kwargs["display_filter"] = step.get("display_filter", "")
            return kwargs

        if tool_name in {"strings", "binwalk"}:
            kwargs["file_path"] = step.get("file_path", target or "challenge.bin")
            kwargs["extract"] = bool(step.get("extract", False))
            kwargs["min_length"] = int(step.get("min_length", 4))
            return kwargs

        if tool_name in {"objdump", "r2"}:
            kwargs["binary_path"] = step.get("binary_path", target or "challenge.bin")
            kwargs["mode"] = step.get("mode", "headers")
            return kwargs

        return kwargs
