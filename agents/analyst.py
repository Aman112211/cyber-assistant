from __future__ import annotations

import re
from typing import Any

from .base import BaseAgent


class AnalystAgent(BaseAgent):
    """Interprets command output and proposes CTF-style next actions."""

    def analyze_result(
        self,
        command_result: dict[str, Any],
        tool_name: str,
        memory_context: dict[str, Any],
    ) -> dict[str, Any]:
        parsed = command_result.get("parsed", {}) if isinstance(command_result.get("parsed"), dict) else {}
        combined_output = f"{command_result.get('stdout', '')}\n{command_result.get('stderr', '')}".strip()

        findings: list[str] = []
        vulnerabilities: list[str] = []
        next_steps: list[str] = []

        if tool_name == "nmap":
            ports = parsed.get("ports", [])
            for item in ports:
                port = int(item.get("port", 0))
                service = str(item.get("service", "unknown"))
                findings.append(f"Open port {port} ({service})")

                if port in {80, 443, 8080, 8443}:
                    vulnerabilities.append("Web attack surface detected.")
                    next_steps.append("Run Gobuster/ffuf and inspect HTTP responses.")
                if port == 22:
                    vulnerabilities.append("SSH service may allow weak auth or key reuse.")
                    next_steps.append("Test authorized credential hypotheses for SSH.")
                if port in {139, 445}:
                    vulnerabilities.append("SMB surface detected; enumerate shares and null sessions.")
                if port in {3306, 5432}:
                    vulnerabilities.append("Database service exposed; test default creds and auth boundaries.")

        if tool_name in {"gobuster", "ffuf"}:
            paths = parsed.get("paths", []) + parsed.get("responses", [])
            if paths:
                findings.append(f"Web enumeration yielded {len(paths)} paths/responses.")
                vulnerabilities.append("Hidden routes may expose admin or backup endpoints.")
                next_steps.append("Inspect discovered paths for auth bypass and file disclosure.")

        if tool_name in {"strings", "binwalk", "objdump", "r2"}:
            if parsed.get("suspicious"):
                findings.append("Suspicious strings were found in artifact output.")
                vulnerabilities.append("Hardcoded secrets or flags may be present in binaries.")
                next_steps.append("Validate suspicious strings and pivot to credential testing.")

        extracted_hashes = self._extract_hashes(combined_output)
        if extracted_hashes:
            findings.append(f"Detected {len(extracted_hashes)} possible hashes.")
            vulnerabilities.append("Offline cracking opportunity detected.")
            next_steps.append("Use Hashcat with likely hash mode and strong wordlists.")

        extracted_creds = self._extract_credentials(combined_output)
        if extracted_creds:
            findings.append(f"Potential credentials identified: {len(extracted_creds)}")
            next_steps.append("Validate credentials only on authorized services.")

        if "flag{" in combined_output.lower() or "ctf{" in combined_output.lower():
            findings.append("Potential flag marker detected in output.")

        summary = parsed.get("summary") or command_result.get("summary") or "No summary available."
        if not findings and command_result.get("returncode", 0) == 0:
            next_steps.append("No immediate vulnerability markers found; continue enumeration breadth.")

        model_insight = self._model_insight(
            tool_name=tool_name,
            summary=summary,
            findings=findings,
            next_steps=next_steps,
            memory_context=memory_context,
        )
        if model_insight:
            findings.append(model_insight)

        return {
            "summary": summary,
            "findings": findings,
            "vulnerabilities": list(dict.fromkeys(vulnerabilities)),
            "next_steps": list(dict.fromkeys(next_steps)),
            "hashes": extracted_hashes,
            "credentials": extracted_creds,
        }

    def _model_insight(
        self,
        tool_name: str,
        summary: str,
        findings: list[str],
        next_steps: list[str],
        memory_context: dict[str, Any],
    ) -> str:
        system_prompt = (
            "You are a concise CTF analyst. Return one line of practical insight only; "
            "no markdown and no legal disclaimers."
        )
        prompt = (
            f"Tool: {tool_name}\n"
            f"Summary: {summary}\n"
            f"Current findings: {findings}\n"
            f"Proposed next steps: {next_steps}\n"
            f"Memory context: {memory_context}\n"
            "Provide one extra tactical insight."
        )
        insight = self.client.generate(prompt=prompt, system_prompt=system_prompt).strip()
        if not insight:
            return ""
        return insight.splitlines()[0][:240]

    @staticmethod
    def _extract_hashes(text: str) -> list[str]:
        patterns = [
            r"\b[a-fA-F0-9]{32}\b",
            r"\b[a-fA-F0-9]{40}\b",
            r"\b[a-fA-F0-9]{64}\b",
        ]
        hashes: set[str] = set()
        for pattern in patterns:
            for match in re.findall(pattern, text):
                hashes.add(match)
        return sorted(hashes)

    @staticmethod
    def _extract_credentials(text: str) -> list[str]:
        credentials: set[str] = set()
        for line in text.splitlines():
            if re.search(r"(password|passwd|token|apikey|secret)", line, re.IGNORECASE):
                credentials.add(line.strip())
        return sorted(credentials)
