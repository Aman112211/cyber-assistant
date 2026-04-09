from __future__ import annotations

import datetime as dt
import re
import shlex
import subprocess
from typing import Any, Callable

from core.memory_store import MemoryStore


class SafeToolRunner:
    """Runs shell commands with target allowlisting and explicit user confirmation."""

    def __init__(
        self,
        memory_store: MemoryStore,
        interactive: bool = True,
        auto_confirm: bool = False,
    ) -> None:
        self.memory_store = memory_store
        self.interactive = interactive
        self.auto_confirm = auto_confirm
        self._dangerous_patterns = [
            r"\brm\s+-rf\b",
            r"\bdel\s+/f\b",
            r"\bformat\b",
            r"\bmkfs\b",
            r":\(\)\s*\{",
        ]

    def run(
        self,
        command: str,
        parser: Callable[[str], dict[str, Any]] | None = None,
        timeout: int = 300,
    ) -> dict[str, Any]:
        command = command.strip()
        blocked_reason = self._blocked_reason(command)
        if blocked_reason:
            return self._build_result(
                command=command,
                returncode=-1,
                stdout="",
                stderr=blocked_reason,
                summary=f"Execution blocked: {blocked_reason}",
                parsed={},
            )

        targets = self.extract_targets(command)
        approved, reason = self._ensure_targets_approved(targets)
        if not approved:
            return self._build_result(
                command=command,
                returncode=-2,
                stdout="",
                stderr=reason,
                summary=f"Execution blocked: {reason}",
                parsed={},
            )

        if not self._confirm(command):
            return self._build_result(
                command=command,
                returncode=-3,
                stdout="",
                stderr="Execution canceled by user.",
                summary="Command not executed.",
                parsed={},
            )

        try:
            completed = subprocess.run(
                command,
                shell=True,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
            stdout = completed.stdout or ""
            stderr = completed.stderr or ""
            combined_output = f"{stdout}\n{stderr}".strip()
        except subprocess.TimeoutExpired as error:
            stdout = (error.stdout or "") if isinstance(error.stdout, str) else ""
            stderr = (error.stderr or "") if isinstance(error.stderr, str) else ""
            stderr = f"{stderr}\nCommand timed out after {timeout}s.".strip()
            combined_output = f"{stdout}\n{stderr}".strip()
            completed = subprocess.CompletedProcess(
                args=command,
                returncode=124,
                stdout=stdout,
                stderr=stderr,
            )

        parsed = parser(combined_output) if parser else {}
        summary = parsed.get("summary") if isinstance(parsed, dict) else None
        if not summary:
            summary = self._default_summary(combined_output, completed.returncode)

        result = self._build_result(
            command=command,
            returncode=completed.returncode,
            stdout=stdout,
            stderr=stderr,
            summary=summary,
            parsed=parsed if isinstance(parsed, dict) else {},
        )

        self.memory_store.add_history(
            {
                "timestamp": result["timestamp"],
                "command": command,
                "returncode": completed.returncode,
                "summary": summary,
            }
        )

        return result

    def extract_targets(self, command: str) -> set[str]:
        candidates: set[str] = set()
        tokens = shlex.split(command, posix=False)

        for token in tokens:
            cleaned = token.strip().strip('"').strip("'")
            if not cleaned or cleaned.startswith("-"):
                continue

            url_match = re.match(r"https?://([^/:]+)", cleaned, re.IGNORECASE)
            if url_match:
                candidates.add(url_match.group(1))
                continue

            host = cleaned
            if ":" in host and host.count(":") == 1:
                host = host.split(":", 1)[0]

            if self._is_ipv4(host) or self._is_domain(host):
                candidates.add(host)

        return candidates

    def _blocked_reason(self, command: str) -> str:
        for pattern in self._dangerous_patterns:
            if re.search(pattern, command, re.IGNORECASE):
                return "Command contains potentially destructive operations."
        return ""

    def _ensure_targets_approved(self, targets: set[str]) -> tuple[bool, str]:
        if not targets:
            return True, ""

        approved = self.memory_store.get_approved_targets()
        missing = sorted(target for target in targets if target not in approved)

        if not missing:
            return True, ""

        if not self.interactive:
            return False, f"Unapproved targets: {', '.join(missing)}"

        for target in missing:
            answer = input(
                f"Target '{target}' is not approved yet. Approve and continue? [y/N]: "
            ).strip().lower()
            if answer not in {"y", "yes"}:
                return False, f"Target '{target}' was not approved."
            self.memory_store.add_approved_target(target)

        return True, ""

    def _confirm(self, command: str) -> bool:
        if self.auto_confirm:
            return True
        if not self.interactive:
            return False

        answer = input(f"Run command? {command} [y/N]: ").strip().lower()
        return answer in {"y", "yes"}

    @staticmethod
    def _is_ipv4(value: str) -> bool:
        parts = value.split(".")
        if len(parts) != 4:
            return False
        if not all(part.isdigit() for part in parts):
            return False
        return all(0 <= int(part) <= 255 for part in parts)

    @staticmethod
    def _is_domain(value: str) -> bool:
        if "/" in value or "\\" in value:
            return False

        if re.search(r"\.(txt|json|xml|log|pcap|cap|bin|exe|dll|so)$", value, re.IGNORECASE):
            return False

        return bool(
            re.match(
                r"^(?!-)(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$",
                value,
            )
        )

    @staticmethod
    def _default_summary(output: str, returncode: int) -> str:
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        if lines:
            first = lines[0]
            return f"Return code {returncode}. First output line: {first[:200]}"
        return f"Return code {returncode}. No output captured."

    @staticmethod
    def _build_result(
        command: str,
        returncode: int,
        stdout: str,
        stderr: str,
        summary: str,
        parsed: dict[str, Any],
    ) -> dict[str, Any]:
        return {
            "timestamp": dt.datetime.utcnow().isoformat() + "Z",
            "command": command,
            "returncode": returncode,
            "stdout": stdout,
            "stderr": stderr,
            "summary": summary,
            "parsed": parsed,
        }
