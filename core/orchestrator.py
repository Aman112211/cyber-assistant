from __future__ import annotations

import os
from typing import Any

from agents.analyst import AnalystAgent
from agents.coder import CoderAgent
from agents.planner import PlannerAgent
from agents.redteam import RedTeamAgent
from core.memory_store import MemoryStore
from tools.executor import SafeToolRunner
from tools.registry import ToolRegistry


class CyberAssistant:
    """Coordinates planner, coder, analyst, and red-team reasoning loops."""

    def __init__(
        self,
        memory_file: str = "memory/memory.json",
        interactive: bool = True,
        auto_confirm: bool = False,
        enable_models: bool | None = None,
        planner_model: str | None = None,
        coder_model: str | None = None,
        analyst_model: str | None = None,
        redteam_model: str | None = None,
    ) -> None:
        self.memory = MemoryStore(file_path=memory_file)
        self.tool_registry = ToolRegistry()
        self.runner = SafeToolRunner(
            memory_store=self.memory,
            interactive=interactive,
            auto_confirm=auto_confirm,
        )

        models_enabled = enable_models
        if models_enabled is None:
            models_enabled = os.getenv("CYBER_DISABLE_MODELS", "0") != "1"

        planner_name = planner_model or os.getenv("CYBER_MODEL_PLANNER", "qwen3.5:4b")
        coder_name = coder_model or os.getenv("CYBER_MODEL_CODER", "qwen2.5-coder:7b")
        analyst_name = analyst_model or os.getenv("CYBER_MODEL_ANALYST", "deepseek-coder:6.7b")
        redteam_name = redteam_model or os.getenv("CYBER_MODEL_REDTEAM", "qwen3.5-abliterated:9b")

        self.planner = PlannerAgent(
            model_name=planner_name,
            model_enabled=models_enabled,
        )
        self.coder = CoderAgent(
            model_name=coder_name,
            model_enabled=models_enabled,
        )
        self.analyst = AnalystAgent(
            model_name=analyst_name,
            model_enabled=models_enabled,
        )
        self.redteam = RedTeamAgent(
            model_name=redteam_name,
            model_enabled=models_enabled,
        )

    def get_model_status(self) -> dict[str, dict[str, Any]]:
        return {
            "planner": self.planner.client.status(),
            "coder": self.coder.client.status(),
            "analyst": self.analyst.client.status(),
            "redteam": self.redteam.client.status(),
        }

    def plan(self, question: str, target: str = "") -> dict[str, Any]:
        memory_context = self.memory.get_context()
        plan = self.planner.build_plan(question=question, memory_context=memory_context, target=target)
        steps = plan.get("steps", [])
        if isinstance(steps, list):
            self.memory.set_last_plan(steps)
        return plan

    def ask(self, question: str, target: str = "") -> dict[str, Any]:
        memory_context = self.memory.get_context()
        plan = self.plan(question=question, target=target)
        ideas = self.redteam.brainstorm(question=question, memory_context=memory_context, target=target)
        smart = self.tool_registry.smart_suggestions(memory_context=memory_context, target=target)

        command_previews: list[dict[str, Any]] = []
        for step in plan.get("steps", [])[:4]:
            action = self.coder.generate_step_action(
                step=step,
                tool_registry=self.tool_registry,
                default_target=target,
            )
            command_previews.append(
                {
                    "step_id": step.get("id"),
                    "step": step.get("description", ""),
                    "tool": action.get("tool", ""),
                    "command": action.get("command", ""),
                    "message": action.get("message", ""),
                }
            )

        return {
            "plan": plan,
            "redteam_ideas": ideas,
            "smart_suggestions": smart,
            "command_previews": command_previews,
        }

    def run_command(
        self,
        command: str,
        tool_name: str = "",
        target: str = "",
        step: dict[str, Any] | None = None,
        retry_limit: int = 1,
    ) -> dict[str, Any]:
        parser = None
        if tool_name and self.tool_registry.has_tool(tool_name):
            parser = lambda output: self.tool_registry.parse_output(tool_name, output)

        result = self.runner.run(command=command, parser=parser)

        if result.get("returncode", 0) != 0 and retry_limit > 0:
            fixed = self.coder.repair_command(
                failed_command=command,
                error_text=result.get("stderr", "") or result.get("summary", ""),
                step=step or {},
                tool_registry=self.tool_registry,
            )
            if fixed and fixed != command:
                retry_result = self.runner.run(command=fixed, parser=parser)
                retry_result["repaired_from"] = command
                result = retry_result

        analysis = self.analyst.analyze_result(
            command_result=result,
            tool_name=tool_name,
            memory_context=self.memory.get_context(),
        )

        self._update_memory(
            target=target,
            tool_name=tool_name,
            result=result,
            analysis=analysis,
        )

        return {
            "execution": result,
            "analysis": analysis,
        }

    def run_plan_step(
        self,
        step: dict[str, Any],
        default_target: str = "",
        retry_limit: int = 1,
    ) -> dict[str, Any]:
        action = self.coder.generate_step_action(
            step=step,
            tool_registry=self.tool_registry,
            default_target=default_target,
        )

        if action.get("type") != "command":
            return {
                "step": step,
                "action": action,
                "execution": None,
                "analysis": {
                    "summary": action.get("message", "No command generated."),
                    "findings": [],
                    "vulnerabilities": [],
                    "next_steps": ["Revise plan step and retry."],
                },
            }

        run_result = self.run_command(
            command=action.get("command", ""),
            tool_name=action.get("tool", ""),
            target=str(step.get("target", "") or default_target),
            step=step,
            retry_limit=retry_limit,
        )

        return {
            "step": step,
            "action": action,
            "execution": run_result["execution"],
            "analysis": run_result["analysis"],
        }

    def auto(
        self,
        question: str,
        target: str = "",
        max_steps: int = 5,
        recon: bool = False,
    ) -> dict[str, Any]:
        if recon and target:
            plan = self._auto_recon_plan(target=target)
            self.memory.set_last_plan(plan["steps"])
        else:
            plan = self.plan(question=question, target=target)

        steps = [step for step in plan.get("steps", []) if isinstance(step, dict)]
        steps = steps[:max_steps]

        results: list[dict[str, Any]] = []
        for step in steps:
            step_result = self.run_plan_step(step=step, default_target=target, retry_limit=1)
            step_result["planner_next"] = self.planner.suggest_next_step(
                memory_context=self.memory.get_context(),
                target=target,
            )
            results.append(step_result)

        return {
            "plan": plan,
            "results": results,
            "smart_suggestions": self.tool_registry.smart_suggestions(
                memory_context=self.memory.get_context(),
                target=target,
            ),
        }

    def _update_memory(
        self,
        target: str,
        tool_name: str,
        result: dict[str, Any],
        analysis: dict[str, Any],
    ) -> None:
        parsed = result.get("parsed", {}) if isinstance(result.get("parsed"), dict) else {}

        if tool_name == "nmap":
            ports = parsed.get("ports", []) if isinstance(parsed.get("ports"), list) else []
            if ports:
                self.memory.record_ports(target=target or "unknown", ports=ports)

        for hash_value in analysis.get("hashes", []):
            self.memory.add_hash(hash_value)

        for credential in analysis.get("credentials", []):
            self.memory.add_credential(credential)

        for finding in analysis.get("findings", []):
            self.memory.add_finding(finding)

    @staticmethod
    def _auto_recon_plan(target: str) -> dict[str, Any]:
        return {
            "goal": f"Auto-recon for {target}",
            "steps": [
                {
                    "id": 1,
                    "description": "Initial service and version scan",
                    "tool": "nmap",
                    "target": target,
                    "profile": "default",
                    "rationale": "Identify reachable attack surface.",
                },
                {
                    "id": 2,
                    "description": "Web directory brute force",
                    "tool": "gobuster",
                    "target": f"http://{target}",
                    "wordlist": "wordlists/common.txt",
                    "rationale": "Find hidden routes and panels.",
                },
                {
                    "id": 3,
                    "description": "Web response fuzzing",
                    "tool": "ffuf",
                    "target": f"http://{target}/FUZZ",
                    "wordlist": "wordlists/common.txt",
                    "rationale": "Expand endpoint discovery.",
                },
            ],
            "safety_notes": [
                "Confirm target ownership/authorization.",
                "Command execution requires explicit user confirmation.",
            ],
        }
