from __future__ import annotations

import argparse
import json
from typing import Any

from core.model_settings import (
    apply_runtime_model_environment,
    check_ollama_model_available,
    load_model_settings,
    set_embedding_model_assignment,
    set_role_model_assignment,
)
from core.orchestrator import CyberAssistant


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Multi-agent AI cybersecurity assistant for CTF and authorized lab environments."
    )
    parser.add_argument(
        "--memory-file",
        default="memory/memory.json",
        help="Path to persistent memory JSON file.",
    )
    parser.add_argument(
        "--model-vars-file",
        default="model_vars.py",
        help="Path to Python file containing model role variables.",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Auto-confirm command execution prompts.",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Disable prompts (commands requiring confirmations will be blocked).",
    )
    parser.add_argument(
        "--no-models",
        action="store_true",
        help="Disable all model calls and use deterministic fallback logic.",
    )
    parser.add_argument(
        "--planner-model",
        default="",
        help="Override planner model name.",
    )
    parser.add_argument(
        "--coder-model",
        default="",
        help="Override coder model name.",
    )
    parser.add_argument(
        "--analyst-model",
        default="",
        help="Override analyst model name.",
    )
    parser.add_argument(
        "--redteam-model",
        default="",
        help="Override red-team model name.",
    )

    subparsers = parser.add_subparsers(dest="mode", required=True)

    ask_parser = subparsers.add_parser("ask", help="Ask what to do next for a challenge.")
    ask_parser.add_argument("question", help="Challenge question or objective.")
    ask_parser.add_argument("--target", default="", help="Optional target host/IP/domain.")

    plan_parser = subparsers.add_parser("plan", help="Generate and display a tactical plan.")
    plan_parser.add_argument("question", help="Challenge objective.")
    plan_parser.add_argument("--target", default="", help="Optional target host/IP/domain.")

    run_parser = subparsers.add_parser("run", help="Run one command or one tool-driven step.")
    run_parser.add_argument("--cmd", default="", help="Raw shell command to execute.")
    run_parser.add_argument("--tool", default="", help="Tool name for parser-aware execution.")
    run_parser.add_argument("--target", default="", help="Target or file path for tool step.")
    run_parser.add_argument("--profile", default="default", help="Tool profile (example: nmap).")
    run_parser.add_argument("--wordlist", default="wordlists/common.txt", help="Wordlist path.")
    run_parser.add_argument("--hash-file", default="hashes.txt", help="Hash input file.")
    run_parser.add_argument("--hash-mode", type=int, default=0, help="Hashcat mode id.")
    run_parser.add_argument("--attack-mode", type=int, default=0, help="Hashcat attack mode.")
    run_parser.add_argument("--capture-file", default="capture.pcap", help="PCAP file path for tshark.")
    run_parser.add_argument("--display-filter", default="", help="tshark display filter.")
    run_parser.add_argument("--file-path", default="challenge.bin", help="Generic file path for artifact tools.")
    run_parser.add_argument("--record-type", default="ANY", help="DNS record type for dig.")

    auto_parser = subparsers.add_parser("auto", help="Run plan -> execute -> analyze pipeline.")
    auto_parser.add_argument("question", help="Challenge objective.")
    auto_parser.add_argument("--target", default="", help="Optional target host/IP/domain.")
    auto_parser.add_argument("--max-steps", type=int, default=4, help="Maximum steps to run.")
    auto_parser.add_argument(
        "--recon",
        action="store_true",
        help="Enable auto-recon profile: nmap -> web enum sequence.",
    )

    approve_parser = subparsers.add_parser(
        "approve", help="Approve a target explicitly before execution."
    )
    approve_parser.add_argument("target", help="Target host/IP/domain to approve.")

    subparsers.add_parser("models", help="Show model readiness/availability status.")

    assign_parser = subparsers.add_parser(
        "assign",
        help="Persistently assign a model to a role (or embedding) in the model vars file.",
    )
    assign_parser.add_argument(
        "--role",
        required=True,
        choices=["planner", "coder", "analyst", "redteam", "embedding"],
        help="Role to update.",
    )
    assign_parser.add_argument(
        "--model",
        required=True,
        help="Exact local model name to assign.",
    )

    return parser


def print_plan(plan: dict[str, Any]) -> None:
    print("\n=== PLAN ===")
    print(f"Goal: {plan.get('goal', '')}")
    for note in plan.get("safety_notes", []):
        print(f"Safety: {note}")

    print("\nSteps:")
    for step in plan.get("steps", []):
        print(
            f"  [{step.get('id', '?')}] {step.get('description', '')} | "
            f"tool={step.get('tool', '')} | target={step.get('target', '')}"
        )


def print_ask_response(response: dict[str, Any]) -> None:
    print_plan(response.get("plan", {}))

    print("\n=== RED TEAM IDEAS ===")
    for idea in response.get("redteam_ideas", []):
        print(f"- {idea}")

    print("\n=== SMART SUGGESTIONS ===")
    suggestions = response.get("smart_suggestions", [])
    if suggestions:
        for item in suggestions:
            print(f"- {item}")
    else:
        print("- No memory-driven suggestions yet.")

    print("\n=== COMMAND PREVIEWS ===")
    for item in response.get("command_previews", []):
        print(
            f"- Step {item.get('step_id')}: tool={item.get('tool', '')}, "
            f"command={item.get('command', '') or '<none>'}"
        )
        if item.get("message"):
            print(f"  Note: {item.get('message')}")


def build_step_from_run_args(args: argparse.Namespace) -> dict[str, Any]:
    return {
        "id": 1,
        "description": f"Manual run step for {args.tool}",
        "tool": args.tool,
        "target": args.target,
        "profile": args.profile,
        "wordlist": args.wordlist,
        "hash_file": args.hash_file,
        "hash_mode": args.hash_mode,
        "attack_mode": args.attack_mode,
        "capture_file": args.capture_file,
        "display_filter": args.display_filter,
        "file_path": args.file_path,
        "record_type": args.record_type,
    }


def print_run_result(payload: dict[str, Any]) -> None:
    execution = payload.get("execution", {})
    analysis = payload.get("analysis", {})

    print("\n=== EXECUTION ===")
    print(json.dumps(execution, indent=2))

    print("\n=== ANALYSIS ===")
    print(json.dumps(analysis, indent=2))


def print_auto_result(payload: dict[str, Any]) -> None:
    print_plan(payload.get("plan", {}))
    print("\n=== PIPELINE RESULTS ===")

    for item in payload.get("results", []):
        step = item.get("step", {})
        action = item.get("action", {})
        analysis = item.get("analysis", {})
        print(
            f"\nStep {step.get('id', '?')}: {step.get('description', '')}\n"
            f"Tool: {action.get('tool', '')}\n"
            f"Command: {action.get('command', '') or '<none>'}\n"
            f"Summary: {analysis.get('summary', '')}"
        )
        for finding in analysis.get("findings", [])[:4]:
            print(f"- Finding: {finding}")
        for nxt in analysis.get("next_steps", [])[:3]:
            print(f"- Next: {nxt}")
        if item.get("planner_next"):
            print(f"- Planner hint: {item.get('planner_next')}")

    print("\n=== SMART SUGGESTIONS ===")
    for suggestion in payload.get("smart_suggestions", []):
        print(f"- {suggestion}")


def print_model_status(
    status: dict[str, dict[str, Any]],
    embedding_status: dict[str, Any] | None = None,
) -> None:
    print("\n=== MODEL STATUS ===")
    for role, details in status.items():
        print(
            f"{role}: enabled={details.get('enabled')} "
            f"available={details.get('available')} "
            f"provider={details.get('provider')} "
            f"model={details.get('model') or '<unset>'} "
            f"reason={details.get('reason')}"
        )

    if embedding_status:
        print(
            f"embedding: enabled={embedding_status.get('enabled')} "
            f"available={embedding_status.get('available')} "
            f"provider={embedding_status.get('provider')} "
            f"model={embedding_status.get('model') or '<unset>'} "
            f"reason={embedding_status.get('reason')}"
        )


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.mode == "assign":
        try:
            if args.role == "embedding":
                updated = set_embedding_model_assignment(
                    settings_file=args.model_vars_file,
                    model_name=args.model,
                )
                print(
                    f"Updated embedding model in {args.model_vars_file}: "
                    f"{updated.embedding_model}"
                )
            else:
                updated = set_role_model_assignment(
                    settings_file=args.model_vars_file,
                    role=args.role,
                    model_name=args.model,
                )
                print(
                    f"Updated {args.role} model in {args.model_vars_file}: "
                    f"{updated.models.get(args.role)}"
                )
        except ValueError as exc:
            parser.error(str(exc))

        print("Run 'python main.py models' to verify availability.")
        return

    settings = load_model_settings(args.model_vars_file)
    apply_runtime_model_environment(settings)

    if settings.load_error:
        print(
            f"Warning: could not load model vars file '{args.model_vars_file}'. "
            f"Using defaults. Error: {settings.load_error}"
        )

    assistant = CyberAssistant(
        memory_file=args.memory_file,
        interactive=not args.non_interactive,
        auto_confirm=args.yes,
        enable_models=False if args.no_models else settings.enable_models,
        planner_model=args.planner_model or settings.models.get("planner"),
        coder_model=args.coder_model or settings.models.get("coder"),
        analyst_model=args.analyst_model or settings.models.get("analyst"),
        redteam_model=args.redteam_model or settings.models.get("redteam"),
    )

    if args.mode == "models":
        models_enabled = (not args.no_models) and settings.enable_models
        if not models_enabled:
            embedding_status = {
                "enabled": False,
                "available": False,
                "provider": settings.provider,
                "model": settings.embedding_model,
                "reason": "disabled",
            }
        else:
            available, reason = check_ollama_model_available(
                model_name=settings.embedding_model,
                ollama_bin=settings.ollama_bin,
            )
            embedding_status = {
                "enabled": True,
                "available": available,
                "provider": settings.provider,
                "model": settings.embedding_model,
                "reason": reason,
            }

        print_model_status(assistant.get_model_status(), embedding_status=embedding_status)
        return

    if args.mode == "approve":
        assistant.memory.add_approved_target(args.target)
        print(f"Approved target: {args.target}")
        return

    if args.mode == "ask":
        response = assistant.ask(question=args.question, target=args.target)
        print_ask_response(response)
        return

    if args.mode == "plan":
        plan = assistant.plan(question=args.question, target=args.target)
        print_plan(plan)
        return

    if args.mode == "run":
        if args.cmd:
            payload = assistant.run_command(
                command=args.cmd,
                tool_name=args.tool,
                target=args.target,
                retry_limit=1,
            )
            print_run_result(payload)
            return

        if not args.tool:
            parser.error("run mode requires either --cmd or --tool")

        step = build_step_from_run_args(args)
        payload = assistant.run_plan_step(step=step, default_target=args.target, retry_limit=1)
        print_run_result({"execution": payload.get("execution", {}), "analysis": payload.get("analysis", {})})
        return

    if args.mode == "auto":
        payload = assistant.auto(
            question=args.question,
            target=args.target,
            max_steps=max(1, args.max_steps),
            recon=args.recon,
        )
        print_auto_result(payload)
        return


if __name__ == "__main__":
    main()
