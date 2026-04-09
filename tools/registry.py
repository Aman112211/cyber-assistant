from __future__ import annotations

import inspect
from dataclasses import dataclass
from typing import Any, Callable

from .dns_tool import DigTool, NslookupTool
from .file_tool import BinwalkTool, StringsTool
from .hashcat_tool import HashcatTool
from .nmap_tool import NmapTool
from .packet_tool import TsharkTool
from .re_tool import ObjdumpTool, R2HelperTool
from .web_tool import BurpTool, FfufTool, GobusterTool


@dataclass
class ToolEntry:
    name: str
    aliases: list[str]
    explain_use_case: Callable[[], str]
    generate_command: Callable[..., str]
    parse_output: Callable[[str], dict[str, Any]]


class ToolRegistry:
    """Central registry for command generation, parsing, and tool hints."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolEntry] = {}
        self._aliases: dict[str, str] = {}
        self._register(NmapTool)
        self._register(TsharkTool)
        self._register(BurpTool)
        self._register(HashcatTool)
        self._register(GobusterTool)
        self._register(FfufTool)
        self._register(DigTool)
        self._register(NslookupTool)
        self._register(StringsTool)
        self._register(BinwalkTool)
        self._register(ObjdumpTool)
        self._register(R2HelperTool)

    def _register(self, tool_cls: Any) -> None:
        entry = ToolEntry(
            name=tool_cls.name,
            aliases=list(getattr(tool_cls, "aliases", [])),
            explain_use_case=tool_cls.explain_use_case,
            generate_command=tool_cls.generate_command,
            parse_output=tool_cls.parse_output,
        )
        self._tools[entry.name] = entry
        self._aliases[entry.name.lower()] = entry.name
        for alias in entry.aliases:
            self._aliases[alias.lower()] = entry.name

    def has_tool(self, tool_name: str) -> bool:
        return bool(self._resolve_name(tool_name))

    def list_tools(self) -> list[str]:
        return sorted(self._tools.keys())

    def explain_use_case(self, tool_name: str) -> str:
        resolved = self._resolve_name(tool_name)
        if not resolved:
            return "Unknown tool."
        return self._tools[resolved].explain_use_case()

    def generate_command(self, tool_name: str, **kwargs: Any) -> str:
        resolved = self._resolve_name(tool_name)
        if not resolved:
            raise ValueError(f"Unknown tool: {tool_name}")

        generator = self._tools[resolved].generate_command
        signature = inspect.signature(generator)
        accepted_kwargs = {
            key: value for key, value in kwargs.items() if key in signature.parameters
        }
        return generator(**accepted_kwargs)

    def parse_output(self, tool_name: str, output: str) -> dict[str, Any]:
        resolved = self._resolve_name(tool_name)
        if not resolved:
            return {"summary": "No parser available for unknown tool."}
        return self._tools[resolved].parse_output(output)

    def infer_tool_from_text(self, text: str) -> str | None:
        low = text.lower()
        keyword_map = [
            ("nmap", ["nmap", "port", "service scan", "recon"]),
            ("tshark", ["pcap", "packet", "wireshark", "tshark"]),
            ("gobuster", ["dir", "directory", "web content", "endpoint list"]),
            ("ffuf", ["fuzz", "vhost", "parameter fuzz"]),
            ("burpsuite", ["burp", "proxy", "repeater", "intruder"]),
            ("hashcat", ["hash", "crack", "wordlist"]),
            ("dig", ["dns", "record", "mx", "txt"]),
            ("nslookup", ["resolve", "nslookup"]),
            ("strings", ["strings", "extract text", "binary text"]),
            ("binwalk", ["firmware", "binwalk", "embedded"]),
            ("objdump", ["objdump", "disassembly", "symbols"]),
            ("r2", ["radare", "rizin", "reverse"]),
        ]

        for tool, keywords in keyword_map:
            if any(keyword in low for keyword in keywords):
                return tool

        return None

    def smart_suggestions(self, memory_context: dict[str, Any], target: str = "") -> list[str]:
        suggestions: list[str] = []
        ports_map = memory_context.get("ports", {})
        hashes = memory_context.get("hashes", [])
        findings = memory_context.get("findings", [])

        all_ports: list[str] = []
        if target and target in ports_map:
            all_ports = ports_map[target]
        else:
            for value in ports_map.values():
                all_ports.extend(value)

        if any(port.startswith("80/") or port.startswith("443/") for port in all_ports):
            suggestions.append("Web service detected; run Gobuster or ffuf next.")

        if any(port.startswith("22/") for port in all_ports):
            suggestions.append("SSH exposed; test credential reuse and weak keys if authorized.")

        if hashes:
            suggestions.append("Hashes found; attempt offline cracking with Hashcat.")

        if any("dns" in finding.lower() for finding in findings):
            suggestions.append("DNS artifacts found; enumerate TXT/MX/NS records with dig.")

        return suggestions

    def _resolve_name(self, tool_name: str) -> str | None:
        if not tool_name:
            return None
        return self._aliases.get(tool_name.lower())
