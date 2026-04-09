from __future__ import annotations

import json
from pathlib import Path
from typing import Any


class MemoryStore:
    """JSON-backed memory for approved targets and discovered artifacts."""

    def __init__(self, file_path: str) -> None:
        self.file_path = Path(file_path)
        self.file_path.parent.mkdir(parents=True, exist_ok=True)
        self.data = self._load()

    def _default_data(self) -> dict[str, Any]:
        return {
            "approved_targets": [],
            "history": [],
            "artifacts": {
                "ports": {},
                "services": {},
                "credentials": [],
                "hashes": [],
                "findings": [],
            },
            "last_plan": [],
        }

    def _load(self) -> dict[str, Any]:
        if not self.file_path.exists():
            data = self._default_data()
            self._save(data)
            return data

        try:
            with self.file_path.open("r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (json.JSONDecodeError, OSError):
            data = self._default_data()
            self._save(data)
            return data

        merged = self._default_data()
        merged.update(data)
        merged_artifacts = merged["artifacts"]
        if isinstance(data.get("artifacts"), dict):
            merged_artifacts.update(data["artifacts"])
        merged["artifacts"] = merged_artifacts
        return merged

    def _save(self, data: dict[str, Any] | None = None) -> None:
        to_write = data if data is not None else self.data
        with self.file_path.open("w", encoding="utf-8") as handle:
            json.dump(to_write, handle, indent=2)

    def save(self) -> None:
        self._save()

    def get_approved_targets(self) -> set[str]:
        return set(self.data.get("approved_targets", []))

    def add_approved_target(self, target: str) -> None:
        if not target:
            return
        approved = self.get_approved_targets()
        approved.add(target)
        self.data["approved_targets"] = sorted(approved)
        self.save()

    def set_last_plan(self, steps: list[dict[str, Any]]) -> None:
        self.data["last_plan"] = steps
        self.save()

    def get_last_plan(self) -> list[dict[str, Any]]:
        return self.data.get("last_plan", [])

    def add_history(self, entry: dict[str, Any]) -> None:
        history = self.data.setdefault("history", [])
        history.append(entry)
        self.data["history"] = history[-200:]
        self.save()

    def add_finding(self, finding: str) -> None:
        if not finding:
            return
        findings = self.data.setdefault("artifacts", {}).setdefault("findings", [])
        if finding not in findings:
            findings.append(finding)
            self.save()

    def add_hash(self, hash_value: str) -> None:
        if not hash_value:
            return
        hashes = self.data.setdefault("artifacts", {}).setdefault("hashes", [])
        if hash_value not in hashes:
            hashes.append(hash_value)
            self.save()

    def add_credential(self, credential: str) -> None:
        if not credential:
            return
        credentials = self.data.setdefault("artifacts", {}).setdefault("credentials", [])
        if credential not in credentials:
            credentials.append(credential)
            self.save()

    def record_ports(self, target: str, ports: list[dict[str, Any]]) -> None:
        if not target or not ports:
            return

        ports_map = self.data.setdefault("artifacts", {}).setdefault("ports", {})
        services_map = self.data.setdefault("artifacts", {}).setdefault("services", {})

        target_ports = ports_map.setdefault(target, [])
        target_services = services_map.setdefault(target, [])

        for item in ports:
            port_proto = f"{item.get('port')}/{item.get('protocol', 'tcp')}"
            service = item.get("service", "unknown")
            if port_proto not in target_ports:
                target_ports.append(port_proto)
            if service not in target_services:
                target_services.append(service)

        ports_map[target] = sorted(target_ports)
        services_map[target] = sorted(target_services)
        self.save()

    def get_context(self) -> dict[str, Any]:
        artifacts = self.data.get("artifacts", {})
        return {
            "approved_targets": list(self.get_approved_targets()),
            "ports": artifacts.get("ports", {}),
            "services": artifacts.get("services", {}),
            "hashes": artifacts.get("hashes", []),
            "credentials": artifacts.get("credentials", []),
            "findings": artifacts.get("findings", []),
            "last_plan": self.get_last_plan(),
        }
