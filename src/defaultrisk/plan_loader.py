"""Load and normalise Terraform plan JSON into a flat resource list."""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class Resource:
    address: str
    resource_type: str
    name: str
    provider: str
    values: dict[str, Any] = field(default_factory=dict)
    action: str = "create"

    def get(self, key: str, default: Any = None) -> Any:
        return self.values.get(key, default)

    def has_key(self, key: str) -> bool:
        return key in self.values and self.values[key] is not None


def _extract_resources_from_module(module: dict, prefix: str = "") -> list[dict]:
    """Walk through a module and its children, collecting every resource entry."""
    resources = []
    for res in module.get("resources", []):
        resources.append(res)
    for name, child in module.get("child_modules", {}).items() if isinstance(
        module.get("child_modules"), dict
    ) else []:
        resources.extend(_extract_resources_from_module(child, prefix=f"{prefix}{name}."))

    # child_modules can also be a list (depends on terraform version)
    if isinstance(module.get("child_modules"), list):
        for child in module["child_modules"]:
            child_prefix = child.get("address", "")
            resources.extend(_extract_resources_from_module(child, prefix=f"{child_prefix}."))

    return resources


def _resources_from_planned_values(plan: dict) -> list[Resource]:
    root = plan.get("planned_values", {}).get("root_module", {})
    raw = _extract_resources_from_module(root)
    out = []
    for r in raw:
        out.append(
            Resource(
                address=r.get("address", "unknown"),
                resource_type=r.get("type", ""),
                name=r.get("name", ""),
                provider=r.get("provider_name", ""),
                values=r.get("values", {}),
            )
        )
    return out


def _resources_from_changes(plan: dict) -> list[Resource]:
    out = []
    for change in plan.get("resource_changes", []):
        actions = change.get("change", {}).get("actions", [])
        if "delete" in actions and "create" not in actions:
            continue
        after = change.get("change", {}).get("after", {}) or {}
        out.append(
            Resource(
                address=change.get("address", "unknown"),
                resource_type=change.get("type", ""),
                name=change.get("name", ""),
                provider=change.get("provider_name", ""),
                values=after,
                action=actions[0] if actions else "unknown",
            )
        )
    return out


def load_plan(path: str | Path) -> list[Resource]:
    """Read a terraform show -json file and return a list of Resource objects.

    Tries resource_changes first (richer data), falls back to planned_values.
    """
    path = Path(path)
    if not path.exists():
        print(f"error: plan file not found: {path}", file=sys.stderr)
        sys.exit(2)

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"error: invalid JSON in {path}: {exc}", file=sys.stderr)
        sys.exit(2)

    resources = _resources_from_changes(data)
    if not resources:
        resources = _resources_from_planned_values(data)

    return resources
