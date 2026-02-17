"""Rule engine: registry, Finding model, and runner."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from defaultrisk.plan_loader import Resource


@dataclass
class Finding:
    rule_id: str
    severity: str  # critical, high, medium, low, info
    resource_address: str
    resource_type: str
    title: str
    default_value: str
    risk: str
    remediation: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "resource_address": self.resource_address,
            "resource_type": self.resource_type,
            "title": self.title,
            "default_value": self.default_value,
            "risk": self.risk,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Each rule module exposes:  RESOURCE_TYPE (str) and match(resource) -> list[Finding]
_RULE_MODULES: list[Any] = []


def _load_builtin_rules() -> None:
    if _RULE_MODULES:
        return
    from defaultrisk.rules import aws_ebs, aws_ecr, aws_iam, aws_rds, aws_s3, aws_sg

    _RULE_MODULES.extend([aws_s3, aws_sg, aws_rds, aws_ebs, aws_ecr, aws_iam])


def run_rules(resources: list[Resource]) -> list[Finding]:
    """Run every registered rule against the resource list and collect findings."""
    _load_builtin_rules()
    findings: list[Finding] = []
    for resource in resources:
        for mod in _RULE_MODULES:
            if not _type_matches(resource.resource_type, mod.RESOURCE_TYPES):
                continue
            hits = mod.match(resource)
            findings.extend(hits)
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
    return findings


def _type_matches(rtype: str, accepted: list[str]) -> bool:
    return rtype in accepted


def has_high_severity(findings: list[Finding], threshold: str = "high") -> bool:
    """Return True if any finding meets or exceeds the severity threshold."""
    cutoff = SEVERITY_ORDER.get(threshold, 1)
    return any(SEVERITY_ORDER.get(f.severity, 99) <= cutoff for f in findings)
