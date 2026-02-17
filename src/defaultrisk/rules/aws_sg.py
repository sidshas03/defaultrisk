"""Rules for aws_security_group and aws_security_group_rule.

Covers:
  DR-SG-001  Unrestricted SSH access (port 22) from 0.0.0.0/0
  DR-SG-002  Unrestricted RDP access (port 3389) from 0.0.0.0/0
  DR-SG-003  Unrestricted ingress on all ports from 0.0.0.0/0
"""

from __future__ import annotations

from defaultrisk.plan_loader import Resource
from defaultrisk.rules import Finding

RESOURCE_TYPES = ["aws_security_group", "aws_security_group_rule"]

_OPEN_CIDRS = {"0.0.0.0/0", "::/0"}

_PORT_RULES = [
    {
        "rule_id": "DR-SG-001",
        "port": 22,
        "service": "SSH",
        "severity": "critical",
    },
    {
        "rule_id": "DR-SG-002",
        "port": 3389,
        "service": "RDP",
        "severity": "critical",
    },
]


def match(resource: Resource) -> list[Finding]:
    if resource.resource_type == "aws_security_group":
        return _check_sg(resource)
    if resource.resource_type == "aws_security_group_rule":
        return _check_sg_rule(resource)
    return []


def _check_sg(r: Resource) -> list[Finding]:
    hits: list[Finding] = []
    ingress_blocks = r.get("ingress") or []
    if not isinstance(ingress_blocks, list):
        return hits

    for block in ingress_blocks:
        hits.extend(_evaluate_ingress(r, block))

    return hits


def _check_sg_rule(r: Resource) -> list[Finding]:
    if r.get("type") != "ingress":
        return []
    block = {
        "from_port": r.get("from_port"),
        "to_port": r.get("to_port"),
        "protocol": r.get("protocol"),
        "cidr_blocks": r.get("cidr_blocks", []),
        "ipv6_cidr_blocks": r.get("ipv6_cidr_blocks", []),
    }
    return _evaluate_ingress(r, block)


def _evaluate_ingress(r: Resource, block: dict) -> list[Finding]:
    hits: list[Finding] = []
    cidrs = set(block.get("cidr_blocks") or []) | set(block.get("ipv6_cidr_blocks") or [])
    if not cidrs & _OPEN_CIDRS:
        return hits

    from_port = block.get("from_port")
    to_port = block.get("to_port")
    protocol = str(block.get("protocol", "")).lower()

    # all-traffic rule: protocol -1 or from/to 0-65535
    all_traffic = (
        protocol == "-1"
        or (from_port == 0 and to_port == 65535)
        or (from_port == 0 and to_port == 0 and protocol in ("-1", "all"))
    )

    if all_traffic:
        hits.append(
            Finding(
                rule_id="DR-SG-003",
                severity="critical",
                resource_address=r.address,
                resource_type=r.resource_type,
                title="Security group allows unrestricted ingress on ALL ports",
                default_value="no restriction (0.0.0.0/0 all ports)",
                risk=(
                    "Every port on every instance attached to this security group "
                    "is reachable from the entire internet. This is almost never "
                    "what you want."
                ),
                remediation=_remediation_restrict(r.address, "all"),
                evidence={
                    "open_cidrs": sorted(cidrs & _OPEN_CIDRS),
                    "protocol": protocol,
                    "port_range": f"{from_port}-{to_port}",
                },
            )
        )
        return hits

    for rule_def in _PORT_RULES:
        port = rule_def["port"]
        if from_port is not None and to_port is not None:
            if from_port <= port <= to_port:
                hits.append(
                    Finding(
                        rule_id=rule_def["rule_id"],
                        severity=rule_def["severity"],
                        resource_address=r.address,
                        resource_type=r.resource_type,
                        title=(
                            f"Security group allows unrestricted "
                            f"{rule_def['service']} (port {port}) from the internet"
                        ),
                        default_value=f"0.0.0.0/0 on port {port}",
                        risk=(
                            f"Port {port} ({rule_def['service']}) is open to the "
                            f"entire internet. Brute-force and exploitation attempts "
                            f"will hit this within minutes of deployment."
                        ),
                        remediation=_remediation_restrict(r.address, str(port)),
                        evidence={
                            "open_cidrs": sorted(cidrs & _OPEN_CIDRS),
                            "port": port,
                        },
                    )
                )

    return hits


def _remediation_restrict(addr: str, port: str) -> str:
    if port == "all":
        return f"""\
# Remove the 0.0.0.0/0 ingress rule from {addr}.
# Replace with specific CIDR ranges for only the ports you need.
# Example: allow HTTPS only from your office IP.
ingress {{
  from_port   = 443
  to_port     = 443
  protocol    = "tcp"
  cidr_blocks = ["<YOUR_OFFICE_CIDR>/32"]
}}"""
    return f"""\
# Restrict port {port} in {addr} to known source IPs.
ingress {{
  from_port   = {port}
  to_port     = {port}
  protocol    = "tcp"
  cidr_blocks = ["<YOUR_TRUSTED_CIDR>/32"]
}}"""
