"""Rules for aws_ecr_repository.

Covers:
  DR-ECR-001  Image scan on push not enabled
  DR-ECR-002  Image tag immutability not enabled
"""

from __future__ import annotations

from defaultrisk.plan_loader import Resource
from defaultrisk.rules import Finding

RESOURCE_TYPES = ["aws_ecr_repository"]


def match(resource: Resource) -> list[Finding]:
    hits: list[Finding] = []

    # DR-ECR-001: image_scanning_configuration.scan_on_push
    scan_conf = resource.get("image_scanning_configuration")
    scan_on_push = False
    if isinstance(scan_conf, dict):
        scan_on_push = scan_conf.get("scan_on_push", False)
    elif isinstance(scan_conf, list) and scan_conf:
        scan_on_push = scan_conf[0].get("scan_on_push", False)

    if not scan_on_push:
        hits.append(
            Finding(
                rule_id="DR-ECR-001",
                severity="medium",
                resource_address=resource.address,
                resource_type=resource.resource_type,
                title="ECR scan on push not enabled",
                default_value="false (no automatic vulnerability scanning)",
                risk=(
                    "Container images pushed to this repository are not "
                    "automatically scanned for known vulnerabilities. "
                    "A compromised base image could reach production undetected."
                ),
                remediation=_fix_scan(resource.address),
                evidence={"field": "image_scanning_configuration.scan_on_push", "value": False},
            )
        )

    # DR-ECR-002: image_tag_mutability
    mutability = resource.get("image_tag_mutability", "MUTABLE")
    if mutability == "MUTABLE":
        hits.append(
            Finding(
                rule_id="DR-ECR-002",
                severity="low",
                resource_address=resource.address,
                resource_type=resource.resource_type,
                title="ECR image tags are mutable",
                default_value="MUTABLE",
                risk=(
                    "Mutable tags mean a tag like 'latest' or 'v1.2.3' can be "
                    "overwritten with a different image. An attacker with push "
                    "access could replace a trusted tag with a backdoored image."
                ),
                remediation=_fix_immutable(resource.address),
                evidence={"field": "image_tag_mutability", "value": mutability},
            )
        )

    return hits


def _fix_scan(addr: str) -> str:
    return f"""\
# In {addr}, enable scan on push:
resource "aws_ecr_repository" "..." {{
  image_scanning_configuration {{
    scan_on_push = true
  }}
}}"""


def _fix_immutable(addr: str) -> str:
    return f"""\
# In {addr}, make tags immutable:
resource "aws_ecr_repository" "..." {{
  image_tag_mutability = "IMMUTABLE"
}}"""
