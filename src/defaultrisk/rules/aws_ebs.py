"""Rules for aws_ebs_volume and aws_instance (root block device).

Covers:
  DR-EBS-001  EBS volume encryption not enabled
"""

from __future__ import annotations

from defaultrisk.plan_loader import Resource
from defaultrisk.rules import Finding

RESOURCE_TYPES = ["aws_ebs_volume", "aws_instance"]


def match(resource: Resource) -> list[Finding]:
    if resource.resource_type == "aws_ebs_volume":
        return _check_ebs(resource)
    if resource.resource_type == "aws_instance":
        return _check_instance_root(resource)
    return []


def _check_ebs(r: Resource) -> list[Finding]:
    encrypted = r.get("encrypted")
    if encrypted:
        return []

    return [
        Finding(
            rule_id="DR-EBS-001",
            severity="high",
            resource_address=r.address,
            resource_type=r.resource_type,
            title="EBS volume encryption not enabled",
            default_value="false (unencrypted)",
            risk=(
                "Unencrypted EBS volumes store data in plaintext on disk. "
                "EBS snapshots of unencrypted volumes are also unencrypted "
                "and can be shared or copied without protection."
            ),
            remediation=_fix(r.address),
            evidence={"field": "encrypted", "effective_value": False},
        )
    ]


def _check_instance_root(r: Resource) -> list[Finding]:
    root_block = r.get("root_block_device")
    if not root_block:
        return [
            Finding(
                rule_id="DR-EBS-001",
                severity="high",
                resource_address=r.address,
                resource_type=r.resource_type,
                title="EC2 root volume encryption not configured",
                default_value="false (inherits AMI encryption, typically unencrypted)",
                risk=(
                    "The root volume inherits the encryption setting from the AMI. "
                    "Most public AMIs are unencrypted, so the instance root disk "
                    "ends up unencrypted by default."
                ),
                remediation=_fix_instance(r.address),
                evidence={"field": "root_block_device.encrypted", "omitted": True},
            )
        ]

    block = root_block[0] if isinstance(root_block, list) else root_block
    if not block.get("encrypted"):
        return [
            Finding(
                rule_id="DR-EBS-001",
                severity="high",
                resource_address=r.address,
                resource_type=r.resource_type,
                title="EC2 root volume encryption not enabled",
                default_value="false",
                risk=(
                    "The root EBS volume is not encrypted. Disk contents "
                    "including OS-level secrets and application data are "
                    "stored in plaintext."
                ),
                remediation=_fix_instance(r.address),
                evidence={"field": "root_block_device.encrypted", "value": False},
            )
        ]

    return []


def _fix(addr: str) -> str:
    return f"""\
# In {addr}, enable encryption:
resource "aws_ebs_volume" "..." {{
  encrypted  = true
  kms_key_id = aws_kms_key.ebs.arn  # optional
}}"""


def _fix_instance(addr: str) -> str:
    return f"""\
# In {addr}, encrypt the root volume:
resource "aws_instance" "..." {{
  root_block_device {{
    encrypted  = true
    kms_key_id = aws_kms_key.ebs.arn  # optional
  }}
}}"""
