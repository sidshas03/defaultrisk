"""Rules for aws_db_instance (RDS).

Covers:
  DR-RDS-001  publicly_accessible left at default or set to true
  DR-RDS-002  storage encryption not enabled
  DR-RDS-003  backup retention period set to 0 or left at default 1 day
"""

from __future__ import annotations

from defaultrisk.plan_loader import Resource
from defaultrisk.rules import Finding

RESOURCE_TYPES = ["aws_db_instance"]


def match(resource: Resource) -> list[Finding]:
    hits: list[Finding] = []

    # DR-RDS-001: publicly_accessible
    publicly_accessible = resource.get("publicly_accessible")
    # terraform defaults this to false, but many older modules set it to true
    # or users copy-paste examples that have it on. Also flag if explicitly true.
    if publicly_accessible is True:
        hits.append(
            Finding(
                rule_id="DR-RDS-001",
                severity="critical",
                resource_address=resource.address,
                resource_type=resource.resource_type,
                title="RDS instance is publicly accessible",
                default_value="false (but often set to true in examples)",
                risk=(
                    "A publicly accessible RDS instance gets a public DNS name "
                    "that resolves to its IP. Combined with a permissive security "
                    "group, the database is directly reachable from the internet."
                ),
                remediation=_fix_public(resource.address),
                evidence={"field": "publicly_accessible", "value": True},
            )
        )

    # DR-RDS-002: storage_encrypted
    encrypted = resource.get("storage_encrypted")
    if not encrypted:
        hits.append(
            Finding(
                rule_id="DR-RDS-002",
                severity="high",
                resource_address=resource.address,
                resource_type=resource.resource_type,
                title="RDS storage encryption not enabled",
                default_value="false (unencrypted)",
                risk=(
                    "Data at rest in the RDS volume is stored in plaintext. "
                    "If someone gains access to the underlying EBS snapshots or "
                    "AWS account, the data is immediately readable."
                ),
                remediation=_fix_encryption(resource.address),
                evidence={"field": "storage_encrypted", "effective_value": False},
            )
        )

    # DR-RDS-003: backup_retention_period
    retention = resource.get("backup_retention_period")
    if retention is not None and retention < 7:
        hits.append(
            Finding(
                rule_id="DR-RDS-003",
                severity="medium",
                resource_address=resource.address,
                resource_type=resource.resource_type,
                title="RDS backup retention too short",
                default_value="1 day (or 0 if explicitly disabled)",
                risk=(
                    "A short backup window limits your ability to recover from "
                    "data corruption, accidental deletion, or ransomware. "
                    "The default 1-day retention is rarely enough for production."
                ),
                remediation=_fix_retention(resource.address),
                evidence={"field": "backup_retention_period", "value": retention},
            )
        )
    elif retention is None:
        hits.append(
            Finding(
                rule_id="DR-RDS-003",
                severity="medium",
                resource_address=resource.address,
                resource_type=resource.resource_type,
                title="RDS backup retention left at default (1 day)",
                default_value="1 day",
                risk=(
                    "The default retention of 1 day means you can only restore "
                    "to a point within the last 24 hours. For production databases "
                    "this is almost always insufficient."
                ),
                remediation=_fix_retention(resource.address),
                evidence={"field": "backup_retention_period", "omitted": True},
            )
        )

    return hits


def _fix_public(addr: str) -> str:
    return f"""\
# In {addr}, set publicly_accessible to false:
resource "aws_db_instance" "..." {{
  publicly_accessible = false
  # also ensure the db_subnet_group uses private subnets only
}}"""


def _fix_encryption(addr: str) -> str:
    return f"""\
# In {addr}, enable storage encryption:
resource "aws_db_instance" "..." {{
  storage_encrypted = true
  kms_key_id        = aws_kms_key.rds.arn  # optional: use a CMK
}}"""


def _fix_retention(addr: str) -> str:
    return f"""\
# In {addr}, increase backup retention:
resource "aws_db_instance" "..." {{
  backup_retention_period = 14  # 14 days is a reasonable baseline
}}"""
