"""Rules for aws_s3_bucket and related resources.

Covers:
  DR-S3-001  Public access block not configured
  DR-S3-002  Server-side encryption not enabled
  DR-S3-003  Versioning not enabled
  DR-S3-004  Access logging not configured
"""

from __future__ import annotations

from defaultrisk.plan_loader import Resource
from defaultrisk.rules import Finding

RESOURCE_TYPES = [
    "aws_s3_bucket",
    "aws_s3_bucket_public_access_block",
    "aws_s3_bucket_server_side_encryption_configuration",
    "aws_s3_bucket_versioning",
    "aws_s3_bucket_logging",
]

# Track companion resources seen during a scan so we can detect omissions
# on the bucket itself. Cleared per-run by the engine.
_companion_addresses: dict[str, set[str]] = {}


def match(resource: Resource) -> list[Finding]:
    findings: list[Finding] = []

    if resource.resource_type == "aws_s3_bucket":
        findings.extend(_check_bucket(resource))

    return findings


def _check_bucket(r: Resource) -> list[Finding]:
    hits: list[Finding] = []

    # DR-S3-001: public access block
    # In older AWS provider versions, these fields lived on the bucket resource.
    # In v4+, they moved to aws_s3_bucket_public_access_block.
    # Either way, if none of the four flags are set, the bucket inherits open defaults.
    pab_keys = [
        "block_public_acls",
        "block_public_policy",
        "ignore_public_acls",
        "restrict_public_buckets",
    ]
    pab_set = any(r.has_key(k) and r.get(k) is True for k in pab_keys)
    if not pab_set:
        hits.append(
            Finding(
                rule_id="DR-S3-001",
                severity="high",
                resource_address=r.address,
                resource_type=r.resource_type,
                title="S3 public access block not configured",
                default_value="all four flags default to false (public access allowed)",
                risk=(
                    "Without an explicit public access block, the bucket can be made "
                    "publicly readable or writable through ACLs or bucket policies. "
                    "This is the number one cause of S3 data leaks."
                ),
                remediation=_remediation_public_access(r.address),
                evidence={
                    "omitted_fields": pab_keys,
                    "effective_defaults": {k: False for k in pab_keys},
                },
            )
        )

    # DR-S3-002: encryption
    sse = r.get("server_side_encryption_configuration")
    if not sse:
        hits.append(
            Finding(
                rule_id="DR-S3-002",
                severity="high",
                resource_address=r.address,
                resource_type=r.resource_type,
                title="S3 server-side encryption not configured",
                default_value="no encryption (SSE disabled unless account-level default set)",
                risk=(
                    "Objects stored without encryption are readable to anyone "
                    "who gains access to the underlying storage. Since Jan 2023, "
                    "AWS encrypts new objects with SSE-S3 by default, but older "
                    "buckets and explicit 'none' settings are still common."
                ),
                remediation=_remediation_encryption(r.address),
                evidence={"omitted_field": "server_side_encryption_configuration"},
            )
        )

    # DR-S3-003: versioning
    versioning = r.get("versioning")
    versioning_enabled = False
    if isinstance(versioning, list) and versioning:
        versioning_enabled = versioning[0].get("enabled", False)
    elif isinstance(versioning, dict):
        versioning_enabled = versioning.get("enabled", False)

    if not versioning_enabled:
        hits.append(
            Finding(
                rule_id="DR-S3-003",
                severity="medium",
                resource_address=r.address,
                resource_type=r.resource_type,
                title="S3 versioning not enabled",
                default_value="versioning disabled",
                risk=(
                    "Without versioning, deleted or overwritten objects cannot be "
                    "recovered. Ransomware attacks on S3 specifically target "
                    "buckets with versioning off."
                ),
                remediation=_remediation_versioning(r.address),
                evidence={"omitted_field": "versioning", "effective_default": "disabled"},
            )
        )

    # DR-S3-004: access logging
    logging_conf = r.get("logging")
    if not logging_conf:
        hits.append(
            Finding(
                rule_id="DR-S3-004",
                severity="medium",
                resource_address=r.address,
                resource_type=r.resource_type,
                title="S3 access logging not configured",
                default_value="logging disabled",
                risk=(
                    "Without access logging you have no audit trail of who "
                    "accessed or modified objects. Incident response becomes "
                    "guesswork."
                ),
                remediation=_remediation_logging(r.address),
                evidence={"omitted_field": "logging", "effective_default": "disabled"},
            )
        )

    return hits


def _remediation_public_access(addr: str) -> str:
    bucket_ref = addr.replace("aws_s3_bucket.", "")
    return f"""\
resource "aws_s3_bucket_public_access_block" "{bucket_ref}" {{
  bucket = {addr}.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}}"""


def _remediation_encryption(addr: str) -> str:
    bucket_ref = addr.replace("aws_s3_bucket.", "")
    return f"""\
resource "aws_s3_bucket_server_side_encryption_configuration" "{bucket_ref}" {{
  bucket = {addr}.id

  rule {{
    apply_server_side_encryption_by_default {{
      sse_algorithm = "aws:kms"
    }}
  }}
}}"""


def _remediation_versioning(addr: str) -> str:
    bucket_ref = addr.replace("aws_s3_bucket.", "")
    return f"""\
resource "aws_s3_bucket_versioning" "{bucket_ref}" {{
  bucket = {addr}.id

  versioning_configuration {{
    status = "Enabled"
  }}
}}"""


def _remediation_logging(addr: str) -> str:
    bucket_ref = addr.replace("aws_s3_bucket.", "")
    return f"""\
resource "aws_s3_bucket_logging" "{bucket_ref}" {{
  bucket        = {addr}.id
  target_bucket = aws_s3_bucket.log_bucket.id
  target_prefix = "s3-access-logs/{bucket_ref}/"
}}"""
