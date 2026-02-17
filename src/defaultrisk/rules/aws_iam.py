"""Rules for aws_iam_policy and aws_iam_role_policy (inline).

Covers:
  DR-IAM-001  Wildcard action with wildcard resource ("Effect Allow *:*")
  DR-IAM-002  iam:PassRole on * (privilege escalation vector)
"""

from __future__ import annotations

import json
from typing import Any

from defaultrisk.plan_loader import Resource
from defaultrisk.rules import Finding

RESOURCE_TYPES = ["aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy"]


def match(resource: Resource) -> list[Finding]:
    policy_doc = resource.get("policy")
    if policy_doc is None:
        return []

    # policy can be a JSON string or already parsed dict
    if isinstance(policy_doc, str):
        try:
            policy_doc = json.loads(policy_doc)
        except (json.JSONDecodeError, TypeError):
            return []

    if not isinstance(policy_doc, dict):
        return []

    statements = policy_doc.get("Statement") or policy_doc.get("statement") or []
    if isinstance(statements, dict):
        statements = [statements]

    hits: list[Finding] = []
    for stmt in statements:
        hits.extend(_check_statement(resource, stmt))
    return hits


def _check_statement(resource: Resource, stmt: dict[str, Any]) -> list[Finding]:
    hits: list[Finding] = []
    effect = stmt.get("Effect", stmt.get("effect", ""))
    if effect.lower() != "allow":
        return hits

    actions = _as_list(stmt.get("Action", stmt.get("action", [])))
    resources = _as_list(stmt.get("Resource", stmt.get("resource", [])))

    has_wildcard_action = "*" in actions
    has_wildcard_resource = "*" in resources

    # DR-IAM-001: full wildcard
    if has_wildcard_action and has_wildcard_resource:
        hits.append(
            Finding(
                rule_id="DR-IAM-001",
                severity="critical",
                resource_address=resource.address,
                resource_type=resource.resource_type,
                title="IAM policy grants full wildcard access (Action:* Resource:*)",
                default_value="n/a (explicitly configured, but frequently copied from examples)",
                risk=(
                    "This policy is effectively AdministratorAccess. Any principal "
                    "with this policy can do anything in the AWS account — create "
                    "resources, read all data, modify IAM, delete everything."
                ),
                remediation=_fix_wildcard(resource.address),
                evidence={"actions": actions, "resources": resources},
            )
        )

    # DR-IAM-002: iam:PassRole on *
    passrole_actions = [a for a in actions if _matches_action(a, "iam:PassRole")]
    if passrole_actions and has_wildcard_resource:
        hits.append(
            Finding(
                rule_id="DR-IAM-002",
                severity="high",
                resource_address=resource.address,
                resource_type=resource.resource_type,
                title="IAM policy allows iam:PassRole on all resources",
                default_value="n/a",
                risk=(
                    "iam:PassRole on * lets the principal attach any IAM role to "
                    "any service. This is a well-known privilege escalation path — "
                    "an attacker can create a Lambda with an admin role, for example."
                ),
                remediation=_fix_passrole(resource.address),
                evidence={"actions": passrole_actions, "resources": resources},
            )
        )

    return hits


def _matches_action(action: str, target: str) -> bool:
    if action == "*":
        return True
    return action.lower() == target.lower()


def _as_list(val: Any) -> list:
    if isinstance(val, list):
        return val
    return [val]


def _fix_wildcard(addr: str) -> str:
    return f"""\
# In {addr}, replace the wildcard policy with least-privilege.
# List only the specific actions and resource ARNs required.
# Example:
data "aws_iam_policy_document" "scoped" {{
  statement {{
    effect    = "Allow"
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["arn:aws:s3:::my-bucket/*"]
  }}
}}"""


def _fix_passrole(addr: str) -> str:
    return f"""\
# In {addr}, scope iam:PassRole to specific roles:
statement {{
  effect    = "Allow"
  actions   = ["iam:PassRole"]
  resources = [
    "arn:aws:iam::123456789012:role/specific-lambda-role"
  ]
  condition {{
    test     = "StringEquals"
    variable = "iam:PassedToService"
    values   = ["lambda.amazonaws.com"]
  }}
}}"""
