"""Smoke tests: make sure the tool runs end-to-end without crashing
and produces expected findings on the example plans."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from defaultrisk.plan_loader import Resource, load_plan
from defaultrisk.report import render_json, render_sarif, render_console
from defaultrisk.rules import Finding, run_rules, has_high_severity

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
PLANS = EXAMPLES / "plans"
EXPECTED = EXAMPLES / "expected"


class TestPlanLoader:
    def test_loads_s3_plan(self):
        resources = load_plan(PLANS / "insecure_s3.plan.json")
        assert len(resources) == 1
        assert resources[0].resource_type == "aws_s3_bucket"
        assert resources[0].address == "aws_s3_bucket.customer_uploads"

    def test_loads_sg_plan(self):
        resources = load_plan(PLANS / "insecure_sg.plan.json")
        assert len(resources) == 1
        assert resources[0].resource_type == "aws_security_group"

    def test_resource_get(self):
        r = Resource(
            address="test",
            resource_type="test",
            name="test",
            provider="test",
            values={"key": "value", "empty": None},
        )
        assert r.get("key") == "value"
        assert r.get("missing") is None
        assert r.get("missing", "default") == "default"
        assert r.has_key("key") is True
        assert r.has_key("empty") is False
        assert r.has_key("missing") is False


class TestS3Rules:
    def test_insecure_s3_findings_count(self):
        resources = load_plan(PLANS / "insecure_s3.plan.json")
        findings = run_rules(resources)
        assert len(findings) == 4

    def test_insecure_s3_rule_ids(self):
        resources = load_plan(PLANS / "insecure_s3.plan.json")
        findings = run_rules(resources)
        rule_ids = {f.rule_id for f in findings}
        assert rule_ids == {"DR-S3-001", "DR-S3-002", "DR-S3-003", "DR-S3-004"}

    def test_insecure_s3_severities(self):
        resources = load_plan(PLANS / "insecure_s3.plan.json")
        findings = run_rules(resources)
        sevs = {f.rule_id: f.severity for f in findings}
        assert sevs["DR-S3-001"] == "high"
        assert sevs["DR-S3-002"] == "high"
        assert sevs["DR-S3-003"] == "medium"
        assert sevs["DR-S3-004"] == "medium"

    def test_secure_s3_no_findings(self):
        r = Resource(
            address="aws_s3_bucket.secure",
            resource_type="aws_s3_bucket",
            name="secure",
            provider="registry.terraform.io/hashicorp/aws",
            values={
                "block_public_acls": True,
                "block_public_policy": True,
                "ignore_public_acls": True,
                "restrict_public_buckets": True,
                "server_side_encryption_configuration": {"rule": {}},
                "versioning": [{"enabled": True}],
                "logging": {"target_bucket": "logs"},
            },
        )
        findings = run_rules([r])
        assert len(findings) == 0


class TestSGRules:
    def test_insecure_sg_findings_count(self):
        resources = load_plan(PLANS / "insecure_sg.plan.json")
        findings = run_rules(resources)
        # SSH rule + all-ports rule (all-ports triggers first on second block,
        # SSH triggers on first block)
        assert len(findings) >= 2

    def test_insecure_sg_has_ssh_finding(self):
        resources = load_plan(PLANS / "insecure_sg.plan.json")
        findings = run_rules(resources)
        rule_ids = {f.rule_id for f in findings}
        assert "DR-SG-001" in rule_ids

    def test_insecure_sg_all_critical(self):
        resources = load_plan(PLANS / "insecure_sg.plan.json")
        findings = run_rules(resources)
        assert all(f.severity == "critical" for f in findings)

    def test_restricted_sg_no_findings(self):
        r = Resource(
            address="aws_security_group.locked",
            resource_type="aws_security_group",
            name="locked",
            provider="registry.terraform.io/hashicorp/aws",
            values={
                "ingress": [
                    {
                        "from_port": 443,
                        "to_port": 443,
                        "protocol": "tcp",
                        "cidr_blocks": ["10.0.0.0/8"],
                        "ipv6_cidr_blocks": [],
                    }
                ],
            },
        )
        findings = run_rules([r])
        assert len(findings) == 0


class TestRDSRules:
    def test_public_rds(self):
        r = Resource(
            address="aws_db_instance.main",
            resource_type="aws_db_instance",
            name="main",
            provider="aws",
            values={"publicly_accessible": True, "storage_encrypted": False},
        )
        findings = run_rules([r])
        rule_ids = {f.rule_id for f in findings}
        assert "DR-RDS-001" in rule_ids
        assert "DR-RDS-002" in rule_ids

    def test_secure_rds(self):
        r = Resource(
            address="aws_db_instance.safe",
            resource_type="aws_db_instance",
            name="safe",
            provider="aws",
            values={
                "publicly_accessible": False,
                "storage_encrypted": True,
                "backup_retention_period": 14,
            },
        )
        findings = run_rules([r])
        assert len(findings) == 0


class TestIAMRules:
    def test_wildcard_policy(self):
        r = Resource(
            address="aws_iam_policy.admin",
            resource_type="aws_iam_policy",
            name="admin",
            provider="aws",
            values={
                "policy": json.dumps({
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": "*",
                            "Resource": "*",
                        }
                    ],
                })
            },
        )
        findings = run_rules([r])
        rule_ids = {f.rule_id for f in findings}
        assert "DR-IAM-001" in rule_ids

    def test_scoped_policy_no_findings(self):
        r = Resource(
            address="aws_iam_policy.reader",
            resource_type="aws_iam_policy",
            name="reader",
            provider="aws",
            values={
                "policy": json.dumps({
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": ["s3:GetObject"],
                            "Resource": ["arn:aws:s3:::my-bucket/*"],
                        }
                    ],
                })
            },
        )
        findings = run_rules([r])
        assert len(findings) == 0


class TestReport:
    def test_json_output_structure(self):
        resources = load_plan(PLANS / "insecure_s3.plan.json")
        findings = run_rules(resources)
        output = json.loads(render_json(findings))
        assert "total" in output
        assert "findings" in output
        assert output["total"] == len(findings)

    def test_sarif_output_valid(self):
        resources = load_plan(PLANS / "insecure_s3.plan.json")
        findings = run_rules(resources)
        sarif = json.loads(render_sarif(findings))
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"]) == 1
        assert len(sarif["runs"][0]["results"]) == len(findings)

    def test_console_output_not_empty(self):
        resources = load_plan(PLANS / "insecure_s3.plan.json")
        findings = run_rules(resources)
        output = render_console(findings, use_colour=False)
        assert "DR-S3-001" in output
        assert "customer_uploads" in output

    def test_empty_findings_message(self):
        output = render_console([], use_colour=False)
        assert "No risky defaults" in output


class TestSeverity:
    def test_has_high_severity(self):
        findings = [
            Finding(
                rule_id="TEST",
                severity="high",
                resource_address="test",
                resource_type="test",
                title="test",
                default_value="test",
                risk="test",
                remediation="test",
            )
        ]
        assert has_high_severity(findings, "high") is True
        assert has_high_severity(findings, "critical") is False

    def test_empty_findings_no_severity(self):
        assert has_high_severity([], "high") is False


class TestGoldenOutput:
    """Compare actual output against committed expected files."""

    def test_s3_golden_json(self):
        resources = load_plan(PLANS / "insecure_s3.plan.json")
        findings = run_rules(resources)
        actual = json.loads(render_json(findings))
        expected = json.loads((EXPECTED / "insecure_s3.json").read_text())
        assert actual["total"] == expected["total"]
        actual_ids = {f["rule_id"] for f in actual["findings"]}
        expected_ids = {f["rule_id"] for f in expected["findings"]}
        assert actual_ids == expected_ids
