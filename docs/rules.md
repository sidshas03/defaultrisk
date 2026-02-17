# Rules Reference

DefaultRisk ships with the following detection rules. Each rule targets a specific risky default pattern in AWS resources.

---

## DR-S3-001

**S3 public access block not configured**

| Field    | Value    |
| -------- | -------- |
| Severity | High     |
| Resource | `aws_s3_bucket` |
| Default  | All four public access block flags default to `false` |

When the public access block is not configured, the bucket can be made publicly accessible through ACLs or bucket policies. This is the leading cause of S3 data exposure incidents.

**Fix:** Add an `aws_s3_bucket_public_access_block` resource with all four flags set to `true`.

---

## DR-S3-002

**S3 server-side encryption not configured**

| Field    | Value    |
| -------- | -------- |
| Severity | High     |
| Resource | `aws_s3_bucket` |
| Default  | No encryption (SSE disabled unless account-level default exists) |

Objects stored without server-side encryption are in plaintext on disk. While AWS added default SSE-S3 encryption for new buckets in January 2023, many existing buckets and older Terraform configurations do not have this.

**Fix:** Add an `aws_s3_bucket_server_side_encryption_configuration` resource with `sse_algorithm = "aws:kms"`.

---

## DR-S3-003

**S3 versioning not enabled**

| Field    | Value    |
| -------- | -------- |
| Severity | Medium   |
| Resource | `aws_s3_bucket` |
| Default  | Versioning disabled |

Without versioning, overwritten or deleted objects cannot be recovered. Ransomware attacks targeting S3 exploit this by deleting data and demanding payment.

**Fix:** Add an `aws_s3_bucket_versioning` resource with `status = "Enabled"`.

---

## DR-S3-004

**S3 access logging not configured**

| Field    | Value    |
| -------- | -------- |
| Severity | Medium   |
| Resource | `aws_s3_bucket` |
| Default  | Logging disabled |

Without access logging there is no record of who accessed or modified objects. Incident response and forensics are severely limited.

**Fix:** Add an `aws_s3_bucket_logging` resource pointing to a dedicated log bucket.

---

## DR-SG-001

**Unrestricted SSH access from the internet**

| Field    | Value    |
| -------- | -------- |
| Severity | Critical |
| Resource | `aws_security_group`, `aws_security_group_rule` |
| Pattern  | Ingress on port 22 from `0.0.0.0/0` or `::/0` |

SSH open to the world gets hit by automated scanners within minutes. Brute-force attacks, credential stuffing, and exploit attempts are constant.

**Fix:** Restrict the CIDR block to trusted IPs or use a bastion/VPN.

---

## DR-SG-002

**Unrestricted RDP access from the internet**

| Field    | Value    |
| -------- | -------- |
| Severity | Critical |
| Resource | `aws_security_group`, `aws_security_group_rule` |
| Pattern  | Ingress on port 3389 from `0.0.0.0/0` or `::/0` |

RDP exposed to the internet is one of the most common ransomware entry points.

**Fix:** Restrict to trusted CIDRs or use a VPN/jump host.

---

## DR-SG-003

**Unrestricted ingress on all ports**

| Field    | Value    |
| -------- | -------- |
| Severity | Critical |
| Resource | `aws_security_group`, `aws_security_group_rule` |
| Pattern  | Ingress on all ports (0-65535 or protocol -1) from `0.0.0.0/0` |

Every service on every instance behind this security group is exposed to the internet. This is effectively no firewall at all.

**Fix:** Replace with specific port allowances for only the traffic you expect.

---

## DR-RDS-001

**RDS instance publicly accessible**

| Field    | Value    |
| -------- | -------- |
| Severity | Critical |
| Resource | `aws_db_instance` |
| Pattern  | `publicly_accessible = true` |

A publicly accessible RDS instance gets a public DNS name. Combined with a permissive security group, the database is directly reachable from the internet.

**Fix:** Set `publicly_accessible = false` and use private subnets.

---

## DR-RDS-002

**RDS storage encryption not enabled**

| Field    | Value    |
| -------- | -------- |
| Severity | High     |
| Resource | `aws_db_instance` |
| Default  | `storage_encrypted = false` |

Unencrypted RDS storage means data at rest is in plaintext. EBS snapshots of the database volume are also unencrypted.

**Fix:** Set `storage_encrypted = true` and optionally provide a KMS key.

---

## DR-RDS-003

**RDS backup retention too short**

| Field    | Value    |
| -------- | -------- |
| Severity | Medium   |
| Resource | `aws_db_instance` |
| Default  | 1 day (or 0 if disabled) |

The default 1-day backup retention is insufficient for most production databases. A corruption or deletion discovered after 24 hours becomes unrecoverable.

**Fix:** Set `backup_retention_period = 14` (or higher based on your RPO).

---

## DR-EBS-001

**EBS volume encryption not enabled**

| Field    | Value    |
| -------- | -------- |
| Severity | High     |
| Resource | `aws_ebs_volume`, `aws_instance` (root block device) |
| Default  | `encrypted = false` |

Unencrypted EBS volumes and their snapshots store data in plaintext. Shared or leaked snapshots expose the data immediately.

**Fix:** Set `encrypted = true` on the volume or `root_block_device` block.

---

## DR-ECR-001

**ECR scan on push not enabled**

| Field    | Value    |
| -------- | -------- |
| Severity | Medium   |
| Resource | `aws_ecr_repository` |
| Default  | `scan_on_push = false` |

Without automatic scanning, container images with known CVEs reach production undetected.

**Fix:** Set `image_scanning_configuration { scan_on_push = true }`.

---

## DR-ECR-002

**ECR image tags are mutable**

| Field    | Value    |
| -------- | -------- |
| Severity | Low      |
| Resource | `aws_ecr_repository` |
| Default  | `image_tag_mutability = "MUTABLE"` |

Mutable tags allow an attacker with push access to overwrite a trusted tag (like `v1.2.3`) with a compromised image.

**Fix:** Set `image_tag_mutability = "IMMUTABLE"`.

---

## DR-IAM-001

**IAM policy grants full wildcard access**

| Field    | Value    |
| -------- | -------- |
| Severity | Critical |
| Resource | `aws_iam_policy`, `aws_iam_role_policy`, `aws_iam_user_policy` |
| Pattern  | `Action: "*"` with `Resource: "*"` |

This is effectively `AdministratorAccess`. Any principal with this policy can do anything in the account.

**Fix:** Replace with least-privilege actions scoped to specific resource ARNs.

---

## DR-IAM-002

**iam:PassRole on all resources**

| Field    | Value    |
| -------- | -------- |
| Severity | High     |
| Resource | `aws_iam_policy`, `aws_iam_role_policy`, `aws_iam_user_policy` |
| Pattern  | `iam:PassRole` with `Resource: "*"` |

`iam:PassRole` on `*` is a well-documented privilege escalation path. An attacker can assign any role to a service they control (Lambda, EC2, etc.) and assume its permissions.

**Fix:** Scope the resource to specific role ARNs and add a `Condition` restricting `iam:PassedToService`.
