# Architecture

## Overview

DefaultRisk is a Terraform plan scanner built around a simple pipeline:

```
terraform show -json  →  Plan Loader  →  Rule Engine  →  Reporter
```

Each stage is a separate module. There are no external service dependencies and no network calls at runtime.

## Plan Loader (`plan_loader.py`)

Reads the JSON output of `terraform show -json` and extracts a flat list of `Resource` objects. Each resource carries its address (e.g., `aws_s3_bucket.data`), type, provider, and the effective configuration values.

The loader handles two sections of the plan JSON:

- **`resource_changes`** (preferred): contains the `after` state for each resource, which is what will actually be deployed. Resources being deleted are skipped.
- **`planned_values`** (fallback): used when `resource_changes` is absent or empty. Walks through `root_module` and any `child_modules` recursively.

## Rule Engine (`rules/`)

Each rule module targets one or more Terraform resource types and exposes:

- `RESOURCE_TYPES`: a list of strings indicating which types the module handles.
- `match(resource) -> list[Finding]`: the detection logic.

The engine iterates over every resource, dispatches it to matching rule modules, and collects all findings. Findings are sorted by severity (critical first).

A `Finding` contains:

| Field              | Purpose                                       |
| ------------------ | --------------------------------------------- |
| `rule_id`          | Stable identifier like `DR-S3-001`            |
| `severity`         | `critical`, `high`, `medium`, `low`, `info`   |
| `resource_address` | Terraform address of the affected resource    |
| `title`            | One-line summary                              |
| `default_value`    | What the provider defaults to when omitted    |
| `risk`             | Why this default is dangerous in plain English |
| `remediation`      | Terraform snippet to fix the issue            |
| `evidence`         | Dict with machine-readable context            |

## Reporter (`report.py`)

Produces output in three formats:

- **Console**: human-readable text with optional ANSI colours. Suitable for local development.
- **JSON**: structured output for programmatic consumption or CI log parsing.
- **SARIF v2.1.0**: the standard format for static analysis results. Uploaded to GitHub via `codeql-action/upload-sarif` for code scanning alerts.

## CLI (`cli.py`)

Thin wrapper using `argparse`. The `scan` subcommand accepts a plan file and passes it through the pipeline. Exit code is `1` if any finding meets the severity threshold (default: `high`), `0` otherwise. This makes it usable as a CI gate.

## Adding a New Rule

1. Create a file in `src/defaultrisk/rules/` (e.g., `aws_cloudfront.py`).
2. Define `RESOURCE_TYPES` and `match(resource)`.
3. Import it in `rules/__init__.py` inside `_load_builtin_rules()`.
4. Add tests in `tests/`.
5. Document it in `docs/rules.md`.
