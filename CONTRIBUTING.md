# Contributing to DefaultRisk

Thanks for considering a contribution. This project is in early stages and we welcome help in several areas.

## Where Help is Needed

- **New rules**: If you know of a risky default in AWS, Azure, or GCP that is not covered, open an issue or send a PR. Each rule lives in its own file under `src/defaultrisk/rules/`.
- **Better test coverage**: We have smoke tests but lack edge-case coverage for many rule paths.
- **Documentation**: Improvements to rule explanations, architecture docs, or the README are always welcome.
- **Bug reports**: If the tool produces a false positive or misses something it should catch, please open an issue with the plan JSON (or a minimal reproduction).

## Development Setup

```bash
git clone https://github.com/sidshas03/defaultrisk.git
cd defaultrisk
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest -v
```

## Writing a New Rule

1. Create a new file in `src/defaultrisk/rules/`, for example `aws_cloudfront.py`.
2. Define `RESOURCE_TYPES` as a list of Terraform resource type strings.
3. Implement `match(resource: Resource) -> list[Finding]`.
4. Each `Finding` must include `rule_id`, `severity`, `resource_address`, `resource_type`, `title`, `default_value`, `risk`, `remediation`, and `evidence`.
5. Register the module in `src/defaultrisk/rules/__init__.py` inside `_load_builtin_rules()`.
6. Add at least one positive and one negative test case in `tests/test_smoke.py`.
7. Document the rule in `docs/rules.md`.

## Pull Request Guidelines

- Keep PRs focused. One rule or one fix per PR is easier to review than a big batch.
- Run `pytest -v` locally before pushing. The CI will run it too, but catching failures early saves time.
- Write clear commit messages. We follow a simple style: what changed and why, in plain English.
- If you are adding a rule, include a sample plan JSON in `examples/plans/` that triggers it.

## Code Style

We use `ruff` for linting. Run `ruff check src/ tests/` before committing. The configuration is in `pyproject.toml`.

## Reporting Security Issues

If you find a security vulnerability in DefaultRisk itself (not a detection rule idea), please see `SECURITY.md`.
