# nubesegura-aws-cfn-hooks

CloudFormation Lambda hooks that check a resource before CloudFormation creates or updates it. They
cover what a template scan cannot decide: values that arrive through parameters and facts that live
in the account. Nothing is deployed yet. The design is in [`docs/architecture.md`](docs/architecture.md).

## Layout

| Path | Content |
|---|---|
| `src/hooks/cfnhooks/` | Function code (hexagonal) and its tests |
| `src/hooks/services/check/handler.py` | Lambda entry point |
| `controls/` | One catalog record per control |
| `templates/` | CloudFormation templates |
| `scripts/` | Checks and packaging |

## Checks

Linux with [uv](https://docs.astral.sh/uv/). The same script runs in CI:

```bash
bash scripts/ci_local.sh
```

## Findings report

On `main`, on every push and once a week, the results of gitleaks and pip-audit
(`.github/workflows/findings-report.yml`) and of Checkov with the organization's rules (job `report` of
`.github/workflows/infra-scan.yml`) are sent to the findings tracker. These jobs never fail a run. They need the
secrets `FINDINGS_INGEST_URL` and, for Checkov, `CHECKOV_RULES_READ_TOKEN`.

## Adding a control

1. A module in `src/hooks/cfnhooks/src/cfnhooks/domain/controls/` that exposes `CONTROL`.
2. Its record in `controls/<ID>.json`.
3. Its tests.

The engine finds the module by itself. A control that reads something new from the account also
needs that read in `AccountReads` and in its AWS adapter, and the permission in the member template.

## Dependencies

`boto3` comes from the Lambda runtime. `src/hooks/requirements.txt` pins what is packaged with the
function and `requirements-dev.lock` the tools of the checks.
