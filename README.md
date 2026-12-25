# iamlint

[![CI](https://github.com/batuhanekiinci/iamlint/actions/workflows/ci.yml/badge.svg)](https://github.com/batuhanekiinci/iamlint/actions/workflows/ci.yml)

An offline security linter for **AWS IAM policy documents**. It reads policy JSON, reports risky
grants with the line they come from, and fails a CI pipeline when they cross a severity threshold.

No AWS credentials, no network access and no runtime dependencies.

## Why

An IAM policy can look modest and still hand out administrator rights. `iam:PassRole` together
with `lambda:CreateFunction` and `lambda:InvokeFunction` lets an identity run code as any role it
can pass. Reviewing for combinations like this by eye is unreliable.

## Demonstration

Real output for [`examples/risky`](examples/risky), abridged:

```console
$ iamlint examples/risky
CRITICAL TRUST002 GitHub OIDC trust is not scoped to a repository
         examples/risky/github-oidc-trust.json:4 (Sid GitHubActions)
         Any GitHub Actions workflow in any repository can assume this role.
         Fix: Add a condition on `token.actions.githubusercontent.com:sub` naming the repository.

HIGH     IAM005   Privilege escalation path
         examples/risky/ci-deploy-policy.json:4 (Sid DeployFunctions)
         iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction on broad resources can raise privileges.
         Fix: Scope the IAM actions to specific ARNs or add a permissions boundary condition.
...
```

The fixed versions of the same policies are in [`examples/safe`](examples/safe) and pass cleanly.

## Install

```bash
pip install git+https://github.com/batuhanekiinci/iamlint
```

Python 3.10 or newer.

## Usage

```bash
iamlint policy.json                      # text report, exit 1 on HIGH or above
iamlint policies/ --fail-on medium       # every .json file under a directory
iamlint policy.json -f sarif -o out.sarif
aws iam get-role --role-name deploy | iamlint -          # AWS CLI output is unwrapped
iamlint policy.json --ignore IAM007
iamlint --list-rules
```

| Exit code | Meaning |
| --- | --- |
| 0 | No finding at or above `--fail-on` |
| 1 | At least one finding at or above `--fail-on` |
| 2 | Bad input. A file that cannot be read never counts as clean |

When an input cannot be analysed, text, JSON and Markdown reports are marked incomplete and no
SARIF report is written, so that a partial scan cannot close open code scanning alerts. A SARIF
file left over from an earlier run is not touched.

### GitHub Actions

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v7
  - uses: batuhanekiinci/iamlint@v0.1.2
    with:
      paths: infra/iam
  - uses: github/codeql-action/upload-sarif@v4
    if: always()
    with:
      sarif_file: iamlint.sarif
```

## Rules

| ID | Detects |
| --- | --- |
| IAM001 | `Action: *` on `Resource: *` |
| IAM002 | `service:*` wildcards, rated higher for IAM, STS, KMS and other sensitive services |
| IAM003 / IAM004 | `Allow` combined with `NotAction` / `NotResource` |
| IAM005 | Privilege escalation paths, including multi-action combinations |
| IAM006 | `iam:PassRole` on broad resources without `iam:PassedToService` |
| IAM007 | Secrets, parameters, objects or tables readable on `*` |
| TRUST001 | `Principal: *`, downgraded when a condition genuinely restricts it |
| TRUST002 | GitHub OIDC trust with no `sub` condition, or one matching several repositories |
| TRUST003 | Cross-account role trust without `sts:ExternalId` or an organisation check |
| TRUST004 | `Allow` with `NotPrincipal` |
| POL001 | Missing or outdated `Version` |

## Design

```mermaid
flowchart LR
    A[Policy JSON<br/>or AWS CLI output] --> B[parser<br/>validate, unwrap,<br/>record line numbers]
    B --> C[rules<br/>one function each]
    M[matching<br/>IAM wildcard and<br/>Deny semantics] --> C
    C --> D[report<br/>text / JSON / Markdown / SARIF]
    D --> E[exit code]
```

Decisions worth knowing:

- **Rules are plain functions** from a policy to findings, so adding one does not touch the engine.
- **Only an unconditional `Deny` on `*` cancels a grant.** Narrower denies are ignored: the tool
  would rather over-report than hide a permission.
- **Negated, `...IfExists` and `ForAllValues` operators do not count as restrictions**, because they can
  match requests where the key is absent.

## Limitations

- Each document is analysed alone. Permissions split across several attached policies are not
  combined.
- Service control policies, permissions boundaries and session policies are not evaluated.
- The escalation list covers well-known paths and is not exhaustive.
- AWS only. Azure and Google Cloud role definitions are not supported.
- A clean report is not proof that a policy is least-privilege. Use it alongside
  IAM Access Analyzer and human review.

## Development

```bash
pip install -e ".[dev]"
pytest
ruff check . && ruff format --check .
mypy
```

## Roadmap

- Combine several policies attached to one identity
- Read IAM resources from Terraform plan JSON
- Configuration file for per-path suppressions with a written reason

## License

[MIT](LICENSE). A personal project, not affiliated with or endorsed by AWS.
