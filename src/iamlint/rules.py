"""Security rules. Each rule is a function `(policy) -> Iterator[Finding]`."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass

from .matching import broad_grants, matches, statement_covers
from .models import Finding, Policy, Severity, Statement, as_list

Rule = Callable[[Policy], Iterator[Finding]]


@dataclass(frozen=True)
class RuleInfo:
    rule_id: str
    title: str
    remediation: str


CATALOG: dict[str, RuleInfo] = {
    info.rule_id: info
    for info in (
        RuleInfo("IAM001", "Full administrator access", "List only the actions and ARNs needed."),
        RuleInfo(
            "IAM002", "Service-wide wildcard action", "Replace `service:*` with named actions."
        ),
        RuleInfo("IAM003", "Allow with NotAction", "Use an explicit `Action` allow-list."),
        RuleInfo("IAM004", "Allow with NotResource", "Use an explicit `Resource` allow-list."),
        RuleInfo(
            "IAM005",
            "Privilege escalation path",
            "Scope the IAM actions to specific ARNs or add a permissions boundary condition.",
        ),
        RuleInfo(
            "IAM006",
            "Unrestricted iam:PassRole",
            "Name the roles that may be passed and add an `iam:PassedToService` condition.",
        ),
        RuleInfo(
            "IAM007",
            "Sensitive data readable on all resources",
            "Restrict `Resource` to the buckets, secrets, keys or tables in use.",
        ),
        RuleInfo(
            "TRUST001", "Public principal", "Name the principals, or restrict by org/account."
        ),
        RuleInfo(
            "TRUST002",
            "GitHub OIDC trust is not scoped to a repository",
            "Add a condition on `token.actions.githubusercontent.com:sub` naming the repository.",
        ),
        RuleInfo(
            "TRUST003",
            "Cross-account role trust without ExternalId or organisation check",
            "For third parties require `sts:ExternalId`; internally use `aws:PrincipalOrgID`.",
        ),
        RuleInfo("TRUST004", "Allow with NotPrincipal", "Use an explicit `Principal` instead."),
        RuleInfo("POL001", "Outdated or missing policy version", 'Set `"Version": "2012-10-17"`.'),
    )
}

# Actions that are dangerous enough that `service:*` on them is rated HIGH.
SENSITIVE_SERVICES = {"iam", "sts", "kms", "organizations", "secretsmanager", "lambda"}

# Each path lists the actions an identity needs, together, to raise its own privileges.
ESCALATION_PATHS: tuple[tuple[str, ...], ...] = (
    ("iam:CreatePolicyVersion",),
    ("iam:SetDefaultPolicyVersion",),
    ("iam:AttachUserPolicy",),
    ("iam:AttachGroupPolicy",),
    ("iam:AttachRolePolicy",),
    ("iam:PutUserPolicy",),
    ("iam:PutGroupPolicy",),
    ("iam:PutRolePolicy",),
    ("iam:AddUserToGroup",),
    ("iam:CreateAccessKey",),
    ("iam:UpdateLoginProfile",),
    ("iam:CreateLoginProfile",),
    ("iam:UpdateAssumeRolePolicy",),
    ("iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"),
    ("iam:PassRole", "ec2:RunInstances"),
    ("iam:PassRole", "cloudformation:CreateStack"),
    ("iam:PassRole", "ecs:RegisterTaskDefinition", "ecs:RunTask"),
    ("lambda:UpdateFunctionCode",),
)

SENSITIVE_READS = (
    "s3:GetObject",
    "secretsmanager:GetSecretValue",
    "ssm:GetParameter",
    "kms:Decrypt",
    "dynamodb:Scan",
)

# Condition keys that meaningfully narrow who can use an otherwise public statement.
RESTRICTING_KEYS = {
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:principalaccount",
    "aws:principalarn",
    "aws:sourceaccount",
    "aws:sourcearn",
    "aws:sourceorgid",
    "aws:sourcevpc",
    "aws:sourcevpce",
    "aws:sourceip",
}

GITHUB_OIDC = "token.actions.githubusercontent.com"


def _finding(
    rule_id: str,
    severity: Severity,
    message: str,
    policy: Policy,
    statement: Statement | None = None,
) -> Finding:
    info = CATALOG[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=severity,
        title=info.title,
        message=message,
        remediation=info.remediation,
        source=policy.source,
        line=statement.line if statement else 1,
        statement_index=statement.index if statement else None,
        sid=statement.sid if statement else None,
    )


def _identity_allows(policy: Policy) -> Iterator[Statement]:
    return (s for s in policy.statements if s.is_allow and not s.has_principal)


def _is_admin(statement: Statement) -> bool:
    return "*" in statement.resources and any(a in ("*", "*:*") for a in statement.actions)


def admin_access(policy: Policy) -> Iterator[Finding]:
    for s in _identity_allows(policy):
        if _is_admin(s):
            severity = Severity.HIGH if s.condition else Severity.CRITICAL
            suffix = " (limited by a condition)" if s.condition else ""
            message = f"Allows every action on every resource{suffix}."
            yield _finding("IAM001", severity, message, policy, s)


def service_wildcards(policy: Policy) -> Iterator[Finding]:
    for s in policy.statements:
        if not s.is_allow:
            continue
        for action in s.actions:
            service, _, operation = action.partition(":")
            if operation != "*" or service == "*":
                continue
            sensitive = service.lower() in SENSITIVE_SERVICES
            severity = Severity.HIGH if sensitive else Severity.MEDIUM
            yield _finding(
                "IAM002", severity, f"`{action}` grants every {service} action.", policy, s
            )


def negated_elements(policy: Policy) -> Iterator[Finding]:
    for s in policy.statements:
        if not s.is_allow:
            continue
        if "NotAction" in s.raw:
            message = "Grants every action except those listed, including ones AWS adds later."
            yield _finding("IAM003", Severity.HIGH, message, policy, s)
        if "NotResource" in s.raw:
            message = "Grants access to every resource except those listed."
            yield _finding("IAM004", Severity.MEDIUM, message, policy, s)
        if "NotPrincipal" in s.raw:
            message = "Grants access to every principal except those listed."
            yield _finding("TRUST004", Severity.HIGH, message, policy, s)


def privilege_escalation(policy: Policy) -> Iterator[Finding]:
    if any(_is_admin(s) for s in _identity_allows(policy)):
        return  # IAM001 already says everything is possible.
    for path in ESCALATION_PATHS:
        grants = [broad_grants(policy, action) for action in path]
        if not all(grants):
            continue
        # The path is conditional only if some step is available solely under a condition.
        conditional = any(all(s.condition for s in step) for step in grants)
        severity = Severity.MEDIUM if conditional else Severity.HIGH
        anchor = grants[0][0]
        note = " A condition limits this; review it." if conditional else ""
        message = f"{' + '.join(path)} on broad resources can raise privileges.{note}"
        yield _finding("IAM005", severity, message, policy, anchor)


def pass_role(policy: Policy) -> Iterator[Finding]:
    for s in broad_grants(policy, "iam:PassRole"):
        if _is_admin(s):
            continue
        if "iam:passedtoservice" not in _required_keys(s):
            message = "Any role in scope can be handed to any AWS service."
            yield _finding("IAM006", Severity.HIGH, message, policy, s)


def sensitive_reads(policy: Policy) -> Iterator[Finding]:
    for s in _identity_allows(policy):
        if _is_admin(s) or "*" not in s.resources or s.condition:
            continue
        readable = [a for a in SENSITIVE_READS if statement_covers(s, a)]
        if readable:
            message = f"{', '.join(readable)} allowed on `*`."
            yield _finding("IAM007", Severity.MEDIUM, message, policy, s)


def _principals(statement: Statement, kind: str) -> list[str]:
    principal = statement.raw.get("Principal")
    if principal == "*":
        return ["*"] if kind == "AWS" else []
    if not isinstance(principal, dict):
        return []
    return [str(p) for p in as_list(principal.get(kind))]


def _matches_without_key(operator: str) -> bool:
    lowered = operator.lower()
    return "not" in lowered or lowered.endswith("ifexists") or lowered.startswith("forallvalues:")


def _required_keys(statement: Statement) -> set[str]:
    """Condition keys that a request must carry with a matching value."""
    return {
        key.lower()
        for operator, block in statement.condition.items()
        if not _matches_without_key(operator) and operator.lower() != "null"
        for key in block
    }


def _restricting_conditions(statement: Statement) -> bool:
    for operator, block in statement.condition.items():
        name = operator.lower().split(":")[-1]
        # Negated, `IfExists` and `ForAllValues` operators can match requests lacking the key.
        if _matches_without_key(operator) or name == "null":
            continue
        for key, value in block.items():
            values = [str(v) for v in as_list(value)]
            if key.lower() in RESTRICTING_KEYS and not {"*", "0.0.0.0/0", "::/0"} & set(values):
                return True
    return False


def public_principal(policy: Policy) -> Iterator[Finding]:
    for s in policy.statements:
        if not s.is_allow or "*" not in _principals(s, "AWS"):
            continue
        if _restricting_conditions(s):
            message = "Principal is `*`, narrowed only by a condition. Confirm it is intended."
            yield _finding("TRUST001", Severity.LOW, message, policy, s)
        else:
            message = "Anyone with an AWS account, or anonymous users, can use this statement."
            yield _finding("TRUST001", Severity.CRITICAL, message, policy, s)


def github_oidc(policy: Policy) -> Iterator[Finding]:
    for s in policy.statements:
        if not s.is_allow:
            continue
        if not any(p.endswith(GITHUB_OIDC) for p in _principals(s, "Federated")):
            continue
        subjects = [
            str(v)
            for operator, block in s.condition.items()
            # `Null` only tests that the key exists, so it does not name a repository.
            if not _matches_without_key(operator) and operator.lower() != "null"
            for key, value in block.items()
            if key.lower() == f"{GITHUB_OIDC}:sub"
            for v in as_list(value)
        ]
        if not subjects:
            message = "Any GitHub Actions workflow in any repository can assume this role."
            yield _finding("TRUST002", Severity.CRITICAL, message, policy, s)
            continue
        for subject in subjects:
            # A safe subject pins `repo:<owner>/<name>:` before any wildcard.
            prefix = subject.split("*", 1)[0].split("?", 1)[0]
            pinned = prefix.startswith("repo:") and "/" in prefix and ":" in prefix[5:]
            if prefix != subject and not pinned:
                message = f"Subject `{subject}` matches more than one repository."
                yield _finding("TRUST002", Severity.HIGH, message, policy, s)


def cross_account(policy: Policy) -> Iterator[Finding]:
    for s in policy.statements:
        if not s.is_allow or not statement_covers(s, "sts:AssumeRole"):
            continue
        accounts = [p for p in _principals(s, "AWS") if p != "*"]
        if not accounts or _restricting_conditions(s):
            continue
        if "sts:externalid" not in _required_keys(s):
            message = f"Trusts {', '.join(accounts)}; only matters if that is another account."
            yield _finding("TRUST003", Severity.LOW, message, policy, s)


def policy_version(policy: Policy) -> Iterator[Finding]:
    if policy.version != "2012-10-17":
        message = f"Version is {policy.version!r}; policy variables are not evaluated."
        yield _finding("POL001", Severity.LOW, message, policy)


RULES: tuple[Rule, ...] = (
    admin_access,
    service_wildcards,
    negated_elements,
    privilege_escalation,
    pass_role,
    sensitive_reads,
    public_principal,
    github_oidc,
    cross_account,
    policy_version,
)

__all__ = ["CATALOG", "ESCALATION_PATHS", "RULES", "Rule", "RuleInfo", "matches"]
