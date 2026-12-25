from __future__ import annotations

import json
from typing import Any

import pytest

from iamlint.cli import analyze
from iamlint.matching import is_broad_resource, matches
from iamlint.models import Finding, Severity
from iamlint.parser import parse_policy

OIDC = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
SUB = "token.actions.githubusercontent.com:sub"


def lint(*statements: dict[str, Any], version: str = "2012-10-17") -> list[Finding]:
    document = {"Version": version, "Statement": list(statements)}
    return analyze(parse_policy(json.dumps(document), "policy.json"))


def allow(action: Any, resource: Any = "*", **extra: Any) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def ids(findings: list[Finding]) -> set[str]:
    return {f.rule_id for f in findings}


@pytest.mark.parametrize(
    ("pattern", "value", "expected"),
    [
        ("s3:*", "s3:GetObject", True),
        ("S3:get*", "s3:GetObject", True),
        ("iam:Pass?ole", "iam:PassRole", True),
        ("s3:Get", "s3:GetObject", False),
        ("s3.*", "s3:GetObject", False),
    ],
)
def test_wildcard_matching(pattern: str, value: str, expected: bool) -> None:
    assert matches(pattern, value) is expected


@pytest.mark.parametrize(
    ("resource", "broad"),
    [
        ("*", True),
        ("arn:aws:iam::111122223333:role/*", True),
        ("arn:aws:iam::111122223333:role/app-orders", False),
        ("arn:aws:s3:::bucket/prefix/*", False),
    ],
)
def test_broad_resource(resource: str, broad: bool) -> None:
    assert is_broad_resource(resource) is broad


def test_admin_is_critical_and_not_repeated_as_escalation() -> None:
    findings = lint(allow("*"))
    assert ids(findings) == {"IAM001"}
    assert findings[0].severity is Severity.CRITICAL


def test_scoped_policy_is_clean() -> None:
    assert lint(allow("s3:GetObject", "arn:aws:s3:::reports/2026/*")) == []


def test_escalation_needs_every_action_of_the_path() -> None:
    assert "IAM005" not in ids(lint(allow("lambda:CreateFunction")))
    combined = lint(
        allow("iam:PassRole"), allow(["lambda:CreateFunction", "lambda:InvokeFunction"])
    )
    assert {"IAM005", "IAM006"} <= ids(combined)


def test_blanket_deny_removes_escalation() -> None:
    deny = {"Effect": "Deny", "Action": "iam:*", "Resource": "*"}
    assert "IAM005" not in ids(lint(allow("iam:CreatePolicyVersion"), deny))


def test_conditional_escalation_is_downgraded() -> None:
    statement = allow(
        "iam:AttachRolePolicy", Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    )
    [finding] = [f for f in lint(statement) if f.rule_id == "IAM005"]
    assert finding.severity is Severity.MEDIUM


def test_pass_role_condition_satisfies_rule() -> None:
    condition = {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}
    assert "IAM006" not in ids(lint(allow("iam:PassRole", Condition=condition)))


def test_service_wildcard_severity_depends_on_service() -> None:
    [iam] = [f for f in lint(allow("iam:*", "arn:aws:iam::1:user/a")) if f.rule_id == "IAM002"]
    [sqs] = [f for f in lint(allow("sqs:*", "arn:aws:sqs:x:1:q")) if f.rule_id == "IAM002"]
    assert (iam.severity, sqs.severity) == (Severity.HIGH, Severity.MEDIUM)


def test_negated_elements() -> None:
    statement = {"Effect": "Allow", "NotAction": "iam:*", "NotResource": "arn:aws:s3:::x"}
    assert {"IAM003", "IAM004"} <= ids(lint(statement))


def test_deny_statements_are_not_reported() -> None:
    assert lint({"Effect": "Deny", "Action": "*", "Resource": "*"}) == []


@pytest.mark.parametrize(
    ("condition", "severity"),
    [
        ({}, Severity.CRITICAL),
        ({"StringEquals": {"aws:PrincipalOrgID": "o-abc"}}, Severity.LOW),
        ({"StringEqualsIfExists": {"aws:PrincipalOrgID": "o-abc"}}, Severity.CRITICAL),
        ({"StringNotEquals": {"aws:PrincipalAccount": "1"}}, Severity.CRITICAL),
        ({"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}}, Severity.CRITICAL),
    ],
)
def test_public_principal(condition: dict[str, Any], severity: Severity) -> None:
    statement = allow("s3:GetObject", "arn:aws:s3:::b/*", Principal="*", Condition=condition)
    [finding] = [f for f in lint(statement) if f.rule_id == "TRUST001"]
    assert finding.severity is severity


@pytest.mark.parametrize(
    ("subject", "severity"),
    [
        (None, Severity.CRITICAL),
        ("*", Severity.HIGH),
        ("repo:my-org/*", Severity.HIGH),
        ("repo:my-org/app*", Severity.HIGH),
        ("repo:my-org/app:*", None),
        ("repo:my-org/app:ref:refs/heads/main", None),
    ],
)
def test_github_oidc_subject(subject: str | None, severity: Severity | None) -> None:
    condition = {"StringLike": {SUB: subject}} if subject else {}
    statement = {
        "Effect": "Allow",
        "Principal": {"Federated": OIDC},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": condition,
    }
    found = [f.severity for f in lint(statement) if f.rule_id == "TRUST002"]
    assert found == ([severity] if severity else [])


@pytest.mark.parametrize("operator", ["Null", "null"])
@pytest.mark.parametrize("value", ["false", False, "true"])
def test_github_oidc_null_check_does_not_scope_the_subject(operator: str, value: Any) -> None:
    # `Null` only tests whether `sub` is present; every GitHub token carries one.
    statement = {
        "Effect": "Allow",
        "Principal": {"Federated": OIDC},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": {operator: {SUB: value}},
    }
    found = [f.severity for f in lint(statement) if f.rule_id == "TRUST002"]
    assert found == [Severity.CRITICAL]


@pytest.mark.parametrize(
    ("subject", "expected"),
    [("repo:acme/app:ref:refs/heads/main", []), ("repo:acme/*", [Severity.HIGH])],
)
def test_github_oidc_null_check_beside_a_subject(subject: str, expected: list[Severity]) -> None:
    statement = {
        "Effect": "Allow",
        "Principal": {"Federated": OIDC},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": {"Null": {SUB: "false"}, "StringLike": {SUB: subject}},
    }
    assert [f.severity for f in lint(statement) if f.rule_id == "TRUST002"] == expected


def test_cross_account_trust() -> None:
    trust = {
        "Effect": "Allow",
        "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
        "Action": "sts:AssumeRole",
    }
    assert ids(lint(trust)) == {"TRUST003"}
    assert lint({**trust, "Condition": {"StringEquals": {"sts:ExternalId": "abc"}}}) == []


def test_old_policy_version() -> None:
    findings = lint(allow("s3:ListBucket", "arn:aws:s3:::b"), version="2008-10-17")
    assert ids(findings) == {"POL001"}


@pytest.mark.parametrize(
    "resource",
    [
        "arn:aws:lambda:eu-west-1:111122223333:function:*",
        "arn:aws:secretsmanager:eu-west-1:111122223333:secret:*",
    ],
)
def test_colon_delimited_wildcards_are_broad(resource: str) -> None:
    assert is_broad_resource(resource)
    assert not is_broad_resource(resource[:-1] + "orders")


def test_escalation_on_every_function_is_reported() -> None:
    resource = "arn:aws:lambda:eu-west-1:111122223333:function:*"
    assert "IAM005" in ids(lint(allow("lambda:UpdateFunctionCode", resource)))


def test_for_all_values_does_not_restrict_a_public_principal() -> None:
    condition = {"ForAllValues:StringEquals": {"aws:PrincipalOrgID": "o-abc"}}
    statement = allow("s3:GetObject", "arn:aws:s3:::b/*", Principal="*", Condition=condition)
    [finding] = [f for f in lint(statement) if f.rule_id == "TRUST001"]
    assert finding.severity is Severity.CRITICAL


@pytest.mark.parametrize(
    "operator", ["StringNotEquals", "StringEqualsIfExists", "ForAllValues:StringEquals", "Null"]
)
def test_non_restricting_operators_do_not_satisfy_required_keys(operator: str) -> None:
    passed = allow("iam:PassRole", Condition={operator: {"iam:PassedToService": "x"}})
    assert "IAM006" in ids(lint(passed))
    trust = {
        "Effect": "Allow",
        "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
        "Action": "sts:AssumeRole",
        "Condition": {operator: {"sts:ExternalId": "x"}},
    }
    assert "TRUST003" in ids(lint(trust))
