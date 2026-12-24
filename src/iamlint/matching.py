"""IAM wildcard semantics and a deliberately conservative view of what is granted."""

from __future__ import annotations

import re
from collections.abc import Iterable
from functools import lru_cache

from .models import Policy, Statement

_EVERY_OF_TYPE = re.compile(r"[^:/]*[:/]\*")


@lru_cache(maxsize=2048)
def _compile(pattern: str) -> re.Pattern[str]:
    escaped = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
    return re.compile(escaped, re.IGNORECASE | re.DOTALL)


def matches(pattern: str, value: str) -> bool:
    """True when the IAM pattern (`*`, `?`) covers the value. Actions ignore case."""
    return _compile(pattern).fullmatch(value) is not None


def matches_any(patterns: Iterable[str], value: str) -> bool:
    return any(matches(p, value) for p in patterns)


def statement_covers(statement: Statement, action: str) -> bool:
    """Whether the statement's Action / NotAction element applies to `action`."""
    if "NotAction" in statement.raw:
        return not matches_any(statement.not_actions, action)
    return matches_any(statement.actions, action)


def is_broad_resource(resource: str) -> bool:
    """`*`, or an ARN covering every resource of a type (`role/*`, `function:*`)."""
    if resource == "*":
        return True
    if not resource.startswith("arn:"):
        return False
    tail = resource.split(":", 5)[-1]
    return tail == "*" or _EVERY_OF_TYPE.fullmatch(tail) is not None


def has_broad_resource(statement: Statement) -> bool:
    # NotResource grants everything except the listed ARNs, so it counts as broad.
    if "NotResource" in statement.raw:
        return True
    return any(is_broad_resource(r) for r in statement.resources)


def _blanket_denied(policy: Policy, action: str) -> bool:
    return any(
        not s.is_allow and not s.condition and "*" in s.resources and statement_covers(s, action)
        for s in policy.statements
    )


def broad_grants(policy: Policy, action: str) -> list[Statement]:
    """Allow statements granting `action` on broad resources in an identity policy.

    Only an unconditional Deny on `*` removes a grant. Narrower Deny statements are
    ignored, so results can over-report but do not silently hide a permission.
    """
    if _blanket_denied(policy, action):
        return []
    return [
        s
        for s in policy.statements
        if s.is_allow
        and not s.has_principal
        and has_broad_resource(s)
        and statement_covers(s, action)
    ]
