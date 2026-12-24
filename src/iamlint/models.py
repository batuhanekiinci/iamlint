"""Core data types shared by the parser, rules and reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, name: str) -> Severity:
        try:
            return cls[name.upper()]
        except KeyError:
            choices = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {name!r}; choose from {choices}") from None


def as_list(value: Any) -> list[Any]:
    """IAM allows most fields to be a scalar or a list."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


@dataclass(frozen=True)
class Statement:
    index: int
    line: int
    effect: str
    raw: dict[str, Any] = field(repr=False)

    @property
    def sid(self) -> str | None:
        sid = self.raw.get("Sid")
        return str(sid) if sid else None

    @property
    def actions(self) -> list[str]:
        return [str(a) for a in as_list(self.raw.get("Action"))]

    @property
    def not_actions(self) -> list[str]:
        return [str(a) for a in as_list(self.raw.get("NotAction"))]

    @property
    def resources(self) -> list[str]:
        return [str(r) for r in as_list(self.raw.get("Resource"))]

    @property
    def condition(self) -> dict[str, Any]:
        condition = self.raw.get("Condition")
        return condition if isinstance(condition, dict) else {}

    @property
    def is_allow(self) -> bool:
        return self.effect == "Allow"

    @property
    def has_principal(self) -> bool:
        return "Principal" in self.raw or "NotPrincipal" in self.raw


@dataclass(frozen=True)
class Policy:
    source: str
    version: str | None
    statements: tuple[Statement, ...]


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    title: str
    message: str
    remediation: str
    source: str
    line: int
    statement_index: int | None = None
    sid: str | None = None
