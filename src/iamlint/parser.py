"""Load IAM policy JSON and remember the source line of every statement."""

from __future__ import annotations

import json
import re
from typing import Any

from .models import Policy, Statement, as_list

# Keys under which AWS CLI / API responses nest the actual policy document.
_WRAPPER_PATHS = (
    ("PolicyVersion", "Document"),
    ("Role", "AssumeRolePolicyDocument"),
    ("PolicyDocument",),
    ("Policy",),
)

_STATEMENT_KEY = re.compile(r'"Statement"\s*:\s*')


class PolicyError(ValueError):
    """The input is not a readable IAM policy document."""


def _unwrap(document: Any) -> Any:
    for path in _WRAPPER_PATHS:
        node = document
        for key in path:
            node = node.get(key) if isinstance(node, dict) else None
        if isinstance(node, str):  # `get-bucket-policy` returns an encoded string
            try:
                node = json.loads(node)
            except json.JSONDecodeError:
                continue
        if isinstance(node, dict) and "Statement" in node:
            return node
    return document


def _statement_lines(text: str) -> list[int]:
    """Return the 1-based line on which each entry of `Statement` starts.

    Returns an empty list when the position cannot be determined (for example when
    the document is nested as an escaped string).
    """
    match = _STATEMENT_KEY.search(text)
    if not match:
        return []
    position = match.end()
    if not text.startswith("[", position):
        return [text.count("\n", 0, position) + 1]

    decoder = json.JSONDecoder()
    lines: list[int] = []
    position += 1
    while position < len(text):
        while position < len(text) and text[position] in " \t\r\n,":
            position += 1
        if position >= len(text) or text[position] == "]":
            break
        lines.append(text.count("\n", 0, position) + 1)
        try:
            _, position = decoder.raw_decode(text, position)
        except json.JSONDecodeError:
            break
    return lines


def _check_shapes(statement: dict[str, Any], where: str) -> None:
    """Reject shapes that rules cannot interpret, rather than guess at their meaning."""
    # Without either one, a misspelt key such as "Actions" would be reported as clean.
    if "Action" not in statement and "NotAction" not in statement:
        raise PolicyError(f"{where}: needs 'Action' or 'NotAction'")
    condition = statement.get("Condition", {})
    if not isinstance(condition, dict) or not all(isinstance(b, dict) for b in condition.values()):
        raise PolicyError(f"{where}: 'Condition' must map operators to objects")
    for key in ("Principal", "NotPrincipal"):
        principal = statement.get(key, "*")
        if principal != "*" and not isinstance(principal, dict):
            raise PolicyError(f"{where}: '{key}' must be \"*\" or an object")


def parse_policy(text: str, source: str) -> Policy:
    try:
        document = json.loads(text)
    except json.JSONDecodeError as error:
        raise PolicyError(f"{source}: invalid JSON (line {error.lineno}: {error.msg})") from error
    except RecursionError as error:
        raise PolicyError(f"{source}: JSON is nested too deeply") from error
    except ValueError as error:  # e.g. an integer beyond Python's digit limit
        raise PolicyError(f"{source}: invalid JSON ({error})") from error

    try:
        document = _unwrap(document)
    except (ValueError, RecursionError) as error:
        raise PolicyError(f"{source}: cannot decode the embedded policy document") from error
    if not isinstance(document, dict) or "Statement" not in document:
        raise PolicyError(f"{source}: not an IAM policy (no 'Statement' element)")

    lines = _statement_lines(text)
    statements = []
    for index, raw in enumerate(as_list(document["Statement"])):
        if not isinstance(raw, dict):
            raise PolicyError(f"{source}: statement {index} is not an object")
        effect = raw.get("Effect")
        if effect not in ("Allow", "Deny"):
            raise PolicyError(f"{source}: statement {index} has no valid 'Effect'")
        _check_shapes(raw, f"{source}: statement {index}")
        line = lines[index] if index < len(lines) else 1
        statements.append(Statement(index=index, line=line, effect=effect, raw=raw))

    version = document.get("Version")
    return Policy(source=source, version=version, statements=tuple(statements))
