"""Core data model shared by every parser and rule.

The pipeline is deliberately uniform: a *parser* turns a config file into a list
of normalized ``Resource`` objects, and a *rule* inspects a ``Resource`` and
yields zero or more ``Finding`` objects. Because both sides speak the same two
types, adding a new config format or a new check never touches the engine.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Ordered so thresholds compare naturally (CRITICAL is highest)."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, name: str) -> Severity:
        try:
            return cls[name.strip().upper()]
        except KeyError as exc:
            raise ValueError(f"unknown severity: {name!r}") from exc

    def __str__(self) -> str:
        return self.name


@dataclass
class Resource:
    """A normalized unit of configuration extracted from a file.

    Attributes:
        kind: Stable type identifier, e.g. ``aws_s3_bucket``, ``ansible_task``,
            ``cisco_line``, ``k8s_container``, ``dockerfile_instruction``.
        name: Best-effort human identifier within the file.
        source: The config source family (terraform, ansible, cisco, ...).
        attributes: Parsed key/values the rules inspect.
        file: Path the resource came from.
        line: 1-based line number when known, else 0.
        raw: Original text fragment, for report context.
    """

    kind: str
    name: str
    source: str
    attributes: dict = field(default_factory=dict)
    file: str = ""
    line: int = 0
    raw: str = ""


@dataclass
class Finding:
    """A single rule violation against a resource."""

    rule_id: str
    title: str
    severity: Severity
    message: str
    resource: Resource
    remediation: str = ""
    category: str = "security"

    @property
    def location(self) -> str:
        loc = self.resource.file or "?"
        if self.resource.line:
            loc += f":{self.resource.line}"
        return loc


@dataclass
class Rule:
    """A compliance check bound to one or more resource kinds.

    ``check`` receives a single ``Resource`` and returns an iterable of
    ``Finding`` (usually 0 or 1). Rules are pure functions of a resource, which
    keeps them trivially unit-testable.
    """

    id: str
    title: str
    severity: Severity
    source: str
    check: Callable[[Resource], Iterable[Finding]]
    remediation: str = ""
    category: str = "security"  # "security" or "best-practice"

    def run(self, resource: Resource) -> list[Finding]:
        return list(self.check(resource))


def finding(rule: Rule, resource: Resource, message: str) -> Finding:
    """Helper for rules to emit a Finding that inherits the rule's metadata."""
    return Finding(
        rule_id=rule.id,
        title=rule.title,
        severity=rule.severity,
        message=message,
        resource=resource,
        remediation=rule.remediation,
        category=rule.category,
    )
