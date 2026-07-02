"""Shared helpers for writing rules concisely."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable

from confaudit.models import Finding, Resource, Rule, Severity, finding
from confaudit.registry import register_rule

SECRET_KEY_RE = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)",
    re.IGNORECASE,
)


def is_templated(value: object) -> bool:
    """True if the value is an Ansible/Jinja template or a Terraform reference."""
    if not isinstance(value, str):
        return False
    return "{{" in value or value.startswith("${") or "vault" in value.lower()


def looks_like_secret_literal(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip()) and not is_templated(value)


def truthy(value: object) -> bool:
    """Interpret HCL/YAML/plan truthiness (True, "true", "yes", 1)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {"true", "yes", "1", "on"}
    return False


def make_rule(
    rule_id: str,
    title: str,
    severity: Severity,
    source: str,
    check: Callable[[Resource, Rule], Iterable[str]],
    remediation: str = "",
    category: str = "security",
) -> Rule:
    """Build and register a Rule from a check that yields message strings."""

    def _bound(resource: Resource) -> Iterable[Finding]:
        for message in check(resource, _rule):
            yield finding(_rule, resource, message)

    _rule = Rule(
        id=rule_id,
        title=title,
        severity=severity,
        source=source,
        check=_bound,
        remediation=remediation,
        category=category,
    )
    return register_rule(_rule)
