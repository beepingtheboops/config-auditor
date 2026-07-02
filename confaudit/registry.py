"""Registries that let parsers and rules self-register via decorators.

New capability is added by dropping a module in ``parsers/`` or ``rules/`` and
decorating; the engine imports the packages and everything wires itself up.
"""

from __future__ import annotations

from collections.abc import Callable

from confaudit.models import Rule

# source name -> parser callable(path:str) -> list[Resource]
PARSERS: dict[str, Callable] = {}
# source name -> list[Rule]
RULES: dict[str, list[Rule]] = {}


def register_parser(source: str):
    def wrap(fn: Callable) -> Callable:
        PARSERS[source] = fn
        return fn

    return wrap


def register_rule(rule: Rule) -> Rule:
    RULES.setdefault(rule.source, []).append(rule)
    return rule


def all_rules() -> list[Rule]:
    out: list[Rule] = []
    for rules in RULES.values():
        out.extend(rules)
    return out
