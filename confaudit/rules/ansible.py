"""Ansible task rules (security + best-practice)."""

from __future__ import annotations

from confaudit.models import Resource, Rule, Severity
from confaudit.rules.base import (
    SECRET_KEY_RE,
    looks_like_secret_literal,
    make_rule,
    truthy,
)

_PKG_MODULES = {"package", "apt", "yum", "dnf", "pip", "gem", "npm",
                "ansible.builtin.package", "ansible.builtin.apt", "ansible.builtin.yum",
                "ansible.builtin.dnf", "ansible.builtin.pip"}
_CMD_MODULES = {"command", "shell", "raw", "ansible.builtin.command",
                "ansible.builtin.shell", "ansible.builtin.raw"}


def _args(res: Resource) -> dict:
    args = res.attributes.get("args")
    return args if isinstance(args, dict) else {}


def _validate_certs(res: Resource, rule: Rule):
    val = _args(res).get("validate_certs")
    if val is not None and not truthy(val):
        yield f"Task '{res.name}' disables TLS certificate validation (validate_certs)"


def _hardcoded_secret(res: Resource, rule: Rule):
    for key, val in _args(res).items():
        if SECRET_KEY_RE.search(str(key)) and looks_like_secret_literal(val):
            yield f"Task '{res.name}' passes a hardcoded {key}"


def _state_latest(res: Resource, rule: Rule):
    if res.attributes.get("module") in _PKG_MODULES and _args(res).get("state") == "latest":
        yield f"Task '{res.name}' installs with state: latest (non-reproducible)"


def _missing_name(res: Resource, rule: Rule):
    if not res.attributes.get("name"):
        mod = res.attributes.get("module", "task")
        yield f"A '{mod}' task has no name (hurts readability and --start-at-task)"


def _cmd_no_changed_when(res: Resource, rule: Rule):
    if res.attributes.get("module") in _CMD_MODULES and not res.attributes.get("changed_when"):
        yield f"Task '{res.name}' uses command/shell without changed_when (not idempotent)"


make_rule("AN001", "TLS certificate validation disabled", Severity.HIGH, "ansible",
          _validate_certs, "Remove validate_certs: false; fix the trust chain instead.")
make_rule("AN002", "Hardcoded secret in task arguments", Severity.HIGH, "ansible",
          _hardcoded_secret, "Move secrets to Ansible Vault or a lookup plugin.")
make_rule("AN003", "Package installed with state: latest", Severity.MEDIUM, "ansible",
          _state_latest, "Pin an explicit version for reproducible runs.",
          category="best-practice")
make_rule("AN004", "Task is missing a name", Severity.LOW, "ansible",
          _missing_name, "Add a descriptive name: to every task.", category="best-practice")
make_rule("AN005", "command/shell without changed_when", Severity.MEDIUM, "ansible",
          _cmd_no_changed_when, "Set changed_when / use a purpose-built module.",
          category="best-practice")
