"""The audit pipeline: discover files, detect their source, parse, run rules.

File-type detection uses filename first and a lightweight content sniff second,
so a `.yaml` file is correctly routed to the Ansible or Kubernetes parser
without the user having to say which. An explicit ``--type`` always wins.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable

from confaudit import parsers as _parsers  # noqa: F401  (import triggers registration)
from confaudit import rules as _rules  # noqa: F401  (import triggers registration)
from confaudit.models import Finding, Resource
from confaudit.registry import PARSERS, RULES

_YAML_EXT = {".yml", ".yaml"}
_SKIP_DIRS = {".git", ".terraform", "__pycache__", "node_modules", ".venv", "venv"}


def _read(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def detect_source(path: str, text: str | None = None) -> str | None:
    """Return the source family for a file, or None if it isn't auditable."""
    base = os.path.basename(path).lower()
    _, ext = os.path.splitext(base)

    if base == "dockerfile" or base.endswith(".dockerfile") or ext == ".dockerfile":
        return "dockerfile"
    if base.endswith(".tf.json"):
        return "terraform_plan"
    if ext == ".tf":
        return "terraform_hcl"

    if text is None:
        try:
            text = _read(path)
        except OSError:
            return None

    if ext == ".json":
        try:
            data = json.loads(text)
        except ValueError:
            return None
        if isinstance(data, dict) and (
            "resource_changes" in data or "planned_values" in data or "terraform_version" in data
        ):
            return "terraform_plan"
        return None

    if ext in _YAML_EXT:
        return _sniff_yaml(text)

    # Extensionless / .cfg / .conf / .txt: sniff for Cisco IOS.
    if ext in {"", ".cfg", ".conf", ".txt", ".ios"} and _looks_like_cisco(text):
        return "cisco"
    return None


def _sniff_yaml(text: str) -> str | None:
    lowered = text.lower()
    if "apiversion:" in lowered and "kind:" in lowered:
        return "kubernetes"
    # Ansible: a play list with hosts/tasks, or a tasks file with known keys.
    if any(k in lowered for k in ("hosts:", "tasks:", "- name:", "ansible.builtin", "become:")):
        return "ansible"
    return None


def _looks_like_cisco(text: str) -> bool:
    markers = ("interface ", "line vty", "hostname ", "enable secret", "enable password",
               "ip route", "snmp-server", "service password-encryption")
    hits = sum(1 for m in markers if m in text)
    return hits >= 2


def iter_files(path: str) -> Iterable[str]:
    if os.path.isfile(path):
        yield path
        return
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for name in sorted(files):
            yield os.path.join(root, name)


def parse_file(path: str, source: str) -> list[Resource]:
    parser = PARSERS.get(source)
    if parser is None:
        return []
    try:
        return parser(path)
    except Exception as exc:  # noqa: BLE001 - a broken file must not abort the whole scan
        # Surface as a soft resource so the report can note the parse failure.
        return [
            Resource(
                kind="_parse_error",
                name=os.path.basename(path),
                source=source,
                attributes={"error": str(exc)},
                file=path,
            )
        ]


def audit_resource(resource: Resource) -> list[Finding]:
    findings: list[Finding] = []
    for rule in RULES.get(resource.source, []):
        findings.extend(rule.run(resource))
    return findings


def audit_path(path: str, force_type: str | None = None) -> list[Finding]:
    """Audit a file or directory tree and return all findings."""
    findings: list[Finding] = []
    for file_path in iter_files(path):
        source = force_type or detect_source(file_path)
        if not source:
            continue
        for resource in parse_file(file_path, source):
            findings.extend(audit_resource(resource))
    findings.sort(key=lambda f: (-int(f.severity), f.resource.file, f.resource.line, f.rule_id))
    return findings
