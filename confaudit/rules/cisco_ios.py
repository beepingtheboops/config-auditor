"""Cisco IOS hardening rules (security + best-practice)."""

from __future__ import annotations

from confaudit.models import Resource, Rule, Severity
from confaudit.rules.base import make_rule


def _global_lines(res: Resource) -> list[str]:
    return res.attributes.get("lines", []) if res.kind == "cisco_config" else []


def _enable_password(res: Resource, rule: Rule):
    if res.kind == "cisco_line" and res.attributes.get("command", "").startswith("enable password"):
        yield "Uses 'enable password' (weak/none) instead of 'enable secret'"


def _telnet_vty(res: Resource, rule: Rule):
    if res.kind == "cisco_section" and res.name.startswith("line vty"):
        for child in res.attributes.get("children", []):
            if child.startswith("transport input") and ("telnet" in child or "all" in child):
                yield f"VTY line permits Telnet ({child})"


def _snmp_default(res: Resource, rule: Rule):
    cmd = res.attributes.get("command", "") if res.kind == "cisco_line" else ""
    if cmd.startswith("snmp-server community"):
        parts = cmd.split()
        if len(parts) >= 3 and parts[2] in ("public", "private"):
            yield f"SNMP uses a default community string ('{parts[2]}')"


def _http_server(res: Resource, rule: Rule):
    if res.kind == "cisco_line" and res.attributes.get("command", "").strip() == "ip http server":
        yield "Unencrypted HTTP management server is enabled (ip http server)"


def _plaintext_user(res: Resource, rule: Rule):
    cmd = res.attributes.get("command", "") if res.kind == "cisco_line" else ""
    if cmd.startswith("username ") and " password " in cmd and " secret " not in cmd:
        yield f"Local user defined with a plaintext password ({cmd.split()[1]})"


def _no_password_encryption(res: Resource, rule: Rule):
    lines = _global_lines(res)
    if lines and not any(line == "service password-encryption" for line in lines):
        yield "'service password-encryption' is not configured"


def _no_aaa(res: Resource, rule: Rule):
    lines = _global_lines(res)
    if lines and not any(line.startswith("aaa new-model") for line in lines):
        yield "AAA is not enabled (no 'aaa new-model')"


def _no_logging(res: Resource, rule: Rule):
    lines = _global_lines(res)
    if lines and not any(line.startswith("logging ") and line.split()[-1] for line in lines
                         if len(line.split()) >= 2
                         and line.split()[1] not in ("buffered", "console", "trap")):
        yield "No remote syslog target configured (logging host)"


make_rule("CIS001", "enable password instead of enable secret", Severity.CRITICAL, "cisco",
          _enable_password, "Replace with 'enable secret' (type 8/9 hash).")
make_rule("CIS002", "Telnet permitted on VTY lines", Severity.HIGH, "cisco",
          _telnet_vty, "Set 'transport input ssh' on all vty lines.")
make_rule("CIS003", "Default SNMP community string", Severity.HIGH, "cisco",
          _snmp_default, "Use a strong community or migrate to SNMPv3.")
make_rule("CIS004", "Unencrypted HTTP management enabled", Severity.MEDIUM, "cisco",
          _http_server, "Disable 'ip http server'; use 'ip http secure-server' if needed.")
make_rule("CIS005", "Local user with plaintext password", Severity.HIGH, "cisco",
          _plaintext_user, "Use 'username X secret' for a hashed credential.")
make_rule("CIS006", "service password-encryption not set", Severity.MEDIUM, "cisco",
          _no_password_encryption, "Add 'service password-encryption'.")
make_rule("CIS007", "AAA not enabled", Severity.MEDIUM, "cisco",
          _no_aaa, "Enable 'aaa new-model' and centralize auth.", category="best-practice")
make_rule("CIS008", "No remote syslog configured", Severity.LOW, "cisco",
          _no_logging, "Configure a 'logging <host>' target.", category="best-practice")
