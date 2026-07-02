"""Parse a Cisco IOS running-config into line and section Resources.

IOS config is indentation-scoped: top-level commands plus indented sub-commands
under a parent (interface, line vty, router ...). We emit one Resource per
top-level section with its child lines, plus standalone global command lines,
so rules can reason about both global settings and per-section context.
"""

from __future__ import annotations

from confaudit.models import Resource
from confaudit.registry import register_parser


@register_parser("cisco")
def parse(path: str) -> list[Resource]:
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()

    resources: list[Resource] = []
    current: Resource | None = None

    for lineno, raw in enumerate(lines, start=1):
        if not raw.strip() or raw.strip().startswith("!"):
            current = None
            continue
        indented = raw[0] in (" ", "\t")
        text = raw.strip()

        if not indented:
            # Start of a new global command or section header.
            head = text.split()[0] if text.split() else text
            section_head = text if head in {"interface", "line", "router", "vrf",
                                            "class-map", "policy-map", "crypto"} else None
            current = Resource(
                kind="cisco_section" if section_head else "cisco_line",
                name=text,
                source="cisco",
                attributes={"command": text, "children": []},
                file=path,
                line=lineno,
                raw=raw,
            )
            resources.append(current)
        elif current is not None:
            current.attributes["children"].append(text)

    # Also expose the whole config as one resource for global-absence checks
    # (e.g. "service password-encryption is missing entirely").
    resources.append(
        Resource(
            kind="cisco_config",
            name="running-config",
            source="cisco",
            attributes={"lines": [line_.strip() for line_ in lines if line_.strip()]},
            file=path,
        )
    )
    return resources
