"""Parse a Dockerfile into instruction Resources (line-continuation aware)."""

from __future__ import annotations

from confaudit.models import Resource
from confaudit.registry import register_parser


def _logical_lines(text: str):
    """Yield (start_lineno, instruction, argument) joining backslash continuations."""
    buffer = ""
    start = 0
    for i, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not buffer:
            start = i
        buffer += " " + stripped.rstrip("\\") if buffer else stripped.rstrip("\\")
        if stripped.endswith("\\"):
            continue
        parts = buffer.strip().split(None, 1)
        instr = parts[0].upper()
        arg = parts[1] if len(parts) > 1 else ""
        yield start, instr, arg
        buffer = ""


@register_parser("dockerfile")
def parse(path: str) -> list[Resource]:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    instrs = list(_logical_lines(text))
    has_user = any(
        instr == "USER" and arg.strip() not in ("", "root", "0")
        for _, instr, arg in instrs
    )
    out: list[Resource] = []
    for lineno, instr, arg in instrs:
        out.append(
            Resource(
                kind="dockerfile_instruction",
                name=instr,
                source="dockerfile",
                attributes={
                    "instruction": instr,
                    "argument": arg,
                    "file_has_nonroot_user": has_user,
                },
                file=path,
                line=lineno,
                raw=f"{instr} {arg}",
            )
        )
    return out
