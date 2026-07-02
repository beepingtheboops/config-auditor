"""Dockerfile rules (security + best-practice)."""

from __future__ import annotations

import re

from confaudit.models import Resource, Rule, Severity
from confaudit.rules.base import SECRET_KEY_RE, looks_like_secret_literal, make_rule

_PIPE_SHELL_RE = re.compile(r"(curl|wget)\b.*\|\s*(sudo\s+)?(sh|bash)", re.IGNORECASE)


def _runs_as_root(res: Resource, rule: Rule):
    # Emit once per file, anchored on the first FROM instruction.
    if res.attributes.get("instruction") == "FROM" and not res.attributes.get(
        "file_has_nonroot_user"
    ):
        yield "Image has no non-root USER; the container runs as root"


def _unpinned_base(res: Resource, rule: Rule):
    if res.attributes.get("instruction") != "FROM":
        return
    image = res.attributes.get("argument", "").split(" as ")[0].strip()
    if not image or image.lower() == "scratch":
        return
    ref = image.rsplit("/", 1)[-1]
    if "@sha256:" in image:
        return
    tag = ref.rsplit(":", 1)[-1] if ":" in ref else ""
    if tag in ("", "latest"):
        yield f"Base image '{image}' is unpinned (missing explicit tag/digest)"


def _secret_in_env(res: Resource, rule: Rule):
    if res.attributes.get("instruction") not in ("ENV", "ARG"):
        return
    arg = res.attributes.get("argument", "")
    key = arg.split("=", 1)[0].split()[0] if arg else ""
    value = arg.split("=", 1)[1].strip() if "=" in arg else ""
    if SECRET_KEY_RE.search(key) and looks_like_secret_literal(value):
        yield f"{res.attributes['instruction']} '{key}' bakes a secret into an image layer"


def _add_instead_of_copy(res: Resource, rule: Rule):
    if res.attributes.get("instruction") == "ADD":
        arg = res.attributes.get("argument", "")
        if not arg.startswith(("http://", "https://")) and ".tar" not in arg:
            yield "ADD used for local files; prefer COPY"


def _pipe_to_shell(res: Resource, rule: Rule):
    if res.attributes.get("instruction") == "RUN" and _PIPE_SHELL_RE.search(
        res.attributes.get("argument", "")
    ):
        yield "RUN pipes a downloaded script straight into a shell (curl | sh)"


def _apt_no_recommends(res: Resource, rule: Rule):
    if res.attributes.get("instruction") != "RUN":
        return
    arg = res.attributes.get("argument", "")
    if "apt-get install" in arg and "--no-install-recommends" not in arg:
        yield "apt-get install without --no-install-recommends (bloats the image)"


make_rule("DOK001", "Container runs as root", Severity.HIGH, "dockerfile",
          _runs_as_root, "Add a non-root 'USER' before the entrypoint.")
make_rule("DOK002", "Unpinned base image", Severity.MEDIUM, "dockerfile",
          _unpinned_base, "Pin an explicit version tag or a digest.",
          category="best-practice")
make_rule("DOK003", "Secret baked into image layer", Severity.HIGH, "dockerfile",
          _secret_in_env, "Use build secrets / runtime env, never ENV/ARG for secrets.")
make_rule("DOK004", "ADD used instead of COPY", Severity.LOW, "dockerfile",
          _add_instead_of_copy, "Use COPY for local files; ADD only for URLs/archives.",
          category="best-practice")
make_rule("DOK005", "Remote script piped into a shell", Severity.MEDIUM, "dockerfile",
          _pipe_to_shell, "Download, verify a checksum, then execute.")
make_rule("DOK006", "apt-get install without --no-install-recommends", Severity.LOW, "dockerfile",
          _apt_no_recommends, "Add --no-install-recommends and clean apt lists.",
          category="best-practice")
