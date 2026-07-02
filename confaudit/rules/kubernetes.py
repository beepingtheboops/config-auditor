"""Kubernetes container rules (security + best-practice)."""

from __future__ import annotations

from confaudit.models import Resource, Rule, Severity
from confaudit.rules.base import make_rule, truthy

_DANGEROUS_CAPS = {"ALL", "NET_ADMIN", "SYS_ADMIN", "SYS_PTRACE", "NET_RAW"}


def _sc(res: Resource) -> dict:
    return res.attributes.get("securityContext") or {}


def _privileged(res: Resource, rule: Rule):
    if truthy(_sc(res).get("privileged")):
        yield f"Container '{res.name}' runs privileged"


def _missing_limits(res: Resource, rule: Rule):
    resources = res.attributes.get("resources") or {}
    if not resources.get("limits") or not resources.get("requests"):
        yield f"Container '{res.name}' is missing resource requests/limits"


def _host_namespaces(res: Resource, rule: Rule):
    flags = res.attributes.get("hostFlags") or {}
    for flag, val in flags.items():
        if truthy(val):
            yield f"Pod for '{res.name}' sets {flag}: true"


def _latest_image(res: Resource, rule: Rule):
    image = res.attributes.get("image", "")
    if image and "@sha256:" not in image:
        tag = image.rsplit(":", 1)[-1] if ":" in image.rsplit("/", 1)[-1] else ""
        if tag in ("", "latest"):
            yield f"Container '{res.name}' uses a mutable image tag ('{image}')"


def _run_as_root(res: Resource, rule: Rule):
    sc = _sc(res)
    if not truthy(sc.get("runAsNonRoot")):
        yield f"Container '{res.name}' does not set runAsNonRoot: true"


def _dangerous_caps(res: Resource, rule: Rule):
    caps = (_sc(res).get("capabilities") or {}).get("add") or []
    bad = [c for c in caps if str(c).upper() in _DANGEROUS_CAPS]
    if bad:
        yield f"Container '{res.name}' adds dangerous capabilities: {', '.join(bad)}"


make_rule("K8S001", "Privileged container", Severity.HIGH, "kubernetes",
          _privileged, "Remove privileged: true; grant only needed capabilities.")
make_rule("K8S002", "Missing resource requests/limits", Severity.MEDIUM, "kubernetes",
          _missing_limits, "Set resources.requests and resources.limits.",
          category="best-practice")
make_rule("K8S003", "Host namespace sharing", Severity.HIGH, "kubernetes",
          _host_namespaces, "Do not set hostNetwork/hostPID/hostIPC.")
make_rule("K8S004", "Mutable image tag", Severity.LOW, "kubernetes",
          _latest_image, "Pin an immutable tag or digest (@sha256).",
          category="best-practice")
make_rule("K8S005", "Container may run as root", Severity.MEDIUM, "kubernetes",
          _run_as_root, "Set securityContext.runAsNonRoot: true.")
make_rule("K8S006", "Dangerous Linux capabilities", Severity.HIGH, "kubernetes",
          _dangerous_caps, "Drop ALL and add back only the minimum required.")
