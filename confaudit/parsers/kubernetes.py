"""Parse Kubernetes manifests into one Resource per container.

Pod-spec-bearing kinds (Deployment, StatefulSet, DaemonSet, Job, Pod, ...) are
unwrapped to their containers, with the pod-level securityContext and host*
flags folded in so container rules have the full context in one place.
"""

from __future__ import annotations

import yaml

from confaudit.models import Resource
from confaudit.registry import register_parser

_POD_PARENTS = {
    "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod",
}


def _pod_spec(doc: dict) -> dict | None:
    kind = doc.get("kind")
    if kind == "Pod":
        return doc.get("spec")
    if kind == "CronJob":
        return (((doc.get("spec") or {}).get("jobTemplate") or {}).get("spec") or {}).get(
            "template", {}
        ).get("spec")
    if kind in _POD_PARENTS:
        return ((doc.get("spec") or {}).get("template") or {}).get("spec")
    return None


@register_parser("kubernetes")
def parse(path: str) -> list[Resource]:
    with open(path, encoding="utf-8") as fh:
        docs = list(yaml.safe_load_all(fh))
    out: list[Resource] = []
    for doc in docs:
        if not isinstance(doc, dict) or "kind" not in doc:
            continue
        meta = doc.get("metadata") or {}
        workload = f"{doc.get('kind')}/{meta.get('name', '?')}"
        spec = _pod_spec(doc)
        if not spec:
            continue
        pod_ctx = spec.get("securityContext") or {}
        host_flags = {k: spec.get(k) for k in ("hostNetwork", "hostPID", "hostIPC")}
        containers = (spec.get("containers") or []) + (spec.get("initContainers") or [])
        for c in containers:
            if not isinstance(c, dict):
                continue
            out.append(
                Resource(
                    kind="k8s_container",
                    name=f"{workload}:{c.get('name', '?')}",
                    source="kubernetes",
                    attributes={
                        "container": c,
                        "securityContext": {**pod_ctx, **(c.get("securityContext") or {})},
                        "resources": c.get("resources") or {},
                        "image": c.get("image", ""),
                        "hostFlags": host_flags,
                        "workload": workload,
                    },
                    file=path,
                )
            )
    return out
