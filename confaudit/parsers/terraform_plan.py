"""Parse `terraform show -json` plan output into per-resource Resources.

Reads resource_changes[].change.after so rules see the *actual* attribute values
Terraform intends to apply, which catches drift static HCL analysis misses.
"""

from __future__ import annotations

import json

from confaudit.models import Resource
from confaudit.registry import register_parser


@register_parser("terraform_plan")
def parse(path: str) -> list[Resource]:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    resources: list[Resource] = []

    for change in data.get("resource_changes", []):
        after = (change.get("change") or {}).get("after") or {}
        actions = (change.get("change") or {}).get("actions") or []
        if "delete" in actions and "create" not in actions:
            continue
        resources.append(
            Resource(
                kind=change.get("type", "unknown"),
                name=change.get("name", change.get("address", "?")),
                source="terraform_plan",
                attributes=after if isinstance(after, dict) else {},
                file=path,
            )
        )

    # Fallback for state-style plans that only expose planned_values.
    if not resources:
        root = (data.get("planned_values") or {}).get("root_module") or {}
        for res in root.get("resources", []):
            resources.append(
                Resource(
                    kind=res.get("type", "unknown"),
                    name=res.get("name", "?"),
                    source="terraform_plan",
                    attributes=res.get("values") or {},
                    file=path,
                )
            )
    return resources
