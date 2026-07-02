"""Parse Terraform HCL into resource + provider + variable Resources."""

from __future__ import annotations

import hcl2

from confaudit.models import Resource
from confaudit.registry import register_parser


@register_parser("terraform_hcl")
def parse(path: str) -> list[Resource]:
    with open(path, encoding="utf-8") as fh:
        doc = hcl2.load(fh)
    resources: list[Resource] = []

    for block in doc.get("resource", []):
        for rtype, bodies in block.items():
            for rname, attrs in bodies.items():
                resources.append(
                    Resource(
                        kind=rtype,
                        name=rname,
                        source="terraform_hcl",
                        attributes=attrs if isinstance(attrs, dict) else {},
                        file=path,
                    )
                )

    for block in doc.get("provider", []):
        for pname, attrs in block.items():
            resources.append(
                Resource(kind="provider", name=pname, source="terraform_hcl",
                         attributes=attrs if isinstance(attrs, dict) else {}, file=path)
            )

    for block in doc.get("variable", []):
        for vname, attrs in block.items():
            resources.append(
                Resource(kind="variable", name=vname, source="terraform_hcl",
                         attributes=attrs if isinstance(attrs, dict) else {}, file=path)
            )
    return resources
