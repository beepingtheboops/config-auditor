"""Terraform rules. Registered for both HCL and plan-JSON sources so the same
check runs whether it sees the declared config or the planned resource values.
"""

from __future__ import annotations

from confaudit.models import Resource, Rule, Severity
from confaudit.rules.base import (
    SECRET_KEY_RE,
    looks_like_secret_literal,
    make_rule,
    truthy,
)

_SENSITIVE_PORTS = {22, 23, 3389, 3306, 5432, 6379, 27017}


def _tf(rule_id, title, severity, check, remediation="", category="security"):
    # Register the identical rule under both Terraform sources.
    for src in ("terraform_hcl", "terraform_plan"):
        make_rule(rule_id, title, severity, src, check, remediation, category)


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _s3_public(res: Resource, rule: Rule):
    if res.kind == "aws_s3_bucket":
        acl = res.attributes.get("acl")
        if acl in ("public-read", "public-read-write", "authenticated-read"):
            yield f"S3 bucket '{res.name}' has a public ACL ({acl})"


def _sg_open(res: Resource, rule: Rule):
    if res.kind != "aws_security_group":
        return
    for ingress in _as_list(res.attributes.get("ingress")):
        if not isinstance(ingress, dict):
            continue
        cidrs = _as_list(ingress.get("cidr_blocks"))
        if "0.0.0.0/0" not in cidrs:
            continue
        frm = ingress.get("from_port", 0)
        to = ingress.get("to_port", 0)
        try:
            frm, to = int(frm), int(to)
        except (TypeError, ValueError):
            frm, to = 0, 0
        exposed = (frm == 0 and to == 0) or any(frm <= p <= to for p in _SENSITIVE_PORTS)
        if exposed:
            yield (f"Security group '{res.name}' allows 0.0.0.0/0 to ports "
                   f"{frm}-{to}")


def _unencrypted(res: Resource, rule: Rule):
    if res.kind == "aws_db_instance" and not truthy(res.attributes.get("storage_encrypted")):
        yield f"RDS instance '{res.name}' does not have storage_encrypted = true"
    if res.kind == "aws_ebs_volume" and not truthy(res.attributes.get("encrypted")):
        yield f"EBS volume '{res.name}' is not encrypted"


def _provider_creds(res: Resource, rule: Rule):
    if res.kind != "provider":
        return
    for key in ("access_key", "secret_key", "password", "token"):
        val = res.attributes.get(key)
        if looks_like_secret_literal(val):
            yield f"Provider '{res.name}' has a hardcoded {key}"


def _var_secret(res: Resource, rule: Rule):
    if res.kind != "variable":
        return
    if SECRET_KEY_RE.search(res.name) and looks_like_secret_literal(res.attributes.get("default")):
        yield f"Variable '{res.name}' ships a secret as its default value"


def _db_public(res: Resource, rule: Rule):
    if res.kind == "aws_db_instance" and truthy(res.attributes.get("publicly_accessible")):
        yield f"RDS instance '{res.name}' is publicly_accessible = true"


def _missing_tags(res: Resource, rule: Rule):
    if res.kind.startswith("aws_") and res.kind not in ("aws_security_group",):
        tags = res.attributes.get("tags")
        if not tags:
            yield f"Resource '{res.kind}.{res.name}' has no tags"


_tf("TF001", "S3 bucket is publicly accessible", Severity.HIGH, _s3_public,
    "Set acl = \"private\" or use aws_s3_bucket_public_access_block.")
_tf("TF002", "Security group open to the internet on a sensitive port", Severity.HIGH, _sg_open,
    "Restrict cidr_blocks to known ranges; never 0.0.0.0/0 on admin ports.")
_tf("TF003", "Storage resource is unencrypted", Severity.MEDIUM, _unencrypted,
    "Enable storage_encrypted / encrypted and supply a KMS key.")
_tf("TF004", "Provider has hardcoded credentials", Severity.HIGH, _provider_creds,
    "Use environment variables, a credentials file, or an assumed role.")
_tf("TF005", "Variable default contains a secret", Severity.MEDIUM, _var_secret,
    "Remove the default and inject the value at runtime (TF_VAR_ / a vault).")
_tf("TF006", "Database is publicly accessible", Severity.HIGH, _db_public,
    "Set publicly_accessible = false and place the DB in a private subnet.")
_tf("TF007", "Resource is missing tags", Severity.LOW, _missing_tags,
    "Add cost-allocation / ownership tags.", category="best-practice")
