"""Importing this package registers every parser via its module-level decorator."""

from confaudit.parsers import (  # noqa: F401
    ansible,
    cisco_ios,
    dockerfile,
    kubernetes,
    terraform_hcl,
    terraform_plan,
)
