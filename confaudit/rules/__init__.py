"""Importing this package registers every rule pack."""

from confaudit.rules import (  # noqa: F401
    ansible,
    cisco_ios,
    dockerfile,
    kubernetes,
    terraform,
)
