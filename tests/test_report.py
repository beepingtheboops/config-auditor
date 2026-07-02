import json
import os

from confaudit.engine import audit_path
from confaudit.report import to_json, to_markdown, to_sarif, to_text


def _findings(examples):
    return audit_path(os.path.join(examples, "k8s", "deployment.yaml"))


def test_text_report(examples):
    out = to_text(_findings(examples))
    assert "K8S001" in out and "Summary:" in out


def test_json_report_is_valid(examples):
    data = json.loads(to_json(_findings(examples)))
    assert data["total"] == len(_findings(examples))
    assert all("category" in f for f in data["findings"])


def test_markdown_table(examples):
    out = to_markdown(_findings(examples))
    assert out.startswith("# Compliance Audit Report")
    assert "| Severity |" in out


def test_sarif_schema(examples):
    data = json.loads(to_sarif(_findings(examples)))
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["tool"]["driver"]["name"] == "config-auditor"
    assert len(data["runs"][0]["results"]) == len(_findings(examples))


def test_empty_report_passes():
    assert "PASS" in to_text([])
