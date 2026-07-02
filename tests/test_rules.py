import os

from confaudit.engine import audit_path
from confaudit.models import Severity
from confaudit.registry import all_rules


def _ids(path, force=None):
    return {f.rule_id for f in audit_path(path, force_type=force)}


def test_terraform_hcl_findings(examples):
    ids = _ids(os.path.join(examples, "terraform", "main.tf"))
    assert {"TF001", "TF002", "TF003", "TF004", "TF005", "TF006", "TF007"} <= ids


def test_terraform_plan_findings(examples):
    ids = _ids(os.path.join(examples, "terraform", "plan.json"))
    assert "TF001" in ids and "TF003" in ids


def test_ansible_findings(examples):
    ids = _ids(os.path.join(examples, "ansible", "playbook.yml"))
    assert {"AN001", "AN002", "AN003", "AN004", "AN005"} <= ids


def test_cisco_findings(examples):
    ids = _ids(os.path.join(examples, "cisco", "router-config.txt"))
    assert {"CIS001", "CIS002", "CIS003", "CIS004", "CIS005", "CIS006"} <= ids


def test_kubernetes_findings(examples):
    ids = _ids(os.path.join(examples, "k8s", "deployment.yaml"))
    assert {"K8S001", "K8S002", "K8S003", "K8S006"} <= ids


def test_dockerfile_findings(examples):
    ids = _ids(os.path.join(examples, "docker", "Dockerfile"))
    assert {"DOK001", "DOK002", "DOK003", "DOK005"} <= ids


def test_clean_example_has_no_findings(examples):
    assert audit_path(os.path.join(examples, "clean")) == []


def test_critical_present(examples):
    findings = audit_path(os.path.join(examples, "cisco"))
    assert any(f.severity == Severity.CRITICAL and f.rule_id == "CIS001" for f in findings)


def test_every_rule_has_unique_id_within_source():
    seen = set()
    for r in all_rules():
        key = (r.source, r.id)
        assert key not in seen, f"duplicate {key}"
        seen.add(key)


def test_findings_sorted_by_severity_desc(examples):
    findings = audit_path(examples)
    sevs = [int(f.severity) for f in findings]
    assert sevs == sorted(sevs, reverse=True)
