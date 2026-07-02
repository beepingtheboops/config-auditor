import os

from confaudit.engine import parse_file


def test_terraform_hcl_resources(examples):
    res = parse_file(os.path.join(examples, "terraform", "main.tf"), "terraform_hcl")
    kinds = {r.kind for r in res}
    assert "aws_s3_bucket" in kinds
    assert "provider" in kinds
    assert "variable" in kinds


def test_terraform_plan_resources(examples):
    res = parse_file(os.path.join(examples, "terraform", "plan.json"), "terraform_plan")
    assert {r.kind for r in res} == {"aws_s3_bucket", "aws_ebs_volume"}


def test_ansible_tasks_flattened(examples):
    res = parse_file(os.path.join(examples, "ansible", "playbook.yml"), "ansible")
    assert all(r.kind == "ansible_task" for r in res)
    assert any(r.attributes["module"].endswith("apt") for r in res)


def test_cisco_sections_and_config(examples):
    res = parse_file(os.path.join(examples, "cisco", "router-config.txt"), "cisco")
    kinds = {r.kind for r in res}
    assert "cisco_config" in kinds
    assert any(r.kind == "cisco_section" and r.name.startswith("line vty") for r in res)


def test_kubernetes_unwraps_containers(examples):
    res = parse_file(os.path.join(examples, "k8s", "deployment.yaml"), "kubernetes")
    assert res and all(r.kind == "k8s_container" for r in res)
    assert res[0].attributes["hostFlags"]["hostNetwork"] is True


def test_dockerfile_instructions(examples):
    res = parse_file(os.path.join(examples, "docker", "Dockerfile"), "dockerfile")
    assert res[0].attributes["instruction"] == "FROM"
    assert any(r.attributes["instruction"] == "ENV" for r in res)
