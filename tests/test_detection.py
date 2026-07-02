import os

from confaudit.engine import detect_source


def _p(examples, *parts):
    return os.path.join(examples, *parts)


def test_detects_terraform_hcl(examples):
    assert detect_source(_p(examples, "terraform", "main.tf")) == "terraform_hcl"


def test_detects_terraform_plan(examples):
    assert detect_source(_p(examples, "terraform", "plan.json")) == "terraform_plan"


def test_detects_ansible(examples):
    assert detect_source(_p(examples, "ansible", "playbook.yml")) == "ansible"


def test_detects_kubernetes(examples):
    assert detect_source(_p(examples, "k8s", "deployment.yaml")) == "kubernetes"


def test_detects_cisco(examples):
    assert detect_source(_p(examples, "cisco", "router-config.txt")) == "cisco"


def test_detects_dockerfile(examples):
    assert detect_source(_p(examples, "docker", "Dockerfile")) == "dockerfile"


def test_plain_json_is_not_terraform():
    # a random json file should not be misdetected
    import tempfile

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        fh.write('{"hello": "world"}')
        name = fh.name
    assert detect_source(name) is None
