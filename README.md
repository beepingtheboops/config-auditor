# config-auditor

[![CI](https://github.com/beepingtheboops/config-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/beepingtheboops/config-auditor/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Code style: ruff](https://img.shields.io/badge/lint-ruff-informational)](https://github.com/astral-sh/ruff)

**Policy-as-code compliance auditing across infrastructure-as-code and device configs.**

`config-auditor` scans **Terraform** (HCL *and* `terraform show -json` plans),
**Ansible**, **Cisco IOS**, **Kubernetes**, and **Dockerfiles** against a built-in
pack of **32 security and best-practice rules**, and reports every violation with
a severity, a location, and a fix. It exits non-zero at or above a severity you
choose, so it works as a developer command locally and a **merge gate in CI**.
Results also export as **SARIF** for GitHub code scanning.

Built to reflect real multi-vendor operations work — one tool that reasons about
cloud IaC, config management, container images, and network device configs the
same way.

---

## Why

Config mistakes that cause incidents look the same across every stack: something
is exposed to the world, a secret is hardcoded, encryption is off, or a workload
runs as root. Rather than a different linter per technology, this is **one engine**
with a shared rule model over all of them:

- **Uniform pipeline.** A *parser* turns any config file into normalized
  `Resource` objects; a *rule* turns a `Resource` into `Finding` objects. Adding
  a format or a check never touches the engine.
- **CI-first.** `--fail-on high` (default) blocks a pull request that introduces
  a high-severity misconfiguration; drop findings into GitHub code scanning with
  SARIF.
- **Auto-detection.** Point it at a directory; it figures out what each file is
  (including telling an Ansible `.yaml` from a Kubernetes one by content).

## Coverage

| Source | Detected from | Example checks |
|---|---|---|
| **Terraform HCL** | `*.tf` | public S3 ACL, `0.0.0.0/0` security groups, hardcoded provider creds, unencrypted storage, public RDS, missing tags |
| **Terraform plan** | `terraform show -json` output | same rules against *planned* resource values (catches computed/module drift) |
| **Ansible** | playbooks / task files | `validate_certs: false`, hardcoded secrets, `state: latest`, missing task names, non-idempotent `command`/`shell` |
| **Cisco IOS** | running-config | `enable password`, Telnet on VTY, default SNMP community, plaintext local users, no `service password-encryption`, no AAA |
| **Kubernetes** | manifests | privileged containers, host namespaces, dangerous capabilities, missing limits, mutable image tags, `runAsNonRoot` |
| **Dockerfile** | `Dockerfile` | runs as root, unpinned base image, secrets in `ENV`/`ARG`, `curl \| sh`, `ADD` vs `COPY` |

Run `confaudit rules` for the full catalog (32 rules, each tagged `security` or `best-practice`).

## Architecture

```mermaid
flowchart LR
    F[config files] --> D[detect source]
    D --> P{parsers}
    P --> R[normalized Resources]
    R --> E[run applicable rules]
    E --> RU{rule packs}
    RU --> FI[Findings]
    FI --> RE[reporters]
    RE --> OUT[text / JSON / Markdown / SARIF]
    E --> G{{CI gate: exit non-zero at/above --fail-on}}
```

See [docs/architecture.md](docs/architecture.md) for the extension points.

## Install

```bash
git clone https://github.com/beepingtheboops/config-auditor.git
cd config-auditor
pip install -e .          # adds the `confaudit` command
```

Requires Python 3.10+. Runtime dependencies: PyYAML and python-hcl2.

## Quickstart

Scan a directory — every file type is detected automatically:

```console
$ confaudit scan examples
[CRITICAL] CIS001  enable password instead of enable secret
    examples/cisco/router-config.txt:4  (cisco_line enable password cisco123)
    Uses 'enable password' (weak/none) instead of 'enable secret'
    fix: Replace with 'enable secret' (type 8/9 hash).

[HIGH] TF002  Security group open to the internet on a sensitive port
    examples/terraform/main.tf  (aws_security_group web)
    Security group 'web' allows 0.0.0.0/0 to ports 22-22
    fix: Restrict cidr_blocks to known ranges; never 0.0.0.0/0 on admin ports.

...

Summary: 1 CRITICAL, 16 HIGH, 12 MEDIUM, 7 LOW across 36 finding(s).
```

Machine-readable output and a CI gate:

```console
$ confaudit scan infra/ --format sarif --out results.sarif
$ confaudit scan infra/ --fail-on high      # exit 1 if any HIGH+ finding
$ confaudit scan main.tf --type terraform_hcl --format json
```

List the rule catalog:

```console
$ confaudit rules --source cisco
CIS001     [CRITICAL] security      cisco          enable password instead of enable secret
CIS002     [HIGH    ] security      cisco          Telnet permitted on VTY lines
CIS003     [HIGH    ] security      cisco          Default SNMP community string
...
```

## Command reference

| Command | Purpose |
|---|---|
| `confaudit scan <path>` | Audit a file or directory. Auto-detects source types. |
| `  --type <source>` | Force a source (`terraform_hcl`, `terraform_plan`, `ansible`, `cisco`, `kubernetes`, `dockerfile`). |
| `  --format {text,json,markdown,sarif}` | Output format (default `text`). |
| `  --fail-on {critical,high,medium,low,info}` | Exit 1 at/above this severity (default `high`). |
| `  --out <file>` | Write the report to a file. |
| `confaudit rules [--source <source>]` | Print the built-in rule catalog. |

## Use it in CI

```yaml
- run: pip install -e .
- run: confaudit scan infra/ --fail-on high
# optional: publish to GitHub code scanning
- run: confaudit scan infra/ --format sarif --out results.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

## Extending it

Adding a check is a small pure function:

```python
# confaudit/rules/kubernetes.py
def _privileged(res, rule):
    if truthy(res.attributes["securityContext"].get("privileged")):
        yield f"Container '{res.name}' runs privileged"

make_rule("K8S001", "Privileged container", Severity.HIGH, "kubernetes",
          _privileged, "Remove privileged: true; grant only needed capabilities.")
```

A new source format is a parser that returns `Resource` objects plus a line in
`detect_source`. Nothing else changes.

## Development

```bash
pip install -e ".[dev]"
pytest -q          # 28 tests
ruff check .
```

## Roadmap

- More cloud providers (Azure/GCP resource rules)
- Terraform module traversal and `for_each` expansion
- Rule severity/enable overrides via a `.confaudit.yml` policy file
- Baseline/allowlist file to suppress accepted findings

## License

MIT — see [LICENSE](LICENSE).
