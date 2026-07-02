# Architecture

config-auditor is a three-stage pipeline with a plug-in registry on both ends,
so a new config format or a new check is an isolated module, never a change to
the engine.

```mermaid
flowchart LR
    F[config files] --> D[engine: detect source]
    D --> P{parsers}
    P --> R[normalized Resource objects]
    R --> E[engine: run applicable rules]
    E --> RU{rule packs}
    RU --> FI[Finding objects]
    FI --> RE[reporters]
    RE --> T[text]
    RE --> J[JSON]
    RE --> M[Markdown]
    RE --> S[SARIF -> GitHub code scanning]
    E --> G{{CI gate: exit non-zero at/above --fail-on}}
```

## The two shared types

Everything flows through `Resource` (a normalized piece of configuration) and
`Finding` (a rule violation). A **parser** turns a file into `Resource`s; a
**rule** turns a `Resource` into `Finding`s. Because both sides only speak these
two types, parsers and rules are completely decoupled from the engine and from
each other.

## Extension points

- **New source format:** add `parsers/<name>.py` with an `@register_parser`
  function that returns `Resource`s, and teach `detect_source` its file
  signature. Nothing else changes.
- **New check:** add a function to the relevant `rules/<name>.py` and register
  it with `make_rule`. Rules are pure functions of a single `Resource`, so each
  one is a two-line unit test.

## Design choices

- **Auto-detection with an override.** File extension first, then a content
  sniff (a `.yaml` is routed to Ansible vs Kubernetes by its keys); `--type`
  forces a source when detection would be ambiguous.
- **CI-first exit codes.** `--fail-on <severity>` decides the gate, so the same
  binary is a developer convenience locally and a merge gate in a pipeline.
- **SARIF output.** Results drop straight into GitHub code scanning, so findings
  appear inline on pull requests.
- **Fail-safe parsing.** A malformed file becomes a single `_parse_error`
  resource instead of aborting the whole scan.
