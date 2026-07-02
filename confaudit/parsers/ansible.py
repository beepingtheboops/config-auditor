"""Parse Ansible playbooks / task files into one Resource per task.

Each task carries its module name and args flattened into attributes so rules
can inspect things like `validate_certs`, `state`, or an inline password.
"""

from __future__ import annotations

import yaml

from confaudit.models import Resource
from confaudit.registry import register_parser

# Keys that are task-level directives, not module arguments.
_DIRECTIVES = {
    "name", "become", "become_user", "when", "loop", "with_items", "register",
    "tags", "notify", "vars", "no_log", "changed_when", "failed_when", "block",
    "rescue", "always", "ignore_errors", "delegate_to", "run_once",
}


def _module_of(task: dict) -> tuple[str, dict]:
    for key, val in task.items():
        if key in _DIRECTIVES:
            continue
        args = val if isinstance(val, dict) else {"_raw": val}
        return key, args
    return "unknown", {}


def _walk_tasks(tasks, path, out, play_idx):
    for task in tasks:
        if not isinstance(task, dict):
            continue
        # Recurse into block/rescue/always.
        nested = False
        for section in ("block", "rescue", "always"):
            if isinstance(task.get(section), list):
                _walk_tasks(task[section], path, out, play_idx)
                nested = True
        if nested:
            continue
        module, args = _module_of(task)
        attrs = {
            "module": module,
            "args": args,
            "name": task.get("name", ""),
            "become": task.get("become", False),
            "no_log": task.get("no_log", False),
            "changed_when": "changed_when" in task,
            "task": task,
        }
        out.append(
            Resource(kind="ansible_task", name=task.get("name") or module,
                     source="ansible", attributes=attrs, file=path)
        )


@register_parser("ansible")
def parse(path: str) -> list[Resource]:
    with open(path, encoding="utf-8") as fh:
        docs = list(yaml.safe_load_all(fh))
    out: list[Resource] = []
    for doc in docs:
        if isinstance(doc, list):
            # Could be a play list or a bare task list.
            for idx, item in enumerate(doc):
                if isinstance(item, dict) and ("tasks" in item or "hosts" in item):
                    for section in ("pre_tasks", "tasks", "post_tasks", "handlers"):
                        if isinstance(item.get(section), list):
                            _walk_tasks(item[section], path, out, idx)
                elif isinstance(item, dict):
                    _walk_tasks([item], path, out, idx)
    return out
