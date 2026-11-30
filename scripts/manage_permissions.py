#!/usr/bin/env python3
"""Safe, auditable CLI helper for inspecting and generalizing Antigravity settings.json permissions.

Pure Python 3.12+ standard library. Every mutating subcommand requires --expected to match the
exact current entry at --index, writes a timestamped .bak backup, and saves JSON atomically.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any

DEFAULT_SETTINGS_PATH = Path.home() / ".gemini" / "antigravity-cli" / "settings.json"


def _resolve_path(raw: str | None) -> Path:
    if raw:
        return Path(os.path.expandvars(raw)).expanduser()
    return DEFAULT_SETTINGS_PATH


def _load_settings(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"Settings file not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError(f"Malformed settings file (root must be a JSON object): {path}")
    return data


PERMISSION_LISTS = ("allow", "ask", "deny")


def _get_permission_list(data: dict[str, Any], list_name: str = "allow") -> list[str]:
    if list_name not in PERMISSION_LISTS:
        raise ValueError(f"Unsupported permission list {list_name!r}; expected one of {PERMISSION_LISTS}")
    perms = data.get("permissions")
    if perms is None:
        return []
    if not isinstance(perms, dict):
        raise ValueError("Malformed settings file ('permissions' must be a JSON object)")
    items = perms.get(list_name)
    if items is None:
        return []
    if not isinstance(items, list) or not all(isinstance(x, str) for x in items):
        raise ValueError(f"Malformed settings file ('permissions.{list_name}' must be a list of strings)")
    return items


def _get_allow_list(data: dict[str, Any]) -> list[str]:
    return _get_permission_list(data, "allow")


def _backup_file(path: Path) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    candidate = path.with_name(f"{path.name}.{stamp}.bak")
    counter = 1
    while candidate.exists():
        candidate = path.with_name(f"{path.name}.{stamp}-{counter}.bak")
        counter += 1
    shutil.copy2(path, candidate)
    return candidate


def _write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(rendered)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _check_rule_warning(rule: str) -> str | None:
    """Return a warning message if a permission rule uses unsupported MCP wildcard syntax."""
    if not (rule.startswith("mcp(") and rule.endswith(")")):
        return None
    inner = rule[4:-1].strip()
    if inner == "*":
        return None
    if "/" not in inner:
        return f"Invalid MCP rule {rule!r}: use mcp(Server/tool), mcp(Server/*), or mcp(*)."
    server, tool = inner.split("/", 1)
    if not server or not tool:
        return f"Invalid MCP rule {rule!r}: use mcp(Server/tool), mcp(Server/*), or mcp(*)."
    if "*" in server:
        return f"Wildcards in MCP server names ({rule!r}) are not supported; use mcp(Server/*) or mcp(*)."
    if "*" in tool and tool != "*":
        return (
            f"Partial MCP tool wildcards like {rule!r} do not match in Antigravity; "
            f"use exact mcp({server}/<tool>) or whole-server mcp({server}/*)."
        )
    return None


def _resolve_index(allow: list[str], index: int) -> int:
    if not allow:
        raise IndexError("permissions.allow is empty")
    resolved = index if index >= 0 else len(allow) + index
    if resolved < 0 or resolved >= len(allow):
        raise IndexError(f"Index {index} out of range for permissions.allow (length {len(allow)})")
    return resolved


def cmd_show(args: argparse.Namespace) -> int:
    path = _resolve_path(args.path)
    list_name = getattr(args, "list", "allow")
    data = _load_settings(path)
    rules = _get_permission_list(data, list_name)
    total = len(rules)

    if args.all or args.last <= 0:
        start = 0
    else:
        start = max(0, total - args.last)

    entries = []
    for idx in range(start, total):
        item: dict[str, Any] = {"index": idx, "value": rules[idx]}
        warning = _check_rule_warning(rules[idx])
        if warning:
            item["warning"] = warning
        entries.append(item)

    other_warnings: list[dict[str, Any]] = []
    for other_name in PERMISSION_LISTS:
        if other_name == list_name:
            continue
        for idx, val in enumerate(_get_permission_list(data, other_name)):
            warning = _check_rule_warning(val)
            if warning:
                other_warnings.append(
                    {"list": other_name, "index": idx, "value": val, "warning": warning}
                )

    if args.json:
        payload: dict[str, Any] = {
            "path": str(path),
            "list": list_name,
            "total": total,
            "entries": entries,
        }
        if other_warnings:
            payload["other_warnings"] = other_warnings
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    print(f"File: {path} (total permissions.{list_name} entries: {total})")
    if not entries:
        print("  (none)")
    else:
        for item in entries:
            suffix = f"  [WARNING: {item['warning']}]" if "warning" in item else ""
            print(f"  [{item['index']}] {item['value']}{suffix}")
    if other_warnings:
        print("Warnings in other permission lists:")
        for w in other_warnings:
            print(f"  [{w['list']}[{w['index']}]] {w['value']}  [WARNING: {w['warning']}]")
    return 0


def cmd_replace(args: argparse.Namespace) -> int:
    path = _resolve_path(args.path)
    list_name = getattr(args, "list", "allow")
    new_val = args.value.strip()
    if not new_val:
        raise ValueError("--value must not be empty")
    rule_warning = _check_rule_warning(new_val)
    if rule_warning:
        raise ValueError(rule_warning)

    data = _load_settings(path)
    rules = _get_permission_list(data, list_name)
    idx = _resolve_index(rules, args.index)
    current = rules[idx]
    if current != args.expected:
        raise ValueError(
            f"Safety guard failed: entry [{idx}] does not match --expected.\n"
            f"  Current : {current!r}\n"
            f"  Expected: {args.expected!r}"
        )

    backup_path = None if args.no_backup else _backup_file(path)
    already_exists = any(i != idx and v == new_val for i, v in enumerate(rules))
    if already_exists:
        del rules[idx]
        action = "deduplicated"
    else:
        rules[idx] = new_val
        action = "replaced"

    data.setdefault("permissions", {})[list_name] = rules
    _write_json_atomic(path, data)

    if args.json:
        print(
            json.dumps(
                {
                    "action": action,
                    "path": str(path),
                    "list": list_name,
                    "backup": str(backup_path) if backup_path else None,
                    "index": idx,
                    "old": current,
                    "new": new_val,
                    "total": len(rules),
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        if backup_path:
            print(f"Backup: {backup_path}")
        if action == "deduplicated":
            print(f"Removed duplicate entry [{idx}] (rule already present in permissions.{list_name}):")
            print(f"  - {current}")
            print(f"  = {new_val}")
        else:
            print(f"Replaced entry [{idx}] in permissions.{list_name}:")
            print(f"  - {current}")
            print(f"  + {new_val}")
    return 0


def cmd_remove(args: argparse.Namespace) -> int:
    path = _resolve_path(args.path)
    list_name = getattr(args, "list", "allow")
    data = _load_settings(path)
    rules = _get_permission_list(data, list_name)
    idx = _resolve_index(rules, args.index)
    current = rules[idx]
    if current != args.expected:
        raise ValueError(
            f"Safety guard failed: entry [{idx}] does not match --expected.\n"
            f"  Current : {current!r}\n"
            f"  Expected: {args.expected!r}"
        )

    backup_path = None if args.no_backup else _backup_file(path)
    del rules[idx]
    data.setdefault("permissions", {})[list_name] = rules
    _write_json_atomic(path, data)

    if args.json:
        print(
            json.dumps(
                {
                    "action": "removed",
                    "path": str(path),
                    "list": list_name,
                    "backup": str(backup_path) if backup_path else None,
                    "index": idx,
                    "removed": current,
                    "total": len(rules),
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        if backup_path:
            print(f"Backup: {backup_path}")
        print(f"Removed entry [{idx}] from permissions.{list_name}:")
        print(f"  - {current}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Inspect and safely generalize Antigravity settings.json permissions.allow entries."
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_show = sub.add_parser("show", help="Show recent or all permissions entries.")
    p_show.add_argument("--list", choices=PERMISSION_LISTS, default="allow", help="Permission list to inspect (default: allow)")
    p_show.add_argument("--last", type=int, default=5, help="Show last N entries (default: 5)")
    p_show.add_argument("--all", action="store_true", help="Show all entries")
    p_show.add_argument("--path", default="", help="Override settings.json path")
    p_show.add_argument("--json", action="store_true", help="Output JSON")
    p_show.set_defaults(func=cmd_show)

    p_rep = sub.add_parser("replace", help="Replace a specific permission entry.")
    p_rep.add_argument("--list", choices=PERMISSION_LISTS, default="allow", help="Permission list to edit (default: allow)")
    p_rep.add_argument("--index", type=int, required=True, help="Entry index (supports negative, e.g. -1)")
    p_rep.add_argument("--expected", required=True, help="Exact current value required to match before replacing")
    p_rep.add_argument("--value", required=True, help="New generalized permission rule")
    p_rep.add_argument("--path", default="", help="Override settings.json path")
    p_rep.add_argument("--no-backup", action="store_true", help="Skip creating a .bak backup")
    p_rep.add_argument("--json", action="store_true", help="Output JSON")
    p_rep.set_defaults(func=cmd_replace)

    p_rem = sub.add_parser("remove", help="Remove a specific permission entry.")
    p_rem.add_argument("--list", choices=PERMISSION_LISTS, default="allow", help="Permission list to edit (default: allow)")
    p_rem.add_argument("--index", type=int, required=True, help="Entry index (supports negative, e.g. -1)")
    p_rem.add_argument("--expected", required=True, help="Exact current value required to match before removing")
    p_rem.add_argument("--path", default="", help="Override settings.json path")
    p_rem.add_argument("--no-backup", action="store_true", help="Skip creating a .bak backup")
    p_rem.add_argument("--json", action="store_true", help="Output JSON")
    p_rem.set_defaults(func=cmd_remove)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
