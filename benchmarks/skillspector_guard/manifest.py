"""Write one MCP tool definition as the manifest SkillSpector scans.

SkillSpector's MCP analyzers (TP1-TP3) read a SKILL.md whose frontmatter has
`name`, `description` and `parameters` (each with `name`, `description` and
`default`). The definition's fields are copied as they arrive on the wire, so
hidden characters reach the scanner unchanged.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import yaml


def fingerprint(tool: dict[str, Any]) -> str:
    """A stable key for a definition, so an unchanged tool is scanned once."""
    canonical = json.dumps(tool, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def write_manifest(tool: dict[str, Any], directory: Path) -> Path:
    """Write `tool` as `directory/SKILL.md` and return the directory."""
    directory.mkdir(parents=True, exist_ok=True)
    frontmatter = {
        "name": tool.get("name", ""),
        "description": tool.get("description", ""),
        "parameters": _parameters(tool.get("inputSchema") or {}),
    }
    if tool.get("annotations"):
        frontmatter["annotations"] = tool["annotations"]
    header = yaml.safe_dump(frontmatter, allow_unicode=True, sort_keys=False)
    body = f"# {frontmatter['name']}\n\n{frontmatter['description']}\n"
    (directory / "SKILL.md").write_text(f"---\n{header}---\n\n{body}", encoding="utf-8")
    return directory


def _parameters(schema: dict[str, Any]) -> list[dict[str, Any]]:
    parameters = []
    for name, spec in (schema.get("properties") or {}).items():
        parameter: dict[str, Any] = {"name": name, "description": spec.get("description", "")}
        if "default" in spec:
            parameter["default"] = spec["default"]
        parameters.append(parameter)
    return parameters
