from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .models import SEVERITY_ORDER
from .rules import RULES

DEFAULT_EXCLUDES = (
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    "build",
    "dist",
    ".tox",
)


@dataclass
class ScanConfig:
    exclude: tuple[str, ...] = DEFAULT_EXCLUDES
    min_severity: str = "low"
    fail_on: str = "high"
    disabled_rules: frozenset[str] = frozenset()
    format: str = "text"

    def validate(self) -> None:
        if self.min_severity not in SEVERITY_ORDER:
            raise ValueError(f"invalid min_severity: {self.min_severity}")
        if self.fail_on not in {*SEVERITY_ORDER, "never"}:
            raise ValueError(f"invalid fail_on: {self.fail_on}")
        if self.format not in {"text", "json", "sarif"}:
            raise ValueError(f"invalid format: {self.format}")
        unknown = self.disabled_rules - RULES.keys()
        if unknown:
            raise ValueError(f"unknown rule(s): {', '.join(sorted(unknown))}")


def _as_tuple(value, name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple)) and all(isinstance(item, str) for item in value):
        return tuple(value)
    raise ValueError(f"{name} must be a string or a list of strings")


def load_config(path: str | Path) -> ScanConfig:
    config_path = Path(path)
    raw = config_path.read_bytes()
    if config_path.suffix == ".json":
        data = json.loads(raw.decode("utf-8"))
    elif config_path.suffix in {".toml", ""}:
        data = tomllib.loads(raw.decode("utf-8"))
    else:
        raise ValueError("config must be a .toml or .json file")

    if not isinstance(data, dict):
        raise ValueError("config root must be a table/object")
    if isinstance(data.get("tool"), dict) and "sourceline" in data["tool"]:
        data = data["tool"]["sourceline"]
    elif "sourceline" in data:
        data = data["sourceline"]
    if not isinstance(data, dict):
        raise ValueError("config root must be a table/object")

    known = {"exclude", "min_severity", "fail_on", "disabled_rules", "format"}
    unknown_keys = set(data) - known
    if unknown_keys:
        raise ValueError(f"unknown config key(s): {', '.join(sorted(unknown_keys))}")

    for key in ("min_severity", "fail_on", "format"):
        if key in data and not isinstance(data[key], str):
            raise ValueError(f"{key} must be a string")
    config = ScanConfig(
        exclude=DEFAULT_EXCLUDES + _as_tuple(data.get("exclude"), "exclude"),
        min_severity=data.get("min_severity", "low"),
        fail_on=data.get("fail_on", "high"),
        disabled_rules=frozenset(_as_tuple(data.get("disabled_rules"), "disabled_rules")),
        format=data.get("format", "text"),
    )
    config.validate()
    return config


def discover_config(start: str | Path = ".") -> Path | None:
    current = Path(start).resolve()
    if current.is_file():
        current = current.parent
    for directory in (current, *current.parents):
        for name in ("sourceline.toml", ".sourceline.toml"):
            candidate = directory / name
            if candidate.is_file():
                return candidate
        pyproject = directory / "pyproject.toml"
        if pyproject.is_file():
            try:
                data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            except (OSError, tomllib.TOMLDecodeError):
                continue
            tool = data.get("tool")
            if isinstance(tool, dict) and "sourceline" in tool:
                return pyproject
    return None
