from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .models import SEVERITY_ORDER
from .profiles import PROFILES
from .rules import RULES, CustomRules, CustomSink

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
    jobs: int = 1
    cache_dir: str | None = None
    profile: str | None = None
    custom: CustomRules = field(default_factory=CustomRules)

    def validate(self) -> None:
        if self.min_severity not in SEVERITY_ORDER:
            raise ValueError(f"invalid min_severity: {self.min_severity}")
        if self.fail_on not in {*SEVERITY_ORDER, "never"}:
            raise ValueError(f"invalid fail_on: {self.fail_on}")
        if self.format not in {"text", "json", "sarif", "html", "csv", "junit"}:
            raise ValueError(f"invalid format: {self.format}")
        unknown = self.disabled_rules - RULES.keys() - self.custom.rule_map().keys()
        if unknown:
            raise ValueError(f"unknown rule(s): {', '.join(sorted(unknown))}")
        if self.profile is not None and self.profile not in PROFILES:
            raise ValueError(
                f"invalid profile: {self.profile} "
                f"(choose from {', '.join(sorted(PROFILES))})"
            )
        if self.jobs < 0:
            raise ValueError("jobs must be 0 (auto) or a positive integer")
        for sink in self.custom.sinks:
            if sink.severity not in SEVERITY_ORDER:
                raise ValueError(f"invalid severity for custom sink {sink.call}")
            if sink.argument < 0:
                raise ValueError(f"invalid argument index for custom sink {sink.call}")


def _as_tuple(value, name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple)) and all(isinstance(item, str) for item in value):
        return tuple(value)
    raise ValueError(f"{name} must be a string or a list of strings")


def _parse_custom(value) -> CustomRules:
    if value is None:
        return CustomRules()
    if not isinstance(value, dict):
        raise ValueError("custom must be a table/object")
    unknown = set(value) - {"sources", "sinks", "sanitizers"}
    if unknown:
        raise ValueError(f"unknown custom key(s): {', '.join(sorted(unknown))}")
    sinks = []
    raw_sinks = value.get("sinks", [])
    if isinstance(raw_sinks, dict):
        raw_sinks = [raw_sinks]
    if not isinstance(raw_sinks, list):
        raise ValueError("custom.sinks must be a list of tables")
    for item in raw_sinks:
        if isinstance(item, str):
            sinks.append(CustomSink(call=item))
            continue
        if not isinstance(item, dict) or not isinstance(item.get("call"), str):
            raise ValueError("each custom sink needs a string 'call'")
        allowed = {
            "call", "rule_id", "title", "severity", "cwe", "category",
            "owasp", "message", "recommendation", "argument",
        }
        extra = set(item) - allowed
        if extra:
            raise ValueError(f"unknown custom sink key(s): {', '.join(sorted(extra))}")
        sinks.append(CustomSink(**item))
    raw_sanitizers = value.get("sanitizers", {})
    if not isinstance(raw_sanitizers, dict):
        raise ValueError("custom.sanitizers must be a table/object")
    sanitizers = {
        name: frozenset(_as_tuple(categories, f"custom.sanitizers.{name}"))
        for name, categories in raw_sanitizers.items()
    }
    return CustomRules(
        sources=frozenset(_as_tuple(value.get("sources"), "custom.sources")),
        sinks=tuple(sinks),
        sanitizers=sanitizers,
    )



def load_config(path: str | Path) -> ScanConfig:
    config_path = Path(path)
    raw = config_path.read_bytes()  # sourceline: ignore[SL-PATH-001] operator-supplied config path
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

    known = {
        "exclude", "min_severity", "fail_on", "disabled_rules",
        "format", "jobs", "cache_dir", "profile", "custom",
    }
    unknown_keys = set(data) - known
    if unknown_keys:
        raise ValueError(f"unknown config key(s): {', '.join(sorted(unknown_keys))}")

    for key in ("min_severity", "fail_on", "format", "cache_dir", "profile"):
        if key in data and not isinstance(data[key], str):
            raise ValueError(f"{key} must be a string")
    if "jobs" in data and not isinstance(data["jobs"], int):
        raise ValueError("jobs must be an integer")
    config = ScanConfig(
        exclude=DEFAULT_EXCLUDES + _as_tuple(data.get("exclude"), "exclude"),
        min_severity=data.get("min_severity", "low"),
        fail_on=data.get("fail_on", "high"),
        disabled_rules=frozenset(_as_tuple(data.get("disabled_rules"), "disabled_rules")),
        format=data.get("format", "text"),
        jobs=data.get("jobs", 1),
        cache_dir=data.get("cache_dir"),
        profile=data.get("profile"),
        custom=_parse_custom(data.get("custom")),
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
                # Operator-supplied project path.
                text = pyproject.read_text(encoding="utf-8")  # sourceline: ignore[SL-PATH-001]
                data = tomllib.loads(text)
            except (OSError, tomllib.TOMLDecodeError):
                continue
            tool = data.get("tool")
            if isinstance(tool, dict) and "sourceline" in tool:
                return pyproject
    return None
