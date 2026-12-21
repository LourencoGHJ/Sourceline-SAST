"""Generate a CycloneDX-flavoured SBOM using only the standard library.

Sourceline has zero runtime dependencies, so the SBOM lists the package
itself, its declared (empty) dependency set, and a SHA-256 hash of every
shipped source file. That makes release artefacts auditable without
adding a build-time dependency. It is not a signed attestation; see
docs/releasing.md for the signing step.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tomllib
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def build_sbom(root: Path = ROOT) -> dict:
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"
    ]
    files = []
    for path in sorted((root / "sourceline_sast").rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts:
            files.append(
                {
                    "path": path.relative_to(root).as_posix(),
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                }
            )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(),
            "tools": [{"name": "generate_sbom.py", "vendor": "Sourceline"}],
            "component": {
                "type": "application",
                "name": project["name"],
                "version": project["version"],
                "licenses": [{"license": {"id": "MIT"}}],
            },
        },
        "components": [
            {
                "type": "library",
                "name": dependency,
                "scope": "required",
            }
            for dependency in project.get("dependencies", [])
        ],
        "properties": [
            {"name": "sourceline:runtime-dependencies", "value": "none"},
            {"name": "sourceline:source-files", "value": json.dumps(files)},
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", help="write SBOM to this file")
    args = parser.parse_args()
    payload = json.dumps(build_sbom(), indent=2)
    if args.output:
        Path(args.output).write_text(payload + "\n", encoding="utf-8")
        print(f"Wrote SBOM to {args.output}", file=sys.stderr)
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
