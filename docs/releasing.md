# Releasing

## Versioning

Sourceline follows semantic versioning. While the major version is 0,
minor releases may add rules and change finding fingerprints; patch
releases are fixes only. Every release updates `CHANGELOG.md`, the
version in `pyproject.toml` and `sourceline_sast/__init__.py`, and the
recorded results in `docs/testing.md`.

## Release checklist

```bash
make test lint typecheck selfscan
python examples/lab/run_simulation.py
python tools/benchmark.py
python tools/generate_demo_assets.py
make sbom
make build
sha256sum dist/* sbom.cyclonedx.json > SHA256SUMS
```

Then tag `vX.Y.Z`, publish the wheel/sdist, the SBOM, and `SHA256SUMS`
as release assets, and write release notes from the changelog. Do not
claim CI is green, a benchmark number, or a test count that was not
observed in the release run.

## SBOM

`tools/generate_sbom.py` produces a CycloneDX 1.5 JSON document using
only the standard library: package identity, the (empty) runtime
dependency set, and a SHA-256 hash of every shipped source file.
Regenerate it per release; it is evidence about contents, not a
signature.

## Signing

Release signing is a documented step, not a current claim. The
recommended path is Sigstore/cosign keyless signing in GitHub Actions
(`cosign sign-blob` over the wheel, SBOM, and `SHA256SUMS`, with the
workflow identity as the signer), falling back to a maintainer GPG key
for manual releases. Until a signed release exists, consumers should
verify `SHA256SUMS` against the release page and build from the tagged
source if they need stronger assurance.

## Support policy

The latest minor release receives bug and false-negative fixes.
Security reports follow `SECURITY.md`. No LTS branch is promised at
this stage; saying otherwise would be inventing a support organisation
that does not exist yet.
