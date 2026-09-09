# Supply chain (v0.2 — minimal, honest)

- Lockfiles: `package-lock.json` committed; `npm ci` in Dockerfile/CI.
- SBOM: `npm run sbom` writes `docs/benchmarks/sbom.json` via `npm ls --json` (CycloneDX conversion = v0.3; npm SBOM command needs registry auth in this env).
- Provenance/attestation + signed artifacts: NOT automated (no release workflow yet); required before any npm publish / image push.
- Secret scanning: no service wired; local gate = `git diff --check` + manual `.boundary-keys.json` review (file is gitignored; `git status` must never show keys). Add GitHub secret-scanning + `gitleaks` in v0.3.
- License scanning: Apache-2.0 repo; deps = `typescript`, `@types/node` only (permissive); `npm ls` review on dep change.
