# Contributing to Agent Enforcement Boundary

Contributions, adversarial bypass test cases, and ecosystem adapters are welcome.

## 1. Local Development Setup

Requirements:
- Node.js `>= 20` (tested on Node 20, 22, and 24)
- Python `>= 3.10` (for Python SDK parity tests)

```bash
npm install
npm run lint
npm test
npm run conformance
npm run benchmark
npm run demo
python -m unittest discover -s sdk/python/tests -v
```

## 2. Engineering Principles

- **Zero runtime dependencies:** Do not add runtime packages to `package.json` or required dependencies to `sdk/python/pyproject.toml`. All cryptography, DNS resolution, and parsing use standard library primitives.
- **Test at public seams (Red-Green TDD):** Write failing tests exercising `createBoundary()`, `narrowSelect()`, `filterRows()`, `checkSsrf()`, `createMcpToolGuard()`, `guardPgPool()`, or `guardToolMap()` before modifying implementation files.
- **Fail closed:** Ambiguous SQL, unknown classifications, missing egress allowlists, or malformed configs must raise typed `BoundaryError` exceptions (`core/errors.ts`), never approximate or silently pass through.
- **Python SDK parity:** Any change to SQL AST rules, dot-path filtering, or SSRF CIDR logic must be mirrored in `sdk/python/boundary_sdk/` and verified with `python -m unittest discover -s sdk/python/tests -v`.

## 3. Release Verification Checklist

Before opening a pull request, ensure all checks exit `0`:
1. `npm run lint` (strict TypeScript typecheck)
2. `npm test` (157 TypeScript tests across 40 suites)
3. `npm run conformance` (`79/79` adversarial L0-L7 vectors passing)
4. `npm run benchmark` (all p99 CI gates `true`)
5. `npm run demo` (all 7 live attack/defense scenarios pass)
6. `python -m unittest discover -s sdk/python/tests -v` (11 Python SDK unit tests passing)
7. `npm pack --dry-run` (verify no secret files or `.boundary-keys.json` are included)
