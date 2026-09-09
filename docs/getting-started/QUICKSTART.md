# Quickstart (5 min, no cloud, no account)

```bash
git clone <this-repo> && cd <repo>
npm install
npm run build
node ./dist/cli/cli.js init
node ./dist/cli/cli.js run examples/demo/policy.json examples/demo/request.json
node ./dist/cli/cli.js explain examples/demo/policy.json examples/demo/request.json
node ./dist/cli/cli.js trace-policy examples/demo/policy.json examples/demo/request.json
node ./dist/cli/cli.js policy test examples/demo/policy.json examples/demo/policy-tests.json
node ./dist/cli/cli.js doctor
npm test && npm run conformance && npm run benchmark
```

Golden path: `SELECT *` → narrowed (`id,name,status` + `tenant='acme'` + `LIMIT 25`) → `ssn` filtered → receipt signed → `verify` with `.boundary-keys.json`.

Next: `docs/security/LIMITATIONS.md` (what is NOT guaranteed), `docs/security/DEPLOYMENT_ASSURANCE.md` (pick a topology), `docs/architecture/sql-dialect.md` (query limits).
