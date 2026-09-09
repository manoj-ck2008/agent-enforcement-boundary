# INCIDENT_RESPONSE

Report: SECURITY.md (private channel; PGP future). Include: version/commit, policy hash, receipt(s), request IDs, timestamps, impact, reproduction.

Triage (24h ack target, best-effort OSS): P0 active bypass/exfil in default config → immediate advisory + patch; P1 bypass in non-default config → patch + doc; P2 hardening → roadmap.

Severity: Critical (bypass default-deny/narrow/filter/egress/receipt); High (attenuation/approval/state/effect); Medium (DoS bound/telemetry); Low (docs/UX).

Contain: pin policy to lockdown (deny-all), rotate signing keys (new kid), revoke delegation chains, preserve receipts/logs (hash-chained evidence, do not delete).

Patch: repro + failing test + fix + regression test + CHANGELOG security entry + conformance case (attack corpus §58: every vuln becomes durable test).

Disclose: fixed-version advisory; credit reporter (opt-in); no silent fixes for Critical/High.
