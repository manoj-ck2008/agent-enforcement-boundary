# Information Flow (normative)

Version: 0.4.0. Session model: source → session → derived → sink.

## Rules

1. The session label is the join (max) of the request label and ALL row labels. Row labels come from adapters (server-side); the requester's declaration alone is untrusted.
2. Taint never clears implicitly. There is no silent downgrade path in code.
3. `declassify()` is RECORD-ONLY in v0.4: it validates and logs who/why/what/source/destination/transformation/approval (+expiry), but the engine does not yet evaluate grants. Relying on it for enforcement before P1 is a defect.
4. Lineage (`ingest:`/`derive:`/`declassify:` entries) MUST be sufficient to reconstruct what entered under which label.
5. Formal non-interference is NOT claimed (see LIMITATIONS). The guarantee is auditability + sink enforcement, nothing stronger.
