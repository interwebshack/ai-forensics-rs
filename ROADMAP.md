# Roadmap

- [ ] Add PlantUML C4 + dataflow/sequence diagrams in docs/architecture/ for the first inspect flow.
- [ ] Expand Safetensors validation to include monotonic offsets (warning) and explicit header JSON structure checks (e.g., no trailing bytes).
- [ ] Add output sanitization for control characters in CLI text/HTML output (CWE-116).
- [ ] Add metadata path traversal checks (relative paths, separators) with severity configurable (CWE-73).
- [ ] Enforce max header nesting depth and total declared tensor bytes (CWE-674, CWE-770, CWE-789).
- [ ] Decide on duplicate key handling and implement canonical parsing rules (CWE-444).
- [ ] Create a CI check that ensures every unsafe block references a CWE.
- [ ] Align the table in `SECURITY_TRACEABILITY.md` directly with OWASP SCP checklist items.
- [ ] Update `SECURITY_TRACEABILITY.md` and `SECURITY_TRACEABILITY.csv` for newly added CWEs.
- [ ] Generate OWASP SCP + CWE + Code mapping tables.
- [ ] Add CLI end-to-end tests (spawn aifx).
