# Architecture Security Rationale

This document summarizes why specific security controls (mapped to CWEs) are part of the
architecture. It complements the detailed CWE mapping and traceability documents.

## Scope
- Applies to all format adapters and the core inspection pipeline.
- Treats all model artifacts as untrusted input.
- Focuses on prevention and explainability, not execution or provenance.

## Rationale by concern

### Input validation and strict parsing
Rationale: Model artifacts are attacker-controlled and can be malformed or ambiguous.
Architecture response: Enforce strict schema validation, reject malformed structures, and
surface risky fields as findings (CWE-20, CWE-444, CWE-176).

### Output safety and explainability
Rationale: Findings and metadata are untrusted and may be rendered in logs and reports.
Architecture response: Sanitize or escape output and cap untrusted strings in reports
(CWE-116).

### Arithmetic and bounds safety
Rationale: Offsets, sizes, and counts are attacker-controlled and can overflow or exceed
file bounds.
Architecture response: Use checked arithmetic and explicit bounds validation before any
reads (CWE-190, CWE-125, CWE-681, CWE-1284).

### Resource limits and DoS resistance
Rationale: Inputs can be crafted to exhaust CPU or memory.
Architecture response: Enforce hard caps on header sizes, tensor counts, nesting depth,
and total declared bytes; avoid unbounded allocations (CWE-400, CWE-674, CWE-770, CWE-789).

### Trust boundaries and path controls
Rationale: Metadata and references can be abused to suggest external resources or paths.
Architecture response: Treat metadata as untrusted and detect external/absolute paths
(CWE-73, CWE-807).

## References
- Detailed security model and CWE list: `docs/SECURITY.md`
- CWE traceability table: `docs/SECURITY_TRACEABILITY.md`
- CWE traceability CSV: `docs/SECURITY_CWE_TRACEABILITY.csv`
