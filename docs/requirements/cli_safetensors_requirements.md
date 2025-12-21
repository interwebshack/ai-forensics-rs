# System Engineering Requirements (CLI Safetensors)

This document defines high-level and detailed requirements for the CLI-only Safetensors inspection scope.

## Level 0: Mission
- Provide a safe, offline inspection tool for Safetensors files that is suitable for cybersecurity validation.

## Level 1: System Requirements
- The system SHALL expose a CLI called `aifx` for Safetensors inspection.
- The system SHALL accept a local file path (relative or absolute) for inspection input.
- The system SHALL validate Safetensors files according to `docs/safetensor/safetensors_spec.md`.
- The system SHALL treat all inputs as untrusted and SHALL NOT execute model content.
- The system SHALL produce inspection reports in text, JSON, SARIF, and single-file HTML.
- The system SHALL be modular to allow future GUI and additional format adapters.
- The system SHALL provide structured logging with an optional verbose mode.

## Level 2: Functional Requirements (CLI)
- `aifx` with no subcommand SHALL print help.
- `aifx inspect <file>` SHALL inspect the file and return a report.
- `--output` SHALL accept `text|json|sarif|html` and default to `text`.
- `--output-file` SHALL write output to the specified path when provided.
- `--show-contents` SHALL include header JSON and tensor metadata in the report.
- `--show-bytes` SHALL include raw tensor bytes in hex or base64 with caps.
- `--bytes-format` SHALL accept `hex|base64` and default to `hex`.
- `--show-tree` SHALL include a hierarchical tensor name tree.
- `--coverage` SHALL include address-space coverage (summary + ranges).
- CLI errors SHALL be user-friendly and include exit codes by failure class.

## Level 2: Functional Requirements (Safetensors)
- The parser SHALL read the 8-byte little-endian header length.
- The parser SHALL reject a header length of zero.
- The parser SHALL reject headers exceeding configured maximum size.
- The parser SHALL reject headers that exceed the file length.
- The parser SHALL parse the header as UTF-8 JSON object.
- The parser SHALL reject non-object `__metadata__`.
- Each tensor entry SHALL contain `dtype`, `shape`, and `data_offsets`.
- `data_offsets` SHALL contain exactly two integers with `start < end`.
- The parser SHALL validate `shape * dtype_size == (end - start)`.
- The parser SHALL reject overlapping or out-of-bounds ranges.
- The parser SHALL compute total declared bytes from tensor shapes and dtypes.

## Level 2: Non-Functional Requirements
- The CLI SHALL avoid loading the entire file into memory when not required.
- The CLI SHALL be deterministic and avoid network access.
- The CLI SHALL avoid unsafe Rust unless justified and documented.
- The CLI SHALL expose a verbose mode for debugging and traceability.

## Level 3: Security Requirements (CLI Safetensors)
- The system SHALL cap header length and tensor count per spec recommendations.
- The system SHALL use checked arithmetic for sizes and offsets.
- The system SHALL reject invalid UTF-8 and invalid JSON.
- The system SHALL detect external references or absolute paths in metadata.
- The system SHOULD avoid outputting raw control characters in text/HTML reports.

## Traceability
- OWASP SCP and CWE mappings are tracked in `docs/SECURITY.md`,
  `docs/SECURITY_TRACEABILITY.md`, and `docs/SECURITY_CWE_TRACEABILITY.csv`.
