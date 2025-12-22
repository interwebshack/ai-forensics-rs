# Roadmap

This roadmap is organized by phases and categories. Each checkbox is a small, testable step.

## Phase 0: Project Hygiene
- [X] Verify workspace metadata in `Cargo.toml` (name, edition, license).
- [X] Confirm `AGENTS.md` matches current goals and security posture.
- [X] Normalize docs folder layout (`docs/architecture`, `docs/safetensor`).
- [ ] Add a short 'Open Questions' section in `README.md`.

## Phase 1: Core Domain Model (TDD)
### 1.1 Report model
- [ ] Add `InspectionReport` summary fields (format, version compatibility, findings count).
- [X] Add `Finding` model for rule id, severity, and message.
- [X] Add `FindingSeverity` enum mapping to CLI and SARIF levels.
- [X] Add unit tests for `InspectionReport::has_errors`.

### 1.2 Configuration model
- [X] Add `InspectionConfig` defaults from spec (header size, tensor count).
- [X] Add per-rule severity config for warnings vs. errors.
- [ ] Add unit tests verifying default values.

### 1.3 Error model
- [X] Add `InspectionError` variants for I/O, format, unsupported, internal.
- [X] Add conversion from `std::io::Error`.
- [ ] Add tests for error display formatting.

## Phase 2: Safetensors Parsing (TDD)
### 2.1 Header and JSON parsing
- [X] Parse header length (u64 LE) without reading full file.
- [X] Validate header length > 0.
- [X] Validate header length <= configured max.
- [X] Validate header length does not exceed file size.
- [X] Parse header JSON as UTF-8 object.
- [X] Reject non-object JSON headers.
- [X] Reject invalid UTF-8 or invalid JSON.
- [X] Reject non-object `__metadata__`.
- [ ] Require at least one tensor entry (excluding `__metadata__`).
- [ ] Enforce allowed top-level keys (tensor entries + optional `__metadata__` only).
- [ ] Validate tensor names (non-empty, no control chars, no path separators).
- [ ] Decide and enforce `__metadata__` schema (allowed value types).
- [ ] Detect duplicate JSON keys in header and enforce policy.

### 2.2 Tensor schema validation
- [X] Validate each tensor entry is an object.
- [X] Validate `dtype` is present and allowed.
- [X] Validate `shape` is an array of integers.
- [X] Validate `data_offsets` has exactly 2 integers.
- [X] Validate `start < end`.
- [X] Validate `shape * dtype_size == data_offsets length`.
- [X] Reject integer overflow in any calculation.
- [ ] Reject empty tensor names and reserved names.
- [ ] Enforce tensor name character set (no control chars, no path separators).
- [ ] Enforce maximum tensor name length (configurable).
- [ ] Enforce maximum rank (number of dimensions).
- [ ] Enforce maximum per-dimension size and total element count.
- [ ] Validate shapes are non-zero for required dims (no empty tensors unless allowed).
- [ ] Validate dtypes against configured allow/deny lists.
- [ ] Detect duplicate tensor entries (by name) and enforce policy.
- [ ] Detect duplicate tensor names with normalization (lowercase + NFC) and enforce policy.
- [ ] Enforce ordering policy for tensor entries (if required by format/profile).
- [ ] Validate `data_offsets` are aligned to dtype size (optional policy).
- [ ] Validate `byte_len` is within configured per-tensor cap (if set).
- [ ] Add tests for each tensor metadata constraint and policy toggle.

### 2.3 Range validation
- [X] Validate all ranges are within file bounds.
- [X] Validate ranges do not overlap.
- [ ] Add optional warning if ranges are not monotonic.

### 2.4 Version compatibility (capability-based)
- [X] Define supported dtypes per spec in a single map.
- [X] Derive minimum compatible version from dtype set.
- [X] Report compatible versions list in `InspectionReport`.
- [X] Add tests for `COMPLEX64` -> `0.7.0` and `U16/U32/U64` -> `0.6.1`.

## Phase 3: Security Rules (CWE / OWASP)
### 3.1 CWE-73 (external reference / path controls)
- [X] Detect `http://`, `https://`, `s3://` in metadata values.
- [X] Detect absolute paths (`/`, `C:\`, `\\server`).
- [ ] Detect relative traversal patterns (`../`, `..\\`) and path separators.
- [X] Make severity configurable (warning or error).
- [ ] Add tests for each pattern.

### 3.2 CWE-116 (output encoding)
- [ ] Add output sanitizer for control characters in text and HTML reports.
- [ ] Add truncation policy for long metadata strings.
- [ ] Add tests for terminal escape sequences and control chars.

### 3.3 CWE-674 / CWE-770 / CWE-789 (resource limits)
- [ ] Add max JSON nesting depth check.
- [ ] Add max total declared tensor bytes (sum of ranges).
- [ ] Add tests for depth/size limit triggers.

### 3.4 CWE-444 (canonical parsing)
- [ ] Decide handling of duplicate JSON keys and document policy.
- [ ] Enforce policy in JSON parsing.
- [ ] Add tests for ambiguous inputs.

## Phase 4: CLI & Reporting
### 4.1 CLI behavior
- [X] `aifx` with no args prints help.
- [ ] `aifx inspect <file>` returns exit code based on findings.
- [X] Add user-friendly error messages for missing files and invalid formats.
- [X] Add verbose logging support with structured logs (no print statements).
- [X] Add `--output` and `--output-file` for text/json/sarif/html.
- [ ] Add `--output-destination` to support `stdout|stderr|file` (default stdout).
- [ ] Add `--output-dir` for multi-file outputs (future HTML assets or bundles).
- [ ] Add `--output-template` for custom text report formatting (safe tokens only).
- [X] Add `--show-contents` (header + tensor metadata) output mode.
- [ ] Add `--show-header` to include header JSON only.
- [ ] Add `--show-metadata` to include tensor metadata only.
- [X] Add `--show-bytes` to include raw tensor bytes (hex or base64) with size caps.
- [ ] Add `--max-bytes-per-tensor` and `--max-total-bytes` CLI flags for byte caps.
- [ ] Add `--redact-metadata` to hide `__metadata__` values in reports.
- [X] Add `--show-tree` to render tensor name hierarchy as a tree.
- [X] Add `--coverage` to report address-space coverage (summary + ranges).
- [ ] Add `--summary` mode for compact report output.
- [ ] Add `--fail-on-warning` to treat warnings as non-zero exit codes.
- [ ] Add tests for CLI output selection.

### 4.2 Report rendering
- [X] Text report includes format + min version + findings.
- [X] JSON report is `InspectionReport` serialized.
- [X] SARIF report contains tool info + findings.
- [X] HTML report embeds JSON and renders findings.
- [X] Text report optionally includes header JSON and tensor metadata.
- [X] JSON report includes header JSON and tensor metadata when requested.
- [X] HTML report optionally renders header JSON and tensor metadata.
- [ ] Decide whether SARIF should include content details or only findings.
- [X] Add optional raw bytes encoding (hex/base64) output with truncation.
- [X] Add tree rendering for tensor names with counts per node.
- [X] Add address-space coverage table and gaps/overlaps summary.
- [ ] Add unit tests for rendering helpers.
- [ ] Add report schema document and version it for JSON/SARIF/HTML.

## Phase 5: Integration Tests
- [X] Add end-to-end test with valid safetensors file.
- [ ] Add end-to-end test with invalid header length.
- [ ] Add end-to-end test with external reference detection.
- [ ] Add CLI integration test (spawn `aifx`).
- [ ] Add tests for verbose logging level toggles.

## Phase 6: Documentation & Diagrams
- [ ] Add C4 context diagram (PlantUML).
- [ ] Add C4 container diagram (PlantUML).
- [ ] Add C4 component diagram for Safetensors flow (PlantUML).
- [ ] Add dataflow diagram for inspect path.
- [ ] Add sequence diagram for inspect happy path.
- [ ] Add sequence diagram for inspect unhappy path (parse error).
- [ ] Add README section describing supported formats and versioning.
- [ ] Add format detection policy documentation (no extension trust).
- [ ] Update `docs/SECURITY.md` with implemented rules and CWE links.
- [ ] Update `SECURITY_TRACEABILITY.md` and `SECURITY_CWE_TRACEABILITY.csv`.
- [ ] Generate OWASP SCP + CWE + Code mapping tables.

## Phase 7: CI & Quality Gates
- [X] Add CI step: `cargo fmt --check`.
- [X] Add CI step: `cargo clippy --all-targets --all-features --workspace`.
- [ ] Add CI step: `cargo test`.
- [ ] Add CI step: check every `unsafe` block has CWE reference.
- [ ] Configure CodeQL to fail on certain severity levels on pull request checks.  
- [ ] Consider adding tools that post scan summaries or annotated results directly into PRs (e.g., SARIF-to-comment solutions). [GitHub Marketplace](https://github.com/marketplace/actions/sarif-to-comment-action)
- [ ] Add Fortify Code Scan Job.  

## Phase 8: IO Sources
- [X] Add `ai-forensics-io` crate for local file inputs.
- [X] Define `ModelSource` interface for future HTTP/S3 sources.
- [X] Add unit tests for local file source open and length reporting.
- [ ] Add roadmap entries for HTTP and S3 adapters (future).
