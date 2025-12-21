# AGENTS.md

AI Forensics is a Rust 2021 workspace for inspecting AI model artifacts and proving that file contents match the declared model format specification. The workspace root is `ai-forensics` and is designed for a modular CLI now, with a GUI later.

## Project goals
- Verify model files contain only allowed content per the format specification.
- Provide explainable inspection results for security and compliance teams.
- Support multiple formats (start with Safetensors; expand to PTH, ONNX later).
- Deliver a tested, modular architecture aligned with Separation of Concerns (SoC) and TDD.

## Architecture principles
- **Separation of concerns:** domain logic is format-agnostic; format adapters are isolated; presentation is CLI/GUI.
- **TDD:** implement behavior via tests first; no production code without a failing test.
- **Rust 2021 best practices:** idiomatic error handling, explicit types at boundaries, minimal unsafe.
- **Microsoft Rust best practices:** clear module boundaries, secure defaults, dependency hygiene.
- **Extensibility:** add new format crates without touching core inspection rules.

## Security & compliance
- **OWASP Secure Coding Practices:** follow SCP checklist for input validation, error handling, and logging.
- **CWE mapping:** document mitigations in `docs/architecture/security.md` with CWE identifiers and rationale.
- **Untrusted input:** treat all model files as hostile; never execute model content.
- **Strict parsing:** reject malformed structures; surface unknown or risky fields as findings.

## Proposed workspace layout
- `crates/ai-forensics-core` ? domain types, inspection rules, report model, error model.
- `crates/ai-forensics-format-safetensors` ? Safetensors parsing + validation adapters.
- `crates/ai-forensics-format-registry` ? registry for formats, dispatch by file type/metadata.
- `crates/ai-forensics-cli` ? CLI entrypoint (clap) and user-facing output.
- `crates/ai-forensics-io` ? input sources for local files and future HTTP/S3.
- `crates/ai-forensics-gui` ? placeholder for future GUI.
- `docs/architecture/` ? PlantUML C4 + dataflow + sequence + happy/unhappy paths.
- `tests/` ? workspace-level integration tests.
- `crates/*/tests/` ? crate-level tests (no tests in `src/`).

## Testing rules
- Unit tests live in `crates/*/tests/` and test public APIs.
- Integration tests live in `tests/` at the workspace root.
- Prefer small, deterministic fixtures; avoid network access and time-based behavior.
- Validate both happy and unhappy paths.

## Error handling
- Use domain-specific error enums in `ai-forensics-core`.
- Propagate errors with context; avoid `unwrap` in non-test code.
- Convert format errors into core error types at adapter boundaries.

## Logging and output
- Core crates produce structured results; presentation is in CLI/GUI.
- CLI is responsible for formatting, exit codes, and user messaging.

## Documentation & diagrams
- Maintain C4 diagrams (Context, Container, Component) in `docs/architecture/`.
- Add dataflow and sequence diagrams per feature.
- Include happy and unhappy path diagrams for critical flows.
- Maintain system engineering requirements in `docs/requirements/`.
- Keep Separation of Concerns guidance in `docs/architecture/separation_of_concerns.md`.

## Conventions
- ASCII-only edits unless the file already contains Unicode.
- Keep dependencies minimal; justify new dependencies.
- Use `rg` for searching.

## Open questions tracking
- Keep a short list of open questions in `README.md` or `docs/architecture/decisions.md`.
