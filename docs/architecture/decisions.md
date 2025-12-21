# Architecture Decisions

This log captures key architectural decisions for AI Forensics. Entries are short and
pragmatic, focusing on rationale and consequences.

## ADR-0001: Modular workspace crate boundaries (2025-12-21) [Accepted]
Context: The project needs to support multiple model formats with a CLI now and GUI later.
Decision: Use a Rust 2021 workspace with separate crates for core domain types, format
adapters, format registry/dispatch, IO sources, CLI, and GUI.
Consequences: Clear separation of concerns and easier extensibility; more crates to
maintain and coordinate.

## ADR-0002: Format-agnostic core report model (2025-12-21) [Accepted]
Context: Security and compliance teams need explainable, structured results.
Decision: Define a format-agnostic inspection report with structured findings in
`ai-forensics-core`. Adapters map format specifics into this report.
Consequences: Core remains stable as new formats are added; adapters must perform mapping
and validation explicitly.

## ADR-0003: Strict parsing with hostile input assumptions (2025-12-21) [Accepted]
Context: Model files are untrusted and may be malformed or malicious.
Decision: Enforce strict parsing, reject malformed structures, and surface risky fields
as findings instead of best-effort parsing.
Consequences: Safer defaults with clear failure modes; may reject files some tools accept.

## ADR-0004: Registry-based format dispatch (2025-12-21) [Accepted]
Context: The CLI needs a single entry point that supports multiple formats.
Decision: Route inspection through a format registry that delegates to format-specific
inspectors based on source metadata (e.g., file type).
Consequences: Centralized dispatch logic simplifies CLI; registry must evolve as new
formats are added.

## ADR-0005: Test placement and TDD workflow (2025-12-21) [Accepted]
Context: The project emphasizes TDD and clear API boundaries.
Decision: Put unit tests in `crates/*/tests/` and integration tests in the workspace
`tests/` folder, focusing on public APIs.
Consequences: Tests align with separation of concerns; more upfront test scaffolding.

## ADR-0006: CLI as presentation layer only (2025-12-21) [Accepted]
Context: The CLI should format output without embedding domain logic.
Decision: Keep parsing/inspection in core/adapter crates; the CLI handles flags, output
formatting, and exit codes.
Consequences: CLI remains thin and replaceable; output features require explicit options
plumbed to core.

## Open questions
- Should dispatch use magic bytes in addition to file extensions for all formats?
- What is the minimal set of report fields required for compliance sign-off?
- What default severity should apply to external references in metadata?
- Do we need a strict policy for duplicate JSON keys, and should it be configurable?
- Should we standardize a "strict vs permissive" inspection mode across all formats?
- What is the canonical list of output formats we will support long-term (text/json/sarif/html)?
- How should format adapters report partial parsing success versus hard failures?
- Should external reference detection include relative traversal patterns by default?
- What is the preferred location for format-specific fixtures and golden reports?
