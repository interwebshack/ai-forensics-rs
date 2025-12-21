# Separation of Concerns

This document captures how the project applies Martin Fowler's Separation of Concerns (SoC)
to the CLI Safetensors inspection scope.

## Core principles
- Keep domain rules independent from input/output mechanics.
- Isolate format-specific parsing from shared inspection policy.
- Keep presentation concerns (CLI/GUI) separate from core logic.

## Current architectural mapping
- Domain core: `crates/ai-forensics-core`
  - Inspection models, findings, errors, and configuration.
- Format adapters: `crates/ai-forensics-format-safetensors`
  - Safetensors parsing and validation rules.
- Registry/dispatch: `crates/ai-forensics-format-registry`
  - Routes inputs to the correct format adapter.
- IO sources: `crates/ai-forensics-io`
  - Local file access now; HTTP/S3 adapters later.
- Presentation: `crates/ai-forensics-cli` and `crates/ai-forensics-gui`
  - CLI/GUI argument parsing, output formatting, logging.

## Boundaries and rules
- Core types MUST NOT depend on CLI or GUI crates.
- Format adapters MUST NOT format user-facing output.
- Presentation layer MUST NOT implement format validation logic.
- Shared policies live in core and are passed into adapters via config.

## Test placement
- Domain tests live in `crates/ai-forensics-core/tests`.
- Adapter tests live in `crates/ai-forensics-format-safetensors/tests`.
- CLI tests live in `crates/ai-forensics-cli/tests`.
- End-to-end tests live in `tests` or a dedicated test crate (decision pending).
