# Contributing

This project uses Rust 2021 and a Cargo workspace. Development follows TDD with tests in
`crates/*/tests/` and workspace integration tests in `tests/`.

## Prerequisites
- Rust toolchain (stable), installed via rustup

## Common commands

Build the workspace:
```bash
cargo build
```

Run all tests:
```bash
cargo test
```

Run tests for a single crate:
```bash
cargo test -p ai-forensics-format-safetensors
```

Run the CLI:
```bash
cargo run -p ai-forensics-cli -- inspect path/to/model.safetensors --output text
```

Format code:
```bash
cargo fmt
```

Lint code:
```bash
cargo clippy --all-targets --all-features
```

## Security alignment
- See `docs/SECURITY.md` for the security model and CWE/OWASP mappings.
- See `docs/SECURITY_TRACEABILITY.md` and `docs/SECURITY_CWE_TRACEABILITY.csv` for traceability.

## Requirements
- See `docs/requirements/cli_safetensors_requirements.md` for system requirements.
