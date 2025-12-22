# Contributing

This project uses Rust 2021 and a Cargo workspace. Development follows TDD with tests in
`crates/*/tests/` and workspace integration tests in `tests/`.

## Prerequisites
- Rust toolchain (stable), installed via rustup
- Verify the pinned toolchain: `rustup show` (install if missing with `rustup toolchain install 1.91.1`)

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
cargo clippy --all-targets --all-features --workspace
```


## Coverage (local)

Coverage uses `cargo-llvm-cov`. The `llvm-tools-preview` component is included in
`rust-toolchain.toml` so it is installed automatically when you install the toolchain.

Install the coverage tool:
```bash
cargo install cargo-llvm-cov
```

Generate coverage (LCOV):
```bash
cargo llvm-cov --all-features --workspace --lcov --output-path lcov.info
```

Generate an HTML report:
```bash
cargo llvm-cov --all-features --workspace --html
```

## Viewing CodeQL Security Scan Results

We use **GitHub CodeQL** as part of our automated security scanning to help catch vulnerabilities early.

### Where to find results

After every push or pull request (and on a weekly schedule), CodeQL runs a security scan on the code. All scan results are uploaded to GitHub's **Code Scanning Alerts** interface:
1. Go to the **GitHub repo** on the web.
2. Click the **Security** tab near the top.
3. In the left sidebar, click **Code scanning** > **Code scanning alerts**.

This view shows any alerts raised by CodeQL, including severity, rule details, and affected files. [GitHub Docs](https://docs.github.com/en/code-security/code-scanning/managing-code-scanning-alerts/assessing-code-scanning-alerts-for-your-repository)

### What you'll see
* **Alerts grouped by type and severity** (e.g., critical, high, medium).
* Links to **specific lines of code** triggering issues.
* Suggestions on **how to fix or dismiss** alerts [The GitHub Blog](https://github.blog/changelog/2021-07-19-codeql-code-scanning-new-severity-levels-for-security-alerts)

### How to triage alerts
* Critical or high alerts should be addressed before merging.
* For lower-severity findings, review and triage as appropriate.
* If a finding is a **false positive**, add a comment and/or dismiss it in the Code Scanning UI. [GitHub Docs](https://docs.github.com/en/code-security/code-scanning/managing-code-scanning-alerts)


## Security alignment
- See `docs/SECURITY.md` for the security model and CWE/OWASP mappings.
- See `docs/SECURITY_TRACEABILITY.md` and `docs/SECURITY_CWE_TRACEABILITY.csv` for traceability.

## Requirements
- See `docs/requirements/cli_safetensors_requirements.md` for system requirements.
- See `docs/ci_cd.md` for CI/CD workflows and SonarCloud setup.
