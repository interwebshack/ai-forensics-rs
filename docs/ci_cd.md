# CI/CD

This document summarizes the automation used for builds, linting, and security scans.

## Workflows

### CI (pull requests)
File: `.github/workflows/ci.yml`

Runs on pull requests to `main` and `develop` and includes:
- `cargo fmt --check`
- `cargo clippy --all-targets --all-features --workspace`

### SonarCloud (scheduled/manual)
File: `.github/workflows/sonarcloud.yml`

Runs on a schedule and via manual dispatch:
- Generates coverage with `cargo llvm-cov`
- Uploads results to SonarCloud

Adjust the schedule by editing the `cron` expression in `sonarcloud.yml`.

## Secrets (SonarCloud)

Configure these repository secrets in GitHub:
- `SONAR_TOKEN`: SonarCloud token with analysis permissions.
- `SONAR_PROJECT_KEY`: SonarCloud project key for this repository.
- `SONAR_ORGANIZATION`: SonarCloud organization key.
