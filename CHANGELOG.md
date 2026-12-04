# Changelog

All notable changes to the Custoden CLI. Versions follow [Semantic Versioning](https://semver.org).

## [0.3.1] - 2026-12-04

### Changed

- Shorter login, logout and help messages.

## [0.3.0] - 2026-12-04

### Added

- `custoden login` connects a free Custoden account by approving a code on custoden.com. Signed-in requests have no rate limits, and the connection does not expire.
- `custoden logout` and `custoden whoami`.
- `CUSTODEN_API_KEY` sends an API key from the dashboard, for CI and other places without a browser.

### Changed

- When the rate limit is reached, the error suggests `custoden login`.

## [0.2.0] - 2026-11-30

### Added

- `lockfile` checks every package in a lockfile, including transitive dependencies, for known malware and vulnerabilities in one request per file.
- A [pre-commit](https://pre-commit.com) hook (`id: custoden`) that runs `scan --changed` before each commit.

### Changed

- Multi-line finding details are indented under their finding.

## [0.1.0] - 2026-11-30

### Added

- `check` for npm and PyPI packages, with a warning for packages that do not exist.
- `install`, which checks packages and then installs the exact checked versions with npm, pnpm, Yarn, Bun, pip, uv or Poetry, only if they pass.
- `scan` for local projects: direct, changed (`--changed`) or all locked dependencies, workflows and CI files.
- `workflow`, `repo` and `runs` for GitHub Actions workflows and public repositories.
- `--json` output, `--fail-on` and `--fail-on-severity` thresholds, and exit codes for CI and pre-commit hooks.
