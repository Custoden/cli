# Changelog

All notable changes to the Custoden CLI. Versions follow [Semantic Versioning](https://semver.org).

## [0.1.0] - 2026-11-30

### Added

- `check` for npm and PyPI packages, with a warning for packages that do not exist.
- `install`, which checks packages and then installs the exact checked versions with npm, pnpm, Yarn, Bun, pip, uv or Poetry, only if they pass.
- `scan` for local projects: direct, changed (`--changed`) or all locked dependencies, workflows and CI files.
- `workflow`, `repo` and `runs` for GitHub Actions workflows and public repositories.
- `--json` output, `--fail-on` and `--fail-on-severity` thresholds, and exit codes for CI and pre-commit hooks.
