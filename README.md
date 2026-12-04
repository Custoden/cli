# Custoden CLI

Check npm and PyPI packages, GitHub Actions workflows and CI files for supply chain attacks from your terminal. Install packages only after they pass.

```bash
npx custoden check express lodash@4.17.21 requests==2.32.3
```

It calls the free [Custoden API](https://docs.custoden.com). No account or API key needed, and no runtime dependencies. Requires Node.js 20 or later.

## Commands

| Command | What it does |
|---|---|
| `custoden check <package...>` | Malware, install-time code, typosquatting, new or unpopular releases and known vulnerabilities |
| `custoden install <package...>` | Checks the packages, then installs the exact versions that were checked, only if they pass |
| `custoden scan [dir]` | Checks a local project: dependencies from lockfiles and manifests, workflows and CI files |
| `custoden lockfile [file...]` | Checks every package in a lockfile for known malware and vulnerabilities |
| `custoden workflow [file...]` | Analyzes GitHub Actions workflows (default: `.github/workflows`) |
| `custoden repo <owner/repo>` | Scans a public GitHub repository, like [custoden.com/scan](https://custoden.com/scan) |
| `custoden runs <owner/repo>` | Analyzes the workflows that actually ran, including ones removed or force-pushed away |
| `custoden login` | Connects a free Custoden account to remove rate limits |
| `custoden logout` | Disconnects this computer from your account |
| `custoden whoami` | Shows which account the CLI uses |

Packages are npm by default. Use `pypi:name`, `name==1.2.3` or `--pypi` for PyPI.

```bash
npx custoden check @types/node@24.1.0 pypi:django
npx custoden install -D typescript
npx custoden scan --changed
npx custoden repo expressjs/express
```

## Install packages safely

`custoden install` checks each package first. If one is malicious, suspicious or does not exist, nothing is installed. Otherwise it runs your package manager with the exact versions that were checked:

```text
$ npx custoden install axios
ok         npm axios@1.21.1
Running: npm install axios@1.21.1
```

The package manager is detected from the nearest lockfile (npm, pnpm, Yarn, Bun, pip, uv or Poetry), or set with `--pm`. Add `-D` for a development dependency, and pass anything else after `--`:

```bash
npx custoden install -D vitest -- --ignore-scripts
```

## Scan a project

`custoden scan` reads `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock` and `requirements*.txt`, and sends package names and versions to the API. Workflows and CI files (package manifests, build and test setup, Makefiles, shell scripts) are sent for analysis. Nothing else leaves your machine.

| Option | Effect |
|---|---|
| (default) | Direct dependencies, at their locked versions |
| `--changed` | Only packages, workflows and CI files that changed since `--base` (default `HEAD`), including uncommitted files |
| `--all` | Every locked package, including transitive dependencies |
| `--only packages,workflows,files` | Limit what is checked |
| `--max-packages <n>` | Most packages to check (default 50) |
| `--verbose` | Also list packages without findings |

Without an account, the API is [rate limited](https://docs.custoden.com/getting-started/rate-limits) per IP address and the CLI waits when it reaches the per-minute limit. For large projects, `--changed` keeps scans small, or [sign in](#remove-rate-limits) to remove the limits.

## Remove rate limits

Connect a free account once and the limits are gone. There is nothing to set up and the connection does not expire:

```bash
npx custoden login
```

This opens custoden.com, where you sign in with an email code and approve the connection. The CLI saves its key in `~/.config/custoden/credentials.json` (`%APPDATA%\custoden` on Windows), readable only by you, and the [Custoden MCP server](https://github.com/Custoden/mcp) uses the same file. Your [dashboard](https://custoden.com/dashboard) shows what you scanned and lets you disconnect any device.

In CI or other places without a browser, create an API key on the dashboard and set it as `CUSTODEN_API_KEY`. It takes precedence over the saved sign-in. Use `--no-browser` to print the approval link instead of opening it.

## Check a whole lockfile

`custoden lockfile` sends each lockfile to the API and checks every package in it, including transitive dependencies, for known malware and known vulnerabilities in one request per file. It also flags packages installed from git instead of the registry.

```bash
npx custoden lockfile                  # every supported lockfile in the project
npx custoden lockfile package-lock.json
```

Supported: `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `uv.lock` and `requirements*.txt`, up to 5 MB each. Unlike `scan`, this sends the whole file, including any registry URLs in it.

## Pre-commit hooks

With [pre-commit](https://pre-commit.com), add this to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/Custoden/cli
    rev: v0.2.0
    hooks:
      - id: custoden
```

With Husky or any other hook manager:

```bash
# .husky/pre-commit
npx custoden scan --changed
```

Both run `custoden scan --changed`, which checks new and updated dependencies, workflows and CI files, and blocks the commit when something is at or above the thresholds.

## Exit codes and CI

| Code | Meaning |
|---|---|
| `0` | Nothing at or above the thresholds |
| `1` | A package or finding at or above the thresholds |
| `2` | Usage error, or the check could not complete (for example a rate limit) |

`--fail-on` sets the package threshold: `malicious`, `suspicious` (default), `review` or `never`. `--fail-on-severity` sets the threshold for workflow, CI file and repository findings: `critical`, `high` (default), `medium`, `low` or `never`. Add `--json` for machine-readable output.

For pull requests on GitHub, use the [Custoden GitHub Action](https://github.com/Custoden/action) instead.

## Privacy

Package names and versions, lockfiles, workflow files and CI files are analyzed in memory and not stored. When you are signed in, your account keeps daily counts of how much you scanned, not what you scanned. See the [privacy policy](https://custoden.com/privacy) and [terms of service](https://custoden.com/terms).

## License

MIT
