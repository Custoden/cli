import { spawn as nodeSpawn } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { readFile, stat } from 'node:fs/promises'
import { basename, dirname, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { ApiError, BATCH_SIZE, DEFAULT_BASE_URL, FILES_BATCH_BYTES, FILES_BATCH_SIZE, LOCKFILE_MAX_BYTES, createClient } from './api.js'
import { deleteCredentials, resolveToken, writeCredentials } from './credentials.js'
import { codeFindingLines, colors, counts, packageErrorLines, packageLines, repoLines, runsLines } from './output.js'
import { discover, gitChanges, packageKey, selectPackages } from './project.js'
import { parseRepository, parseSpec } from './specs.js'

/** @typedef {import('./output.js').Colors} Colors */
/** @typedef {import('./specs.js').Spec} Spec */

export const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version

const VERDICTS = ['ok', 'review', 'suspicious', 'malicious']
const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical']
const PARTS = ['packages', 'workflows', 'files']
const NOT_FOUND = new Set(['package_not_found', 'version_not_found'])
const EXIT = { ok: 0, failed: 1, error: 2 }

const HELP = `Custoden CLI: check dependencies and CI pipelines with the free Custoden API.

Usage
  custoden check <package...>       Check npm or PyPI packages before installing them
  custoden install <package...>     Check packages, then install them only if they pass
  custoden scan [dir]               Check a local project: dependencies, workflows and CI files
  custoden lockfile [file...]       Check every package in lockfiles for known malware and vulnerabilities
  custoden workflow [file...]       Analyze GitHub Actions workflow files
  custoden repo <owner/repo>        Scan a public GitHub repository
  custoden runs <owner/repo>        Analyze the workflows that actually ran in a public repository
  custoden login                    Connect your free Custoden account to remove rate limits
  custoden logout                   Disconnect this computer from your account
  custoden whoami                   Show which account the CLI uses

Packages
  express  express@5.1.0  @scope/name@1.0.0  pypi:requests  requests==2.32.3

Options
  --fail-on <verdict>         Fail on packages at or above: malicious, suspicious (default), review, never
  --fail-on-severity <level>  Fail on findings at or above: critical, high (default), medium, low, never
  --json                      Print the API results as JSON
  --pypi                      Treat package names without a prefix as PyPI packages
  --no-color                  Disable colors (NO_COLOR is respected too)
  -h, --help                  Show help
  -v, --version               Show the version

scan
  --changed                   Only what changed since --base (default HEAD), including uncommitted files
  --base <ref>                Git ref to compare with
  --all                       All locked packages, not only direct dependencies
  --only <parts>              Comma-separated: packages, workflows, files
  --max-packages <n>          Most packages to check (default 50)
  --verbose                   Also list packages without findings

install
  -D, --dev                   Install as a development dependency
  --pm <manager>              npm, pnpm, yarn, bun, pip, uv or poetry (detected from lockfiles by default)
  --dry-run                   Check and print the install command without running it
  -- <args>                   Pass the remaining arguments to the package manager

runs
  --limit <n>                 Number of recent runs to analyze

login
  --no-browser                Print the approval link without opening a browser

Accounts
  The API is free. Without an account it is rate limited per IP address. Run custoden login once to
  connect a free account: no rate limits, a dashboard at https://custoden.com/dashboard, and the
  Custoden MCP server uses the same connection. In CI, set CUSTODEN_API_KEY to a key from the dashboard.

Docs: https://docs.custoden.com/guides/cli`

/**
 * @typedef {object} Io
 * @property {(line: string) => void} out
 * @property {(line: string) => void} err
 * @property {string} cwd
 * @property {boolean} color
 * @property {typeof fetch} [fetch]
 * @property {(seconds: number) => Promise<void>} [sleep]
 * @property {(command: string, args: string[]) => Promise<number>} spawn
 * @property {Record<string, string | undefined>} env
 * @property {(url: string) => void} [open] Opens a link in the default browser.
 * @property {boolean} [interactive] Whether a person is at the terminal.
 */

/** @returns {Io} */
export function defaultIo() {
  return {
    out: (line) => process.stdout.write(`${line}\n`),
    err: (line) => process.stderr.write(`${line}\n`),
    cwd: process.cwd(),
    color: Boolean(process.stdout.isTTY) && !process.env.NO_COLOR && process.env.TERM !== 'dumb',
    spawn: (command, args) =>
      new Promise((done) => {
        const child = nodeSpawn(command, args, { stdio: 'inherit', shell: process.platform === 'win32' })
        child.on('error', (err) => {
          process.stderr.write(`Could not run ${command}: ${err.message}\n`)
          done(127)
        })
        child.on('exit', (code, signal) => done(code ?? (signal ? 1 : 0)))
      }),
    env: process.env,
    open: openBrowser,
    interactive: Boolean(process.stdin.isTTY && process.stdout.isTTY),
  }
}

/** @param {string} url */
function openBrowser(url) {
  const [command, args] =
    process.platform === 'darwin' ? ['open', [url]] : process.platform === 'win32' ? ['cmd', ['/c', 'start', '""', url]] : ['xdg-open', [url]]
  try {
    const child = nodeSpawn(command, args, { stdio: 'ignore', detached: true })
    child.on('error', () => {})
    child.unref()
  } catch {
    // The link is printed as well, so a missing browser is not an error.
  }
}

class UsageError extends Error {}

/** @param {unknown} err */
const message = (err) => (err instanceof Error ? err.message : String(err))

/** @template T @param {T[]} items @param {number} size @returns {T[][]} */
const chunks = (items, size) => Array.from({ length: Math.ceil(items.length / size) }, (_, i) => items.slice(i * size, (i + 1) * size))

/** @param {number} n @param {string} one @param {string} [many] */
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`

/** @template {string} T @param {string | undefined} value @param {readonly T[]} allowed @param {T} fallback @param {string} flag @returns {T} */
function choice(value, allowed, fallback, flag) {
  if (value === undefined) return fallback
  const v = /** @type {T} */ (value.toLowerCase())
  if (!allowed.includes(v)) throw new UsageError(`${flag} must be one of: ${allowed.join(', ')}.`)
  return v
}

/** @param {string | undefined} value @param {number} fallback @param {string} flag */
function positiveInt(value, fallback, flag) {
  if (value === undefined) return fallback
  const n = Number(value)
  if (!Number.isInteger(n) || n < 1) throw new UsageError(`${flag} must be a positive whole number.`)
  return n
}

/**
 * @param {string[]} argv
 * @param {Io} [io]
 * @returns {Promise<number>} Exit code.
 */
export async function main(argv, io = defaultIo()) {
  const dashDash = argv.indexOf('--')
  const passthrough = dashDash === -1 ? [] : argv.slice(dashDash + 1)
  let parsed
  try {
    parsed = parseArgs({
      args: dashDash === -1 ? argv : argv.slice(0, dashDash),
      allowPositionals: true,
      strict: true,
      options: {
        help: { type: 'boolean', short: 'h' },
        version: { type: 'boolean', short: 'v' },
        json: { type: 'boolean' },
        'no-color': { type: 'boolean' },
        pypi: { type: 'boolean' },
        'fail-on': { type: 'string' },
        'fail-on-severity': { type: 'string' },
        'api-url': { type: 'string' },
        changed: { type: 'boolean' },
        base: { type: 'string' },
        all: { type: 'boolean' },
        only: { type: 'string' },
        'max-packages': { type: 'string' },
        verbose: { type: 'boolean' },
        dev: { type: 'boolean', short: 'D' },
        pm: { type: 'string' },
        'dry-run': { type: 'boolean' },
        limit: { type: 'string' },
        'no-browser': { type: 'boolean' },
      },
    })
  } catch (err) {
    io.err(`${message(err)}\nRun custoden --help for usage.`)
    return EXIT.error
  }
  const { values: opts, positionals } = parsed
  const [command, ...args] = positionals

  if (opts.version) {
    io.out(VERSION)
    return EXIT.ok
  }
  if (opts.help || !command || command === 'help') {
    io.out(HELP)
    return command || opts.help ? EXIT.ok : EXIT.error
  }

  const c = colors(io.color && !opts['no-color'] && !opts.json)
  const baseUrl = (opts['api-url'] ?? io.env.CUSTODEN_API_URL ?? DEFAULT_BASE_URL).replace(/\/+$/, '')
  const auth = await resolveToken(io.env, baseUrl)
  const client = createClient({
    baseUrl,
    userAgent: `custoden-cli/${VERSION} (+https://github.com/Custoden/cli)`,
    fetch: io.fetch,
    sleep: io.sleep,
    log: (m) => io.err(c.dim(m)),
    token: auth?.token,
  })

  try {
    const ctx = {
      io,
      c,
      client,
      baseUrl,
      auth,
      opts,
      args,
      passthrough,
      failOn: choice(opts['fail-on'], ['malicious', 'suspicious', 'review', 'never'], 'suspicious', '--fail-on'),
      failOnSeverity: choice(opts['fail-on-severity'], ['critical', 'high', 'medium', 'low', 'never'], 'high', '--fail-on-severity'),
    }
    switch (command) {
      case 'check':
        return await check(ctx)
      case 'install':
      case 'add':
      case 'i':
        return await install(ctx)
      case 'scan':
        return await scan(ctx)
      case 'lockfile':
      case 'lockfiles':
        return await lockfile(ctx)
      case 'workflow':
      case 'workflows':
        return await workflow(ctx)
      case 'repo':
        return await repo(ctx)
      case 'runs':
        return await runs(ctx)
      case 'login':
        return await login(ctx)
      case 'logout':
        return await logout(ctx)
      case 'whoami':
        return await whoami(ctx)
      default:
        throw new UsageError(`Unknown command "${command}".`)
    }
  } catch (err) {
    if (err instanceof UsageError) io.err(`${err.message}\nRun custoden --help for usage.`)
    else if (err instanceof ApiError && err.code === 'rate_limited' && !auth) {
      io.err(`${err.message} Run custoden login to connect a free account and remove rate limits.`)
    } else if (err instanceof ApiError && err.code === 'invalid_api_key') {
      io.err(c.red(auth?.source === 'env' ? `${err.message} Check CUSTODEN_API_KEY.` : `${err.message} Run custoden login to connect again.`))
    } else io.err(c.red(message(err)))
    return EXIT.error
  }
}

/**
 * @typedef {object} Context
 * @property {Io} io
 * @property {Colors} c
 * @property {import('./api.js').Client} client
 * @property {string} baseUrl
 * @property {{ token: string, source: 'env' | 'login', email?: string } | null} auth
 * @property {Record<string, any>} opts
 * @property {string[]} args
 * @property {string[]} passthrough
 * @property {'malicious' | 'suspicious' | 'review' | 'never'} failOn
 * @property {'critical' | 'high' | 'medium' | 'low' | 'never'} failOnSeverity
 */

/** @typedef {{ input: Spec, report?: any, error?: { code: string, message: string, details?: any } }} PackageResult */

/**
 * Checks packages in batches. An API error stops checking and leaves the remaining packages unchecked.
 * @param {Context} ctx
 * @param {Spec[]} specs
 */
async function checkAll(ctx, specs) {
  /** @type {PackageResult[]} */
  const results = []
  for (const batch of chunks(specs, BATCH_SIZE)) {
    try {
      const out = await ctx.client.checkPackages(batch)
      results.push(...out.map((r, i) => ({ ...r, input: batch[i] })))
    } catch (err) {
      return { results, stopped: { error: err, unchecked: specs.length - results.length } }
    }
  }
  return { results, stopped: null }
}

/** @param {Context} ctx @param {PackageResult} r */
function packageFails(ctx, r) {
  if (ctx.failOn === 'never') return false
  if (r.error) return NOT_FOUND.has(r.error.code)
  return VERDICTS.indexOf(r.report.verdict) >= VERDICTS.indexOf(ctx.failOn)
}

/** @param {Context} ctx @param {{ severity: string }} f */
const findingFails = (ctx, f) => ctx.failOnSeverity !== 'never' && SEVERITIES.indexOf(f.severity) >= SEVERITIES.indexOf(ctx.failOnSeverity)

/** @param {Context} ctx @param {PackageResult} r @param {string[]} [files] */
function resultLines(ctx, r, files) {
  return r.report ? packageLines(ctx.c, r.report, { files, verbose: ctx.opts.verbose }) : packageErrorLines(ctx.c, /** @type {any} */ (r.error), r.input)
}

/** @param {Context} ctx */
async function check(ctx) {
  if (!ctx.args.length) throw new UsageError('check needs at least one package, such as custoden check express.')
  const specs = ctx.args.map((a) => parseSpec(a, ctx.opts.pypi ? 'pypi' : 'npm'))
  const { results, stopped } = await checkAll(ctx, specs)
  if (stopped && !results.length) throw stopped.error

  if (ctx.opts.json) {
    ctx.io.out(JSON.stringify({ results, ...(stopped ? { error: message(stopped.error), unchecked: stopped.unchecked } : {}) }, null, 2))
  } else {
    for (const r of results) for (const line of resultLines(ctx, r)) ctx.io.out(line)
    if (stopped) ctx.io.err(ctx.c.yellow(`Stopped with ${plural(stopped.unchecked, 'package')} unchecked: ${message(stopped.error)}`))
  }
  if (results.some((r) => packageFails(ctx, r))) return EXIT.failed
  return stopped || results.some((r) => r.error) ? EXIT.error : EXIT.ok
}

/** @param {string} start @param {string[]} names */
function findUp(start, names) {
  for (let dir = start; ; dir = dirname(dir)) {
    for (const name of names) if (existsSync(join(dir, name))) return name
    if (dirname(dir) === dir) return null
  }
}

/**
 * The requested package manager, or the one whose lockfile is closest to `cwd`.
 * @param {string} cwd
 * @param {'npm' | 'pypi'} ecosystem
 * @param {{ pm?: string, dev?: boolean }} options
 */
export function packageManager(cwd, ecosystem, options) {
  const allowed = ecosystem === 'npm' ? ['npm', 'pnpm', 'yarn', 'bun'] : ['pip', 'uv', 'poetry']
  let pm = options.pm?.toLowerCase()
  if (pm) {
    if (!allowed.includes(pm)) throw new UsageError(`--pm for ${ecosystem === 'npm' ? 'npm' : 'PyPI'} packages must be one of: ${allowed.join(', ')}.`)
  } else if (ecosystem === 'npm') {
    const lock = findUp(cwd, ['pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb', 'package-lock.json'])
    pm = lock === 'pnpm-lock.yaml' ? 'pnpm' : lock === 'yarn.lock' ? 'yarn' : lock?.startsWith('bun.') ? 'bun' : 'npm'
  } else {
    const lock = findUp(cwd, ['uv.lock', 'poetry.lock'])
    pm = lock === 'uv.lock' ? 'uv' : lock === 'poetry.lock' ? 'poetry' : 'pip'
  }
  if (pm === 'pip' && options.dev) throw new UsageError('pip has no development dependencies. Use --pm uv or --pm poetry, or drop --dev.')
  return pm
}

/**
 * @param {string} pm From `packageManager`.
 * @param {Spec[]} pinned Packages with the exact versions that were checked.
 * @param {{ dev?: boolean, passthrough: string[], platform?: string }} options
 */
export function installCommand(pm, pinned, options) {
  const specs = pinned.map((p) => (p.ecosystem === 'pypi' ? `${p.name}==${p.version}` : `${p.name}@${p.version}`))
  const dev = options.dev
  switch (pm) {
    case 'npm':
      return { command: 'npm', args: ['install', ...specs, ...(dev ? ['--save-dev'] : []), ...options.passthrough] }
    case 'pnpm':
    case 'yarn':
    case 'bun':
      return { command: pm, args: ['add', ...specs, ...(dev ? ['--dev'] : []), ...options.passthrough] }
    case 'uv':
      return { command: 'uv', args: ['add', ...specs, ...(dev ? ['--dev'] : []), ...options.passthrough] }
    case 'poetry':
      return { command: 'poetry', args: ['add', ...specs, ...(dev ? ['--group', 'dev'] : []), ...options.passthrough] }
    default:
      return { command: (options.platform ?? process.platform) === 'win32' ? 'python' : 'python3', args: ['-m', 'pip', 'install', ...specs, ...options.passthrough] }
  }
}

/** @param {Context} ctx */
async function install(ctx) {
  if (!ctx.args.length) throw new UsageError('install needs at least one package, such as custoden install express.')
  const specs = ctx.args.map((a) => parseSpec(a, ctx.opts.pypi ? 'pypi' : 'npm'))
  const ecosystems = new Set(specs.map((s) => s.ecosystem))
  if (ecosystems.size > 1) throw new UsageError('Install npm and PyPI packages in separate commands.')
  const pm = packageManager(ctx.io.cwd, specs[0].ecosystem, ctx.opts)

  const { results, stopped } = await checkAll(ctx, specs)
  for (const r of results) for (const line of resultLines(ctx, r)) ctx.io.out(line)
  if (stopped) {
    ctx.io.err(ctx.c.red(`Could not check every package (${message(stopped.error)}). Nothing was installed.`))
    return EXIT.error
  }
  const blocked = results.filter((r) => packageFails(ctx, r) || r.error)
  if (blocked.length) {
    ctx.io.err(ctx.c.red(`Nothing was installed: ${blocked.map((r) => r.input.name).join(', ')} did not pass.`))
    return blocked.some((r) => packageFails(ctx, r)) ? EXIT.failed : EXIT.error
  }

  const pinned = results.map((r) => ({ ...r.input, version: r.report.version }))
  const { command, args } = installCommand(pm, pinned, { dev: ctx.opts.dev, passthrough: ctx.passthrough })
  ctx.io.err(ctx.c.dim(`${ctx.opts['dry-run'] ? 'Would run' : 'Running'}: ${command} ${args.join(' ')}`))
  if (ctx.opts['dry-run']) return EXIT.ok
  return ctx.io.spawn(command, args)
}

/** @param {string} root @param {string} path */
async function readSmall(root, path) {
  const abs = join(root, path)
  const info = await stat(abs)
  if (info.size > FILES_BATCH_BYTES) return null
  return readFile(abs, 'utf8')
}

/** @param {Context} ctx */
async function scan(ctx) {
  const root = resolve(ctx.io.cwd, ctx.args[0] ?? '.')
  if (!existsSync(root)) throw new UsageError(`${ctx.args[0]} does not exist.`)
  const parts = new Set(ctx.opts.only ? String(ctx.opts.only).split(',').map((p) => p.trim().toLowerCase()) : PARTS)
  for (const p of parts) if (!PARTS.includes(p)) throw new UsageError(`--only takes a comma-separated list of: ${PARTS.join(', ')}.`)
  const maxPackages = positiveInt(ctx.opts['max-packages'], 50, '--max-packages')
  const mode = ctx.opts.changed ? 'changed' : ctx.opts.all ? 'all' : 'direct'
  const { io, c } = ctx
  const progress = (/** @type {string} */ m) => !ctx.opts.json && io.err(c.dim(m))

  const found = await discover(root)
  const git = ctx.opts.changed ? await gitChanges(root, ctx.opts.base ?? 'HEAD') : null
  const changed = (/** @type {string} */ p) => !git || git.changed.has(p)
  /** @type {string[]} */
  const notes = []
  let incomplete = false

  /** @type {Array<PackageResult & { files: string[] }>} */
  let packages = []
  let packageTotal = 0
  if (parts.has('packages')) {
    const selection = await selectPackages(root, found, {
      mode,
      before: git?.before,
      only: git ? new Set(found.lockfiles.filter(changed)) : undefined,
    })
    notes.push(...selection.notes)
    packageTotal = selection.packages.length
    const specs = selection.packages.slice(0, maxPackages)
    if (packageTotal > maxPackages) {
      notes.push(`Checked ${maxPackages} of ${packageTotal} packages. Raise --max-packages, use --changed to check only new and updated packages, or run custoden lockfile to check every locked package for known malware and vulnerabilities in one request.`)
      incomplete = true
    }
    if (specs.length) progress(`Checking ${plural(specs.length, 'package')}...`)
    const { results, stopped } = await checkAll(ctx, specs)
    packages = results.map((r) => ({ ...r, files: selection.files.get(packageKey(/** @type {any} */ (r.input))) ?? [] }))
    if (stopped) {
      notes.push(`Stopped with ${plural(stopped.unchecked, 'package')} unchecked: ${message(stopped.error)}`)
      incomplete = true
    }
    if (packages.some((r) => r.error && !NOT_FOUND.has(r.error.code))) incomplete = true
  }

  /** @type {Array<{ file: string, report?: any, error?: string }>} */
  const workflows = []
  if (parts.has('workflows')) {
    const files = found.workflows.filter(changed)
    if (files.length) progress(`Analyzing ${plural(files.length, 'workflow')}...`)
    for (const file of files) {
      try {
        workflows.push({ file, report: await ctx.client.analyzeWorkflow(await readFile(join(root, file), 'utf8')) })
      } catch (err) {
        workflows.push({ file, error: message(err) })
        incomplete = true
      }
    }
  }

  /** @type {any[]} */
  const fileFindings = []
  let filesChecked = 0
  if (parts.has('files')) {
    /** @type {Array<{ path: string, content: string }>} */
    const files = []
    for (const path of found.ciFiles.filter(changed)) {
      const content = await readSmall(root, path).catch(() => null)
      if (content === null) notes.push(`Skipped ${path}: too large or unreadable.`)
      else files.push({ path, content })
    }
    /** @type {Array<Array<{ path: string, content: string }>>} */
    const batches = []
    for (const f of files) {
      const last = batches.at(-1)
      const size = (last ?? []).reduce((n, x) => n + Buffer.byteLength(x.content), 0)
      if (last && last.length < FILES_BATCH_SIZE && size + Buffer.byteLength(f.content) <= FILES_BATCH_BYTES) last.push(f)
      else batches.push([f])
    }
    if (files.length) progress(`Analyzing ${plural(files.length, 'CI file')}...`)
    for (const batch of batches) {
      try {
        const report = await ctx.client.analyzeFiles(batch)
        fileFindings.push(...report.findings)
        filesChecked += batch.length
      } catch (err) {
        notes.push(`Could not analyze ${plural(batch.length, 'CI file')}: ${message(err)}`)
        incomplete = true
      }
    }
  }

  const failingPackages = packages.filter((r) => packageFails(ctx, r))
  const codeFindings = [...workflows.flatMap((w) => (w.report?.findings ?? []).map((/** @type {any} */ f) => ({ ...f, path: w.file }))), ...fileFindings]
  const failingFindings = codeFindings.filter((f) => findingFails(ctx, f))
  const failed = failingPackages.length > 0 || failingFindings.length > 0

  if (ctx.opts.json) {
    io.out(JSON.stringify({ packages, workflows, files: { checked: filesChecked, findings: fileFindings }, notes, failed, incomplete }, null, 2))
    return failed ? EXIT.failed : incomplete ? EXIT.error : EXIT.ok
  }

  const nothing = !packages.length && !workflows.length && !filesChecked
  if (nothing && !notes.length) {
    io.out(ctx.opts.changed ? 'Nothing to check: no dependency, workflow or CI file changes.' : 'Nothing to check: no lockfiles, manifests, workflows or CI files found.')
    return EXIT.ok
  }

  const scope = mode === 'changed' ? 'new or updated' : mode === 'all' ? 'all locked' : 'direct dependencies'
  if (parts.has('packages') && packages.length) {
    io.out(c.bold(`Packages ${c.dim(`(${packages.length} checked, ${scope})`)}`))
    const shown = packages.filter((r) => ctx.opts.verbose || r.error || r.report.verdict !== 'ok' || r.report.vulnerabilities?.length)
    for (const r of shown) for (const line of resultLines(ctx, r, r.files)) io.out(line)
    if (!shown.length) io.out(c.green('No issues found.'))
    io.out('')
  }
  if (workflows.length) {
    io.out(c.bold(`Workflows ${c.dim(`(${workflows.length})`)}`))
    for (const w of workflows) {
      if (w.error) io.out(`${c.yellow('error'.padEnd(8))} ${w.file}: ${w.error}`)
      else for (const line of codeFindingLines(c, w.file, w.report.findings)) io.out(line)
    }
    if (!workflows.some((w) => w.error || w.report.findings.length)) io.out(c.green('No issues found.'))
    io.out('')
  }
  if (parts.has('files') && filesChecked) {
    io.out(c.bold(`CI files ${c.dim(`(${filesChecked})`)}`))
    for (const line of codeFindingLines(c, '', fileFindings)) io.out(line)
    if (!fileFindings.length) io.out(c.green('No issues found.'))
    io.out('')
  }
  for (const n of notes) io.out(c.yellow(n))
  const flagged = packages.filter((r) => r.error || r.report.verdict !== 'ok').length
  const codeParts = [parts.has('workflows') && 'workflows', parts.has('files') && 'CI files'].filter(Boolean).join(' and ')
  const summary = `${[parts.has('packages') && `${plural(flagged, 'package')} flagged`, codeParts && `${plural(codeFindings.length, 'finding')} in ${codeParts}`].filter(Boolean).join(', ')}.`
  io.out(failed ? c.red(`Failed: ${summary}`) : summary)
  return failed ? EXIT.failed : incomplete ? EXIT.error : EXIT.ok
}

const API_LOCKFILES = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'poetry.lock', 'uv.lock']
/** @param {string} path */
const apiLockfile = (path) => API_LOCKFILES.includes(basename(path)) || /^requirements[\w.-]*\.txt$/.test(basename(path))

/** @param {Context} ctx */
async function lockfile(ctx) {
  let files = ctx.args
  if (!files.length) {
    files = (await discover(ctx.io.cwd)).lockfiles.filter(apiLockfile)
    if (!files.length) throw new UsageError('No lockfile given, and none found.')
  }
  for (const file of files) {
    if (!apiLockfile(file)) throw new UsageError(`${file} is not supported. Use one of: ${API_LOCKFILES.join(', ')}, requirements.txt.`)
  }
  /** @type {Array<{ file: string, report?: any, error?: string }>} */
  const results = []
  for (const file of files) {
    const path = resolve(ctx.io.cwd, file)
    try {
      if ((await stat(path)).size > LOCKFILE_MAX_BYTES) throw new Error('Larger than 5 MB.')
      results.push({ file, report: await ctx.client.scanLockfile(basename(file), await readFile(path, 'utf8')) })
    } catch (err) {
      if (err instanceof ApiError && err.code === 'rate_limited') throw err
      results.push({ file, error: message(err) })
    }
  }
  const failed = results.some((r) => r.report?.findings.some((/** @type {any} */ f) => findingFails(ctx, f)))
  const errored = results.some((r) => r.error)
  if (ctx.opts.json) {
    ctx.io.out(JSON.stringify({ results }, null, 2))
  } else {
    for (const r of results) {
      if (r.error) {
        ctx.io.out(`${ctx.c.bold(r.file)}  ${ctx.c.yellow(r.error)}`)
        continue
      }
      const check = r.report.checks?.vulnerabilities
      ctx.io.out(`${ctx.c.bold(r.file)}  ${ctx.c.dim(`${plural(r.report.lockfile.packages, 'package')}, ${counts(r.report.summary)}`)}`)
      for (const line of codeFindingLines(ctx.c, r.file, r.report.findings)) ctx.io.out(line)
      if (check && check.status !== 'complete') ctx.io.out(ctx.c.yellow(`Vulnerability check ${check.status}${check.reason ? `: ${check.reason}` : '.'}`))
    }
  }
  return failed ? EXIT.failed : errored ? EXIT.error : EXIT.ok
}

/** @param {Context} ctx */
async function workflow(ctx) {
  let files = ctx.args
  if (!files.length) {
    files = (await discover(ctx.io.cwd)).workflows
    if (!files.length) throw new UsageError('No workflow files given, and none found in .github/workflows.')
  }
  /** @type {Array<{ file: string, report?: any, error?: string }>} */
  const results = []
  for (const file of files) {
    try {
      results.push({ file, report: await ctx.client.analyzeWorkflow(await readFile(resolve(ctx.io.cwd, file), 'utf8')) })
    } catch (err) {
      if (err instanceof ApiError && err.code === 'rate_limited') throw err
      results.push({ file, error: message(err) })
    }
  }
  const failed = results.some((r) => r.report?.findings.some((/** @type {any} */ f) => findingFails(ctx, f)))
  const errored = results.some((r) => r.error)
  if (ctx.opts.json) {
    ctx.io.out(JSON.stringify({ results }, null, 2))
  } else {
    for (const r of results) {
      if (r.error) {
        ctx.io.out(`${ctx.c.bold(r.file)}  ${ctx.c.yellow(r.error)}`)
        continue
      }
      ctx.io.out(`${ctx.c.bold(r.file)}  ${ctx.c.dim(counts(r.report.summary))}`)
      for (const line of codeFindingLines(ctx.c, r.file, r.report.findings)) ctx.io.out(line)
    }
  }
  return failed ? EXIT.failed : errored ? EXIT.error : EXIT.ok
}

/** @param {Context} ctx */
async function repo(ctx) {
  if (ctx.args.length !== 1) throw new UsageError('repo needs one repository, such as custoden repo expressjs/express.')
  const { owner, repo: name } = parseRepository(ctx.args[0])
  if (!ctx.opts.json) ctx.io.err(ctx.c.dim(`Scanning ${owner}/${name}. This takes a few seconds...`))
  const report = await ctx.client.scanRepository(owner, name)
  if (ctx.opts.json) ctx.io.out(JSON.stringify(report, null, 2))
  else {
    for (const line of repoLines(ctx.c, report)) ctx.io.out(line)
    ctx.io.out('')
    ctx.io.out(`Full report: ${ctx.c.cyan(`https://custoden.com/scan/${report.repository.full_name}`)}`)
  }
  return report.findings.some((/** @type {any} */ f) => findingFails(ctx, f)) ? EXIT.failed : EXIT.ok
}

/** @param {Context} ctx */
async function runs(ctx) {
  if (ctx.args.length !== 1) throw new UsageError('runs needs one repository, such as custoden runs owner/repo.')
  const { owner, repo: name } = parseRepository(ctx.args[0])
  const limit = ctx.opts.limit === undefined ? undefined : positiveInt(ctx.opts.limit, 0, '--limit')
  const report = await ctx.client.scanRuns(owner, name, limit)
  if (ctx.opts.json) ctx.io.out(JSON.stringify(report, null, 2))
  else for (const line of runsLines(ctx.c, report)) ctx.io.out(line)
  return report.findings.some((/** @type {any} */ f) => findingFails(ctx, f)) ? EXIT.failed : EXIT.ok
}

const OS_NAMES = /** @type {Record<string, string>} */ ({ darwin: 'macOS', win32: 'Windows', linux: 'Linux' })

/** @param {Context} ctx */
async function login(ctx) {
  const { io, c } = ctx
  if (ctx.auth?.source === 'env') {
    io.out('CUSTODEN_API_KEY is set, so the CLI already uses that key. Unset it to sign in with custoden login.')
    return EXIT.ok
  }
  if (ctx.auth) {
    const account = await ctx.client.account(ctx.auth.token).catch((err) => {
      if (err instanceof ApiError && err.code === 'invalid_api_key') return null
      throw err
    })
    if (account) {
      io.out(`Already signed in as ${account.email}. Run custoden logout to switch accounts.`)
      return EXIT.ok
    }
  }

  const device = await ctx.client.startLogin('cli', `Custoden CLI on ${OS_NAMES[process.platform] ?? process.platform}`)
  io.err(`Open this page and approve code ${c.bold(device.user_code)} to connect the Custoden CLI:`)
  io.err(`  ${c.cyan(device.verification_uri_complete)}`)
  if (io.open && io.interactive && !ctx.opts['no-browser']) io.open(device.verification_uri_complete)
  io.err(c.dim('Waiting for approval...'))

  const sleep = io.sleep ?? ((/** @type {number} */ s) => new Promise((r) => setTimeout(r, s * 1000)))
  const deadline = Date.now() + device.expires_in * 1000
  let interval = device.interval
  while (Date.now() < deadline) {
    await sleep(interval)
    /** @type {any} */
    let result
    try {
      result = await ctx.client.pollLogin(device.device_code)
    } catch (err) {
      if (err instanceof ApiError && err.code === 'access_denied') throw new Error('The connection was denied on custoden.com.')
      if (err instanceof ApiError && err.code === 'expired_device_code') break
      if (err instanceof ApiError && (err.status === 429 || err.status >= 500 || err.code === 'network_error')) {
        interval = Math.min(interval * 2, 30)
        continue
      }
      throw err
    }
    if (result?.token) {
      const path = await writeCredentials(io.env, { token: result.token, email: result.account.email, api: ctx.baseUrl })
      if (ctx.opts.json) io.out(JSON.stringify({ email: result.account.email, credentials: path }, null, 2))
      else {
        io.out(c.green(`Signed in as ${result.account.email}.`))
        io.out('The CLI and the Custoden MCP server now use this account, without rate limits.')
        io.out(`See your usage at ${c.cyan('https://custoden.com/dashboard')}.`)
      }
      return EXIT.ok
    }
    if (typeof result?.interval === 'number') interval = result.interval
  }
  throw new Error('The code expired before it was approved. Run custoden login again.')
}

/** @param {Context} ctx */
async function logout(ctx) {
  if (ctx.auth?.source === 'login') await ctx.client.logout(ctx.auth.token).catch(() => null)
  await deleteCredentials(ctx.io.env)
  ctx.io.out(ctx.auth?.source === 'login' ? 'Signed out. This computer is disconnected from your account.' : 'Not signed in.')
  if (ctx.auth?.source === 'env') ctx.io.out('CUSTODEN_API_KEY is still set. Unset it to stop using that key.')
  return EXIT.ok
}

/** @param {Context} ctx */
async function whoami(ctx) {
  if (!ctx.auth) {
    if (ctx.opts.json) ctx.io.out(JSON.stringify({ signed_in: false }, null, 2))
    else ctx.io.out('Not signed in. The API is rate limited per IP address. Run custoden login to connect a free account.')
    return EXIT.ok
  }
  const account = await ctx.client.account(ctx.auth.token)
  const source = ctx.auth.source === 'env' ? 'CUSTODEN_API_KEY' : 'custoden login'
  if (ctx.opts.json) ctx.io.out(JSON.stringify({ signed_in: true, email: account.email, source }, null, 2))
  else ctx.io.out(`Signed in as ${account.email} (from ${source}).`)
  return EXIT.ok
}
