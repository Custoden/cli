import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { installCommand, main, packageManager } from '../src/cli.js'
import { discover, selectPackages } from '../src/project.js'
import { parseRepository, parseSpec } from '../src/specs.js'

/** @param {any} input @param {string} verdict @param {object} [extra] */
const report = (input, verdict = 'ok', extra = {}) => ({
  ecosystem: input.ecosystem,
  name: input.name,
  version: input.version ?? '1.0.0',
  verdict,
  risk: verdict === 'ok' ? 'none' : 'high',
  findings: verdict === 'ok' ? [] : [{ id: 'x', severity: 'high', title: 'Bad thing', detail: 'Details' }],
  vulnerabilities: [],
  package: { latest_version: input.version ?? '1.0.0' },
  ...extra,
})

/**
 * @param {{ verdicts?: Record<string, string>, missing?: string[], workflow?: any[], files?: any[], lockfile?: any[], status?: number }} [options]
 */
function harness(options = {}) {
  /** @type {Array<{ url: string, body: any }>} */
  const calls = []
  /** @type {string[]} */
  const out = []
  /** @type {string[]} */
  const err = []
  /** @type {Array<{ command: string, args: string[] }>} */
  const spawned = []
  /** @type {typeof fetch} */
  const fetch = async (input, init = {}) => {
    const url = String(input)
    const body = init.body ? JSON.parse(String(init.body)) : undefined
    calls.push({ url, body })
    const json = (/** @type {number} */ status, /** @type {any} */ data, headers = {}) =>
      new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json', ...headers } })
    if (options.status) return json(options.status, { error: { code: 'rate_limited', message: 'Rate limit exceeded.' } }, { 'retry-after': '3600' })
    if (url.endsWith('/v1/packages/check')) {
      return json(200, {
        results: body.packages.map((/** @type {any} */ p) =>
          options.missing?.includes(p.name)
            ? { input: p, error: { code: 'package_not_found', message: 'Not found.' } }
            : { input: p, report: report(p, options.verdicts?.[p.name]) },
        ),
      })
    }
    if (url.endsWith('/v1/packages/lockfile')) {
      const findings = options.lockfile ?? []
      return json(200, { lockfile: { filename: body.filename, ecosystem: 'npm', packages: 3 }, summary: { total: findings.length }, findings, checks: { vulnerabilities: { status: 'complete' } } })
    }
    if (url.endsWith('/v1/github/workflows/analyze')) {
      const findings = options.workflow ?? []
      return json(200, { summary: { total: findings.length }, findings })
    }
    if (url.endsWith('/v1/github/files/analyze')) {
      const findings = options.files ?? []
      return json(200, { summary: { total: findings.length }, findings })
    }
    return json(404, { error: { code: 'not_found', message: 'No such endpoint.' } })
  }
  /** @param {string[]} argv @param {string} [cwd] */
  const run = (argv, cwd = process.cwd()) =>
    main(argv, {
      out: (l) => out.push(l),
      err: (l) => err.push(l),
      cwd,
      color: false,
      fetch,
      sleep: async () => {},
      spawn: async (command, args) => {
        spawned.push({ command, args })
        return 0
      },
      env: { CUSTODEN_API_URL: 'https://api.test' },
    })
  return { run, calls, out, err, spawned }
}

/** @param {Record<string, string>} files */
function project(files) {
  const dir = mkdtempSync(join(tmpdir(), 'custoden-cli-'))
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(join(dir, path, '..'), { recursive: true })
    writeFileSync(join(dir, path), content)
  }
  return dir
}

const npmLock = (/** @type {Record<string, string>} */ packages) =>
  JSON.stringify({
    lockfileVersion: 3,
    packages: { '': {}, ...Object.fromEntries(Object.entries(packages).map(([n, v]) => [`node_modules/${n}`, { version: v }])) },
  })

describe('specs', () => {
  it('parses npm and PyPI package specs', () => {
    assert.deepEqual(parseSpec('express'), { ecosystem: 'npm', name: 'express' })
    assert.deepEqual(parseSpec('@types/node@24.1.0'), { ecosystem: 'npm', name: '@types/node', version: '24.1.0' })
    assert.deepEqual(parseSpec('requests==2.32.3'), { ecosystem: 'pypi', name: 'requests', version: '2.32.3' })
    assert.deepEqual(parseSpec('pypi:Django'), { ecosystem: 'pypi', name: 'Django' })
    assert.deepEqual(parseSpec('flask', 'pypi'), { ecosystem: 'pypi', name: 'flask' })
    assert.throws(() => parseSpec('express@^4'), /exact version/)
    assert.throws(() => parseSpec('bad name'), /not a valid npm package name/)
  })

  it('parses repositories and GitHub URLs', () => {
    assert.deepEqual(parseRepository('https://github.com/expressjs/express.git'), { owner: 'expressjs', repo: 'express' })
    assert.throws(() => parseRepository('express'), /owner\/repo/)
  })
})

describe('check', () => {
  it('exits 0 when packages pass and 1 when one is suspicious or missing', async () => {
    const ok = harness()
    assert.equal(await ok.run(['check', 'express', 'requests==2.32.3']), 0)
    assert.deepEqual(ok.calls[0].body.packages, [{ ecosystem: 'npm', name: 'express' }, { ecosystem: 'pypi', name: 'requests', version: '2.32.3' }])

    const bad = harness({ verdicts: { evil: 'suspicious' }, missing: ['ghost'] })
    assert.equal(await bad.run(['check', 'evil', 'ghost', 'express']), 1)
    const text = bad.out.join('\n')
    assert.match(text, /suspicious +npm evil@1\.0\.0/)
    assert.match(text, /not found +npm ghost/)
  })

  it('respects --fail-on and prints JSON', async () => {
    const h = harness({ verdicts: { evil: 'suspicious' } })
    assert.equal(await h.run(['check', 'evil', '--fail-on', 'malicious', '--json']), 0)
    assert.equal(JSON.parse(h.out.join('\n')).results[0].report.verdict, 'suspicious')
  })

  it('batches more than 10 packages', async () => {
    const h = harness()
    const names = Array.from({ length: 12 }, (_, i) => `pkg${i}`)
    assert.equal(await h.run(['check', ...names]), 0)
    assert.deepEqual(
      h.calls.map((c) => c.body.packages.length),
      [10, 2],
    )
  })

  it('reports rate limits that are too long to wait for as errors', async () => {
    const h = harness({ status: 429 })
    assert.equal(await h.run(['check', 'express']), 2)
    assert.match(h.err.join('\n'), /custoden login/)
  })

  it('rejects unknown commands and flags', async () => {
    assert.equal(await harness().run(['frobnicate']), 2)
    assert.equal(await harness().run(['check', 'x', '--nope']), 2)
  })
})

describe('install', () => {
  it('installs the exact checked version with the detected package manager', async () => {
    const dir = project({ 'pnpm-lock.yaml': 'lockfileVersion: 9.0\n' })
    const h = harness()
    assert.equal(await h.run(['install', '-D', 'left-pad', '--', '--ignore-scripts'], dir), 0)
    assert.deepEqual(h.spawned, [{ command: 'pnpm', args: ['add', 'left-pad@1.0.0', '--dev', '--ignore-scripts'] }])
  })

  it('installs nothing when a package does not pass', async () => {
    const h = harness({ verdicts: { evil: 'malicious' } })
    assert.equal(await h.run(['install', 'express', 'evil']), 1)
    assert.equal(h.spawned.length, 0)
    assert.match(h.err.join('\n'), /Nothing was installed/)
  })

  it('validates options before calling the API', async () => {
    const h = harness()
    assert.equal(await h.run(['install', 'pypi:requests', '--dev'], project({})), 2)
    assert.equal(h.calls.length, 0)
    assert.equal(await h.run(['install', 'express', 'pypi:requests']), 2)
  })

  it('builds commands for every package manager', () => {
    const npm = [{ ecosystem: /** @type {const} */ ('npm'), name: 'a', version: '1.0.0' }]
    const py = [{ ecosystem: /** @type {const} */ ('pypi'), name: 'b', version: '2.0.0' }]
    assert.deepEqual(installCommand('npm', npm, { passthrough: [] }), { command: 'npm', args: ['install', 'a@1.0.0'] })
    assert.deepEqual(installCommand('poetry', py, { dev: true, passthrough: [] }), { command: 'poetry', args: ['add', 'b==2.0.0', '--group', 'dev'] })
    assert.deepEqual(installCommand('pip', py, { passthrough: [], platform: 'linux' }), { command: 'python3', args: ['-m', 'pip', 'install', 'b==2.0.0'] })
    assert.equal(packageManager(project({ 'uv.lock': '' }), 'pypi', {}), 'uv')
    assert.equal(packageManager(project({ 'package-lock.json': '{}' }), 'npm', {}), 'npm')
  })
})

describe('scan', () => {
  it('checks direct dependencies with their locked versions, workflows and CI files', async () => {
    const dir = project({
      'package.json': JSON.stringify({ dependencies: { express: '^5.0.0' }, devDependencies: { vitest: '^3' } }),
      'package-lock.json': npmLock({ express: '5.1.0', vitest: '3.2.0', 'body-parser': '2.2.0' }),
      '.github/workflows/ci.yml': 'on: push\njobs: {}\n',
      'scripts/release.sh': 'echo hi\n',
    })
    const h = harness({ workflow: [{ rule: 'r', severity: 'high', title: 'Script injection', detail: 'd', remediation: 'fix', location: { line: 3, column: 1, job: 'b', step: null } }] })
    assert.equal(await h.run(['scan'], dir), 1)
    const pkgs = h.calls.find((c) => c.url.endsWith('/packages/check'))?.body.packages
    assert.deepEqual(
      pkgs.map((/** @type {any} */ p) => `${p.name}@${p.version}`).sort(),
      ['express@5.1.0', 'vitest@3.2.0'],
    )
    const files = h.calls.find((c) => c.url.endsWith('/files/analyze'))?.body.files
    assert.deepEqual(files.map((/** @type {any} */ f) => f.path).sort(), ['package.json', 'scripts/release.sh'])
    assert.match(h.out.join('\n'), /Script injection +\.github\/workflows\/ci\.yml:3/)
  })

  it('checks every locked package with --all and stops at --max-packages', async () => {
    const dir = project({ 'package.json': '{"dependencies":{"a":"1"}}', 'package-lock.json': npmLock({ a: '1.0.0', b: '1.0.0', c: '1.0.0' }) })
    const h = harness()
    assert.equal(await h.run(['scan', '--all', '--only', 'packages', '--max-packages', '2'], dir), 2)
    assert.equal(h.calls[0].body.packages.length, 2)
    assert.match(h.out.join('\n'), /Checked 2 of 3 packages/)
  })

  it('checks only new and updated packages with --changed', async () => {
    const dir = project({ 'package.json': '{"dependencies":{"a":"1"}}', 'package-lock.json': npmLock({ a: '1.0.0', b: '1.0.0' }) })
    const git = (/** @type {string[]} */ ...args) => execFileSync('git', ['-C', dir, ...args], { stdio: 'pipe' })
    git('init', '-q')
    git('-c', 'user.name=t', '-c', 'user.email=t@t', 'add', '.')
    git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'init')
    writeFileSync(join(dir, 'package-lock.json'), npmLock({ a: '1.0.0', b: '1.1.0', c: '2.0.0' }))
    const h = harness()
    assert.equal(await h.run(['scan', '--changed'], dir), 0)
    const pkgs = h.calls.find((c) => c.url.endsWith('/packages/check'))?.body.packages
    assert.deepEqual(pkgs.map((/** @type {any} */ p) => `${p.name}@${p.version}`).sort(), ['b@1.1.0', 'c@2.0.0'])
  })

  it('reads Python manifests and exact pins without a lockfile', async () => {
    const dir = project({
      'pyproject.toml': '[project]\nname = "x"\ndependencies = [\n  "requests>=2",\n  "flask==3.1.0",\n]\n',
      'poetry.lock': '[[package]]\nname = "requests"\nversion = "2.32.3"\n\n[[package]]\nname = "urllib3"\nversion = "2.2.0"\n',
      'Pipfile': '[packages]\ndjango = "*"\n',
    })
    const found = await discover(dir)
    const sel = await selectPackages(dir, found, { mode: 'direct' })
    assert.deepEqual(sel.packages.map((p) => `${p.name}@${p.version}`), ['requests@2.32.3'])

    const loose = project({ 'package.json': JSON.stringify({ dependencies: { a: '1.2.3', b: '^2.0.0' } }) })
    const sel2 = await selectPackages(loose, await discover(loose), { mode: 'direct' })
    assert.deepEqual(sel2.packages.map((p) => `${p.name}@${p.version}`), ['a@1.2.3'])
    assert.match(sel2.notes[0], /1 dependency is declared as a version range/)
  })

  it('says when there is nothing to check', async () => {
    const h = harness()
    assert.equal(await h.run(['scan'], project({ 'README.md': '# hi' })), 0)
    assert.match(h.out.join('\n'), /Nothing to check/)
    assert.equal(h.calls.length, 0)
  })
})

describe('lockfile', () => {
  it('sends each supported lockfile and fails on findings at the threshold', async () => {
    const dir = project({ 'package-lock.json': npmLock({ a: '1.0.0' }), 'py/uv.lock': '', 'Pipfile.lock': '{}' })
    const h = harness({ lockfile: [{ rule: 'known-malicious', severity: 'critical', title: 'a@1.0.0 is a known malicious package', detail: 'Malware.', line: null }] })
    assert.equal(await h.run(['lockfile'], dir), 1)
    assert.deepEqual(h.calls.map((c) => c.body.filename), ['package-lock.json', 'uv.lock'])
    assert.match(h.out.join('\n'), /package-lock\.json  3 packages/)
    assert.match(h.out.join('\n'), /CRITICAL +a@1\.0\.0 is a known malicious package/)

    const clean = harness()
    assert.equal(await clean.run(['lockfile', 'package-lock.json'], dir), 0)
  })

  it('rejects unsupported files before calling the API', async () => {
    const h = harness()
    assert.equal(await h.run(['lockfile', 'Cargo.lock']), 2)
    assert.equal(h.calls.length, 0)
  })
})

describe('accounts', () => {
  /** @param {Record<string, string>} env */
  function accountHarness(env) {
    /** @type {Array<{ url: string, method: string, auth: string | null, body: any }>} */
    const calls = []
    /** @type {string[]} */
    const out = []
    /** @type {string[]} */
    const opened = []
    let polls = 0
    let revoked = false
    /** @type {typeof fetch} */
    const fetch = async (input, init = {}) => {
      const url = String(input)
      const headers = /** @type {Record<string, string>} */ (init.headers ?? {})
      const auth = headers.authorization ?? null
      calls.push({ url, method: init.method ?? 'GET', auth, body: init.body ? JSON.parse(String(init.body)) : undefined })
      const json = (/** @type {number} */ status, /** @type {any} */ data) => new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json' } })
      if (url.endsWith('/v1/auth/device')) {
        return json(200, { device_code: 'dev', user_code: 'BCDF-GHJK', verification_uri: 'https://custoden.test/authorize', verification_uri_complete: 'https://custoden.test/authorize?code=BCDF-GHJK&app=cli', expires_in: 600, interval: 3 })
      }
      if (url.endsWith('/v1/auth/device/token')) return ++polls < 2 ? json(202, { status: 'pending', interval: 3 }) : json(200, { token: 'cst_test', account: { email: 'me@example.com' } })
      if (url.endsWith('/v1/auth/logout')) {
        revoked = true
        return new Response(null, { status: 204 })
      }
      if (url.endsWith('/v1/account')) return auth ? json(200, { email: 'me@example.com' }) : json(401, { error: { code: 'unauthorized', message: 'Sign in.' } })
      if (url.endsWith('/v1/packages/check')) return json(200, { results: [{ input: { ecosystem: 'npm', name: 'express' }, report: report({ ecosystem: 'npm', name: 'express' }) }] })
      return json(404, { error: { code: 'not_found', message: 'No such endpoint.' } })
    }
    /** @param {string[]} argv @param {Record<string, string>} [extra] */
    const run = (argv, extra = {}) =>
      main(argv, {
        out: (l) => out.push(l),
        err: () => {},
        cwd: process.cwd(),
        color: false,
        fetch,
        sleep: async () => {},
        spawn: async () => 0,
        env: { CUSTODEN_API_URL: 'https://api.test', ...env, ...extra },
        open: (url) => opened.push(url),
        interactive: true,
      })
    return { run, calls, out, opened, revoked: () => revoked }
  }

  it('logs in through the website, sends the saved key, and logs out', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'custoden-config-'))
    const h = accountHarness({ CUSTODEN_CONFIG_DIR: dir })
    assert.equal(await h.run(['login']), 0)
    assert.deepEqual(h.opened, ['https://custoden.test/authorize?code=BCDF-GHJK&app=cli'])
    assert.equal(h.calls[0].body.client, 'cli')
    assert.equal(h.calls[0].auth, null)
    assert.match(h.out.join('\n'), /Signed in as me@example.com/)
    const file = join(dir, 'credentials.json')
    assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')), { token: 'cst_test', email: 'me@example.com', api: 'https://api.test' })
    if (process.platform !== 'win32') assert.equal(statSync(file).mode & 0o777, 0o600)

    assert.equal(await h.run(['check', 'express']), 0)
    assert.equal(h.calls.at(-1)?.auth, 'Bearer cst_test')

    assert.equal(await h.run(['whoami']), 0)
    assert.match(h.out.at(-1) ?? '', /me@example.com \(from custoden login\)/)

    assert.equal(await h.run(['logout']), 0)
    assert.equal(h.revoked(), true)
    assert.equal(existsSync(file), false)
  })

  it('only sends a saved key to the API that issued it', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'custoden-config-'))
    writeFileSync(join(dir, 'credentials.json'), JSON.stringify({ token: 'cst_test', email: 'me@example.com', api: 'https://api.custoden.com' }))
    const h = accountHarness({ CUSTODEN_CONFIG_DIR: dir })
    assert.equal(await h.run(['check', 'express']), 0)
    assert.equal(h.calls.at(-1)?.auth, null)
  })

  it('prefers CUSTODEN_API_KEY', async () => {
    const h = accountHarness({ CUSTODEN_API_KEY: 'cst_env' })
    assert.equal(await h.run(['check', 'express']), 0)
    assert.equal(h.calls.at(-1)?.auth, 'Bearer cst_env')
    assert.equal(await h.run(['login']), 0)
    assert.match(h.out.at(-1) ?? '', /CUSTODEN_API_KEY is set/)
  })
})
