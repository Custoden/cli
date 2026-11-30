import { execFile } from 'node:child_process'
import { readdir, readFile } from 'node:fs/promises'
import { join, relative, sep } from 'node:path'
import { promisify } from 'node:util'
import { parserFor } from './lockfiles.js'

/** @typedef {import('./lockfiles.js').Package} Package */

const run = promisify(execFile)

const SKIP_DIRS = new Set(['node_modules', '.git', '.venv', 'venv', '__pycache__', 'dist', 'build', 'vendor', '.tox', '.next', 'coverage'])
const MAX_DEPTH = 8
const CI_FILES = new Set([
  'package.json',
  'setup.py',
  'setup.cfg',
  'pyproject.toml',
  'conftest.py',
  'noxfile.py',
  'tox.ini',
  'Makefile',
  'makefile',
  'GNUmakefile',
  'build.rs',
  'action.yml',
  'action.yaml',
  'Rakefile',
  'Taskfile.yml',
  'justfile',
])
const NPM_LOCKS = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock']
const PYPI_LOCKS = ['poetry.lock', 'uv.lock', 'Pipfile.lock']
const EXACT_NPM = /^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/

/** @param {string} path */
export const isWorkflow = (path) => /^\.github\/workflows\/[^/]+\.ya?ml$/.test(path)

/** @param {string} path */
export function isCiFile(path) {
  if (path.split('/').some((part) => SKIP_DIRS.has(part)) || isWorkflow(path)) return false
  const base = path.slice(path.lastIndexOf('/') + 1)
  return CI_FILES.has(base) || /\.(sh|bash|ps1|mk)$/i.test(base) || path.startsWith('.husky/')
}

/** PEP 503 normalized name. @param {string} name */
export const normalizePypi = (name) => name.toLowerCase().replace(/[-_.]+/g, '-')

/** @param {Package} p */
const directKey = (p) => (p.ecosystem === 'pypi' ? `pypi:${normalizePypi(p.name)}` : `npm:${p.name}`)

/** @param {string} path */
const dirOf = (path) => (path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '')
/** @param {string} path */
const baseOf = (path) => path.slice(path.lastIndexOf('/') + 1)

/**
 * Lockfiles, manifests, workflows and CI files under `root`, as root-relative paths with forward slashes.
 * @param {string} root
 */
export async function discover(root) {
  /** @type {string[]} */
  const lockfiles = []
  /** @type {string[]} */
  const manifests = []
  /** @type {string[]} */
  const ciFiles = []
  /** @type {string[]} */
  const workflows = []
  const toPath = (/** @type {string} */ abs) => relative(root, abs).split(sep).join('/')

  /** @param {string} dir @param {number} depth */
  async function walk(dir, depth) {
    const entries = await readdir(dir, { withFileTypes: true }).catch(() => [])
    for (const entry of entries) {
      const abs = join(dir, entry.name)
      if (entry.isDirectory()) {
        if (depth < MAX_DEPTH && !SKIP_DIRS.has(entry.name)) await walk(abs, depth + 1)
        continue
      }
      if (!entry.isFile()) continue
      const path = toPath(abs)
      if (parserFor(entry.name)) lockfiles.push(path)
      if (['package.json', 'pyproject.toml', 'Pipfile'].includes(entry.name)) manifests.push(path)
      if (isWorkflow(path)) workflows.push(path)
      else if (isCiFile(path)) ciFiles.push(path)
    }
  }

  await walk(root, 0)
  return { lockfiles: lockfiles.sort(), manifests: manifests.sort(), workflows: workflows.sort(), ciFiles: ciFiles.sort() }
}

/** @param {string} source */
function npmManifest(source) {
  const json = JSON.parse(source)
  /** @type {Map<string, string>} */
  const deps = new Map()
  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    for (const [name, range] of Object.entries(json[field] ?? {})) if (typeof range === 'string') deps.set(name, range)
  }
  return deps
}

/** Strings in a TOML array that starts with `key = [`. @param {string} source @param {string} key */
function tomlArray(source, key) {
  const m = new RegExp(`^${key}\\s*=\\s*\\[([\\s\\S]*?)^\\s*\\]`, 'm').exec(source) ?? new RegExp(`^${key}\\s*=\\s*\\[(.*)\\]\\s*$`, 'm').exec(source)
  return m ? [...m[1].matchAll(/"([^"]+)"|'([^']+)'/g)].map((x) => x[1] ?? x[2]) : []
}

/** Keys of TOML tables whose header matches `header`. @param {string} source @param {RegExp} header */
function tomlTableKeys(source, header) {
  /** @type {string[]} */
  const keys = []
  let inside = false
  for (const line of source.split(/\r?\n/)) {
    const h = /^\s*\[([^\]]+)\]\s*$/.exec(line)
    if (h) {
      inside = header.test(h[1].trim())
      continue
    }
    const k = inside && /^\s*["']?([A-Za-z0-9][A-Za-z0-9._-]*)["']?\s*=/.exec(line)
    if (k) keys.push(k[1])
  }
  return keys
}

/** PEP 508 requirement strings to `{ name, version }`, with a version only for exact `==` pins. @param {string[]} reqs */
function pep508(reqs) {
  return reqs
    .map((r) => /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(===?\s*([^\s,;*]+)\s*(;.*)?$)?/.exec(r))
    .filter((m) => m !== null)
    .map((m) => ({ name: m[1], version: m[4] }))
}

/**
 * Direct dependencies declared in a pyproject.toml, Pipfile or requirements file.
 * @param {string} file
 * @param {string} source
 */
function pypiManifest(file, source) {
  const base = baseOf(file)
  if (base === 'Pipfile') return tomlTableKeys(source, /^(packages|dev-packages)$/).map((name) => ({ name, version: undefined }))
  if (base === 'pyproject.toml') {
    const project = source.split(/^\[project\]\s*$/m)[1]?.split(/^\[/m)[0] ?? ''
    return [
      ...pep508(tomlArray(project, 'dependencies')),
      ...tomlTableKeys(source, /^tool\.poetry\.(dependencies|dev-dependencies|group\.[^.]+\.dependencies)$/)
        .filter((n) => n.toLowerCase() !== 'python')
        .map((name) => ({ name, version: undefined })),
    ]
  }
  return pep508(source.split(/\r?\n/).filter((l) => !/^\s*(#|-)/.test(l)))
}

/**
 * @typedef {object} Selection
 * @property {Package[]} packages Packages to check, deduplicated.
 * @property {Map<string, string[]>} files Files each package was found in, by `ecosystem:name@version`.
 * @property {string[]} notes
 */

/** @param {Package} p */
export const packageKey = (p) => `${p.ecosystem}:${p.name.toLowerCase()}@${p.version}`

/**
 * Picks the packages to check from the project's lockfiles and manifests.
 * `direct` keeps only packages declared in a manifest. `before` returns a lockfile's earlier content for `--changed`.
 * @param {string} root
 * @param {{ lockfiles: string[], manifests: string[] }} found
 * @param {{ mode: 'direct' | 'all' | 'changed', before?: (path: string) => Promise<string>, only?: Set<string> }} options
 * @returns {Promise<Selection>}
 */
export async function selectPackages(root, found, options) {
  /** @type {Map<string, Package>} */
  const packages = new Map()
  /** @type {Map<string, string[]>} */
  const files = new Map()
  /** @type {string[]} */
  const notes = []
  const read = (/** @type {string} */ path) => readFile(join(root, path), 'utf8')
  const add = (/** @type {Package} */ p, /** @type {string} */ file) => {
    const key = packageKey(p)
    packages.set(key, p)
    files.set(key, [...new Set([...(files.get(key) ?? []), file])])
  }

  /** @type {Set<string>} */
  const direct = new Set()
  /** @type {Array<{ file: string, ecosystem: 'npm' | 'pypi', deps: Array<{ name: string, version?: string }> }>} */
  const declared = []
  for (const file of [...found.manifests, ...found.lockfiles.filter((f) => /^requirements.*\.txt$/.test(baseOf(f)))]) {
    try {
      const source = await read(file)
      const ecosystem = baseOf(file) === 'package.json' ? 'npm' : 'pypi'
      const deps =
        ecosystem === 'npm'
          ? [...npmManifest(source)].map(([name, range]) => ({ name, version: EXACT_NPM.test(range) ? range : undefined }))
          : pypiManifest(file, source)
      for (const d of deps) direct.add(directKey({ ecosystem, name: d.name, version: '' }))
      declared.push({ file, ecosystem, deps })
    } catch {
      notes.push(`Could not read ${file}.`)
    }
  }

  for (const file of found.lockfiles) {
    if (options.only && !options.only.has(file)) continue
    const parser = parserFor(file)
    if (!parser) continue
    let after
    try {
      after = parser.parse(await read(file))
    } catch {
      notes.push(`Could not parse ${file}.`)
      continue
    }
    let selected = after
    if (options.mode === 'changed' && options.before) {
      let before = []
      try {
        const old = await options.before(file)
        before = old ? parser.parse(old) : []
      } catch {
        before = []
      }
      const seen = new Set(before.map(packageKey))
      selected = after.filter((p) => !seen.has(packageKey(p)))
    } else if (options.mode === 'direct' && direct.size > 0) {
      selected = after.filter((p) => direct.has(directKey(p)))
    }
    for (const p of selected) add(p, file)
  }

  if (options.mode !== 'changed') {
    const lockDirs = new Map(found.lockfiles.map((f) => [`${dirOf(f)}|${NPM_LOCKS.includes(baseOf(f)) ? 'npm' : PYPI_LOCKS.includes(baseOf(f)) ? 'pypi' : 'req'}`, f]))
    let unpinned = 0
    for (const m of declared) {
      const base = baseOf(m.file)
      if (/^requirements.*\.txt$/.test(base) || lockDirs.has(`${dirOf(m.file)}|${m.ecosystem}`)) continue
      for (const d of m.deps) {
        if (d.version) add({ ecosystem: m.ecosystem, name: d.name, version: d.version }, m.file)
        else unpinned++
      }
    }
    if (unpinned > 0) {
      notes.push(
        `${unpinned} ${unpinned === 1 ? 'dependency is' : 'dependencies are'} declared as a version range without a lockfile and ${unpinned === 1 ? 'was' : 'were'} not checked, because the installed version is not known.`,
      )
    }
  }

  return { packages: [...packages.values()], files, notes }
}

/**
 * Git helpers for `--changed`, relative to `root`.
 * @param {string} root
 * @param {string} ref
 */
export async function gitChanges(root, ref) {
  const git = (/** @type {string[]} */ args) => run('git', ['-C', root, ...args], { maxBuffer: 64 * 1024 * 1024 }).then((r) => r.stdout)
  let prefix
  try {
    prefix = (await git(['rev-parse', '--show-prefix'])).trim().replace(/\/$/, '')
    await git(['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
  } catch {
    throw new Error(`--changed needs a git repository with the ref "${ref}".`)
  }
  const tracked = await git(['diff', '--name-only', '--relative', ref, '--'])
  const untracked = await git(['ls-files', '--others', '--exclude-standard'])
  return {
    /** Root-relative paths that differ from the ref, including untracked files. */
    changed: new Set(`${tracked}\n${untracked}`.split('\n').map((p) => p.trim()).filter(Boolean)),
    /** @param {string} path Root-relative path. */
    before: (path) => git(['show', `${ref}:${prefix ? `${prefix}/` : ''}${path}`]).catch(() => ''),
  }
}
