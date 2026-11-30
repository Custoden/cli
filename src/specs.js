/** @typedef {{ ecosystem: 'npm' | 'pypi', name: string, version?: string }} Spec */

const NPM_NAME = /^(@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*$/i
const PYPI_NAME = /^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$/
const VERSION = /^[0-9A-Za-z][0-9A-Za-z.+_-]*$/

/**
 * Parses `express`, `express@5.1.0`, `@scope/pkg@1.0.0`, `npm:name`, `pypi:requests`, `pypi:requests==2.32.3`
 * and `requests==2.32.3`. Without a prefix, `==` means PyPI and anything else uses `defaultEcosystem`.
 * @param {string} input
 * @param {'npm' | 'pypi'} [defaultEcosystem]
 * @returns {Spec}
 */
export function parseSpec(input, defaultEcosystem = 'npm') {
  let value = input.trim()
  /** @type {'npm' | 'pypi'} */
  let ecosystem = defaultEcosystem
  const prefix = /^(npm|pypi|pip):/i.exec(value)
  if (prefix) {
    ecosystem = prefix[1].toLowerCase() === 'npm' ? 'npm' : 'pypi'
    value = value.slice(prefix[0].length)
  } else if (value.includes('==')) {
    ecosystem = 'pypi'
  }

  let name = value
  /** @type {string | undefined} */
  let version
  if (ecosystem === 'pypi') {
    const at = value.indexOf('==')
    if (at !== -1) [name, version] = [value.slice(0, at), value.slice(at + 2)]
    name = name.replace(/\[[^\]]*\]$/, '')
    if (!PYPI_NAME.test(name)) throw new Error(`"${input}" is not a valid PyPI package name.`)
  } else {
    const at = value.indexOf('@', 1)
    if (at !== -1) [name, version] = [value.slice(0, at), value.slice(at + 1)]
    if (!NPM_NAME.test(name)) throw new Error(`"${input}" is not a valid npm package name.`)
  }
  if (version !== undefined && !VERSION.test(version)) {
    throw new Error(`"${input}" needs an exact version, such as ${ecosystem === 'pypi' ? 'name==1.2.3' : 'name@1.2.3'}.`)
  }
  return version ? { ecosystem, name, version } : { ecosystem, name }
}

/** @param {Spec} spec */
export const specLabel = (spec) => `${spec.name}${spec.version ? (spec.ecosystem === 'pypi' ? `==${spec.version}` : `@${spec.version}`) : ''}`

/**
 * Accepts `owner/repo` or a github.com URL.
 * @param {string} value
 */
export function parseRepository(value) {
  const cleaned = value
    .trim()
    .replace(/^(https?:\/\/)?(www\.)?github\.com\//i, '')
    .replace(/[?#].*$/, '')
    .replace(/\.git$/, '')
  const [owner, repo] = cleaned.split('/')
  const valid = /^[A-Za-z0-9_.-]{1,100}$/
  if (!owner || !repo || !valid.test(owner) || !valid.test(repo)) throw new Error(`"${value}" is not a GitHub repository. Use owner/repo.`)
  return { owner, repo }
}
