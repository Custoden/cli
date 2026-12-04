import { chmod, mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'

/**
 * Where `custoden login` saves the account key. The MCP server reads the same file.
 * Returns null when the environment has no home or config directory.
 * @param {Record<string, string | undefined>} env
 * @param {string} [platform]
 */
export function credentialsPath(env, platform = process.platform) {
  if (env.CUSTODEN_CONFIG_DIR) return join(env.CUSTODEN_CONFIG_DIR, 'credentials.json')
  if (platform === 'win32' && env.APPDATA) return join(env.APPDATA, 'custoden', 'credentials.json')
  if (env.XDG_CONFIG_HOME) return join(env.XDG_CONFIG_HOME, 'custoden', 'credentials.json')
  if (env.HOME) return join(env.HOME, '.config', 'custoden', 'credentials.json')
  return null
}

/**
 * @typedef {{ token: string, email: string, api: string }} Credentials
 */

/** @param {Record<string, string | undefined>} env @returns {Promise<Credentials | null>} */
export async function readCredentials(env) {
  const path = credentialsPath(env)
  if (!path) return null
  try {
    const data = JSON.parse(await readFile(path, 'utf8'))
    return typeof data?.token === 'string' && data.token.startsWith('cst_') && typeof data.api === 'string' ? data : null
  } catch {
    return null
  }
}

/** @param {Record<string, string | undefined>} env @param {Credentials} credentials */
export async function writeCredentials(env, credentials) {
  const path = credentialsPath(env)
  if (!path) throw new Error('Could not find a home directory to save the sign-in. Set CUSTODEN_API_KEY instead.')
  const dir = join(path, '..')
  await mkdir(dir, { recursive: true, mode: 0o700 })
  await writeFile(path, `${JSON.stringify(credentials, null, 2)}\n`, { mode: 0o600 })
  await chmod(path, 0o600).catch(() => {})
  return path
}

/** @param {Record<string, string | undefined>} env */
export async function deleteCredentials(env) {
  const path = credentialsPath(env)
  if (path) await rm(path, { force: true })
}

/**
 * The key to send: `CUSTODEN_API_KEY` first, then the saved sign-in. A saved key is only sent to the API it was
 * issued by, so pointing the CLI at another server never leaks it.
 * @param {Record<string, string | undefined>} env
 * @param {string} baseUrl
 * @returns {Promise<{ token: string, source: 'env' | 'login', email?: string } | null>}
 */
export async function resolveToken(env, baseUrl) {
  const key = env.CUSTODEN_API_KEY?.trim()
  if (key) return { token: key, source: 'env' }
  const saved = await readCredentials(env)
  if (saved && saved.api.replace(/\/+$/, '') === baseUrl.replace(/\/+$/, '')) return { token: saved.token, source: 'login', email: saved.email }
  return null
}
