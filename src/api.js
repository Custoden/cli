export const DEFAULT_BASE_URL = 'https://api.custoden.com'
export const BATCH_SIZE = 10
export const FILES_BATCH_SIZE = 10
export const FILES_BATCH_BYTES = 200 * 1024
export const LOCKFILE_MAX_BYTES = 5 * 1024 * 1024

export class ApiError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {number} status
   * @param {Record<string, any>} [details]
   */
  constructor(code, message, status, details) {
    super(message)
    this.code = code
    this.status = status
    this.details = details
  }
}

/**
 * @typedef {object} ClientOptions
 * @property {string} [baseUrl]
 * @property {string} userAgent
 * @property {typeof fetch} [fetch]
 * @property {(seconds: number) => Promise<void>} [sleep]
 * @property {(message: string) => void} [log]
 * @property {number} [maxWaitSeconds] Longest single wait for a rate limit or retry before giving up.
 * @property {number} [timeoutMs]
 * @property {string} [token] Account key. Signed-in requests have no rate limits.
 */

/** @param {ClientOptions} options */
export function createClient(options) {
  const base = (options.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, '')
  const doFetch = options.fetch ?? fetch
  const sleep = options.sleep ?? ((s) => new Promise((r) => setTimeout(r, s * 1000)))
  const log = options.log ?? (() => {})
  const maxWait = options.maxWaitSeconds ?? 65
  const timeoutMs = options.timeoutMs ?? 120_000

  /**
   * @param {string} path
   * @param {{ method?: 'GET' | 'POST', body?: unknown, token?: string, retry?: boolean }} [init]
   * @returns {Promise<any>}
   */
  async function request(path, init = {}) {
    const token = init.token ?? options.token
    for (let attempt = 1; ; attempt++) {
      /** @type {Response} */
      let res
      try {
        res = await doFetch(`${base}${path}`, {
          method: init.method ?? 'GET',
          headers: {
            accept: 'application/json',
            'user-agent': options.userAgent,
            ...(token ? { authorization: `Bearer ${token}` } : {}),
            ...(init.body === undefined ? {} : { 'content-type': 'application/json' }),
          },
          body: init.body === undefined ? undefined : JSON.stringify(init.body),
          signal: AbortSignal.timeout(timeoutMs),
        })
      } catch (err) {
        if (attempt < 3) {
          await sleep(3 * attempt)
          continue
        }
        const timedOut = err instanceof Error && err.name === 'TimeoutError'
        throw new ApiError('network_error', timedOut ? 'The Custoden API did not respond in time.' : 'Could not reach the Custoden API.', 0)
      }

      if (res.status === 204) return null
      /** @type {any} */
      const body = await res.json().catch(() => null)
      if (res.ok && body) return body

      const error = body?.error ?? {}
      const retryAfter = Number(res.headers.get('retry-after') ?? error.details?.retry_after ?? NaN)
      if ((res.status === 429 || res.status >= 500) && attempt < 5 && init.retry !== false) {
        const wait = Number.isFinite(retryAfter) ? retryAfter : 5 * attempt
        if (wait <= maxWait) {
          log(res.status === 429 ? `Rate limit reached, waiting ${wait} seconds.` : `The Custoden API returned HTTP ${res.status}, retrying in ${wait} seconds.`)
          await sleep(wait)
          continue
        }
      }
      throw new ApiError(error.code ?? `http_${res.status}`, error.message ?? `The Custoden API returned HTTP ${res.status}.`, res.status, error.details)
    }
  }

  const repoPath = (/** @type {string} */ owner, /** @type {string} */ repo) => `/v1/github/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`

  return {
    /** @param {string} ecosystem @param {string} name @param {string} [version] */
    checkPackage: (ecosystem, name, version) =>
      request(`/v1/packages/${ecosystem}/${encodeURIComponent(name)}${version ? `?version=${encodeURIComponent(version)}` : ''}`),
    /**
     * @param {Array<{ ecosystem: string, name: string, version?: string }>} packages At most BATCH_SIZE packages.
     * @returns {Promise<Array<{ input: any, report?: any, error?: { code: string, message: string, details?: any } }>>}
     */
    checkPackages: async (packages) => (await request('/v1/packages/check', { method: 'POST', body: { packages } })).results,
    /** @param {string} filename @param {string} content At most LOCKFILE_MAX_BYTES. */
    scanLockfile: (filename, content) => request('/v1/packages/lockfile', { method: 'POST', body: { filename, content } }),
    /** @param {string} workflow */
    analyzeWorkflow: (workflow) => request('/v1/github/workflows/analyze', { method: 'POST', body: { workflow } }),
    /** @param {Array<{ path: string, content: string }>} files At most FILES_BATCH_SIZE files. */
    analyzeFiles: (files) => request('/v1/github/files/analyze', { method: 'POST', body: { files } }),
    /** @param {string} owner @param {string} repo */
    scanRepository: (owner, repo) => request(`${repoPath(owner, repo)}/scan`),
    /** @param {string} owner @param {string} repo @param {number} [limit] */
    scanRuns: (owner, repo, limit) => request(`${repoPath(owner, repo)}/runs${limit ? `?limit=${limit}` : ''}`),
    /**
     * Starts connecting this tool to an account. The user approves the returned code on custoden.com.
     * @param {string} client @param {string} name
     * @returns {Promise<{ device_code: string, user_code: string, verification_uri: string, verification_uri_complete: string, expires_in: number, interval: number }>}
     */
    startLogin: (client, name) => request('/v1/auth/device', { method: 'POST', body: { client, name }, token: '', retry: false }),
    /**
     * @param {string} deviceCode
     * @returns {Promise<{ token: string, account: { email: string } } | { status: 'pending', interval: number }>}
     */
    pollLogin: (deviceCode) => request('/v1/auth/device/token', { method: 'POST', body: { device_code: deviceCode }, token: '', retry: false }),
    /** @param {string} token @returns {Promise<{ email: string }>} */
    account: (token) => request('/v1/account', { token, retry: false }),
    /** @param {string} token */
    logout: (token) => request('/v1/auth/logout', { method: 'POST', token, retry: false }),
  }
}

/** @typedef {ReturnType<typeof createClient>} Client */
