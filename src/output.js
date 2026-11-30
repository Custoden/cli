/** @typedef {(text: string) => string} Paint */

/** @param {boolean} enabled */
export function colors(enabled) {
  const wrap = (/** @type {number} */ open, /** @type {number} */ close) => /** @type {Paint} */ (text) => (enabled ? `\x1b[${open}m${text}\x1b[${close}m` : text)
  return {
    bold: wrap(1, 22),
    dim: wrap(2, 22),
    red: wrap(31, 39),
    green: wrap(32, 39),
    yellow: wrap(33, 39),
    cyan: wrap(36, 39),
  }
}

/** @typedef {ReturnType<typeof colors>} Colors */

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']

/** @param {Colors} c @param {string} severity */
export function severityTag(c, severity) {
  const text = severity.toUpperCase().padEnd(8)
  if (severity === 'critical' || severity === 'high') return c.red(text)
  if (severity === 'medium') return c.yellow(text)
  return c.dim(text)
}

/** @param {Colors} c @param {string} verdict */
function verdictTag(c, verdict) {
  const text = verdict.padEnd(10)
  if (verdict === 'malicious') return c.bold(c.red(text))
  if (verdict === 'suspicious' || verdict === 'not found') return c.red(text)
  if (verdict === 'review' || verdict === 'vulnerable') return c.yellow(text)
  return c.green(text)
}

/** @param {string} text */
const sentence = (text) => (!text || /[.!?]$/.test(text.trim()) ? text : `${text.trim()}.`)

/** @param {Record<string, number>} summary */
export function counts(summary) {
  const parts = SEVERITIES.filter((s) => summary?.[s]).map((s) => `${summary[s]} ${s}`)
  return parts.length ? parts.join(', ') : 'no findings'
}

/** @param {string} ecosystem */
const eco = (ecosystem) => (ecosystem === 'pypi' ? 'PyPI' : 'npm')

/**
 * @param {Colors} c
 * @param {any} report
 * @param {{ files?: string[], verbose?: boolean }} [options]
 */
export function packageLines(c, report, options = {}) {
  const vulns = [...(report.vulnerabilities ?? [])].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity))
  const latest = report.package?.latest_version
  const extra = [latest && latest !== report.version ? `latest ${latest}` : '', ...(options.files ?? [])].filter(Boolean)
  const verdict = report.verdict === 'ok' && vulns.length ? 'vulnerable' : report.verdict
  const lines = [`${verdictTag(c, verdict)} ${eco(report.ecosystem)} ${c.bold(`${report.name}@${report.version}`)}${extra.length ? c.dim(`  ${extra.join(', ')}`) : ''}`]
  if (report.verdict === 'ok' && !vulns.length && !options.verbose) return lines
  for (const f of report.findings ?? []) lines.push(`    ${severityTag(c, f.severity)} ${f.title}. ${c.dim(sentence(f.detail))}`)
  const shown = options.verbose ? vulns : vulns.slice(0, 5)
  for (const v of shown) {
    const fix = v.fixed_in?.length ? `Fixed in ${v.fixed_in.join(', ')}.` : 'No fix published.'
    lines.push(`    ${severityTag(c, v.severity ?? 'low')} ${v.id}: ${sentence(v.summary)} ${c.dim(fix)}`)
  }
  if (vulns.length > shown.length) lines.push(c.dim(`    and ${vulns.length - shown.length} more known vulnerabilities`))
  if (report.verdict === 'malicious') lines.push(c.red('    Do not install it. If it is installed, remove it and rotate credentials the machine could reach.'))
  return lines
}

/** @param {Colors} c @param {{ code: string, message: string, details?: any }} error @param {{ ecosystem: string, name: string, version?: string }} input */
export function packageErrorLines(c, error, input) {
  const label = `${input.name}${input.version ? `@${input.version}` : ''}`
  if (error.code === 'package_not_found') {
    return [
      `${verdictTag(c, 'not found')} ${eco(input.ecosystem)} ${c.bold(label)}`,
      `    This package does not exist. If an AI assistant suggested it, do not install it: attackers register names like this.`,
    ]
  }
  if (error.code === 'version_not_found') {
    const latest = error.details?.latest_version
    return [`${verdictTag(c, 'not found')} ${eco(input.ecosystem)} ${c.bold(label)}`, `    No such version.${latest ? ` The latest is ${latest}.` : ''}`]
  }
  return [`${c.yellow('error'.padEnd(10))} ${eco(input.ecosystem)} ${c.bold(label)}`, `    ${error.message}`]
}

/** @param {Colors} c @param {string} file @param {any[]} findings */
export function codeFindingLines(c, file, findings) {
  return findings.flatMap((f) => {
    const line = f.location?.line ?? f.line
    const where = [f.location?.job && `job ${f.location.job}`, f.location?.step && `step "${f.location.step}"`].filter(Boolean).join(', ')
    const out = [`${severityTag(c, f.severity)} ${f.title}  ${c.dim(`${f.path ?? file}${line ? `:${line}` : ''}${where ? ` (${where})` : ''}`)}`]
    if (f.detail) out.push(...sentence(f.detail).split('\n').map((l) => `    ${c.dim(l)}`))
    if (f.remediation) out.push(`    Fix: ${sentence(f.remediation)}`)
    return out
  })
}

/** @param {Colors} c @param {any} report */
export function repoLines(c, report) {
  const r = report.repository
  const lines = [`${c.bold(r.full_name)} ${c.dim(`${r.default_branch}${r.commit ? ` at ${r.commit.slice(0, 7)}` : ''}`)}`, `${counts(report.summary)}`, '']
  for (const [name, check] of Object.entries(report.checks ?? {})) {
    const s = /** @type {any} */ (check)
    if (s.status !== 'complete') lines.push(c.yellow(`${name} ${s.status}${s.reason ? `: ${s.reason}` : ''}`))
  }
  const ranked = [...report.findings].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity))
  const important = ranked.filter((f) => f.severity !== 'info')
  if (important.length) lines.push(...codeFindingLines(c, '', important), '')
  const info = ranked.length - important.length
  if (info) lines.push(c.dim(`${info} informational ${info === 1 ? 'finding' : 'findings'} (use --json to see all)`))
  const deps = report.dependencies ?? {}
  if (deps.outdated?.length) {
    lines.push('', c.bold('Outdated'))
    for (const o of deps.outdated.slice(0, 20)) lines.push(`  ${o.name} ${c.dim(`${o.current} -> ${o.latest}`)}`)
    if (deps.outdated.length > 20) lines.push(c.dim(`  and ${deps.outdated.length - 20} more`))
  }
  if (deps.unused?.length) {
    lines.push('', c.bold('Possibly unused'))
    for (const u of deps.unused) lines.push(`  ${u.name} ${c.dim(u.manifest)}`)
  }
  return lines
}

/** @param {Colors} c @param {any} report */
export function runsLines(c, report) {
  const lines = [`${c.bold(report.repository.full_name)} ${c.dim(`${report.runs_scanned} runs`)}`, counts(report.summary), '']
  const runUrl = new Map((report.runs ?? []).map((/** @type {any} */ r) => [r.id, r.url]))
  for (const f of report.findings ?? []) {
    const where = `${f.workflow?.path ?? 'workflow'}${f.location?.line ? `:${f.location.line}` : ''}${f.workflow?.state && f.workflow.state !== 'current' ? `, ${f.workflow.state}` : ''}`
    lines.push(`${severityTag(c, f.severity)} ${f.title}  ${c.dim(where)}`)
    if (f.detail) lines.push(`    ${c.dim(sentence(f.detail))}`)
    const url = runUrl.get(f.runs?.[0])
    if (url) lines.push(`    ${c.cyan(url)}${f.runs.length > 1 ? c.dim(` and ${f.runs.length - 1} more runs`) : ''}`)
  }
  const odd = (report.runs ?? []).filter((/** @type {any} */ r) => r.workflow_state === 'removed' || r.commit_state === 'rewritten')
  if (odd.length) {
    lines.push('', c.bold('Runs whose workflow or commit is gone'))
    for (const r of odd) lines.push(`  ${r.workflow_path} ${c.dim(`workflow ${r.workflow_state}, commit ${r.commit_state}`)}  ${c.cyan(r.url)}`)
  }
  return lines
}
