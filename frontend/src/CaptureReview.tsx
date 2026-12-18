import { useState } from 'react'
import { Panel } from './components'
import { api, type Job } from './model'

const maxResponses = 20
const methods = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])
const cookieFlags = new Set(['secure', 'httponly', 'samesite'])

type Metadata = {
  url: string; method: string; status: number; html: boolean; headers: string[]; cookies: string[][];
  collected_at?: string;
}

function record(value: unknown): Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : {}
}

function capturedResponse(entry: unknown): Metadata | null {
  const request = record(record(entry).request)
  const response = record(record(entry).response)
  if (typeof request.url !== 'string' || typeof request.method !== 'string' || !methods.has(request.method) ||
      !Number.isInteger(response.status) || Number(response.status) < 200 || Number(response.status) > 299 ||
      !Array.isArray(response.headers)) return null
  let url: URL
  try { url = new URL(request.url) } catch { return null }
  if (!['http:', 'https:'].includes(url.protocol)) return null
  const safeUrl = url.origin + url.pathname
  if (safeUrl.length > 2048) return null
  const captured: Metadata = { url: safeUrl, method: request.method, status: Number(response.status), html: false, headers: [], cookies: [] }
  const started = record(entry).startedDateTime
  if (typeof started === 'string' && /(?:Z|[+-]\d{2}:\d{2})$/.test(started)) {
    const instant = new Date(started)
    if (Number.isFinite(instant.valueOf())) captured.collected_at = instant.toISOString()
  }
  for (const input of response.headers) {
    const { name, value } = record(input)
    if (typeof name !== 'string' || typeof value !== 'string') continue
    switch (name.toLowerCase()) {
      case 'content-type':
        captured.html = value.split(';', 1)[0].trim().toLowerCase() === 'text/html'
        break
      case 'strict-transport-security':
      case 'content-security-policy':
        captured.headers.push(name.toLowerCase())
        break
      case 'x-content-type-options':
        if (value.trim().toLowerCase() === 'nosniff') captured.headers.push('x-content-type-options')
        break
      case 'set-cookie':
        for (const line of value.split(/\r?\n/)) {
          if (!line.includes('=') || captured.cookies.length >= 50) continue
          const attributes = line.split(';').slice(1).map(attribute => attribute.split('=', 1)[0].trim().toLowerCase())
          captured.cookies.push([...new Set(attributes.filter(attribute => cookieFlags.has(attribute)))])
        }
        break
    }
  }
  captured.headers = [...new Set(captured.headers)]
  return captured
}

function parseCapture(text: string) {
  const entries = record(record(JSON.parse(text)).log).entries
  if (!Array.isArray(entries)) throw new Error('Choose a HAR export from your browser’s Network panel.')
  if (entries.length > 10_000) throw new Error('Choose a HAR with at most 10,000 captured entries.')
  const originGroups = new Map<string, Map<string, Metadata>>()
  for (const entry of entries) {
    const capture = capturedResponse(entry)
    if (!capture) continue
    const origin = new URL(capture.url).origin
    if (!originGroups.has(origin)) originGroups.set(origin, new Map())
    originGroups.get(origin)?.set(capture.method + ' ' + capture.url, capture)
  }
  if (!originGroups.size) throw new Error('No successful HTTP responses were available in this capture.')
  return Array.from(originGroups, ([origin, group]) => ({ origin, entries: Array.from(group.values()) }))
}

export function CaptureReview({ project, onImported }: { project: string; onImported: (job: Job) => void }) {
  const [groups, setGroups] = useState<ReturnType<typeof parseCapture>>([])
  const [origin, setOrigin] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const entries = groups.find(group => group.origin === origin)?.entries ?? []
  const selection = entries.slice(0, maxResponses)

  async function choose(file?: File) {
    setError(''); setGroups([]); setOrigin('')
    if (!file) return
    try {
      if (file.size > 8_000_000) throw new Error('Choose a HAR file under 8 MB.')
      const parsed = parseCapture(await file.text())
      setGroups(parsed); setOrigin(parsed[0].origin)
    } catch (error) { setError(error instanceof Error ? error.message : 'Could not read this capture.') }
  }

  async function review() {
    setBusy(true); setError('')
    try { onImported(await api<Job>('/captures', 'POST', { project, responses: selection })) }
    catch (error) { setError(error instanceof Error ? error.message : 'Could not review captured responses.') }
    finally { setBusy(false) }
  }

  return <Panel title="Multi-page HAR Review">
    <div className="panelbody">
      <p>Review captured headers and cookie flags for up to 20 responses from one origin. The browser keeps the original HAR local and sends the selected paths and protection metadata to CyberGuard.</p>
      <div className="toolbar">
        <label>HAR file<input type="file" accept=".har,.json" disabled={busy} onChange={event => void choose(event.target.files?.[0])} /></label>
        {groups.length > 0 && <label>Captured origin<select value={origin} disabled={busy} onChange={event => setOrigin(event.target.value)}>
          {groups.map(group => <option key={group.origin} value={group.origin}>{group.origin}</option>)}
        </select></label>}
        <button className="button primary" disabled={!selection.length || busy} onClick={() => void review()}>{busy ? 'Reviewing…' : 'Review captured responses'}</button>
      </div>
      {selection.length > 0 && <details><summary>{selection.length} of {entries.length} available responses</summary>
        <ul className="checks">{selection.map(item => <li className="mono" key={item.method + item.url}>{item.method} {new URL(item.url).pathname}</li>)}</ul>
      </details>}
      {error && <p className="error" role="alert">{error}</p>}
    </div>
  </Panel>
}

