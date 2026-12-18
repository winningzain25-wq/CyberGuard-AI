import { useEffect, useRef, useState } from 'react'
import { CopyButton, Empty, Panel } from './components'
import { type Job } from './model'

function MonacoRequest({ value, change }: { value: string; change: (value: string) => void }) {
  const host = useRef<HTMLDivElement>(null)
  const current = useRef(value)
  const editor = useRef<import('monaco-editor').editor.IStandaloneCodeEditor | null>(null)
  const [fallback, setFallback] = useState(false)
  current.current = value
  useEffect(() => {
    let cancelled = false
    let listener: { dispose: () => void } | undefined
    Promise.all([import('monaco-editor/esm/vs/editor/editor.api.js'), import('monaco-editor/esm/vs/editor/editor.worker.js?worker')])
      .then(([monaco, worker]) => {
        if (cancelled || !host.current) return
        globalThis.MonacoEnvironment = { getWorker: () => new worker.default() }
        const instance = monaco.editor.create(host.current, {
          value: current.current, language: 'plaintext', theme: 'vs-dark', ariaLabel: 'Request editor',
          minimap: { enabled: false }, automaticLayout: true, wordWrap: 'on', tabFocusMode: true,
        })
        editor.current = instance
        listener = instance.onDidChangeModelContent(() => change(instance.getValue()))
      }).catch(() => { if (!cancelled) setFallback(true) })
    return () => { cancelled = true; listener?.dispose(); editor.current?.getModel()?.dispose(); editor.current?.dispose(); editor.current = null }
  }, [change])
  useEffect(() => { const instance = editor.current; if (instance && instance.getValue() !== value) instance.setValue(value) }, [value])
  return fallback ? <textarea aria-label="Request editor" value={value} onChange={event => change(event.target.value)} rows={12} /> : <div className="monaco" ref={host} />
}

export function Workbench({ job }: { job: Job | null }) {
  const [method, setMethod] = useState('GET')
  const [request, setRequest] = useState('')
  const [raw, setRaw] = useState('')
  const [tab, setTab] = useState('Pretty')
  const [filter, setFilter] = useState('')
  const [input, setInput] = useState('')
  const [result, setResult] = useState('')
  const [operation, setOperation] = useState('JSON formatting')
  const [stats, setStats] = useState('')
  const [error, setError] = useState('')
  const entry = job?.responses.at(-1)
  const [head, ...parts] = raw.split(/\r?\n\r?\n/)
  const body = parts.join('\n\n')
  let pretty = body || raw
  try { pretty = JSON.stringify(JSON.parse(pretty), null, 2) } catch { /* Non-JSON response */ }
  const output = (tab === 'Raw' ? raw : tab === 'Headers' ? head : pretty)
    .split('\n').filter(line => !filter || line.toLowerCase().includes(filter.toLowerCase())).join('\n')

  function loadEvidence() {
    if (!entry) return
    setMethod(entry.method)
    setRequest(entry.method + ' ' + new URL(entry.url).pathname + ' HTTP/1.1\nHost: ' + new URL(entry.url).hostname + '\n')
    setRaw('HTTP ' + entry.status + '\n' + Object.entries(entry.headers).map(([key, value]) => key + ': ' + value).join('\n') + '\n\n')
    setStats(entry.duration === null ? 'HTTP ' + entry.status + ' · Imported response metadata' : 'HTTP ' + entry.status + ' · ' + entry.sample_bytes + ' sampled bytes · ' + entry.duration + ' ms')
  }
  async function run() {
    setError(''); setResult('')
    try {
      const encode = (text: string) => btoa(Array.from(new TextEncoder().encode(text), byte => String.fromCharCode(byte)).join(''))
      const decode = (text: string) => new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(atob(text), char => char.charCodeAt(0)))
      if (operation === 'Base64 encode') setResult(encode(input))
      if (operation === 'Base64 decode') setResult(decode(input))
      if (operation === 'URL encode') setResult(encodeURIComponent(input))
      if (operation === 'URL decode') setResult(decodeURIComponent(input))
      if (operation === 'JSON formatting') setResult(JSON.stringify(JSON.parse(input), null, 2))
      if (operation === 'SHA-256') {
        const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input))
        setResult(Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join(''))
      }
      if (operation === 'JWT inspect') {
        const segments = input.trim().split('.')
        if (segments.length !== 3) throw new Error('Enter a three-segment token.')
        const segment = (value: string) => JSON.parse(decode(value.replaceAll('-', '+').replaceAll('_', '/')))
        setResult(JSON.stringify({ signature_verified: false, header: segment(segments[0]), claims: segment(segments[1]) }, null, 2))
      }
    } catch (caught) { setError(caught instanceof Error ? caught.message : 'Invalid input.') }
  }
  return <div className="workbench">
    <Panel title="Request Editor"><div className="panelbody">
      <div className="toolbar"><label>HTTP method<select value={method} onChange={event => {
        const next = event.target.value
        setMethod(next)
        if (/^[A-Z]+ /.test(request)) setRequest(request.replace(/^[A-Z]+ /, next + ' '))
      }}>{['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'].map(value => <option key={value}>{value}</option>)}</select></label>
        <button className="button" disabled={!entry} onClick={loadEvidence}>Load captured evidence</button></div>
      <MonacoRequest value={request} change={setRequest} /><CopyButton value={request} />
    </div></Panel>
    <Panel title="Response Inspector"><div className="panelbody">
      <label>Import response evidence<textarea rows={4} value={raw} onChange={event => { setStats(''); setRaw(event.target.value) }} placeholder="Paste a response or import a text file" /></label>
      <input type="file" accept=".txt,.http,.json" aria-label="Import response file" onChange={async event => {
        const file = event.target.files?.[0]
        if (!file) return
        if (file.size > 500_000) { setError('Choose a file under 500 KB.'); return }
        setStats(''); setError(''); setRaw(await file.text())
      }} />
      {stats && <p className="mono">{stats}</p>}
      <div className="tabs">{['Pretty', 'Raw', 'Headers'].map(value => <button key={value} className={tab === value ? 'selected' : ''} onClick={() => setTab(value)}>{value}</button>)}</div>
      <input aria-label="Search response" placeholder="Search response lines" value={filter} onChange={event => setFilter(event.target.value)} />
      {raw ? <pre>{output || 'No matching response content.'}</pre> : <Empty>Import or load evidence to inspect the response.</Empty>}
    </div></Panel>
    <Panel title="Utilities"><div className="panelbody">
      <label>Operation<select value={operation} onChange={event => { setOperation(event.target.value); setResult(''); setError('') }}>
        {['JSON formatting', 'Base64 encode', 'Base64 decode', 'URL encode', 'URL decode', 'JWT inspect', 'SHA-256'].map(value => <option key={value}>{value}</option>)}</select></label>
      <label>Input<textarea rows={7} maxLength={500000} value={input} onChange={event => setInput(event.target.value)} /></label>
      <div className="toolbar"><button className="button primary" onClick={() => void run()}>Run utility</button><CopyButton value={result} /></div>
      {error && <p className="error" role="alert">{error}</p>}{result && <pre>{result}</pre>}
    </div></Panel>
  </div>
}

