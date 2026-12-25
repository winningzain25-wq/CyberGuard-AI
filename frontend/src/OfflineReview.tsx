import { useEffect, useState, type FormEvent } from 'react'
import { Badge, Empty, Panel } from './components'
import { api, datetime, type Job, type JobSummary, type LabReview } from './model'

export type ArtifactMode = 'api' | 'dependency' | 'source' | 'container' | 'artifact'

const inputNames: Record<ArtifactMode, string> = {
  api: 'OpenAPI 3.0 or 3.1 JSON',
  dependency: 'npm package-lock.json version 2 or 3',
  source: 'Python source file',
  container: 'Dockerfile or Docker Compose JSON/YAML',
  artifact: 'SARIF 2.1.0, npm audit v2, or CycloneDX JSON',
}

type Engine = {
  id: ArtifactMode; name: string; version: string; inputs: string[];
  available: boolean; network: boolean; execution: boolean;
}
type Coverage = {
  standard: string; reference: string;
  controls: { id: string; title: string; status: string; samples: number; evidence: string[]; limitation: string;
    verification?: { state: string; expected: string; remediation: string;
      observations: { state: string; observed: string; evidence_ref: string | null }[] } }[]
  verification_history?: { assessment_id: string; created: string; states: Record<string, string> }[];
}
type Comparison = Pick<Job, 'findings'>['findings']
type Regression = { new: Comparison; persistent: Comparison; absent: Comparison; out_of_scope: Comparison; limitation: string }

export function EngineManager() {
  const [engines, setEngines] = useState<Engine[]>([])
  const [message, setMessage] = useState('')
  useEffect(() => {
    let mounted = true
    void api<Engine[]>('/engines').then(result => { if (mounted) setEngines(result) })
      .catch(error => { if (mounted) setMessage(error.message) })
    return () => { mounted = false }
  }, [])
  return <Panel title="Offline engine diagnostics">
    <div className="panelbody">
      {message && <p role="alert" className="error">{message}</p>}
      {engines.length ? <div className="profile-grid">{engines.map(engine => <article className="profile-card" key={engine.id}>
        <strong>{engine.name}</strong><Badge value={engine.available ? 'Available' : 'Unavailable'} />
        <span>Engine {engine.version} · {engine.inputs.join(', ')}</span>
        <span>{engine.network ? 'Network access' : 'Offline'} · {engine.execution ? 'Execution enabled' : 'Analysis only'}</span>
      </article>)}</div> : !message && <Empty>Loading engine diagnostics.</Empty>}
    </div>
  </Panel>
}

export function OfflineReview({ mode, project, job, onComplete }: {
  mode: ArtifactMode; project: string; job: Job | null; onComplete: (job: Job) => void;
}) {
  const [file, setFile] = useState<File | null>(null)
  const [asset, setAsset] = useState('')
  const [reportFormat, setReportFormat] = useState('')
  const [authorized, setAuthorized] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const current = job?.profile === mode ? job : null

  async function run(event: FormEvent) {
    event.preventDefault()
    if (!file || busy || !authorized || !asset.trim()) return
    setError('')
    if (!file.size || file.size > 700000) {
      setError('Choose a nonempty file up to 700 KB.')
      return
    }
    setBusy(true)
    try {
      const content = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer())
      const result = await api<Job>('/artifacts', 'POST', { asset: asset.trim(), content, authorized, mode, project,
        ...(mode === 'artifact' && reportFormat ? {report_format: reportFormat} : {}) })
      onComplete(result)
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'The review could not be completed.')
    } finally {
      setBusy(false)
    }
  }

  return <><Panel title="Review a supplied artifact">
    <form className="panelbody" onSubmit={event => void run(event)}>
      <p>Choose {inputNames[mode]}. The server analyzes the artifact offline and stores normalized observations with its SHA-256 digest.</p>
      <label>Asset name<input value={asset} onChange={event => setAsset(event.target.value)} maxLength={80}
        placeholder="Example API staging" required /></label>
      {mode === 'artifact' && <label>Source report format<select value={reportFormat}
        onChange={event => setReportFormat(event.target.value)}>
        <option value="">SARIF, npm audit or CycloneDX</option>
        <option value="gitleaks">Gitleaks JSON</option><option value="osv">OSV-Scanner JSON</option>
        <option value="trivy">Trivy JSON</option><option value="semgrep">Semgrep CE JSON</option>
        <option value="zap-json">OWASP ZAP JSON</option><option value="zap-xml">OWASP ZAP XML</option>
        <option value="nmap-xml">Nmap XML</option>
      </select></label>}
      <label>Artifact file<input type="file" onChange={event => setFile(event.target.files?.[0] ?? null)} required /></label>
      <label className="checkbox"><input type="checkbox" checked={authorized} required
        onChange={event => setAuthorized(event.target.checked)} />I am authorized to review this artifact.</label>
      <div className="toolbar"><button className="button primary" type="submit" disabled={busy || !file || !authorized || !asset.trim()}>
        {busy ? 'Reviewing artifact' : 'Review artifact'}
      </button></div>
      {error && <p className="error" role="alert">{error}</p>}
    </form>
  </Panel>{current && <ArtifactSummary job={current} />}</>
}

export function ArtifactSummary({ job }: { job: Job }) {
  const artifact = job.artifact
  if (!artifact) return null
  return <Panel title="Artifact evidence">
    <div className="panelbody">
      <div className="toolbar"><Badge value={artifact.engine.name} /><Badge value={artifact.engine.version} />
        <a href="#vulnerabilities" className="button">Open findings</a><a href="#reports" className="button">Open reports</a></div>
      <p>{job.findings.length} observations · {job.requests} HTTP requests</p>
      <p className="mono" style={{ overflowWrap: 'anywhere' }}>SHA-256 {artifact.sha256}</p>
      {job.errors.map(note => <p key={note}>{note}</p>)}
      {Object.entries(artifact.inventory).map(([key, value]) => <section key={key}>
        <h3>{key.replaceAll('_', ' ')}</h3>
        {Array.isArray(value) ? <>{!value.length ? <p>None recorded.</p> :
          <pre style={{ maxHeight: '300px', overflow: 'auto' }}>{JSON.stringify(value, null, 2)}</pre>}</> : <p>{String(value)}</p>}
      </section>)}
    </div>
  </Panel>
}

export function ControlCoverage({ job }: { job: Job | null }) {
  const id = job?.id
  const [result, setResult] = useState<Coverage | null>(null)
  const [message, setMessage] = useState('')
  useEffect(() => {
    setResult(null)
    setMessage('')
    if (!id) return
    let mounted = true
    void api<Coverage>(`/jobs/${id}/coverage`).then(value => { if (mounted) setResult(value) })
      .catch(error => { if (mounted) setMessage(error.message) })
    return () => { mounted = false }
  }, [id, job?.status])
  return <Panel title="ASVS sample coverage">
    <div className="panelbody">
      {!job && <Empty>Run or reopen an assessment to view control coverage.</Empty>}
      {message && <p role="alert" className="error">{message}</p>}
      {result && <>
        <p><a href={result.reference} target="_blank" rel="noreferrer">{result.standard}</a> · {result.controls.length} mapped controls</p>
        <p>Coverage describes the selected evidence sample. Untested controls remain untested.</p>
        <div className="scroll-x asvs-table" tabIndex={0} role="region" aria-label="ASVS verification table"><table><thead><tr><th scope="col">Control</th><th scope="col">Sample status</th><th scope="col">Evidence and limitations</th></tr></thead>
          <tbody>{result.controls.map(control => <tr key={control.id}><td>{control.id}<br />{control.title}</td>
            <td><Badge value={control.verification?.state ?? control.status} /></td><td>{control.limitation}
              {control.verification && <details><summary>Expected and observed evidence</summary>
                <p>Expected: {control.verification.expected}</p>
                {control.verification.observations.length ? <ul>{control.verification.observations.map((row, index) => <li key={index}>
                  {row.state}. {row.observed} {row.evidence_ref && <code>{row.evidence_ref}</code>}
                </li>)}</ul> : <p>No applicable evidence was recorded.</p>}
                <p>Remediation: {control.verification.remediation}</p>
              </details>}</td>
          </tr>)}</tbody></table></div>
        {!!result.verification_history?.length && <details><summary>Comparable verification history</summary>
          {result.verification_history.map(entry => <div key={entry.assessment_id}>
            <strong>{datetime(entry.created)}</strong>
            <ul>{Object.entries(entry.states).map(([id, state]) => <li key={id}>{id}. {state}</li>)}</ul>
          </div>)}
        </details>}
      </>}
    </div>
  </Panel>
}

export function RegressionReview({ job, history, update }: { job: Job | null; history: JobSummary[]; update: (job: Job) => void }) {
  const [baseline, setBaseline] = useState('')
  const [result, setResult] = useState<Regression | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [decision, setDecision] = useState<LabReview['decision']>('reviewed')
  const [note, setNote] = useState('')
  const [saving, setSaving] = useState(false)
  async function saveReview(event: FormEvent) {
    event.preventDefault()
    if (!job || !baseline || !result || !note.trim() || saving) return
    setSaving(true); setError('')
    try {
      const saved = await api<LabReview>('/jobs/' + job.id + '/lab-reviews', 'POST', { baseline, decision, note })
      update({ ...job, lab_reviews: [...(job.lab_reviews ?? []), saved] })
      setNote('')
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'Could not record the operator review.')
    } finally {
      setSaving(false)
    }
  }
  const options = history.filter(entry => job && entry.id !== job.id && entry.project === job.project &&
    entry.target === job.target && entry.profile === job.profile && entry.status === 'Complete')
  async function compare() {
    if (!job || !baseline || busy) return
    setError(''); setResult(null); setBusy(true)
    try {
      setResult(await api<Regression>(`/jobs/${job.id}/regression/${baseline}`))
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'Comparison failed.')
    } finally {
      setBusy(false)
    }
  }
  const sections: { title: string; rows: Comparison }[] = result ? [
    { title: 'New observations', rows: result.new },
    { title: 'Still observed', rows: result.persistent },
    { title: 'Absent in the latest record', rows: result.absent },
    { title: 'Resource missing from this sample', rows: result.out_of_scope },
  ] : []
  return <Panel title="Security regression comparison"><div className="panelbody">
    {job?.status !== 'Complete' ? <Empty>Open a completed assessment before comparing evidence.</Empty> :
      !options.length ? <Empty>Save another completed assessment for the same asset, project and mode.</Empty> : <>
        <label>Baseline assessment<select disabled={busy || saving} value={baseline} onChange={event => { setBaseline(event.target.value); setResult(null); setError(''); setNote('') }}>
          <option value="">Choose a baseline</option>{options.map(entry => <option key={entry.id} value={entry.id}>{datetime(entry.created)}</option>)}
        </select></label>
        <button className="button primary" disabled={!baseline || busy} onClick={() => void compare()}>Compare evidence</button>
      </>}
    {error && <p role="alert" className="error">{error}</p>}
    {result && <p>{result.limitation}</p>}
    {sections.map(section => <section key={section.title}><h3>{section.title} ({section.rows.length})</h3>
      {section.rows.length > 0 && <ul>{section.rows.map(finding => <li key={finding.id}>{finding.title} · {finding.resource}</li>)}</ul>}
    </section>)}
    {result && job?.local_lab && <form onSubmit={event => void saveReview(event)}>
      <h3>Local operator review</h3>
      <p>Record your review of this comparison. The record does not mark findings as remediated.</p>
      <label>Review decision<select value={decision} disabled={saving} onChange={event => setDecision(event.target.value as LabReview['decision'])}>
        <option value="reviewed">Reviewed</option><option value="needs-follow-up">Needs follow-up</option>
      </select></label>
      <label>Review note<textarea value={note} onChange={event => setNote(event.target.value)}
        disabled={saving} maxLength={600} required rows={3} /></label>
      <button className="button primary" type="submit" disabled={!note.trim() || saving}>
        {saving ? 'Saving operator review' : 'Save operator review'}
      </button>
    </form>}
    {!!job?.lab_reviews?.length && <section aria-label="Saved operator reviews">
      <h3>Saved operator reviews</h3>
      <ul>{job.lab_reviews.map((review, index) => <li key={review.time + '-' + index}>
        <strong>{review.decision === 'reviewed' ? 'Reviewed' : 'Needs follow-up'}</strong> · {datetime(review.time)}
        <p>Baseline {review.baseline}</p><p>{review.note}</p>
      </li>)}</ul>
    </section>}
  </div></Panel>
}
