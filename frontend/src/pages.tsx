import { submissionMode } from './submission'
import { ArtifactSummary } from './OfflineReview'
import { BookOpen, Download, FileText, GitCompare, ShieldCheck, Sparkles } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Badge, CopyButton, Empty, FindingsTable, Panel } from './components'
import { analystProvider, api, completed, datetime, download, geminiOption, type Article, type Finding, type ImpactPrediction, type Job, type JobSummary, type Profile, type RemediationState, type ServiceStatus } from './model'

function FindingImpact({ jobId, findingId }: { jobId: string; findingId: string }) {
  const [result, setResult] = useState<ImpactPrediction | null>(null)
  const [failed, setFailed] = useState(false)
  useEffect(() => {
    let current = true
    const path = '/jobs/' + encodeURIComponent(jobId) + '/findings/' + encodeURIComponent(findingId) + '/impact'
    void api<ImpactPrediction>(path).then(value => { if (current) setResult(value) })
      .catch(() => { if (current) setFailed(true) })
    return () => { current = false }
  }, [jobId, findingId])
  return <section aria-label="AI Predicted Impact" aria-live="polite">
    <h3>AI Predicted Impact</h3>
    <dl className="details">
      <dt>Prediction status</dt><dd>{result?.status_label ?? (failed ? 'Model unavailable' : 'Checking saved finding')}</dd>
      {result?.category && <><dt>Suggested impact</dt><dd>{result.category}</dd></>}
      {result?.model_name && <><dt>Model</dt><dd>{result.model_name} {result.model_version}</dd></>}
    </dl>
    {result && <p>{result.limitation}</p>}
  </section>
}

type Guidance = { priority: string; rationale: string; source: string; evidence_refs: string[]; duplicate_candidates: string[] }

function ReviewContext({ job, item }: { job: Job; item: Finding }) {
  const [context, setContext] = useState<Guidance | null>(null)
  useEffect(() => {
    let active = true
    void api<Guidance>('/jobs/' + encodeURIComponent(job.id) + '/findings/' +
      encodeURIComponent(item.id) + '/review-context').then(value => { if (active) setContext(value) })
      .catch(() => { if (active) setContext(null) })
    return () => { active = false }
  }, [job, item.id])
  return context && <section aria-label="Review guidance">
    <h3>{context.priority}</h3>
    <p>{context.rationale}</p>
    <p>{context.source}{context.evidence_refs.map(ref => <code key={ref}> {ref}</code>)}</p>
    {!!context.duplicate_candidates.length && <p>Similar saved findings for manual duplicate review: {context.duplicate_candidates.join(', ')}</p>}
  </section>
}

type FindingActionProps = {
  job: Job; finding: Finding; update: (job: Job) => void; fail: (error: unknown) => void;
}

function RemediationTracking({ job, finding, update, fail, history }: FindingActionProps & { history: JobSummary[] }) {
  const task = finding.remediation_task
  const [owner, setOwner] = useState(task?.owner ?? '')
  const [due, setDue] = useState(task?.due ?? '')
  const [retestId, setRetestId] = useState('')
  const [busy, setBusy] = useState(false)
  const url = '/jobs/' + job.id + '/findings/' + encodeURIComponent(finding.id) + '/remediation'
  const controls: Record<RemediationState, Exclude<RemediationState, 'Verified'>[]> = {
    Open: ['In progress'], 'In progress': ['Open', 'Ready for verification'],
    'Ready for verification': ['In progress'], Verified: ['In progress'],
  }
  const candidates = history.filter(entry => entry.id !== job.id && entry.status === 'Complete'
    && entry.target === job.target && entry.profile === job.profile && entry.project === job.project
    && entry.created > job.created)
  const overdue = task && task.state !== 'Verified' && task.due < new Date().toISOString().slice(0, 10)

  async function submit(suffix: string, fields: object) {
    setBusy(true)
    try {
      update(await api<Job>(url + suffix, 'POST', { ...fields, version: task?.version ?? 0 }))
    } catch (error) {
      fail(error)
    } finally {
      setBusy(false)
    }
  }

  if (job.status !== 'Complete') return null
  return <section aria-label="Remediation tracking">
    <h3>Remediation tracking</h3>
    {task && <p><Badge value={task.state} /> {task.owner} | Due {task.due}{overdue && ' (overdue)'}</p>}
    {task?.state !== 'Verified' && <form className="toolbar" onSubmit={event => {
      event.preventDefault()
      void submit('', { owner, due })
    }}>
      <label>Owner alias<input value={owner} onChange={event => setOwner(event.target.value)}
        pattern="Owner [1-9][0-9]{0,5}" placeholder="Owner 1" maxLength={12} required /></label>
      <label>Remediation due<input type="date" value={due} onChange={event => setDue(event.target.value)} required /></label>
      <button className="button compact" disabled={busy}>Save assignment</button>
    </form>}
    {task && <div className="toolbar">{controls[task.state].map(state =>
      <button className="button compact" key={state} disabled={busy} onClick={() => void submit('/state', { state })}>
        {task.state === 'Verified' ? 'Reopen remediation' : 'Move to ' + state}
      </button>)}</div>}
    {task?.state === 'Ready for verification' && <form className="toolbar" onSubmit={event => {
      event.preventDefault()
      void submit('/retest', { assessment_id: retestId })
    }}>
      <label>Saved retest<select value={retestId} onChange={event => setRetestId(event.target.value)} required>
        <option value="">Select a later completed assessment</option>
        {candidates.map(entry => <option key={entry.id} value={entry.id}>{datetime(entry.created)}</option>)}
      </select></label>
      <button className="button compact" disabled={busy || !retestId}>Review retest evidence</button>
    </form>}
    {!!task?.history.length && <ul className="checks">{task.history.map(change => <li key={change.version}>
      {change.action}{change.state ? ' | ' + change.state : ''}{change.result ? ' | ' + change.result : ''}
      {change.owner && <small>{change.owner} | Due {change.due}</small>}
      {change.retest_id && <small>Retest {change.retest_id}{change.evidence?.retest_pointer && ' | ' + change.evidence.retest_pointer}</small>}
      {change.evidence?.reason && <small>{change.evidence.reason}</small>}
      <small>{datetime(change.time)}</small>
    </li>)}</ul>}
  </section>
}

function DuplicateTracking({ job, finding, update, fail }: FindingActionProps) {
  const record = finding.duplicate_review
  const [busy, setBusy] = useState(false)
  const [primary, setPrimary] = useState(record?.primary_id ?? '')
  if (job.status !== 'Complete' || job.findings.length < 2) return null
  return <section aria-label="Duplicate review">
    <h3>Duplicate review</h3>
    <form className="toolbar" onSubmit={event => {
      event.preventDefault()
      setBusy(true)
      void api<Job>('/jobs/' + job.id + '/findings/' + encodeURIComponent(finding.id) + '/duplicate',
        'POST', { primary_id: primary || null, version: record?.version ?? 0 })
        .then(update).catch(fail).finally(() => setBusy(false))
    }}>
      <label>Primary finding<select value={primary} onChange={event => setPrimary(event.target.value)}>
        <option value="">No duplicate link</option>
        {job.findings.filter(other => other.id !== finding.id && !other.duplicate_review?.primary_id)
          .map(other => <option key={other.id} value={other.id}>{other.title} | {other.resource}</option>)}
      </select></label>
      <button className="button compact" disabled={busy || primary === (record?.primary_id ?? '')}>Save duplicate decision</button>
    </form>
    {!!record?.history.length && <ul className="checks">{record.history.map(change =>
      <li key={change.version}>{change.action}{change.primary_id && ' | ' + change.primary_id}
        <small>{datetime(change.time)}</small></li>)}</ul>}
  </section>
}

function verificationStatus(value: string) {
  const positive = ['reviewed', 'connected', 'eligible', 'analyzed', 'ready'].includes(value)
  const negative = ['failed', 'analysis-failed', 'unavailable', 'transport-failure'].includes(value)
  return <span className={'badge ' + (positive ? 'complete' : negative ? 'critical' : 'medium')}>
    {value.replaceAll('-', ' ')}
  </span>
}

export function AssessmentVerificationPanel({ job }: { job: Job | null }) {
  const data = job?.verification
  if (!job || !data) return null
  const duration = ((data.completed_at ? Date.parse(data.completed_at) : 0) - Date.parse(data.started_at)) / 1000
  return <Panel title="Assessment Verification" icon={<ShieldCheck size={17} />}>
    <dl className="details">
      <dt>Website URL</dt><dd>{data.approved_origin ? job.target : 'Not applicable'}</dd>
      <dt>Assessment ID</dt><dd>{data.assessment_id}</dd>
      <dt>Duration</dt><dd>{duration >= 0 ? duration.toFixed(1) + ' s' : 'Pending'}</dd>
      <dt>Native HTTP review</dt><dd>{verificationStatus(data.native_status)} {data.requests} requests / {data.response_count} responses</dd>
      <dt>Response content type</dt><dd>{data.content_type ?? 'Unavailable'}</dd>
      <dt>ZAP installation</dt><dd>{data.zap_installed_version ?? 'Managed installation not detected'}</dd>
      <dt>ZAP connection</dt><dd>{verificationStatus(data.zap_connection)}</dd>
      <dt>Evidence compatibility</dt><dd>{verificationStatus(data.evidence_eligibility)} {data.evidence_representation?.replaceAll('-', ' ')}</dd>
      <dt>ZAP processing</dt><dd>{verificationStatus(data.zap_status)}
        {data.zap_status === 'analyzed' && data.zap_findings === 0 && ' Zero supported alerts'}</dd>
      <dt>Responses processed by ZAP</dt><dd>{data.processed_observations ?? 'Unavailable'}</dd>
      <dt>ZAP source alerts</dt><dd>{data.engine_alert_count ?? 'Unavailable'}</dd>
      <dt>Genuine ZAP findings retained</dt><dd>{data.zap_findings}</dd>
      <dt>Native findings</dt><dd>{data.native_findings}</dd>
      <dt>Evidence source</dt><dd>{data.provenance.replaceAll('-', ' ')}</dd>
      {!!data.redirects?.length && <><dt>Redirect metadata</dt><dd>{data.redirects.join(', ')}</dd></>}
      <dt>Manual interaction</dt><dd>{data.manual_status}</dd>
      <dt>AI analysis</dt><dd>{data.ai_status}</dd>
      <dt>PDF</dt><dd>{verificationStatus(data.pdf_status)}</dd>
      {data.rejection_reason && <><dt>Eligibility limitation</dt><dd>{data.rejection_reason}</dd></>}
      {data.zap_error && <><dt>ZAP processing limitation</dt><dd>{data.zap_error}</dd></>}
    </dl>
  </Panel>
}

export function Inspector({ job, selected, select, update, fail, review = false, impactEnabled = false, readOnly = false, history = [] }: {
  job: Job | null; selected: string; select: (id: string) => void; update: (job: Job) => void; fail: (error: unknown) => void; review?: boolean; impactEnabled?: boolean; readOnly?: boolean; history?: JobSummary[];
}) {
  const [search, setSearch] = useState('')
  const [severity, setSeverity] = useState('')
  const [passiveSort, setPassiveSort] = useState('severity')
  const [confidence, setConfidence] = useState('')
  const [category, setCategory] = useState('')
  const [state, setState] = useState('')
  const [reason, setReason] = useState('Manual review')
  const [tab, setTab] = useState(review ? 'Finding History' : 'Overview')
  useEffect(() => setTab(review ? 'Finding History' : 'Overview'), [review])
  const all = job?.findings ?? []
  const matches = all.filter(item => (!severity || item.severity === severity) && (!confidence || item.confidence === confidence) &&
    (!category || item.category === category) && (!state || item.status === state) &&
    (item.title + ' ' + item.resource).toLowerCase().includes(search.toLowerCase()))
  if (job?.profile === 'zap-passive') {
    const ranks = ['Critical', 'High', 'Medium', 'Low', 'Info']
    matches.sort((left, right) => passiveSort === 'title' ? left.title.localeCompare(right.title) :
      ranks.indexOf(left.severity) - ranks.indexOf(right.severity) || left.title.localeCompare(right.title))
  }
  const item = matches.find(finding => finding.id === selected) ?? matches[0]
  useEffect(() => setReason('Manual review'), [job?.id, item?.id])
  const response = job?.responses.find(entry => entry.url === item?.resource)
  const tabs = ['Overview', 'Evidence', 'Request and Response', 'AI Analysis', 'Remediation', 'References', 'Finding History']
  const filters = [
    { label: 'Severity', value: severity, set: setSeverity, values: all.map(item => item.severity) },
    { label: 'Confidence', value: confidence, set: setConfidence, values: all.map(item => item.confidence) },
    { label: 'Category', value: category, set: setCategory, values: all.map(item => item.category) },
    { label: 'Status', value: state, set: setState, values: all.map(item => item.status) },
  ]
  return <div className="split inspector"><Panel title="Findings" right={<span className="mono">{matches.length}</span>}>
    <div className="filters"><input placeholder="Search findings" aria-label="Search findings" value={search} onChange={event => setSearch(event.target.value)} />
      {job?.profile === 'zap-passive' && <label>Sort passive findings<select value={passiveSort}
        onChange={event => setPassiveSort(event.target.value)}>
        <option value="severity">Severity</option><option value="title">Title</option>
      </select></label>}
      <div className="filter-grid">{filters.map(filter => <label key={filter.label}>{filter.label}<select value={filter.value} onChange={event => filter.set(event.target.value)}>
        <option value="">All</option>{[...new Set(filter.values)].map(value => <option key={value}>{value}</option>)}</select></label>)}</div>
    </div>
    <div className="finding-list">{matches.map(finding => <button key={finding.id} className={item?.id === finding.id ? 'selected' : ''} onClick={() => select(finding.id)}>
      <Badge value={finding.severity} /><strong>{finding.title}</strong><span>{finding.category} · {finding.status}</span>
    </button>)}{!matches.length && <Empty>No matching findings.</Empty>}</div>
  </Panel><Panel title={item?.title ?? 'Evidence Inspector'}>
    {item && job ? <>
      <div className="tabs" aria-label="Finding detail sections">{tabs.map(value => <button key={value} className={tab === value ? 'selected' : ''} aria-pressed={tab === value} onClick={() => setTab(value)}>{value}</button>)}</div>
      <div className="panelbody">
        {tab === 'Overview' && <><p>{item.evidence}</p><dl className="details">
          <dt>Severity</dt><dd><Badge value={item.severity} /></dd><dt>Confidence</dt><dd>{item.confidence}</dd>
          <dt>Resource</dt><dd>{item.resource}</dd><dt>Status</dt><dd>{item.status}</dd>
          <dt>Detection</dt><dd>{item.method}</dd><dt>CVSS / CWE / CVE</dt><dd>{item.cvss ?? '—'} / {item.cwe ?? '—'} / {item.cve ?? '—'}</dd>
        </dl>{impactEnabled && completed(job) && <FindingImpact key={job.id + ':' + item.id}
          jobId={job.id} findingId={item.id} />}</>}
        {tab === 'Evidence' && <><pre>{item.evidence}</pre>
          {item.expected_configuration && <p>Expected configuration: {item.expected_configuration}</p>}
          {item.response_ref && <p className="mono">Saved response {item.response_ref}</p>}
          {item.description && item.description !== item.evidence && <p>{item.description}</p>}
          {item.observations?.map((observation, index) => <div key={index}>
            <p><strong>{observation.source_tool}</strong> {observation.observed_at || observation.last_synced || ''}</p>
            <p>{observation.evidence}</p>
            {observation.source_exchange_sha256 && <p>Current exchange evidence recorded for this assessment.</p>}
            {observation.source_alert_ids?.length ? <p>Alert IDs {observation.source_alert_ids.join(', ')}.
              Risk {observation.source_reported_risk}. Confidence {observation.source_confidence}.</p> : null}
          </div>)}
          {item.historical_references?.map(reference => <p key={reference.assessment_id}>
            Historical evidence requires fresh verification. Assessment {reference.assessment_id} / {reference.finding_id}.
          </p>)}
          {item.source_confidence && <p>Source-reported confidence: {item.source_confidence}</p>}
          {item.source_locator && <p className="mono">Source location {item.source_locator}</p>}
          {item.evidence_id && <p className="mono">Evidence ID {item.evidence_id}</p>}
        </>}
        {tab === 'Request and Response' && (response ? <pre>{response.method} {response.url}{'\n'}HTTP {response.status}{'\n'}{JSON.stringify(response.headers, null, 2)}</pre> : <Empty>No HTTP response was recorded for this resource.</Empty>)}
        {tab === 'AI Analysis' && <><p>Open the analyst to request an explanation grounded in this observation.</p><a className="button" href="#ai-security-analyst">Open analyst</a></>}
        {tab === 'Remediation' && <><p>{item.remediation}</p><CopyButton value={item.remediation} />
          {!readOnly && <RemediationTracking key={job.id + item.id} job={job} finding={item} update={update} fail={fail} history={history} />}
        </>}
        {tab === 'References' && item.references.map(url => <p key={url}><a href={url} target="_blank" rel="noreferrer">{url}</a></p>)}
        {tab === 'Finding History' && <>{!readOnly && <ReviewContext key={job.id + item.id} job={job} item={item} />}{review && <label>Review reason<select value={reason} onChange={event => setReason(event.target.value)}>
          {['Manual review', 'Rule does not apply', 'Insufficient evidence', 'Retest reviewed'].map(value => <option key={value}>{value}</option>)}
        </select></label>}<label>Review status<select aria-label="Review status" value={item.status} disabled={readOnly || !completed(job)} onChange={event => {
          api<Job>('/jobs/' + job.id + '/findings/review', 'POST', { finding: item.id, status: event.target.value, expected_version: item.history?.length ?? 0, reason }).then(update).catch(fail)
        }}>{['Observed', 'Under review', 'False positive', 'Remediated'].map(status => <option key={status}>{status}</option>)}</select></label>
          {item.history?.length ? <ul className="checks">{item.history.map(change => <li key={change.time}>{change.from} → {change.to}<small>{datetime(change.time)}{change.reason ? ' | ' + change.reason : ''}</small></li>)}</ul> : <Empty>No review changes have been recorded.</Empty>}
          {!readOnly && <DuplicateTracking key={job.id + item.id} job={job} finding={item} update={update} fail={fail} />}
        </>}
      </div>
    </> : <Empty>Select a finding to inspect its evidence.</Empty>}
  </Panel></div>
}

export function Scope({ job, exclusions, setExclusions, inspect }: { job: Job | null; exclusions: string; setExclusions: (value: string) => void; inspect: (item: Finding) => void }) {
  const entries = job?.responses ?? []
  return <div className="split"><Panel title="Next Assessment Scope">
    <div className="panelbody"><p>Public mode follows bounded same-host redirects. Private Configuration Review uses one registered private URL or local lab origin and follows no redirects.</p>
      <label>Excluded path prefixes, one per line<textarea value={exclusions} placeholder="/private" rows={5} onChange={event => setExclusions(event.target.value)} /></label>
      {job && <p>Current scope <strong>{job.artifact ? job.target : new URL(job.target).hostname}</strong></p>}
    </div>
  </Panel><Panel title="Observed Endpoints">
    {entries.length ? <div className="panelbody">{entries.map(entry => <details className="endpoint" key={entry.url} open>
      <summary><Badge value={String(entry.status)} /> <span className="mono">{entry.method} {new URL(entry.url).pathname}</span></summary>
      <dl className="details"><dt>Resource</dt><dd>{entry.url}</dd><dt>Content type</dt><dd>{entry.headers['content-type'] ?? 'Unavailable'}</dd>
        <dt>Parameters</dt><dd>None requested</dd><dt>Sample size</dt><dd>{entry.sample_bytes} bytes</dd></dl>
      <FindingsTable findings={job?.findings.filter(item => item.resource === entry.url) ?? []} select={inspect} />
    </details>)}</div> : <Empty>Run an assessment to populate observed endpoints.</Empty>}
  </Panel></div>
}
export function Technology({ job }: { job: Job | null }) {
  const technologies = job?.responses.flatMap(entry => entry.technologies.map(tech => ({ ...tech, url: entry.url }))) ?? []
  const tls = job?.responses.find(entry => entry.certificate)?.certificate
  return <div className="split"><Panel title="Observed Technologies">
    {technologies.length ? <div className="scroll-x"><table><thead><tr><th>Header</th><th>Value</th><th>Confidence</th><th>Resource</th></tr></thead>
      <tbody>{technologies.map(item => <tr key={item.header + item.url}><td>{item.header}</td><td>{item.value}</td><td>{item.confidence}</td><td>{item.url}</td></tr>)}</tbody></table></div> :
      <Empty>No response technology identifiers have been recorded.</Empty>}
  </Panel><Panel title="Transport & Public DNS">
    <dl className="details"><dt>Certificate hostname</dt><dd>{tls?.hostname_verified ? 'Verified' : 'Unavailable'}</dd>
      <dt>Certificate expires</dt><dd>{tls ? datetime(tls.expires) : 'Unavailable'}</dd>
      {Object.entries(job?.dns ?? {}).map(([record, value]) => <div className="definition" key={record}><dt>{record} records</dt><dd>{value ?? 'Query unavailable'}</dd></div>)}</dl>
  </Panel></div>
}

const intents = { explain: 'Explain this finding', fix: 'Draft a remediation checklist', validate: 'How can I validate the fix?' } as const
type Intent = keyof typeof intents
export function Analyst({ job, selected, models, update, fail, inspect, remediation = false,
  providerPreference, onProviderChange, geminiState }: {
  job: Job | null; selected: string; models: string[]; update: (item: Job) => void; fail: (error: unknown) => void;
  inspect?: (item: Finding) => void; remediation?: boolean;
  providerPreference?: string | null; onProviderChange?: (value: string) => void; geminiState?: ServiceStatus['gemini'];
}) {
  const [finding, setFinding] = useState(selected)
  const [localModel, setLocalModel] = useState('')
  const eligible = !remediation && job?.profile === 'demo' && job.status === 'Complete'
  const preferred = onProviderChange ? providerPreference ?? (eligible && geminiState === 'configured' ? geminiOption : '') : localModel
  const model = preferred === geminiOption && geminiState === 'local_only' ? '' : preferred
  const setModel = onProviderChange ?? setLocalModel
  const gemini = model === geminiOption
  const [pending, setPending] = useState(false)
  const [draft, setDraft] = useState('')
  const [source, setSource] = useState('')
  const [scope, setScope] = useState<'finding' | 'assessment'>('finding')
  const [question, setQuestion] = useState('')
  const [customError, setCustomError] = useState('')
  const [customPending, setCustomPending] = useState<{ question: string; answer: string; source: string } | null>(null)
  const activeQuestion = useRef<AbortController | null>(null)
  const conversationEnd = useRef<HTMLDivElement>(null)
  const textarea = useRef<HTMLTextAreaElement>(null)
  const item = job?.findings.find(entry => entry.id === finding) ?? job?.findings[0]
  const currentScope = item ? scope : 'assessment'
  const scopeFinding = currentScope === 'finding' ? item?.id ?? null : null
  const turns = job?.conversation.filter(turn => {
    if (remediation) return turn.intent === 'fix' && turn.source !== 'Google Gemini'
    if (turn.scope) return turn.scope === currentScope && (turn.finding_id ?? null) === scopeFinding
    return currentScope === 'finding' && (job.findings.filter(entry => entry.title === turn.finding).length === 1 &&
      turn.finding === item?.title)
  })
  useEffect(() => () => { activeQuestion.current?.abort(); activeQuestion.current = null }, [job?.id])

  function switchScope(next: 'finding' | 'assessment', findingId?: string) {
    activeQuestion.current?.abort()
    activeQuestion.current = null
    setCustomPending(null); setCustomError(''); setQuestion('')
    if (textarea.current) textarea.current.style.height = ''
    setScope(next)
    if (findingId !== undefined) setFinding(findingId)
  }

  async function ask(intent?: Intent) {
    const submitted = question.trim()
    if (!job || !completed(job) || activeQuestion.current || pending ||
      (intent ? !item : !submitted || submitted.length > 1200)) return
    if (intent && item) setScope('finding')
    const controller = new AbortController()
    activeQuestion.current = controller
    setCustomError('')
    setCustomPending({ question: 'Sending question…', answer: '', source: 'Preparing review' })
    let outcome = ''
    let recoverableQuestion = submitted
    try {
      const path = '/api/jobs/' + job.id + '/analyst/' + (intent ? 'chat' : 'question')
      const provider = analystProvider(model)
      const response = await fetch(path, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, signal: controller.signal,
        body: JSON.stringify(intent ? { intent, ...provider, finding: item!.id } :
          { question: submitted, ...provider, scope: currentScope, finding: scopeFinding }),
      })
      if (!response.ok || !response.body) {
        const detail = await response.json().catch(() => null)
        throw new Error(detail?.detail || 'The analyst could not start the question.')
      }
      const reader = response.body.pipeThrough(new TextDecoderStream()).getReader()
      let buffer = ''
      for (;;) {
        const { value, done } = await reader.read()
        if (activeQuestion.current !== controller) return
        if (done) break
        buffer += value
        const lines = buffer.split('\n')
        buffer = lines.pop() ?? ''
        for (const line of lines) {
          if (!line) continue
          const event = JSON.parse(line)
          if (event.kind === 'start') {
            if (!intent) recoverableQuestion = event.question
            setCustomPending({ question: event.question, answer: '', source: event.source })
          } else if (event.kind === 'chunk') {
            const position = conversationEnd.current?.getBoundingClientRect().bottom
            setCustomPending(previous => previous && { ...previous, source: event.source, answer: previous.answer + event.content })
            if (position !== undefined && position >= 0 && position <= window.innerHeight + 100) {
              requestAnimationFrame(() => conversationEnd.current?.scrollIntoView({ block: 'nearest' }))
            }
          } else if (event.kind === 'end') {
            outcome = event.state
            if (event.error) setCustomError(event.error)
          }
        }
      }
      if (outcome !== 'complete' && outcome !== 'failed') throw new Error('Reply interrupted. Retry to generate a complete answer.')
      const updated = await api<Job>('/jobs/' + job.id)
      if (activeQuestion.current !== controller) return
      update(updated)
      if (!intent) {
        setQuestion(outcome === 'complete' ? '' : recoverableQuestion)
        if (outcome === 'complete' && textarea.current) textarea.current.style.height = ''
      }
      setCustomPending(null)
    } catch (error) {
      if (activeQuestion.current !== controller) return
      if (!intent) setQuestion(recoverableQuestion)
      setCustomError(controller.signal.aborted ? 'Reply stopped. Any partial reply is incomplete.' :
        error instanceof Error ? error.message : 'Reply interrupted.')
      // A later saved snapshot replaces this temporary incomplete reply.
      if (outcome !== 'complete') setCustomPending(previous => previous && previous.source !== 'Preparing review'
        ? { ...previous, source: 'Incomplete' } : null)
      void api<Job>('/jobs/' + job.id).then(update).catch(() => {})
    } finally {
      if (activeQuestion.current === controller) activeQuestion.current = null
    }
  }

  async function send(intent: Intent) {
    if (!item || !job) return
    if (gemini) return ask(intent)
    if (!remediation && currentScope !== 'finding') switchScope('finding')
    setPending(true); setDraft(''); setSource('')
    try {
      const response = await fetch('/api/jobs/' + job.id + '/analyst/chat', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ intent, model, finding: item.id }),
      })
      if (!response.ok || !response.body) throw new Error('The analyst could not start this request.')
      const reader = response.body.pipeThrough(new TextDecoderStream()).getReader()
      let buffer = ''
      for (;;) {
        const { value, done } = await reader.read()
        if (done) break
        buffer += value
        const records = buffer.split('\n')
        buffer = records.pop() ?? ''
        for (const record of records) {
          const event = JSON.parse(record) as { source: string; content: string }
          setSource(event.source)
          setDraft(previous => previous + event.content)
        }
      }
      update(await api<Job>('/jobs/' + job.id))
    } catch (error) { fail(error) }
    finally { setPending(false); setDraft(''); setSource('') }
  }
  async function clear() {
    if (!job || !window.confirm(remediation ? 'Clear this assessment’s conversation?' : 'Clear this conversation scope?')) return
    const filter = new URLSearchParams({ scope: currentScope })
    if (scopeFinding) filter.set('finding', scopeFinding)
    try {
      await api('/jobs/' + job.id + '/analyst/chat?' + (remediation ? 'presets_only=true' : filter), 'DELETE')
      update(await api<Job>('/jobs/' + job.id))
      setCustomError(''); setCustomPending(null); setQuestion('')
    }
    catch (error) { fail(error) }
  }
  return <Panel className="analyst" title={remediation ? 'Remediation Workspace' : 'Security Analyst'} icon={<Sparkles size={17} />} right={<Badge value={gemini ? 'Google Gemini selected' : models.length ? 'Ollama available' : 'Rule-based guidance'} />}>
    {!job || (remediation && !item) ? <Empty>Open a saved assessment, or run the offline example on the Dashboard.</Empty> : <div className="panelbody">
      <div className="toolbar"><label>Finding<select value={item?.id ?? ''} disabled={!item || pending} onChange={event => switchScope('finding', event.target.value)}>{!item && <option value="">No saved finding</option>}{job.findings.map(entry => <option key={entry.id} value={entry.id}>{entry.title}</option>)}</select></label>
        <label>Provider<select value={model} onChange={event => setModel(event.target.value)}><option value="">Rule-based guidance</option>{models.map(name => <option key={name}>{name}</option>)}{!remediation && <option value={geminiOption} disabled={geminiState === 'local_only'}>Google Gemini</option>}</select></label></div>
      <div className="conversation" aria-live="polite">
        {turns?.map(turn => <article key={turn.time} className="message">
          <h3>{turn.question ?? intents[turn.intent as Intent]} <Badge value={turn.model ? turn.source + ' · ' + turn.model : turn.source} /></h3>
          {turn.finding && <p>{turn.finding}</p>}
          {turn.redacted && <p>Sensitive text was redacted.</p>}
          {turn.state && turn.state !== 'complete' && <p>{turn.state === 'failed' ? turn.error : 'Reply incomplete.'}</p>}
          {turn.answer && <pre>{turn.answer}</pre>}
          {turn.evidence_refs?.length ? <p className="mono">Saved evidence {turn.evidence_refs.map((ref, index) => {
            const observed = ref.assessment_id === job.id ? job.findings.find(entry => entry.id === ref.finding_id) : undefined
            const label = '[' + (index + 1) + '] ' + ref.finding_id + '/' + ref.field
            return <span key={ref.finding_id}>{observed && inspect
              ? <button className="link-button" onClick={() => inspect(observed)}>{label}</button> : label}{' '}</span>
          })}</p> : null}
          <div className="toolbar">{(!turn.state || turn.state === 'complete') && <CopyButton value={turn.answer} />}{turn.references.map(reference => <a key={reference.url} href={reference.url} target="_blank" rel="noreferrer">{reference.title}</a>)}</div>
        </article>)}
        {pending && <article className="message"><Badge value={source || 'Preparing review'} /><pre>{draft}</pre></article>}
        {customPending && !turns?.some(turn => turn.question === customPending.question && turn.state === 'incomplete' && customPending.source === 'Incomplete') &&
          <article className="message" aria-live="off"><h3>{customPending.question} <Badge value={customPending.source} /></h3><pre>{customPending.answer}</pre></article>}
        {!turns?.length && !pending && !customPending && <Empty>{currentScope === 'finding'
          ? 'Choose a question to review the selected finding.' : 'Ask about the saved assessment.'}</Empty>}
        {(turns?.length || pending || customPending) ? <div ref={conversationEnd} /> : null}
      </div>
      <div className="toolbar">
        {(remediation ? ['fix', 'validate'] as const : Object.keys(intents) as Intent[]).map(intent => <button className="button primary" key={intent} disabled={pending || !!activeQuestion.current || !item || !completed(job)} onClick={() => void send(intent)}>{intents[intent]}</button>)}
        <button className="button" disabled={pending || !!activeQuestion.current || !turns?.length} onClick={() => download('cyberguard-conversation.json', JSON.stringify(remediation ? job.conversation.filter(turn => turn.intent !== 'custom' && turn.source !== 'Google Gemini') : turns, null, 2), 'application/json')}><Download size={15} />Export conversation</button>
        <button className="button" disabled={pending || !!activeQuestion.current || !turns?.length || !completed(job)} onClick={() => void clear()}>Clear conversation</button>
      </div>
      {!remediation && <form onSubmit={event => { event.preventDefault(); void ask() }}>
        <label>Ask CyberGuard<textarea ref={textarea} rows={2} maxLength={1200} value={question}
          style={{ maxHeight: '7em', overflowY: 'auto' }}
          placeholder="Ask about this finding or the current assessment..."
          onChange={event => {
            setQuestion(event.target.value)
            event.target.style.height = 'auto'
            event.target.style.height = event.target.scrollHeight + 'px'
          }}
          onKeyDown={event => {
            if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing && event.keyCode !== 229) {
              event.preventDefault(); void ask()
            }
          }} /></label>
        <div className="toolbar">
          <label>Question scope<select value={currentScope} disabled={pending} onChange={event => switchScope(event.target.value as 'finding' | 'assessment')}>
            <option value="finding" disabled={!item}>Selected finding</option><option value="assessment">Whole assessment</option>
          </select></label>
          <button className="button primary" disabled={!question.trim() || pending || !!activeQuestion.current || !completed(job)}>
            {customError && question.trim() ? 'Retry' : 'Send'}
          </button>
          {!!activeQuestion.current && <button className="button" type="button" onClick={() => activeQuestion.current?.abort()}>Stop</button>}
          <small>{question.length}/1200 characters</small>
        </div>
        {customError && <p className="error" role="alert">{customError}</p>}
        {gemini ? <small>Cloud AI: send only non-sensitive questions and approved demo data.</small> :
          !model && <small>Rule-based answers cover saved evidence and defensive guidance.{models.length > 0 && ' Choose a local model in Provider to interpret a custom question.'}</small>}
      </form>}
    </div>}
  </Panel>
}
export function Knowledge({ fail }: { fail: (error: unknown) => void }) {
  const [articles, setArticles] = useState<Article[]>([])
  const [query, setQuery] = useState('')
  useEffect(() => { api<Article[]>('/knowledge').then(setArticles).catch(fail) }, [fail])
  return <Panel title="Security Knowledge Base" icon={<BookOpen size={17} />}><div className="panelbody">
    <input placeholder="Search references" aria-label="Search references" value={query} onChange={event => setQuery(event.target.value)} />
    <div className="knowledge">{articles.filter(item => (item.title + ' ' + item.summary).toLowerCase().includes(query.toLowerCase())).map(item => <article key={item.url}>
      <h3>{item.title}</h3><p>{item.summary}</p><a href={item.url} target="_blank" rel="noreferrer">Open reference</a></article>)}</div>
  </div></Panel>
}
export function Risk({ job, inspect }: { job: Job | null; inspect: (finding: Finding) => void }) {
  return <><Panel title="Finding Classification" icon={<ShieldCheck size={17} />}><FindingsTable findings={job?.findings ?? []} select={inspect} /></Panel>
    <Panel title="Experimental Model Evaluation"><div className="panelbody"><p>Severity, confidence, false-positive and prioritization experiments use labeled, independently grouped CSV data.</p>
      <pre>python -m backend.app.ml.train datasets/reviewed.csv</pre><p>Evaluation metrics appear when a supplied dataset passes the class coverage checks.</p></div></Panel></>
}
type TrendPoint = { id: string; created: string; collection_time: string | null; observations: number;
  responses: number; false_positives: number; linked_duplicates: number; open_tasks: number; overdue_tasks: number }

type SavedComparison = { new: Finding[]; persistent: Finding[]; absent: Finding[];
  out_of_scope: Finding[]; limitation: string; verification?: Record<string, {status: string}> }

export function History({ history, job, select, removed, fail }: {
  history: JobSummary[]; job: Job | null; select: (id: string) => void; removed: (id: string) => void; fail: (error: unknown) => void;
}) {
  const [search, setSearch] = useState('')
  const [compare, setCompare] = useState('')
  const [comparison, setComparison] = useState<SavedComparison | null>(null)
  const [trend, setTrend] = useState<TrendPoint[]>([])
  const trendId = job?.status === 'Complete' ? job.id : null
  useEffect(() => {
    let active = true
    setTrend([])
    if (trendId && !submissionMode) {
      void api<{ assessments: TrendPoint[] }>('/jobs/' + trendId + '/trends')
        .then(result => { if (active) setTrend(result.assessments) }).catch(error => { if (active) fail(error) })
    }
    return () => { active = false }
  }, [trendId, fail])
  useEffect(() => {
    let active = true
    setComparison(null)
    if (trendId && compare) {
      void api<SavedComparison>(
        '/jobs/' + trendId + '/regression/' + compare)
        .then(result => { if (active) setComparison(result) }).catch(error => { if (active) fail(error) })
    }
    return () => { active = false }
  }, [trendId, compare, fail])
  return <><Panel title="Assessment History"><div className="panelbody"><input value={search} aria-label="Search assessments" placeholder="Search assessments" onChange={event => setSearch(event.target.value)} /></div>
    <div className="scroll-x"><table><thead><tr><th>Target</th><th>Project</th><th>Date</th><th>Mode</th><th>Status</th><th>Findings</th><th>Actions</th></tr></thead>
      <tbody>{history.filter(entry => (entry.target + ' ' + entry.project + ' ' + entry.status).toLowerCase().includes(search.toLowerCase())).map(entry => <tr key={entry.id}>
        <td>{entry.target}</td><td>{entry.project}</td><td>{datetime(entry.created)}</td><td>{entry.profile === 'demo' ? 'Demonstration' : entry.profile}</td>
        <td><Badge value={entry.status} /></td><td>{entry.count}</td><td><div className="toolbar"><button className="button compact" onClick={() => select(entry.id)}>Reopen</button>
          <button className="button compact" disabled={submissionMode || ['Running', 'Paused'].includes(entry.status)} onClick={() => {
            if (window.confirm('Permanently delete this assessment and its evidence?')) api('/jobs/' + entry.id, 'DELETE').then(() => removed(entry.id)).catch(fail)
          }}>Delete</button></div></td></tr>)}</tbody></table></div>
    {!history.length && <Empty>No assessments have been saved.</Empty>}
  </Panel><Panel title="Compare Assessments" icon={<GitCompare size={17} />}>
    {job ? <div className="panelbody"><label>Compare the open assessment with<select value={compare} onChange={event => setCompare(event.target.value)}><option value="">Select assessment</option>
      {history.filter(entry => entry.target === job.target && entry.profile === job.profile && entry.project === job.project &&
        entry.created < job.created && entry.status === 'Complete')
        .map(entry => <option key={entry.id} value={entry.id}>{datetime(entry.created)}</option>)}</select></label>
      {comparison && <>{([
        ['New observations', comparison.new],
        ['Persistent observations', comparison.persistent],
        ['Absent from comparable samples', comparison.absent],
        ['Outside the current sample', comparison.out_of_scope],
      ] as const).map(([label, findings]) => <section key={label}><h3>{label}</h3>
        {findings.length ? <ul>{findings.map(item => <li key={item.id}>{item.title}
          {comparison.verification?.[item.id] && <small> / {comparison.verification[item.id].status}</small>}
        </li>)}</ul> : <p>None.</p>}
      </section>)}<p>{comparison.limitation}</p></>}
    </div> : <Empty>Reopen an assessment to compare it with a matching record.</Empty>}
  </Panel>
  {!!trend.length && <Panel title="Saved assessment trends"><div className="scroll-x"><table>
    <thead><tr><th>Saved sample</th><th>Observations</th><th>Responses</th><th>False positives</th>
      <th>Linked duplicates</th><th>Open tasks</th><th>Overdue</th></tr></thead>
    <tbody>{trend.map(point => <tr key={point.id}>
      <td><button type="button" className="button compact" onClick={() => select(point.id)}>
        {datetime(point.collection_time ?? point.created)}</button></td>
      <td>{point.observations}</td><td>{point.responses}</td><td>{point.false_positives}</td>
      <td>{point.linked_duplicates}</td><td>{point.open_tasks}</td><td>{point.overdue_tasks}</td>
    </tr>)}</tbody>
  </table></div></Panel>}</>
}
export function Reports({ job, impactEnabled = false }: { job: Job | null; impactEnabled?: boolean }) {
  const [includeImpact, setIncludeImpact] = useState(false)
  const [includeVerification, setIncludeVerification] = useState(false)
  const addImpact = impactEnabled && completed(job) && includeImpact
  const reportUrl = (format: string, executive = false) => {
    if (submissionMode) return '/submission/' + (executive ? 'executive.pdf' : 'report.' + format)
    const params = new URLSearchParams()
    if (includeVerification && format === "json") params.set("include_verification", "true")
    if (executive) params.set('view', 'executive')
    if (addImpact && ['pdf', 'html', 'json'].includes(format)) params.set('include_impact', 'true')
    return '/api/jobs/' + job?.id + '/reports/' + format + (params.size ? '?' + params.toString() : '')
  }
  return <Panel title="Assessment Reports" icon={<FileText size={17} />}>{job ? <div className="panelbody">
    <p>{job.target} · {datetime(job.created)}</p>
    <p>{job.artifact?.engine.name ?? (job.local_lab ? 'Local laboratory review' : job.profile === 'capture' ? 'Imported response review' : job.profile === 'demo' ? 'Demonstration fixture' : job.profile === 'private' ? 'Private configuration review' : 'Public configuration review')} · {job.findings.length} findings · {job.requests} HTTP requests</p>
    <div className="toolbar"><a className="button compact" href={reportUrl('pdf', true)}>Executive summary PDF</a>
      {impactEnabled && completed(job) && <label><input type="checkbox" checked={includeImpact}
        onChange={event => setIncludeImpact(event.target.checked)} /> Include AI impact suggestions in PDF, HTML and JSON</label>}
      {!submissionMode && completed(job) && <label><input type="checkbox" checked={includeVerification}
        onChange={event => setIncludeVerification(event.target.checked)} /> Include verification evidence in JSON</label>}
    </div>
    <div className="report-grid">{[['pdf', 'Printable report'], ['json', 'Structured evidence'], ['csv', 'Findings spreadsheet'], ['html', 'Standalone report'], ['sarif', 'SARIF observations'], ...(job.profile === 'dependency' ? [['cyclonedx', 'CycloneDX inventory']] : [])].map(([format, label]) =>
      <a className="report-link" key={format} href={reportUrl(format)} download={'cyberguard-' + job.id + (format === 'cyclonedx' ? '.cdx.json' : '.' + format)}><FileText size={24} /><strong>{format.toUpperCase()}</strong><span>{label}</span><Download size={16} /></a>)}</div>
    {job.artifact && <ArtifactSummary job={job} />}
  </div> : <Empty>Run or reopen an assessment to generate its reports.</Empty>}</Panel>
}
export function Disclosure({ job, fail }: { job: Job | null; fail: (error: unknown) => void }) {
  const [finding, setFinding] = useState('')
  const [contact, setContact] = useState('')
  const [status, setStatus] = useState('Draft')
  const [draft, setDraft] = useState(job?.disclosure?.draft ?? '')
  const item = job?.findings.find(item => item.id === finding) ?? job?.findings[0]
  async function generate(event: React.FormEvent) {
    event.preventDefault()
    if (!job || !item) return
    try { const result = await api<{ draft: string }>('/jobs/' + job.id + '/disclosure/draft', 'POST', { finding: item.id, contact, status }); setDraft(result.draft) }
    catch (error) { fail(error) }
  }
  return <Panel title="Responsible Disclosure">{!item ? <Empty>Open an assessment with a finding to prepare a draft.</Empty> :
    <div className="panelbody"><form className="toolbar" onSubmit={generate}>
      <label>Finding<select value={item.id} onChange={event => setFinding(event.target.value)}>{job?.findings.map(entry => <option key={entry.id} value={entry.id}>{entry.title}</option>)}</select></label>
      <label>Researcher contact<input maxLength={250} value={contact} onChange={event => setContact(event.target.value)} /></label>
      <label>Disclosure status<select value={status} onChange={event => setStatus(event.target.value)}><option>Draft</option><option>Reviewed</option></select></label>
      <button className="button primary" disabled={!completed(job)}>Generate draft</button></form>
      {draft && <><label>Disclosure draft<textarea rows={14} value={draft} onChange={event => setDraft(event.target.value)} /></label>
        <div className="toolbar"><CopyButton value={draft} /><button className="button" onClick={() => download('disclosure-draft.txt', draft)}><Download size={15} />Download draft</button></div></>}
    </div>}</Panel>
}
export const profileDescriptions: Record<Profile, string> = {
  quick: 'Review the selected resource, TLS validity, response headers, cookie attributes, and visible mixed content within three HTTP attempts.',
  comprehensive: 'Add HTTP-to-HTTPS upgrade behavior and public DNS record checks within four HTTP attempts.',
  private: 'Review one registered private URL or local lab origin. Registered lab origins support custom ports and copied browser URLs with hash routes. The review sends one GET to the root.',
  demo: 'Load a labeled assessment fixture with zero external HTTP requests.',
}
