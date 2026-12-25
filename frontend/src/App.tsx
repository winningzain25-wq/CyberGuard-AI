import {
  Activity, BookOpen, BrainCircuit, ChartNoAxesCombined, ClipboardCheck, FileText, Focus, Globe2,
  History as HistoryIcon, LayoutDashboard, ListTree, Mail, Pause, Play, Radar, RotateCcw, ScanLine,
  Settings as SettingsIcon, ShieldAlert, Square, Terminal, Wrench, ChevronDown,
} from 'lucide-react'
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Badge, Console, Panel } from './components'
import { Dashboard } from './Dashboard'
import { Analyst, AssessmentVerificationPanel, Disclosure, History, Inspector, Knowledge, Reports, Risk, Scope, Technology, profileDescriptions } from './pages'
import { Workbench } from './Workbench'
import { GuidedReview } from './GuidedReview'
import { ControlCoverage, EngineManager, OfflineReview, RegressionReview, type ArtifactMode } from './OfflineReview'
import { CaptureReview } from './CaptureReview'
import { SavedEvidenceReview, evidenceEnvironments, type EvidenceEnvironment } from './SavedEvidenceReview'
import { submissionMode } from './submission'
import { api, download, terminalTime, type Finding, type Job, type JobSummary, type Page, type Profile, type ServiceStatus } from './model'

const offlineWorkspaces = [
  ['Engine Manager', SettingsIcon], ['Source Code Security', ScanLine], ['Dependency Intelligence', Radar],
  ['API Security', ShieldAlert], ['Container Security', Focus], ['Imported Security Evidence', FileText],
  ['ASVS Coverage', ClipboardCheck], ['Regression Testing', HistoryIcon],
] as const

const groups = [
  { title: 'Security workspace', items: [
    ['Dashboard', LayoutDashboard], ['New Assessment', ScanLine], ['Vulnerabilities', ShieldAlert],
    ['Site Map & Scope', ListTree], ['HTTP Workbench', Terminal], ['Technology Detection', Radar],
  ] },
  { title: 'Artificial intelligence', items: [
    ['AI Security Analyst', BrainCircuit], ['AI Remediation', Wrench], ['Risk Classification', ChartNoAxesCombined],
    ['False-Positive Review', ClipboardCheck], ['Security Knowledge Base', BookOpen],
  ] },
  { title: 'Offline review', items: offlineWorkspaces },
  { title: 'Management', items: [
    ['Assessment History', HistoryIcon], ['Reports', FileText], ['Responsible Disclosure', Mail],
    ['Settings', SettingsIcon], ['System Logs', Activity],
  ] },
] as const
const slug = (page: string) => page.toLowerCase().replaceAll(' & ', ' ').replaceAll(' ', '-')
const pages = groups.flatMap(group => group.items.map(([page]) => page))
const locationPage = () => pages.find(page => '#' + slug(page) === window.location.hash) ?? 'Dashboard'
const profiles: Record<Profile, string> = {
  quick: 'Quick Public Assessment', comprehensive: 'Comprehensive Configuration Audit',
  private: 'Private Configuration Review', demo: 'Offline Demonstration',
}
const localDashboard = 'http://127.0.0.1:8770/'
const draftRoute = '#assessment-draft?'
const tabs: { page: Page; label: string }[] = [
  { page: 'Dashboard', label: 'Dashboard' }, { page: 'Vulnerabilities', label: 'Findings' },
  { page: 'AI Security Analyst', label: 'AI Analyst' }, { page: 'Reports', label: 'Reports' },
]

function Clock({ job, mode }: { job: Job | null; mode: 'utc' | 'elapsed' }) {
  const [clock, setClock] = useState(Date.now())
  useEffect(() => {
    const timer = window.setInterval(() => setClock(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [])
  const elapsed = job ? Math.max(0, Math.floor(((job.finished ? Date.parse(job.finished) : clock) - Date.parse(job.created)) / 1000)) : 0
  const elapsedText = [Math.floor(elapsed / 3600), Math.floor(elapsed / 60) % 60, elapsed % 60].map(part => String(part).padStart(2, '0')).join(':')
  return mode === 'utc'
    ? <div className="utc-clock"><span className="led" data-on="true" /><time>{terminalTime(new Date(clock).toISOString())} UTC</time></div>
    : <div><span>Elapsed</span><strong>{elapsedText}</strong></div>
}

export function App() {
  const [page, setPage] = useState<Page>(locationPage)
  const [target, setTarget] = useState('')
  const [profile, setProfile] = useState<Profile>(submissionMode ? 'demo' : 'quick')
  const [environment, setEnvironment] = useState<EvidenceEnvironment | ''>('')
  const [project, setProject] = useState(localStorage.getItem('cyberguard-project') || 'Default workspace')
  const [exclusions, setExclusions] = useState('')
  const [job, setJob] = useState<Job | null>(null)
  const [history, setHistory] = useState<JobSummary[]>([])
  const [selected, setSelected] = useState('')
  const [server, setServer] = useState<ServiceStatus | null>(null)
  const [zap, setZap] = useState<{state: string; version?: string; limitation?: string} | null>(null)
  const [zapInstallation, setZapInstallation] = useState<{
    installed: boolean; installed_version?: string; java_version?: string; enabled: boolean; running: boolean;
    can_manage: boolean; external: boolean; configuration_error?: string; evidence_compatibility: string;
    last_sync?: string; observations?: number
  } | null>(null)
  const [installationBusy, setInstallationBusy] = useState(false)
  const [approvedUrls, setApprovedUrls] = useState<{url: string; mode: 'public' | 'private'}[]>([])
  const refreshZap = useCallback(() => {
    if (!submissionMode) void api<NonNullable<typeof zap>>('/local-zap/status').then(setZap)
      .catch(() => setZap({state: 'unavailable', limitation: 'CyberGuard could not check the configured local service.'}))
  }, [])
  useEffect(() => {
    refreshZap()
    if (submissionMode) return
    const timer = window.setInterval(refreshZap, 15000)
    return () => window.clearInterval(timer)
  }, [refreshZap])
  useEffect(() => {
    if (submissionMode) return
    let current = true
    setApprovedUrls([])
    void api<{url: string; mode: 'public' | 'private'}[]>('/local-zap/scopes?project=' + encodeURIComponent(project))
      .then(rows => { if (current) setApprovedUrls(rows) }).catch(() => {})
    return () => { current = false }
  }, [project])
  const [analystPreference, setAnalystPreference] = useState<string | null>(() => {
    try { return sessionStorage.getItem('cyberguard.analyst.provider') } catch { return null }
  })
  const selectAnalystProvider = (value: string) => {
    setAnalystPreference(value)
    try { sessionStorage.setItem('cyberguard.analyst.provider', value) } catch { /* Browser storage can be unavailable. */ }
  }
  const [error, setError] = useState('')
  const [startError, setStartError] = useState('')
  const approvalKey = JSON.stringify([target, project, profile])
  const [approval, setApproval] = useState<{ key: string; message: string } | null>(null)
  const [checkingApproval, setCheckingApproval] = useState(false)

  async function checkApproval() {
    setCheckingApproval(true)
    try {
      const result = await api<{status: string; expires: string | null}>('/website-approval', 'POST',
        { target, project, profile })
      setApproval({ key: approvalKey, message: result.status +
        (result.expires ? ' until ' + new Date(result.expires).toLocaleString() : '') })
    } catch (error) {
      setApproval({ key: approvalKey, message: error instanceof Error ? error.message : 'Approval check failed.' })
    } finally {
      setCheckingApproval(false)
    }
  }
  const [busy, setBusy] = useState(false)
  const [reduced, setReduced] = useState(localStorage.getItem('cyberguard-motion') === 'reduced')
  const fail = useCallback((error: unknown) => setError(error instanceof Error ? error.message : 'Request failed.'), [])
  const refreshHistory = useCallback(() => void api<JobSummary[]>('/jobs').then(setHistory).catch(fail), [fail])
  const refreshStatus = useCallback(() => void api<ServiceStatus>('/status').then(setServer).catch(() => setServer(null)), [])
  const update = useCallback((result: Job) => setJob(current => current?.id === result.id ? result : current), [])
  const active = ['Running', 'Paused'].includes(job?.status ?? '')
  const anotherJob = history.some(item => item.id !== job?.id && ['Running', 'Paused'].includes(item.status))
  const jobId = job?.id
  const jobState = job?.status

  useEffect(() => {
    const route = () => {
      const hash = window.location.hash
      if (!submissionMode && hash.startsWith(draftRoute)) {
        const draft = new URLSearchParams(hash.slice(draftRoute.length))
        const chosen = Object.keys(profiles).find(key => key === draft.get('profile')) as Profile | undefined
        setTarget((draft.get('target') ?? '').slice(0, 2048))
        const name = draft.get('project')?.trim().slice(0, 80)
        if (name) setProject(name)
        setProfile(chosen ?? 'quick')
        const savedEnvironment = evidenceEnvironments.find(value => value === draft.get('environment'))
        setEnvironment(savedEnvironment ?? '')
        setApproval(null)
        setStartError('')
        window.history.replaceState(null, '', savedEnvironment ? '#assessment-history' : '#dashboard')
      }
      setPage(locationPage())
      window.scrollTo(0, 0)
    }
    if (!submissionMode && window.location.hash.startsWith(draftRoute)) route()
    window.addEventListener('hashchange', route)
    return () => window.removeEventListener('hashchange', route)
  }, [])
  useEffect(() => {
    refreshStatus()
    const timer = window.setInterval(refreshStatus, 15000)
    return () => window.clearInterval(timer)
  }, [refreshStatus])
  useEffect(refreshHistory, [refreshHistory, jobId, jobState])
  useEffect(() => {
    let cancelled = false
    void api<JobSummary[]>('/jobs').then(async entries => {
      const running = entries.find(item => ['Running', 'Paused'].includes(item.status))
      if (!running || cancelled) return
      const snapshot = await api<Job>('/jobs/' + running.id)
      if (!cancelled) setJob(current => current ?? snapshot)
    }).catch(fail)
    return () => { cancelled = true }
  }, [fail])
  useEffect(() => {
    localStorage.setItem('cyberguard-project', project)
    localStorage.setItem('cyberguard-motion', reduced ? 'reduced' : 'default')
  }, [project, reduced])
  useEffect(() => {
    if (!jobId || submissionMode) return
    let socket: WebSocket | undefined
    let timer: number | undefined
    let cancelled = false
    async function connect() {
      if (cancelled) return
      const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:'
      socket = new WebSocket(protocol + '//' + location.host + '/ws/jobs/' + jobId)
      socket.onmessage = event => update(JSON.parse(event.data) as Job)
      socket.onclose = () => {
        if (cancelled) return
        void api<Job>('/jobs/' + jobId).then(update).catch(() => {})
        timer = window.setTimeout(() => void connect(), 2500)
      }
    }
    void connect()
    return () => { cancelled = true; socket?.close(); window.clearTimeout(timer) }
  }, [jobId, update])

  async function start(chosen = profile) {
    setError(''); setStartError(''); setBusy(true)
    try {
      const result = await api<Job>('/jobs', 'POST', {
        profile: chosen, target: submissionMode ? '' : target, project: submissionMode ? '' : project,
        unified: !submissionMode, exclusions: exclusions.split('\n').map(value => value.trim()).filter(Boolean),
      })
      setJob(result); setSelected(''); setProfile(chosen); setEnvironment('')
      if (page !== 'Dashboard') window.location.hash = 'dashboard'
    } catch (error) { setStartError(error instanceof Error ? error.message : 'The assessment could not start.') }
    finally { setBusy(false) }
  }
  async function checkZapInstallation() {
    setInstallationBusy(true)
    try {
      setZapInstallation(await api<NonNullable<typeof zapInstallation>>(
        '/local-zap/installation?project=' + encodeURIComponent(project)))
    } catch (error) { fail(error) }
    finally { setInstallationBusy(false) }
  }

  async function toggleZapInstallation(enabled: boolean) {
    setInstallationBusy(true)
    try {
      await api('/local-zap/installation', 'POST', { enabled })
      await checkZapInstallation()
      refreshZap()
    } catch (error) { fail(error) }
    finally { setInstallationBusy(false) }
  }

  useEffect(() => {
    if (page === 'Engine Manager' && !submissionMode) void checkZapInstallation()
  }, [page, project])

  async function startPassive() {
    setError(''); setStartError(''); setBusy(true)
    try {
      const approved = approvedUrls.find(entry => entry.url === target.trim())
      const result = await api<Job>('/local-zap/assessments', 'POST', {
        target: target.trim(), project, mode: approved?.mode ?? (profile === 'private' ? 'private' : 'public'),
      })
      setJob(result); setSelected(''); setEnvironment('')
      if (page !== 'Dashboard') window.location.hash = 'dashboard'
    } catch (error) { setStartError(error instanceof Error ? error.message : 'Passive synchronization could not start.') }
    finally { setBusy(false) }
  }

  async function downloadPreparedPdf(jobId: string) {
    try {
      const response = await fetch('/api/jobs/' + jobId + '/prepared-pdf')
      if (!response.ok) throw new Error('The prepared PDF could not be downloaded.')
      download('cyberguard-' + jobId + '.pdf', await response.blob(), 'application/pdf')
    } catch (error) { fail(error) }
  }

  function refreshFindings() {
    if (job) void api<Job>('/jobs/' + job.id).then(update).catch(fail)
  }

  async function control(action: 'pause' | 'resume' | 'stop') {
    if (!job) return
    setError(''); setBusy(true)
    try { update(await api<Job>('/jobs/' + job.id + '/' + action, 'POST', {})) }
    catch (error) { fail(error) }
    finally { setBusy(false) }
  }
  async function open(id: string) {
    setError(''); setStartError('')
    try { setJob(await api<Job>('/jobs/' + id)); setSelected('') }
    catch (error) { fail(error) }
  }
  function inspect(item: Finding) {
    setSelected(item.id)
    window.location.hash = 'vulnerabilities'
  }
  const handoff = submissionMode && (profile !== 'demo' || !!environment)
  function submit(event: FormEvent) {
    event.preventDefault()
    if (!handoff) {
      if (!environment) void start()
      return
    }
    const draft = new URLSearchParams({ project: project.trim(), profile })
    if (environment) draft.set('environment', environment)
    else {
      try {
        const input = target.trim()
        const url = new URL(input.includes('://') ? input : 'https://' + input)
        if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search) {
          throw new Error('Invalid assessment URL')
        }
        url.hash = ''
        draft.set('target', url.href)
      } catch {
        setStartError('Enter an HTTP or HTTPS website URL without credentials or query parameters.')
        return
      }
    }
    window.location.assign(localDashboard + draftRoute + draft.toString())
  }
  function reset() { setTarget(''); setProfile(submissionMode ? 'demo' : 'quick'); setEnvironment(''); setJob(null); setSelected(''); setError(''); setStartError('') }
  function selectProfile(value: string) {
    if (!value.startsWith('environment:')) {
      setEnvironment('')
      setProfile(value as Profile)
      return
    }
    if (active || busy) return
    setEnvironment(value.slice('environment:'.length) as EvidenceEnvironment)
    setTarget(''); setExclusions(''); setJob(null); setSelected(''); setError(''); setStartError('')
  }

  const selectProps = { job, selected, select: setSelected, update, fail, history }
  function openArtifact(mode: ArtifactMode) {
    return <OfflineReview key={mode} mode={mode} project={project} job={job} onComplete={result => {
      setJob(result)
      setSelected('')
      setStartError('')
      setError('')
      refreshHistory()
    }} />
  }
  function content() {
    if (submissionMode && !['Dashboard', 'Vulnerabilities', 'Reports', 'Assessment History', 'Technology Detection', 'ASVS Coverage', 'System Logs'].includes(page)) {
      return <Panel title="Local workspace"><div className="panelbody">The public submission displays only bundled demonstration evidence. This workspace is available in the local application.</div></Panel>
    }
    switch (page) {
      case 'Dashboard': return <Dashboard job={job} profile={job?.artifact?.engine.name ?? (job?.local_lab ? 'Local Laboratory Review' : job?.profile === 'capture' ? 'Imported Response Review' : Object.entries(profiles).find(([key]) => key === job?.profile)?.[1] ?? profiles[profile])} history={history} select={inspect}
        canStart={!active && !anotherJob && !busy} startDemo={() => void start('demo')} />
      case 'New Assessment': return <>
        <Panel title="URL Assessment Profiles"><div className="profile-grid">{Object.entries(profiles).map(([key, label]) =>
          <button className={'profile-card ' + (key === profile ? 'selected' : '')} key={key} onClick={() => selectProfile(key)}>
            <Focus size={22} /><strong>{label}</strong><span>{profileDescriptions[key as Profile]}</span>
            {profile === key && <Badge value="Selected" />}
          </button>)}</div></Panel>
        <Panel title="Offline Engines and Review Workspaces">
          <div className="panelbody"><p>Open a workspace to review a supplied file or compare saved evidence.</p></div>
          <div className="profile-grid">{offlineWorkspaces.map(([label, Icon]) =>
            <a className="profile-card" key={label} href={'#' + slug(label)}><Icon size={22} /><strong>{label}</strong></a>)}</div>
        </Panel>
      </>
      case 'Vulnerabilities': return <><AssessmentVerificationPanel job={job} /><Inspector {...selectProps} readOnly={submissionMode} impactEnabled={server?.impact_ml || !!job?.impact_snapshot} /></>
      case 'Site Map & Scope': return <Scope job={job} exclusions={exclusions} setExclusions={setExclusions} inspect={inspect} />
      case 'HTTP Workbench': return <><CaptureReview project={project} onImported={result => {
        setJob(result); setSelected(''); setStartError(''); setError('')
        window.location.hash = 'vulnerabilities'
      }} /><Workbench job={job} /></>
      case 'Technology Detection': return <Technology job={job} />
      case 'AI Security Analyst': return <><Analyst key={jobId} job={job} selected={selected} models={server?.models ?? []} update={update} fail={fail} inspect={inspect}
        providerPreference={analystPreference} onProviderChange={selectAnalystProvider} geminiState={server?.gemini} /><GuidedReview key={jobId ?? 'empty'} job={job} selected={selected} models={server?.models ?? []} /></>
      case 'AI Remediation': return <Analyst key={jobId} job={job} selected={selected} models={server?.models ?? []} update={update} fail={fail} remediation />
      case 'Risk Classification': return <Risk job={job} inspect={inspect} />
      case 'False-Positive Review': return <Inspector {...selectProps} review />
      case 'Security Knowledge Base': return <Knowledge fail={fail} />
      case 'Assessment History': return <History key={jobId} history={history} job={job} select={id => void open(id)} removed={id => { if (id === jobId) setJob(null); refreshHistory() }} fail={fail} />
      case 'Reports': return <><Reports key={jobId} job={job} impactEnabled={server?.impact_ml} />
        {import.meta.env.VITE_SAVED_EVIDENCE_REVIEW === '1' && job &&
          <SavedEvidenceReview key={job.id + environment} job={job} environment={environment} />}
      </>
      case 'Responsible Disclosure': return <Disclosure key={jobId} job={job} fail={fail} />
      case 'Engine Manager': return <><EngineManager />{!submissionMode && <Panel title="OWASP ZAP">
        <div className="panelbody">
          <p role="status">{zap?.state ?? 'Checking local ZAP'} {zap?.version ? 'Version ' + zap.version : ''}</p>
          {zap?.limitation && <p>{zap.limitation}</p>}
          <p>Current project {project}</p>
          <p>Reads passive observations from traffic already retained in the configured local service.</p>
          {zapInstallation && <>
            <dl className="details">
              <dt>Installation</dt><dd>{zapInstallation.installed ? 'Project-local ' + zapInstallation.installed_version : 'Managed package not installed'}</dd>
              <dt>Java runtime</dt><dd>{zapInstallation.java_version ?? 'Managed runtime unavailable'}</dd>
              <dt>Passive integration</dt><dd>{zapInstallation.external ? 'Externally configured' : zapInstallation.enabled ? 'Enabled' : 'Disabled'}</dd>
              <dt>Last successful synchronization</dt><dd>{zapInstallation.last_sync ? new Date(zapInstallation.last_sync).toLocaleString() : 'No saved synchronization'}</dd>
              <dt>Saved passive observations</dt><dd>{zapInstallation.observations ?? 0}</dd>
            </dl>
            <p>{zapInstallation.evidence_compatibility}</p>
            {zapInstallation.configuration_error && <p role="alert">{zapInstallation.configuration_error}</p>}
          </>}
          <div className="toolbar">
            <button className="button" type="button" disabled={installationBusy} onClick={() => void checkZapInstallation()}>Check Installation</button>
            <button className="button" type="button" onClick={refreshZap}>Test Connection</button>
            <button className="button" type="button" disabled={installationBusy}
              onClick={() => { refreshZap(); void checkZapInstallation() }}>Refresh Status</button>
            {zapInstallation?.can_manage && !zapInstallation.external && <button className="button" type="button"
              disabled={installationBusy || active || anotherJob || (!zapInstallation.installed && !zapInstallation.enabled)}
              onClick={() => void toggleZapInstallation(!zapInstallation.enabled)}>
              {zapInstallation.enabled ? 'Disable Passive Integration' : 'Enable Passive Integration'}
            </button>}
          </div>
        </div>
      </Panel>}</>
      case 'Source Code Security': return openArtifact('source')
      case 'Dependency Intelligence': return openArtifact('dependency')
      case 'API Security': return openArtifact('api')
      case 'Container Security': return openArtifact('container')
      case 'Imported Security Evidence': return openArtifact('artifact')
      case 'ASVS Coverage': return <ControlCoverage key={jobId} job={job} />
      case 'Regression Testing': return <RegressionReview key={jobId} job={job} history={history} update={update} />
      case 'Settings': return <Panel title="Workspace Settings"><div className="panelbody">
        <label>Default project<input maxLength={80} value={project} onChange={event => setProject(event.target.value)} /></label>
        <label className="checkbox"><input type="checkbox" checked={reduced} onChange={event => setReduced(event.target.checked)} />Reduce interface motion</label>
        <dl className="details"><dt>Local impact suggestions</dt><dd>{server ? (server.impact_ml ? 'Enabled' : 'Disabled') : 'Status unavailable'}</dd></dl>
        <div className="toolbar"><button className="button" onClick={refreshStatus}>Refresh service status</button><a className="button" href="/api/docs">Open API documentation</a></div>
      </div></Panel>
      case 'System Logs': return <Console key={jobId} logs={job?.logs ?? []} />
    }
  }
  return <div className={'application' + (reduced ? ' reduce-motion' : '')}>
    <a href="#main" className="skip" onClick={event => { event.preventDefault(); document.getElementById('main')?.focus() }}>Skip to workspace</a>
    <div className="workspace">
      <header className="command">
        <form className="command-form" onSubmit={submit}>
          <div className="command-primary">
            <a href="#dashboard" className="brand"><span>CYBERGUARD AI</span><small>Website Security</small></a>
            <nav className="hud-nav" aria-label="Workspace">
              {tabs.map(tab => <a key={tab.page} href={'#' + slug(tab.page)} aria-current={page === tab.page ? 'page' : undefined}>{tab.label}</a>)}
              <details className="workspace-menu" onKeyDown={event => {
                if (event.key === 'Escape') {
                  event.currentTarget.open = false
                  event.currentTarget.querySelector('summary')?.focus()
                }
              }}>
                <summary>Workspace <ChevronDown size={13} /></summary>
                <div className="workspace-links">{groups.map(group => <div className="nav-group" key={group.title}><h2>{group.title}</h2>
                  {group.items.filter(([item]) => !tabs.some(tab => tab.page === item)).map(([item, Icon]) =>
                    <a key={item} href={'#' + slug(item)} aria-current={page === item ? 'page' : undefined}
                      onClick={event => event.currentTarget.closest('details')?.removeAttribute('open')}><Icon size={15} />{item}</a>)}
                </div>)}</div>
              </details>
            </nav>
            <div className="target-controls">
              <label className="target"><Globe2 size={15} />Target<input list={submissionMode ? undefined : "approved-website-urls"} aria-label="Website URL" type="text" inputMode="url" placeholder={profile === 'private' ? 'Exact registered URL or lab origin' : 'https://example.org'} maxLength={2048} value={target} onChange={event => {
                setTarget(event.target.value)
                if (submissionMode && event.target.value.trim()) {
                  setEnvironment('')
                  if (profile === 'demo') setProfile('quick')
                }
              }} required={!environment && profile !== 'demo'} /></label>
              <button className="button run-audit" disabled={active || anotherJob || busy || (!submissionMode && !!environment)}><Play size={13} />
                {handoff ? 'Open local assessment' : submissionMode ? 'Load demo' : 'Start Assessment'}</button>
              <Clock job={job} mode="utc" />
            </div>
          </div>
          {submissionMode && <div className="toolbar">
            <span>Website assessments run in the CyberGuard desktop app. Start it before opening your draft.</span>
          </div>}
          {!submissionMode && profile !== 'demo' && !environment && target.trim() && <div className="toolbar">
            <button type="button" className="button compact" onClick={() => void checkApproval()}
              disabled={checkingApproval || busy || active}>Check website approval</button>
            <span role="status">{checkingApproval ? 'Checking approval' : approval?.key === approvalKey ?
              approval.message : 'Approval checked when the assessment starts'}</span>
          </div>}
          {!submissionMode && <datalist id="approved-website-urls">
            {approvedUrls.map(entry => <option key={entry.mode + entry.url} value={entry.url} />)}
          </datalist>}
          {!submissionMode && zap && zap.state !== 'disabled' && <div className="toolbar">
            <button type="button" className="button compact" onClick={() => void startPassive()}
              disabled={!target.trim() || active || anotherJob || busy}>Start Passive Assessment</button>
            <span>Local ZAP {zap.state}{zap.version ? ' / ' + zap.version : ''}</span>
          </div>}
          {!submissionMode && job?.unified && <div className="toolbar">
            {active && <button type="button" className="button compact" disabled={busy}
              onClick={() => void control('stop')}>Cancel Assessment</button>}
            <a className="button compact" href="#vulnerabilities">View Results</a>
            {job.unified.pdf === 'ready' && <button className="button compact" type="button"
              onClick={() => void downloadPreparedPdf(job.id)}>Download PDF</button>}
            {job.unified.pdf === 'unavailable' && <span role="status">Automatic PDF unavailable</span>}
          </div>}
          {!submissionMode && job?.profile === 'zap-passive' && <div className="toolbar">
            {active && <button type="button" className="button compact" disabled={busy}
              onClick={() => void control('stop')}>Stop Synchronization</button>}
            <button type="button" className="button compact" onClick={refreshFindings}>Refresh Findings</button>
            <a className="button compact" href="#vulnerabilities">View Evidence</a>
            {job.status === 'Complete' && <a className="button compact"
              href={'/api/jobs/' + job.id + '/reports/pdf?include_impact=true'}>Download Report</a>}
          </div>}
          <div className="command-settings">
            <label className="project">Project<input list="project-list" maxLength={80} value={project} onChange={event => setProject(event.target.value)} /><datalist id="project-list">{[...new Set(history.map(item => item.project))].map(name => <option key={name} value={name} />)}</datalist></label>
            <label className="profile">Assessment profile<select value={environment ? 'environment:' + environment : profile} onChange={event => selectProfile(event.target.value)}>
              {Object.entries(profiles).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
              <optgroup label="Saved evidence environment">{evidenceEnvironments.map(value =>
                <option key={value} value={'environment:' + value} disabled={active || busy}>{value}</option>)}</optgroup>
            </select></label>
            <div className="controls">
              <button className="button icon" type="button" title="Pause assessment" aria-label="Pause assessment" disabled={jobState !== 'Running' || busy} onClick={() => void control('pause')}><Pause size={15} /></button>
              <button className="button icon" type="button" title="Resume assessment" aria-label="Resume assessment" disabled={jobState !== 'Paused' || busy} onClick={() => void control('resume')}><Play size={15} /></button>
              <button className="button icon danger" type="button" title="Stop assessment" aria-label="Stop assessment" disabled={!active || busy} onClick={() => void control('stop')}><Square size={13} /></button>
              <button className="button icon" type="button" title="Reset workspace" aria-label="Reset workspace" disabled={active || busy} onClick={reset}><RotateCcw size={15} /></button>
            </div>
          </div>
        </form>
        <div className="command-status"><div><span>Assessment</span><Badge value={startError ? 'Start blocked' : jobState ?? 'Standby'} /></div><div><span>Stage</span><strong>{startError ? 'No new assessment started' : job?.stage ?? 'Idle'}</strong></div>
          <div><span>Progress</span><strong>{startError ? 0 : job?.progress ?? 0}%</strong></div><div><span>Requests</span><strong>{startError ? 0 : job?.requests ?? 0}</strong></div>
          <Clock job={startError ? null : job} mode="elapsed" /><div><span>AI model</span><strong className="ai-indicator">{server?.models.length ? 'Available' : 'Rule-based'}</strong></div>
          <div><span>Backend</span><strong className="connection"><i className="led" data-on={!!server} />{submissionMode ? 'Bundled demo' : server ? 'Connected' : 'Unavailable'}</strong></div></div>
      </header>
      <main id="main" className="main" tabIndex={-1}>
        <div className="page-heading"><h1>{page}</h1><div className="toolbar">
          {job && startError && <Badge value="Previous assessment" />}
          {job?.profile === 'demo' && <Badge value="Demonstration data" />}
          {job?.profile === 'capture' && <Badge value="Imported evidence" />}
          {job?.local_lab && <Badge value="Local laboratory" />}
        </div></div>
        {error && <div className="error notice" role="alert">{error}<button className="button compact" onClick={() => setError('')}>Dismiss</button></div>}
        {startError && <div className="error notice" role="alert"><div><strong>{startError}</strong>
          {startError.includes('registered by the CyberGuard administrator') && <div>Register the exact private URL or local laboratory origin in its server allowlist.</div>}
        </div><button className="button compact" onClick={() => setStartError('')}>Dismiss</button></div>}
        {!startError && !!job?.errors.length && <details className="notice" open={job.status === 'Failed'}><summary>{job.errors.length} assessment limitation{job.errors.length === 1 ? '' : 's'}</summary><ul>{job.errors.map((message, index) => <li key={index}>{message}</li>)}</ul>
          {job.errors.some(message => message.includes('outside public assessment scope')) && <>
            <p>Private Configuration Review requires an admin-registered endpoint.</p>
            <button className="button compact" onClick={() => { setProfile('private'); setTarget(job.target) }}>Select Private Configuration Review</button>
          </>}
        </details>}
        <div className="view" key={page}>{content()}</div>
      </main>
      {page !== 'System Logs' && <Console key={jobId} logs={job?.logs ?? []} drawer />}
    </div>
  </div>
}
