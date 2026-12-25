import {
  Activity, BrainCircuit, Cookie, FileSearch, Globe2, LockKeyhole,
  Radar, ScanLine, Shield, ShieldAlert, SquareTerminal,
} from 'lucide-react'
import { lazy, Suspense, type ReactNode } from 'react'
import { Badge, Empty, FindingsTable, Panel } from './components'
import { datetime, terminalTime, type Finding, type Job, type JobSummary } from './model'

const TrendChart = lazy(() => import('./TrendChart'))
const levels = ['Critical', 'High', 'Medium', 'Low']
const world = [
  'M22,30 L68,24 L88,44 L72,68 L48,72 L30,52 Z',
  'M76,82 L98,86 L104,114 L86,138 L74,118 Z',
  'M138,26 L176,22 L182,48 L144,52 Z',
  'M142,58 L180,58 L192,92 L170,124 L150,104 Z',
  'M186,24 L268,26 L282,66 L242,84 L194,68 Z',
  'M244,98 L278,98 L282,122 L248,124 Z',
]

function Gauge({ title, value, detail, color, icon, progress, href }: {
  title: string; value: string | number; detail: string; color: string; icon: ReactNode; progress?: number; href?: string;
}) {
  const meter = <div className="hud-ring">
    <svg viewBox="0 0 140 140" aria-hidden="true">
      <circle className="ring-track" cx="70" cy="70" r="63" />
      <circle className="ring-orbit" cx="70" cy="70" r="63" strokeDasharray="45 18 12 18" />
      <circle className="ring-track" cx="70" cy="70" r="52" />
      <circle className="ring-reverse" cx="70" cy="70" r="43" strokeDasharray="3 4" />
      {progress !== undefined && <circle className="ring-progress" cx="70" cy="70" r="52" pathLength="100" strokeDasharray={progress + ' 100'} />}
    </svg>
    <div className="ring-label">{icon}<span>{title}</span><strong>{value}</strong></div>
  </div>
  return <article className={'panel hud-gauge ' + color} aria-label={title}>
    {href ? <a href={href} aria-label={'Open ' + title.toLowerCase()}>{meter}</a> : meter}
    <div className="gauge-caption">{detail}</div>
    {progress !== undefined && <progress aria-label="Assessment progress" value={progress} max={100} />}
  </article>
}

function Signal({ running, count = 12 }: { running: boolean; count?: number }) {
  return <div className="signal hud-signal" aria-hidden="true" data-active={running}>
    {Array.from({ length: count }, (_, index) => <i key={index} style={{
      '--i': index, '--height': (8 + (index * 29) % 28) + 'px',
    } as React.CSSProperties} />)}
  </div>
}

function StatusTile({ title, status, icon, running }: { title: string; status: string; icon: ReactNode; running: boolean }) {
  const active = ['Reviewed', 'Verified'].includes(status)
  return <section className="panel hud-status">
    <span className="hud-tile-icon">{icon}</span>
    <div><h2>{title}</h2><span className={active ? 'check-ok' : ''}>{status}</span></div>
    <Signal running={running} />
  </section>
}

function ThreatMap() {
  return <Panel title="Threat Map" right={<Badge value="Simulation" />} className="hud-map">
    <svg viewBox="0 0 320 150" role="img" aria-label="Illustrative world map with simulated trajectories">
      <defs><pattern width="5" height="5" id="hudMapDots" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" fill="#175e70" r="1.1" /></pattern></defs>
      {world.map(path => <path key={path} d={path} fill="url(#hudMapDots)" stroke="#0e4f5c" strokeWidth=".6" />)}
      <g className="hud-map-arcs" fill="none" strokeWidth="1.2" strokeDasharray="4 4">
        <path d="M62,48 Q110,10 158,38 M236,46 Q160,82 88,98" stroke="#ff655a" />
        <path d="M236,46 Q195,12 158,38" stroke="#ffb300" />
        <path d="M164,84 Q210,72 262,108" stroke="#00f0ff" />
      </g>
      <g fill="#ff655a"><circle cx="62" cy="48" r="3" /><circle cx="236" cy="46" r="3.5" /></g>
      <g fill="#00f0ff"><circle cx="158" cy="38" r="3" /><circle cx="262" cy="108" r="2.5" /></g>
    </svg>
    <p className="hud-map-caption">Illustrative trajectories</p>
  </Panel>
}

function Metric({ label, value, color }: { label: string; value: number; color: string }) {
  return <div className={'hud-metric ' + color}><div>{value}</div><span>{label}</span></div>
}

export function Dashboard({ job, profile, history, select, startDemo, canStart }: {
  job: Job | null; profile: string; history: JobSummary[]; select: (finding: Finding) => void; startDemo: () => void; canStart: boolean;
}) {
  const findings = job?.findings ?? []
  const relevant = findings.filter(item => !['False positive', 'Remediated'].includes(item.status))
  const rank = (finding: Finding) => levels.indexOf(finding.severity) < 0 ? levels.length : levels.indexOf(finding.severity)
  const sorted = [...relevant].sort((left, right) => rank(left) - rank(right))
  const top = sorted[0]
  const urgent = relevant.filter(item => ['Critical', 'High'].includes(item.severity)).length
  const response = job?.responses.at(-1)
  const responseCount = job?.responses.length ?? 0
  const certificate = job?.responses.find(item => item.certificate)?.certificate
  const running = job?.status === 'Running'
  const pending = job?.profile === 'zap-passive' ? 'Not tested' : job && !['Running', 'Paused'].includes(job.status) ? 'Unavailable' : 'Pending'
  const liveChecks = job?.responses.flatMap(response => Object.entries(response.live_policy_checks ?? {})) ?? []
  const tlsStatus = certificate ? 'Verified' : job?.profile === 'capture' ? 'Not tested' : job?.profile === 'demo' ? 'Fixture' : pending
  const trends = history.filter(item => !['demo', 'capture'].includes(item.profile) && item.status === 'Complete' &&
    (!job || item.target === job.target)).slice(0, 12).reverse()
    .map(item => ({ date: new Date(item.created).toLocaleDateString(), count: item.count }))
  const host = job ? (job.artifact ? job.target : new URL(job.target).hostname) : 'Awaiting target'
  const dnsCheck = job && Object.keys(job.dns).length ? 'Reviewed' : 'Not run'

  return <div className="hud-dashboard">
    <div className="hud-first-row">
      <Gauge title="Risk Review" value={top?.severity ?? '—'} detail={top ? 'Highest recorded severity' : 'No rated observations'} color="cyan" icon={<Shield size={22} />} />
      <Gauge title="Findings" value={String(findings.length).padStart(2, '0')} detail={urgent ? urgent + ' high-priority observations' : 'Recorded observations'} color="red" icon={<ShieldAlert size={22} />} href="#vulnerabilities" />
      <Gauge title="Audit Progress" value={(job?.progress ?? 0) + '%'} detail={job?.status ?? 'Standby'} color="green" icon={<ScanLine size={21} />} progress={job?.progress ?? 0} />
      <div className="hud-check-stack">
        <StatusTile title="Header Check" status={response ? 'Reviewed' : pending} icon={<Shield size={16} />} running={running} />
        <StatusTile title="TLS Check" status={tlsStatus} icon={<LockKeyhole size={16} />} running={running} />
        <StatusTile title="Cookie Check" status={job?.responses.some(item => item.cookies > 0) ? 'Reviewed' : response ? job?.profile === 'capture' ? 'None captured' : 'None issued' : pending} icon={<Cookie size={16} />} running={running} />
      </div>
      <Panel title="Audit Configuration" right={<Badge value={job?.status ?? 'Standby'} />} className="hud-config">
        <dl className="details"><dt>Profile</dt><dd>{job?.profile === 'zap-passive' ? 'ZAP Passive Synchronization' : profile}</dd><dt>Scope</dt><dd>{host}</dd><dt>Stage</dt><dd>{job?.stage ?? 'Awaiting assessment'}</dd></dl>
        <div className="hud-panel-actions">
          <a className="button compact" href="#new-assessment">Profiles</a>
          <button type="button" className="button compact" disabled={!canStart} onClick={startDemo}>Run offline demo</button>
          {job?.unified && <dl className="details">
            <dt>Configuration review</dt><dd>{job.unified.configuration.replaceAll('-', ' ')}</dd>
            <dt>Passive analysis</dt><dd>{job.zap_sync?.state.replaceAll('-', ' ') ?? (running ? 'Pending' : 'Not tested')}</dd>
            <dt>AI analysis</dt><dd>{job.impact_snapshot?.status_label ?? (running ? 'Pending' : 'Not run')}</dd>
            <dt>PDF report</dt><dd>{job.unified.pdf.replaceAll('-', ' ')}</dd>
          </dl>}
          {job?.zap_sync && <p>Local ZAP: {job.zap_sync.connection ?? job.zap_sync.state} {job.zap_sync.version}
            {job.zap_sync.polls !== undefined && (' / ' + job.zap_sync.polls + ' polls')}
            {job.zap_sync.traffic != null && (' / ' + job.zap_sync.traffic +
              (job.zap_sync.state === 'analyzed' ? ' current exchange processed' : ' ZAP subtree messages'))}
            {job.unified && job.zap_sync.traffic == null && ' / ZAP traffic count unavailable'}
            {job.zap_sync.pending != null && (' / ' + job.zap_sync.pending + ' pending in ZAP')}
            {job.zap_sync.synced && (' / Last sync ' + new Date(job.zap_sync.synced).toLocaleString())}
            {job.zap_sync.error && (' / ' + job.zap_sync.error)}
            {job.zap_sync.connection_error && (' / ' + job.zap_sync.connection_error)}
            {job.zap_sync.state === 'insufficient-traffic' && ' Insufficient traffic for passive assessment.'}
            {job.zap_sync.received !== undefined && (' / ' + job.zap_sync.unique + ' alerts retained')}. {job.zap_sync.limitation}</p>}
          {!!job?.unified?.coverage?.length && <details><summary>Evidence coverage and untested areas</summary>
            <ul>{job.unified.coverage.map(area => <li key={area.name}>{area.name}. {area.state}. {area.detail}</li>)}</ul>
          </details>}
          {job?.authorization && <p>Scope authorization: {job.authorization.mode}</p>}
          {!!liveChecks.length && <details><summary>Observed response policy checks</summary>
            <ul>{liveChecks.map(([key, row], index) => <li key={key + index}>
              {row.expected} . {row.state} . {row.observed}
            </li>)}</ul>
          </details>}
        </div>
      </Panel>
    </div>

    <div className="hud-four-row">
      <ThreatMap />
      <Panel title="Security Analytics" right={<span className="hud-meta">{trends.length >= 2 ? 'HISTORY' : 'SEVERITY'}</span>}>
        {trends.length >= 2 ? <Suspense fallback={<Empty>Loading assessment trends.</Empty>}><TrendChart data={trends} /></Suspense> :
          <div className="severity-bars">{levels.map(level => {
            const count = findings.filter(item => item.severity === level).length
            return <div key={level}><span>{level}</span><progress aria-label={level + ' findings'} className={level.toLowerCase()} value={count} max={Math.max(findings.length, 1)} /><strong>{count}</strong></div>
          })}</div>}
      </Panel>
      <Panel title="Assessment Telemetry">
        <div className="hud-metrics">
          <Metric label="Requests" value={job?.requests ?? 0} color="cyan" />
          <Metric label="Responses" value={job?.responses.length ?? 0} color="green" />
          <Metric label="Limitations" value={job?.errors.length ?? 0} color="amber" />
        </div>
      </Panel>
      <Panel title="Assessment Scope">
        <ul className="checks hud-scope">
          <li><span>Host</span><small>{host}</small></li>
          <li><span>Redirects</span><small>{job?.artifact || job?.profile === 'capture' || job?.profile === 'demo' ? 'Not run' : job?.profile === 'private' ? 'Disabled' : 'Same host'}</small></li>
          <li><span>Public DNS</span><small>{dnsCheck}</small></li>
          <li><span>Mode</span><small>{job?.artifact?.engine.name ?? (job?.profile === 'capture' ? 'Imported evidence' : job?.profile === 'demo' ? 'Offline fixture' : job?.profile === 'private' ? 'Private configuration' : 'Public configuration')}</small></li>
        </ul>
      </Panel>
    </div>

    <div className="hud-four-row hud-diagnostics">
      <Panel title="TLS Analysis">
        <div className="hud-detail-tile"><LockKeyhole size={24} /><div><strong>{tlsStatus}</strong><span>{certificate ? 'Expires ' + datetime(certificate.expires) : job?.profile === 'capture' ? 'Imported evidence' : job?.profile === 'demo' ? 'Offline fixture' : 'Awaiting certificate details'}</span></div></div>
      </Panel>
      <Panel title="Target Connection">
        <div className="hud-detail-tile"><Globe2 size={27} /><div><strong>{response ? 'HTTP ' + response.status : 'No response'}</strong><span>{host}</span></div></div>
      </Panel>
      <Panel title="AI Security Analyst" className="hud-ai">
        <div className="hud-detail-tile"><BrainCircuit size={24} /><div><strong>{job?.conversation.at(-1)?.source ?? 'Ready'}</strong><a href="#ai-security-analyst">Review finding evidence</a></div></div>
      </Panel>
      <Panel title="Finding Categories">
        <ul className="checks hud-scope">{[...new Set(findings.map(item => item.category))].map(category =>
          <li key={category}>{category}<small>{findings.filter(item => item.category === category).length}</small></li>)}
          {!findings.length && <li>No categories recorded</li>}
        </ul>
      </Panel>
      <Panel title="Endpoint Overview">
        <div className="hud-detail-tile"><FileSearch size={24} /><div><strong>{responseCount} sampled {responseCount === 1 ? 'response' : 'responses'}</strong><a href="#site-map-scope">Open scope explorer</a></div></div>
      </Panel>
      <Panel title="Security Event Log" icon={<SquareTerminal size={14} />}>
        <ul className="hud-event-list">{job?.logs.slice(-3).map(log => <li key={log.time}><time>{terminalTime(log.time)}</time><span title={log.message}>{log.message}</span></li>)}
          {!job?.logs.length && <li>Awaiting assessment events</li>}
        </ul>
      </Panel>
      <Panel title="Assessment Activity" icon={<Activity size={14} />}>
        <div className="hud-detail-tile hud-activity"><Signal running={running} count={20} /><span>{job?.requests ?? 0} sent</span></div>
      </Panel>
      <Panel title="Priority Findings" className="hud-alert-tile">
        <div className="hud-detail-tile"><Radar size={24} /><div><strong>{urgent} high-priority findings</strong>
          {top ? <button className="link-button" onClick={() => select(top)}>{urgent ? 'View details' : 'Review findings'}</button> : <span>No priority findings</span>}</div></div>
      </Panel>
    </div>
    <Panel title="Recorded Findings"><FindingsTable findings={findings} select={select} /></Panel>
  </div>
}
