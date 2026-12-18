import { useState, type FormEvent } from 'react'
import { Badge, Empty, Panel } from './components'
import { api, type Article, type Job } from './model'

const roles = {
  analyst: 'Security Analyst',
  'threat-modeler': 'Threat Modeler',
  'code-reviewer': 'Secure Code Reviewer',
  'risk-prioritizer': 'Risk Prioritizer',
  'evidence-verifier': 'Evidence Verifier',
  'remediation-engineer': 'Remediation Engineer',
}
type Role = keyof typeof roles
type Guidance = {
  finding_id: string; role: Role; source: string; model: string | null; fallback: string | null;
  steps: string[]; references: Article[]; limitation: string;
}

export function GuidedReview({ job, selected, models }: { job: Job | null; selected: string; models: string[] }) {
  const [findingId, setFindingId] = useState('')
  const [role, setRole] = useState<Role>('analyst')
  const [model, setModel] = useState('')
  const [result, setResult] = useState<Guidance | null>(null)
  const [problem, setProblem] = useState('')
  const [busy, setBusy] = useState(false)
  const finding = job?.findings.find(item => item.id === (findingId || selected)) ?? job?.findings[0]

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (!job || !finding || busy) return
    setBusy(true); setResult(null); setProblem('')
    try {
      setResult(await api<Guidance>('/jobs/' + job.id + '/analyst/guided', 'POST', { finding: finding.id, role, model }))
    } catch (error) {
      setProblem(error instanceof Error ? error.message : 'Guided review failed.')
    } finally {
      setBusy(false)
    }
  }

  return <Panel title="Guided evidence review" className="analyst">
    {job?.status === 'Complete' && finding ? <div className="panelbody">
      <form onSubmit={event => void submit(event)}>
        <div className="toolbar">
          <label>Guided finding<select disabled={busy} value={finding.id} onChange={event => {
            setFindingId(event.target.value); setResult(null)
          }}>{job.findings.map(item => <option key={item.id} value={item.id}>{item.title}</option>)}</select></label>
          <label>Review role<select disabled={busy} value={role} onChange={event => {
            setRole(event.target.value as Role); setResult(null)
          }}>{Object.entries(roles).map(([key, title]) => <option key={key} value={key}>{title}</option>)}</select></label>
          <label>Guided provider<select disabled={busy} value={model} onChange={event => {
            setModel(event.target.value); setResult(null)
          }}><option value="">Rule-based guidance</option>{models.map(name => <option key={name}>{name}</option>)}</select></label>
        </div>
        <p>{models.length ? 'A local model can order the approved checklist.' : 'No local Ollama model is available. The checklist uses rule-based guidance.'}</p>
        <button type="submit" className="button primary" disabled={busy}>{busy ? 'Preparing checklist' : 'Review finding'}</button>
      </form>
      {problem && <p className="error" role="alert">{problem}</p>}
      {result && <section aria-label="Guided checklist">
        <h3>{roles[result.role]}</h3>
        <Badge value={result.source} />{result.model && <p>{result.model}</p>}
        {result.fallback && <p>{result.fallback}</p>}
        <ol>{result.steps.map(step => <li key={step}>{step}</li>)}</ol>
        {result.references.map(article => <p key={article.url}><a href={article.url} target="_blank" rel="noreferrer">{article.title}</a></p>)}
        <p>{result.limitation}</p>
      </section>}
    </div> : <Empty>Open a finding from a completed assessment to prepare a checklist.</Empty>}
  </Panel>
}
