import { useState } from 'react'
import { Badge } from './components'
import { api, completed, type Job } from './model'

export const evidenceEnvironments = ['Public', 'Private', 'Localhost', 'Undeployed'] as const
export type EvidenceEnvironment = typeof evidenceEnvironments[number]

type Decision = { claim: string; version: number; decision: string; review_kind: string }
type Claim = { id: string; label: string; status: string; value: number | string | null; reason: string; locator: string }
type Record = { revision_id: string; revision: number; environment: string; input_method: string }
type FollowUp = { id: string; claim: string; owner: string; due: string; status: string; version?: number;
  closure_revision: string | null; history?: { version: number; status: string; reason: string; revision: string | null }[] }
type Inspection = { record: Record; claims: Claim[]; decisions: Decision[] }

export function SavedEvidenceReview({ job, environment }: { job: Job; environment: EvidenceEnvironment | '' }) {
  const [inspection, setInspection] = useState<Inspection | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [report, setReport] = useState('')
  const [tasks, setTasks] = useState<FollowUp[]>([])

  async function refreshTasks(id: string) {
    setTasks(await api<FollowUp[]>('/evidence/records/' + id + '/followups'))
  }
  const revision = inspection?.record.revision_id
  const endpoint = '/evidence/records/' + revision

  async function run(operation: () => Promise<void>) {
    setBusy(true)
    setError('')
    try { await operation() } catch (error) {
      setError(error instanceof Error ? error.message : 'Saved-evidence review could not complete.')
    } finally { setBusy(false) }
  }

  return <details>
    <summary>Saved evidence review</summary>
    <div className="panelbody">
      <button className="button" disabled={busy || !completed(job)} onClick={() => void run(async () => {
        const record = await api<Record>('/evidence/records', 'POST', {
          assessment_id: job.id,
          environment: job.profile === 'capture' ? environment || null : null,
        })
        setInspection(await api<Inspection>('/evidence/records/' + record.revision_id))
        await refreshTasks(record.revision_id)
        setReport('')
      })}>Open evidence revision</button>
      {inspection && <div>
        <p>{inspection.record.environment} · {inspection.record.input_method} · Revision {inspection.record.revision}</p>
        <p className="mono">Revision ID {revision}</p>
        {inspection.claims.map(claim => {
          const event = inspection.decisions.filter(item => item.claim === claim.id).at(-1)
          const task = tasks.find(item => item.claim === claim.id)
          return <details key={claim.id}>
            <summary>{claim.label} <Badge value={claim.status} /></summary>
            <div className="panelbody">
              <p>{claim.reason} {claim.locator}</p>
              {claim.value !== null && <p className="mono">{claim.value}</p>}
              <p>{event ? event.review_kind + ' · ' + event.decision : 'Pending personal review'}</p>
              <div className="toolbar">{(['Accepted', 'Returned'] as const).map(decision => <button key={decision}
                className="button compact" disabled={busy || (decision === 'Accepted' && claim.status !== 'Supported')}
                onClick={() => void run(async () => {
                  await api(endpoint + '/decisions', 'POST', {claim: claim.id, version: event?.version ?? 0, decision,
                    reason: decision === 'Accepted' ? 'Matched saved value' : 'Provide supporting field'})
                  setInspection(await api<Inspection>(endpoint))
                  setReport('')
                })}>{decision === 'Accepted' ? 'Accept as self-reviewed' : 'Return for clarification'}</button>)}</div>
              {task ? <div>
                <p>{task.status} follow-up | {task.owner} | Due {task.due}</p>
                {!!task.history?.length && <ul className="checks">{task.history.map(change =>
                  <li key={change.version}>{change.status} | {change.reason}{change.revision ? ' | ' + change.revision : ''}</li>)}</ul>}
                {task.status === 'Closed' ? <button type="button" className="button compact" disabled={busy} onClick={() => void run(async () => {
                  await api('/evidence/followups/' + task.id + '/reopen', 'POST', {
                    version: task.version ?? 0, reason: 'Evidence recheck needed',
                  })
                  await refreshTasks(inspection.record.revision_id)
                  setReport('')
                })}>Reopen follow-up</button> : <form className="toolbar" onSubmit={event => {
                  event.preventDefault()
                  const fields = new FormData(event.currentTarget)
                  void run(async () => {
                    await api('/evidence/followups/' + task.id + '/close', 'POST', {
                      revision: String(fields.get('revision')).trim(), version: task.version ?? 0,
                    })
                    await refreshTasks(inspection.record.revision_id)
                    setReport('')
                  })
                }}>
                  <label>Reviewed evidence revision<input name="revision" required maxLength={36} /></label>
                  <button className="button compact" disabled={busy}>Close follow-up</button>
                </form>}
              </div> : event?.decision === 'Accepted' && claim.status === 'Supported' && !claim.id.startsWith('observation-') &&
                <form className="toolbar" onSubmit={submit => {
                  submit.preventDefault()
                  const fields = new FormData(submit.currentTarget)
                  void run(async () => {
                    await api(endpoint + '/followups', 'POST', {
                      claim: claim.id, owner: String(fields.get('owner')).trim(), due: String(fields.get('due')),
                    })
                    await refreshTasks(inspection.record.revision_id)
                    setReport('')
                  })
                }}>
                  <label>Owner alias<input name="owner" placeholder="Owner 1" required maxLength={12} /></label>
                  <label>Follow-up due<input type="date" name="due" required /></label>
                  <button className="button compact" disabled={busy}>Assign follow-up</button>
                </form>}
            </div>
          </details>
        })}
        <div className="toolbar">
          <button className="button" disabled={busy} onClick={() => void run(async () => {
            const snapshot = await api<{id: string}>(endpoint + '/reports', 'POST', {})
            setReport(snapshot.id)
          })}>Save reviewed report</button>
          {report && ['pdf', 'json', 'html'].map(format => <a className="button compact" key={format}
            href={'/api/evidence/reports/' + report + '/' + format}
            download={'cyberguard-review-' + report + '.' + format}>{format.toUpperCase()}</a>)}
        </div>
      </div>}
      {error && <p className="error" role="alert">{error}</p>}
    </div>
  </details>
}

