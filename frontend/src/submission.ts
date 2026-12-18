
export const submissionMode = import.meta.env.MODE === 'submission'

let record: Promise<Record<string, unknown>> | undefined
function demoRecord() {
  record ??= fetch('/submission/demo.json').then(response => {
    if (!response.ok) throw new Error('The bundled demonstration could not be loaded.')
    return response.json()
  }).catch(error => { record = undefined; throw error })
  return record
}

export async function submissionApi<T>(path: string, method: string, body: unknown): Promise<T> {
  if (method === 'GET' && path === '/status') {
    return { connected: true, models: [], impact_ml: false, profiles: {} } as T
  }
  if (method === 'POST' && path === '/jobs' && (body as { profile?: string } | undefined)?.profile === 'demo') {
    return await demoRecord() as T
  }
  if (method === 'GET' && path === '/jobs') {
    const saved = await demoRecord()
    return [{ id: saved.id, target: saved.target, project: saved.project, profile: saved.profile,
      status: saved.status, created: saved.created, requests: saved.requests, count: (saved.findings as unknown[]).length }] as T
  }
  if (method === 'GET' && path.startsWith('/jobs/')) {
    const saved = await demoRecord()
    if (path === '/jobs/' + saved.id) return saved as T
    if (path === '/jobs/' + saved.id + '/coverage') {
      const result = await fetch('/submission/coverage.json')
      if (result.ok) return await result.json() as T
    }
  }
  throw new Error('This feature is available in the local CyberGuard application.')
}
