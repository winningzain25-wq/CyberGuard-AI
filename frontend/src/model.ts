import { submissionApi, submissionMode } from './submission'

export type Profile = 'quick' | 'comprehensive' | 'private' | 'demo'
export type AssessmentKind = Profile | 'capture' | 'api' | 'dependency' | 'source' | 'container' | 'artifact'
export type Page = 'Dashboard' | 'New Assessment' | 'Vulnerabilities' | 'Site Map & Scope' | 'HTTP Workbench' |
  'Technology Detection' | 'AI Security Analyst' | 'AI Remediation' | 'Risk Classification' |
  'False-Positive Review' | 'Security Knowledge Base' | 'Assessment History' | 'Reports' |
  'Responsible Disclosure' | 'Settings' | 'System Logs' | 'Engine Manager' | 'Source Code Security' |
  'Dependency Intelligence' | 'API Security' | 'Container Security' | 'Imported Security Evidence' | 'ASVS Coverage' | 'Regression Testing'
export type EventLog = { time: string; level: string; message: string }
export type RemediationState = 'Open' | 'In progress' | 'Ready for verification' | 'Verified'
export type RemediationTask = {
  owner: string; due: string; version: number; state: RemediationState;
  history: { version: number; time: string; action: string; owner?: string; due?: string;
    previous?: string; state?: RemediationState; result?: string; retest_id?: string;
    evidence?: { reason?: string; retest_pointer?: string } }[];
}
export type DuplicateReview = {
  primary_id: string | null; version: number;
  history: { version: number; time: string; action: string; primary_id: string | null }[];
}
export type Finding = {
  id: string; title: string; severity: string; category: string; resource: string; evidence: string;
  remediation: string; status: string; confidence: string; cwe: string | null; cve: string | null;
  cvss: number | null; method: string; references: string[];
  source_locator?: string; evidence_id?: string;
  remediation_task?: RemediationTask; duplicate_review?: DuplicateReview;
  history?: { time: string; from: string; to: string; reason?: string }[];
}
export type ImpactPrediction = {
  category: 'Confidentiality' | 'Integrity' | 'Availability' | null;
  status: 'suggested' | 'insufficient_vocabulary' | 'insufficient_evidence' | 'model_unavailable' | 'disabled';
  status_label: string; model_name: string | null; model_version: string | null; limitation: string;
}
export type HttpEvidence = {
  url: string; status: number; duration: number | null; method: string; headers: Record<string, string>;
  sample_bytes: number; cookies: number; certificate: { expires: string; days: number; hostname_verified: boolean } | null;
  technologies: { header: string; value: string; confidence: string }[];
}
export type Article = { title: string; categories: string[]; url: string; summary: string }
export const geminiOption = '@google-gemini'
export function analystProvider(selection: string) {
  return selection === geminiOption ? { provider: 'gemini' as const } : { model: selection }
}
export type Turn = {
  source: string; answer: string; finding: string; intent: string; time: string; references: Article[];
  question?: string; scope?: 'finding' | 'assessment'; finding_id?: string | null; model?: string | null;
  state?: 'complete' | 'failed' | 'incomplete'; redacted?: boolean; error?: string;
  evidence_refs?: { finding_id: string; assessment_id: string; field: string }[]; revision?: string;
}
export type LabReview = {
  baseline: string; current: string; time: string; decision: 'reviewed' | 'needs-follow-up'; note: string;
  counts: Record<'new' | 'persistent' | 'absent' | 'out_of_scope', number>;
}
export type Job = {
  id: string; target: string; project: string; profile: AssessmentKind; status: string; stage: string; created: string;
  lab_reviews?: LabReview[]; local_lab?: boolean; finished: string | null; progress: number; requests: number; logs: EventLog[]; findings: Finding[];
  responses: HttpEvidence[]; errors: string[]; dns: Record<string, number | null>;
  artifact?: { engine: { name: string; version: string }; sha256: string; bytes: number; inventory: Record<string, unknown> };
  conversation: Turn[]; disclosure: { draft: string; status: string } | null;
}
export type JobSummary = Pick<Job, 'id' | 'target' | 'project' | 'profile' | 'status' | 'created' | 'requests'> & { count: number }
export type ServiceStatus = {
  connected: boolean; models: string[]; impact_ml?: boolean;
  gemini?: 'configured' | 'missing' | 'local_only' | 'vault_unavailable' | 'invalid_model';
  profiles: Record<Profile, { label: string; limit: number; dns: boolean }>;
}

export async function api<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
  if (submissionMode) return submissionApi<T>(path, method, body)
  const response = await fetch('/api' + path, {
    method,
    headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (!response.ok) {
    const payload = await response.json().catch(() => ({}))
    throw new Error(typeof payload.detail === 'string' ? payload.detail : 'The request could not be completed.')
  }
  return response.status === 204 ? undefined as T : response.json()
}

export function download(filename: string, content: string, type = 'text/plain') {
  const url = URL.createObjectURL(new Blob([content], { type }))
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 0)
}

export const datetime = (item: string) => new Date(item).toLocaleString()
export const terminalTime = (time: string) => new Date(time).toISOString().slice(11, 19)
export const completed = (job: Job | null) => !!job && !['Running', 'Paused'].includes(job.status)

