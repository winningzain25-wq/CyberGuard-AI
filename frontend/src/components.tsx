import { ChevronDown, ChevronUp, CircleAlert, Copy, Download, Terminal, Trash2 } from 'lucide-react'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { download, terminalTime, type EventLog, type Finding } from './model'

export function Panel({ title, icon, right, children, className = '' }: { title: string; icon?: ReactNode; right?: ReactNode; children: ReactNode; className?: string }) {
  return <section className={'panel ' + className}><header className="panelhead"><h2>{icon}{title}</h2>{right}</header>{children}</section>
}
export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty"><CircleAlert size={18} /><p>{children}</p></div>
}
export function Badge({ value }: { value: string }) {
  return <span className={'badge ' + value.toLowerCase().replaceAll(' ', '-')}>{value}</span>
}
export function CopyButton({ value }: { value: string }) {
  const [label, setLabel] = useState('Copy')
  return <button className="button compact" disabled={!value} onClick={async () => {
    try { await navigator.clipboard.writeText(value); setLabel('Copied') } catch { setLabel('Copy failed') }
  }}><Copy size={14} />{label}</button>
}
export function FindingsTable({ findings, select }: { findings: Finding[]; select: (finding: Finding) => void }) {
  if (!findings.length) return <Empty>No findings are recorded for this assessment.</Empty>
  const labels = ['Finding', 'Severity', 'CVSS', 'Resource', 'Confidence', 'Status', 'Recommended action']
  return <table className="findings-table" role="table" aria-label="Recorded findings">
    <thead role="rowgroup"><tr role="row">{labels.map(label => <th key={label} role="columnheader" scope="col">{label}</th>)}</tr></thead>
    <tbody role="rowgroup">{findings.map(item => {
      const values = [<button className="link-button" onClick={() => select(item)}>{item.title}</button>,
        <Badge value={item.severity} />, item.cvss ?? '—', item.resource, item.confidence, item.status, item.remediation]
      return <tr key={item.id + item.resource} role="row">{values.map((value, index) =>
        <td key={labels[index]} role="cell" className={index === 3 ? 'mono' : undefined}>
          <span className="findings-table-label" aria-hidden="true">{labels[index]}</span>{value}
        </td>)}</tr>
    })}</tbody>
  </table>
}
export function Console({ logs, drawer = false }: { logs: EventLog[]; drawer?: boolean }) {
  const [open, setOpen] = useState(!drawer)
  const [paused, setPaused] = useState<EventLog[] | null>(null)
  const [filter, setFilter] = useState('')
  const [level, setLevel] = useState('')
  const [auto, setAuto] = useState(true)
  const [cutoff, setCutoff] = useState<string | null>(null)
  const list = useRef<HTMLDivElement>(null)
  const entries = (paused ?? logs).filter(item => (!cutoff || item.time > cutoff) &&
    (!level || item.level === level) && item.message.toLowerCase().includes(filter.toLowerCase()))
  const content = entries.map(item => terminalTime(item.time) + ' [' + item.level + '] ' + item.message).join('\n')
  useEffect(() => { if (auto && list.current) list.current.scrollTop = list.current.scrollHeight }, [entries.length, open, auto])
  return <section className={drawer ? 'console drawer' : 'console panel'}>
    <button className="console-heading" aria-expanded={open} onClick={() => setOpen(!open)}><Terminal size={17} /> System Console <span>{logs.length} events</span>{open ? <ChevronDown size={16} /> : <ChevronUp size={16} />}</button>
    {open && <div className="console-body">
      <div className="toolbar"><input placeholder="Search logs" aria-label="Search logs" value={filter} onChange={event => setFilter(event.target.value)} />
        <select aria-label="Log level" value={level} onChange={event => setLevel(event.target.value)}>{['', 'INFO', 'SUCCESS', 'WARNING', 'ERROR', 'CRITICAL', 'AI', 'SYSTEM'].map(value => <option key={value} value={value}>{value || 'All levels'}</option>)}</select>
        <label className="checkbox"><input type="checkbox" checked={auto} onChange={event => setAuto(event.target.checked)} />Auto-scroll</label>
        <button className="button compact" onClick={() => setPaused(paused ? null : logs)}>{paused ? 'Resume display' : 'Pause display'}</button>
        <button className="button compact" onClick={() => setCutoff(logs.at(-1)?.time ?? null)}><Trash2 size={14} />Clear display</button>
        <CopyButton value={content} /><button className="button compact" disabled={!entries.length} onClick={() => download('cyberguard-events.log', content)}><Download size={14} />Export</button>
      </div>
      <div className="loglist" ref={list}>{entries.length ? entries.map((log, index) => <div key={log.time + index} className={'log ' + log.level.toLowerCase()}><time>{terminalTime(log.time)}</time><strong>{log.level}</strong><span>{log.message}</span></div>) : <Empty>No events match the current view.</Empty>}</div>
    </div>}
  </section>
}
