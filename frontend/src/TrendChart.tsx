import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'

export default function TrendChart({ data }: { data: { date: string; count: number }[] }) {
  return <div className="chart" aria-label="Finding counts over time">
    <ResponsiveContainer width="100%" height={170}>
      <LineChart data={data}>
        <CartesianGrid stroke="#15313a" />
        <XAxis dataKey="date" stroke="#83a4ae" />
        <YAxis allowDecimals={false} stroke="#83a4ae" />
        <Tooltip contentStyle={{ background: '#070d12' }} />
        <Line dataKey="count" stroke="#00f0ff" strokeWidth={2} />
      </LineChart>
    </ResponsiveContainer>
  </div>
}

