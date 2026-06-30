/**
 * ONGC Cybersecurity Platform - Overview Dashboard
 * ===================================================
 * Main dashboard with KPI cards, severity charts, event timeline,
 * recent incidents, and prediction summaries.
 */

import { useEffect, useState } from 'react';
import { getDashboard } from '../api';
import {
  PieChart, Pie, Cell, BarChart, Bar, XAxis, YAxis, Tooltip,
  ResponsiveContainer, AreaChart, Area, RadarChart, PolarGrid,
  PolarAngleAxis, Radar, Legend
} from 'recharts';
import {
  Activity, AlertTriangle, Shield, Flame, Brain
} from 'lucide-react';

const SEVERITY_COLORS = {
  critical: '#ef4444', high: '#f97316', medium: '#eab308',
  low: '#22c55e', info: '#3b82f6',
};

const GLASS = 'bg-gray-900/50 backdrop-blur-sm border border-gray-800/50 rounded-xl';

export default function Overview() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    getDashboard()
      .then(res => setData(res.data))
      .catch(() => setData(null))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <LoadingScreen />;
  if (!data) return <ErrorScreen />;

  const sevData = Object.entries(data.severity_distribution || {}).map(
    ([name, value]) => ({ name, value, fill: SEVERITY_COLORS[name] || '#6b7280' })
  );

  const sourceData = Object.entries(data.source_distribution || {})
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([name, value]) => ({ name: name.replace('_', ' '), value }));

  const timelineData = (data.events_timeline || []).map(d => ({
    time: d.hour?.slice(11) || '',
    count: d.count,
  }));

  const predData = Object.entries(data.prediction_summary || {}).map(
    ([name, value]) => ({ technique: name.replace('_', ' '), probability: +(value * 100).toFixed(1) })
  );

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Operations Center</h1>
          <p className="text-sm text-gray-400 mt-1">
            ONGC AI-Powered Cross-Log Correlation Engine — Real-time Monitoring
          </p>
        </div>
        <div className="flex items-center gap-2 px-3 py-1.5 rounded-full bg-emerald-500/10 border border-emerald-500/20">
          <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
          <span className="text-xs font-medium text-emerald-400">System Active</span>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <KPICard icon={Activity} label="Total Events" value={data.total_events} color="cyan" />
        <KPICard icon={AlertTriangle} label="Incidents" value={data.total_incidents} color="red" sub={`${data.critical_incidents} Critical`} />
        <KPICard icon={Shield} label="RASP Alerts" value={data.rasp_alerts} color="orange" />
        <KPICard icon={Flame} label="Assets at Risk" value={data.assets_at_risk} color="yellow" sub={`Avg Score: ${data.avg_risk_score}`} />
      </div>

      {/* Charts Row 1 */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Severity Pie */}
        <div className={`${GLASS} p-5`}>
          <h3 className="text-sm font-semibold text-gray-300 mb-4 flex items-center gap-2">
            <div className="w-1 h-4 rounded-full bg-gradient-to-b from-red-500 to-yellow-500" />
            Severity Distribution
          </h3>
          <ResponsiveContainer width="100%" height={220}>
            <PieChart>
              <Pie data={sevData} cx="50%" cy="50%" innerRadius={55} outerRadius={85}
                dataKey="value" stroke="none" paddingAngle={3}>
                {sevData.map((entry, i) => (
                  <Cell key={i} fill={entry.fill} />
                ))}
              </Pie>
              <Tooltip contentStyle={{ background: '#1f2937', border: '1px solid #374151', borderRadius: '8px', fontSize: '12px' }}
                itemStyle={{ color: '#e5e7eb' }} />
              <Legend formatter={(val) => <span className="text-xs text-gray-400 capitalize">{val}</span>} />
            </PieChart>
          </ResponsiveContainer>
        </div>

        {/* Event Timeline */}
        <div className={`${GLASS} p-5 lg:col-span-2`}>
          <h3 className="text-sm font-semibold text-gray-300 mb-4 flex items-center gap-2">
            <div className="w-1 h-4 rounded-full bg-gradient-to-b from-cyan-500 to-blue-500" />
            Event Volume (24h)
          </h3>
          <ResponsiveContainer width="100%" height={220}>
            <AreaChart data={timelineData}>
              <defs>
                <linearGradient id="areaGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.3} />
                  <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                </linearGradient>
              </defs>
              <XAxis dataKey="time" tick={{ fill: '#6b7280', fontSize: 10 }} axisLine={false} tickLine={false} />
              <YAxis tick={{ fill: '#6b7280', fontSize: 10 }} axisLine={false} tickLine={false} />
              <Tooltip contentStyle={{ background: '#1f2937', border: '1px solid #374151', borderRadius: '8px', fontSize: '12px' }}
                itemStyle={{ color: '#e5e7eb' }} />
              <Area type="monotone" dataKey="count" stroke="#06b6d4" fill="url(#areaGrad)" strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Charts Row 2 */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Source Distribution */}
        <div className={`${GLASS} p-5`}>
          <h3 className="text-sm font-semibold text-gray-300 mb-4 flex items-center gap-2">
            <div className="w-1 h-4 rounded-full bg-gradient-to-b from-purple-500 to-pink-500" />
            Log Sources
          </h3>
          <ResponsiveContainer width="100%" height={250}>
            <BarChart data={sourceData} layout="vertical">
              <XAxis type="number" tick={{ fill: '#6b7280', fontSize: 10 }} axisLine={false} tickLine={false} />
              <YAxis dataKey="name" type="category" tick={{ fill: '#9ca3af', fontSize: 10 }} axisLine={false} tickLine={false} width={100} />
              <Tooltip contentStyle={{ background: '#1f2937', border: '1px solid #374151', borderRadius: '8px', fontSize: '12px' }}
                itemStyle={{ color: '#e5e7eb' }} />
              <Bar dataKey="value" fill="#8b5cf6" radius={[0, 4, 4, 0]} barSize={14} />
            </BarChart>
          </ResponsiveContainer>
        </div>

        {/* AI Prediction Radar */}
        <div className={`${GLASS} p-5`}>
          <h3 className="text-sm font-semibold text-gray-300 mb-4 flex items-center gap-2">
            <Brain size={14} className="text-emerald-400" />
            AI Threat Prediction Radar
          </h3>
          {predData.length > 0 ? (
            <ResponsiveContainer width="100%" height={250}>
              <RadarChart data={predData}>
                <PolarGrid stroke="#374151" />
                <PolarAngleAxis dataKey="technique" tick={{ fill: '#9ca3af', fontSize: 9 }} />
                <Radar dataKey="probability" stroke="#10b981" fill="#10b981" fillOpacity={0.2} strokeWidth={2} />
                <Tooltip contentStyle={{ background: '#1f2937', border: '1px solid #374151', borderRadius: '8px', fontSize: '12px' }}
                  itemStyle={{ color: '#e5e7eb' }} />
              </RadarChart>
            </ResponsiveContainer>
          ) : (
            <div className="flex items-center justify-center h-[250px] text-gray-500 text-sm">No predictions available</div>
          )}
        </div>
      </div>

      {/* Recent Incidents */}
      <div className={`${GLASS} p-5`}>
        <h3 className="text-sm font-semibold text-gray-300 mb-4 flex items-center gap-2">
          <AlertTriangle size={14} className="text-red-400" />
          Recent Incidents
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-gray-500 text-xs border-b border-gray-800">
                <th className="text-left py-2 px-3">Title</th>
                <th className="text-left py-2 px-3">Severity</th>
                <th className="text-left py-2 px-3">Risk Score</th>
                <th className="text-left py-2 px-3">Affected Assets</th>
                <th className="text-left py-2 px-3">Status</th>
              </tr>
            </thead>
            <tbody>
              {(data.recent_incidents || []).map((inc, i) => (
                <tr key={i} className="border-b border-gray-800/50 hover:bg-gray-800/30 transition">
                  <td className="py-2.5 px-3 text-gray-200 max-w-xs truncate">{inc.title}</td>
                  <td className="py-2.5 px-3">
                    <SeverityBadge severity={inc.severity} />
                  </td>
                  <td className="py-2.5 px-3">
                    <RiskBar score={inc.risk_score} />
                  </td>
                  <td className="py-2.5 px-3 text-gray-400 text-xs max-w-xs truncate">
                    {(inc.affected_assets || []).join(', ')}
                  </td>
                  <td className="py-2.5 px-3">
                    <span className="px-2 py-0.5 rounded-full text-xs font-medium bg-blue-500/10 text-blue-400 border border-blue-500/20">
                      {inc.status}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

function KPICard({ icon: Icon, label, value, color, sub }) {
  const colorMap = {
    cyan: 'from-cyan-500/20 to-cyan-500/5 border-cyan-500/20 text-cyan-400',
    red: 'from-red-500/20 to-red-500/5 border-red-500/20 text-red-400',
    orange: 'from-orange-500/20 to-orange-500/5 border-orange-500/20 text-orange-400',
    yellow: 'from-yellow-500/20 to-yellow-500/5 border-yellow-500/20 text-yellow-400',
  };
  return (
    <div className={`relative overflow-hidden rounded-xl border bg-gradient-to-br ${colorMap[color]} p-4`}>
      <div className="flex items-start justify-between">
        <div>
          <p className="text-xs font-medium text-gray-400">{label}</p>
          <p className="text-2xl font-bold text-white mt-1">{value?.toLocaleString()}</p>
          {sub && <p className="text-xs text-gray-500 mt-1">{sub}</p>}
        </div>
        <Icon size={20} className="opacity-50" />
      </div>
    </div>
  );
}

export function SeverityBadge({ severity }) {
  const styles = {
    critical: 'bg-red-500/10 text-red-400 border-red-500/20',
    high: 'bg-orange-500/10 text-orange-400 border-orange-500/20',
    medium: 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20',
    low: 'bg-green-500/10 text-green-400 border-green-500/20',
    info: 'bg-blue-500/10 text-blue-400 border-blue-500/20',
  };
  return (
    <span className={`px-2 py-0.5 rounded-full text-xs font-semibold border ${styles[severity] || styles.info}`}>
      {severity}
    </span>
  );
}

export function RiskBar({ score }) {
  const color = score >= 75 ? '#ef4444' : score >= 50 ? '#f97316' : score >= 25 ? '#eab308' : '#22c55e';
  return (
    <div className="flex items-center gap-2">
      <div className="w-16 h-1.5 bg-gray-800 rounded-full overflow-hidden">
        <div className="h-full rounded-full transition-all" style={{ width: `${score}%`, backgroundColor: color }} />
      </div>
      <span className="text-xs text-gray-400">{score}</span>
    </div>
  );
}

function LoadingScreen() {
  return (
    <div className="flex items-center justify-center h-96">
      <div className="flex flex-col items-center gap-4">
        <div className="w-10 h-10 border-2 border-cyan-500/30 border-t-cyan-500 rounded-full animate-spin" />
        <p className="text-sm text-gray-400">Loading dashboard...</p>
      </div>
    </div>
  );
}

function ErrorScreen() {
  return (
    <div className="flex items-center justify-center h-96">
      <div className="text-center space-y-3">
        <AlertTriangle size={40} className="mx-auto text-yellow-500" />
        <p className="text-gray-300">Unable to connect to the backend.</p>
        <p className="text-sm text-gray-500">Make sure the FastAPI server is running on port 8000.</p>
      </div>
    </div>
  );
}
