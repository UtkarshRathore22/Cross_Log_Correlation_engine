/**
 * RASP Alerts Page - Runtime Application Self-Protection alerts
 */

import { useEffect, useState } from 'react';
import { getRaspAlerts, getRaspStats } from '../api';
import { SeverityBadge } from './Overview';
import { Shield, ShieldAlert, ShieldCheck } from 'lucide-react';
import { Cell, Tooltip, ResponsiveContainer, BarChart, Bar, XAxis, YAxis } from 'recharts';

const GLASS = 'bg-gray-900/50 backdrop-blur-sm border border-gray-800/50 rounded-xl';

const ATTACK_COLORS = {
  sql_injection: '#ef4444', command_injection: '#dc2626', rce: '#b91c1c',
  path_traversal: '#f97316', deserialization: '#eab308', unauthorized_api: '#8b5cf6',
};

export default function RaspAlerts() {
  const [alerts, setAlerts] = useState([]);
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([
      getRaspAlerts().then(r => r.data),
      getRaspStats().then(r => r.data),
    ])
      .then(([a, s]) => {
        setAlerts(a.alerts || []);
        setStats(s);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  if (loading) return (
    <div className="flex items-center justify-center h-96">
      <div className="w-10 h-10 border-2 border-red-500/30 border-t-red-500 rounded-full animate-spin" />
    </div>
  );

  const typeData = Object.entries(stats?.attack_type_distribution || {}).map(
    ([name, value]) => ({ name: name.replace(/_/g, ' '), value, fill: ATTACK_COLORS[name] || '#6b7280' })
  );

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-white flex items-center gap-2">
          <Shield size={22} className="text-red-400" />
          RASP Alerts
        </h1>
        <p className="text-sm text-gray-400 mt-1">
          Runtime Application Self-Protection — attack detection and blocking
        </p>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className={`${GLASS} p-4`}>
          <div className="flex items-center gap-2 mb-1">
            <ShieldAlert size={14} className="text-red-400" />
            <p className="text-xs text-gray-500">Total Alerts</p>
          </div>
          <p className="text-2xl font-bold text-white">{stats?.total_alerts || 0}</p>
        </div>
        <div className={`${GLASS} p-4`}>
          <div className="flex items-center gap-2 mb-1">
            <ShieldCheck size={14} className="text-emerald-400" />
            <p className="text-xs text-gray-500">Blocked</p>
          </div>
          <p className="text-2xl font-bold text-emerald-400">{stats?.blocked_count || 0}</p>
        </div>
        <div className={`${GLASS} p-4`}>
          <p className="text-xs text-gray-500 mb-1">Attack Types</p>
          <p className="text-2xl font-bold text-orange-400">{Object.keys(stats?.attack_type_distribution || {}).length}</p>
        </div>
        <div className={`${GLASS} p-4`}>
          <p className="text-xs text-gray-500 mb-1">Block Rate</p>
          <p className="text-2xl font-bold text-cyan-400">
            {stats?.total_alerts ? ((stats.blocked_count / stats.total_alerts) * 100).toFixed(0) : 0}%
          </p>
        </div>
      </div>

      {/* Chart */}
      <div className={`${GLASS} p-5`}>
        <h3 className="text-sm font-semibold text-gray-300 mb-4">Attack Type Distribution</h3>
        <ResponsiveContainer width="100%" height={250}>
          <BarChart data={typeData}>
            <XAxis dataKey="name" tick={{ fill: '#9ca3af', fontSize: 10 }} axisLine={false} tickLine={false} />
            <YAxis tick={{ fill: '#6b7280', fontSize: 10 }} axisLine={false} tickLine={false} />
            <Tooltip contentStyle={{ background: '#1f2937', border: '1px solid #374151', borderRadius: '8px', fontSize: '12px' }}
              itemStyle={{ color: '#e5e7eb' }} />
            <Bar dataKey="value" radius={[4, 4, 0, 0]} barSize={30}>
              {typeData.map((entry, i) => (
                <Cell key={i} fill={entry.fill} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>

      {/* Alert List */}
      <div className={`${GLASS} overflow-hidden`}>
        <table className="w-full text-sm">
          <thead>
            <tr className="text-gray-500 text-xs border-b border-gray-800 bg-gray-900/50">
              <th className="text-left py-2.5 px-3">Timestamp</th>
              <th className="text-left py-2.5 px-3">Attack Type</th>
              <th className="text-left py-2.5 px-3">Severity</th>
              <th className="text-left py-2.5 px-3">Source IP</th>
              <th className="text-left py-2.5 px-3">Endpoint</th>
              <th className="text-left py-2.5 px-3">Payload</th>
              <th className="text-left py-2.5 px-3">Status</th>
            </tr>
          </thead>
          <tbody>
            {alerts.map((alert, i) => (
              <tr key={i} className="border-b border-gray-800/30 hover:bg-gray-800/20 transition">
                <td className="py-2 px-3 text-xs text-gray-500 font-mono">{alert.timestamp?.slice(11, 19)}</td>
                <td className="py-2 px-3">
                  <span className="px-1.5 py-0.5 rounded text-xs font-medium"
                    style={{
                      backgroundColor: (ATTACK_COLORS[alert.attack_type] || '#6b7280') + '20',
                      color: ATTACK_COLORS[alert.attack_type] || '#6b7280',
                    }}>
                    {alert.attack_type?.replace(/_/g, ' ')}
                  </span>
                </td>
                <td className="py-2 px-3"><SeverityBadge severity={alert.severity} /></td>
                <td className="py-2 px-3 text-xs text-gray-400 font-mono">{alert.source_ip}</td>
                <td className="py-2 px-3 text-xs text-cyan-400">{alert.target_endpoint}</td>
                <td className="py-2 px-3 text-xs text-red-400/70 font-mono max-w-xs truncate">{alert.payload}</td>
                <td className="py-2 px-3">
                  {alert.blocked ? (
                    <span className="px-2 py-0.5 rounded-full text-xs font-medium bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">Blocked</span>
                  ) : (
                    <span className="px-2 py-0.5 rounded-full text-xs font-medium bg-red-500/10 text-red-400 border border-red-500/20">Detected</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
