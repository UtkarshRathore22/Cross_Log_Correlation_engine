/**
 * Live Events Page - Real-time event feed with filtering
 */

import { useEffect, useState, useCallback } from 'react';
import { getLiveEvents, getLogSources } from '../api';
import { SeverityBadge } from './Overview';
import { Activity, RefreshCw, Filter } from 'lucide-react';

const GLASS = 'bg-gray-900/50 backdrop-blur-sm border border-gray-800/50 rounded-xl';

export default function LiveEvents() {
  const [events, setEvents] = useState([]);
  const [sources, setSources] = useState({});
  const [filter, setFilter] = useState({ severity: '', source: '' });
  const [loading, setLoading] = useState(true);

  const fetchEvents = useCallback((showLoading = false) => {
    if (showLoading) setLoading(true);
    getLiveEvents(200)
      .then(res => setEvents(res.data.events || []))
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      fetchEvents(false);
      getLogSources().then(res => setSources(res.data.sources || {})).catch(() => {});
    }, 0);
    const interval = setInterval(() => fetchEvents(false), 10000);
    return () => {
      clearTimeout(timer);
      clearInterval(interval);
    };
  }, [fetchEvents]);

  const filtered = events.filter(e => {
    if (filter.severity && e.severity !== filter.severity) return false;
    if (filter.source && e.source !== filter.source) return false;
    return true;
  });

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-2">
            <Activity size={22} className="text-cyan-400" />
            Live Events
          </h1>
          <p className="text-sm text-gray-400 mt-1">Real-time event feed from all IT/OT sources</p>
        </div>
        <button onClick={() => fetchEvents(true)}
          className="flex items-center gap-2 px-3 py-2 rounded-lg bg-gray-800 text-gray-300 hover:bg-gray-700 text-sm transition">
          <RefreshCw size={14} className={loading ? 'animate-spin' : ''} /> Refresh
        </button>
      </div>

      {/* Filters */}
      <div className={`${GLASS} p-4 flex flex-wrap gap-3 items-center`}>
        <Filter size={14} className="text-gray-500" />
        <select value={filter.severity} onChange={e => setFilter(f => ({ ...f, severity: e.target.value }))}
          className="bg-gray-800 text-gray-300 text-sm rounded-lg px-3 py-1.5 border border-gray-700 focus:border-cyan-500 focus:outline-none">
          <option value="">All Severities</option>
          {['critical', 'high', 'medium', 'low', 'info'].map(s =>
            <option key={s} value={s}>{s}</option>
          )}
        </select>
        <select value={filter.source} onChange={e => setFilter(f => ({ ...f, source: e.target.value }))}
          className="bg-gray-800 text-gray-300 text-sm rounded-lg px-3 py-1.5 border border-gray-700 focus:border-cyan-500 focus:outline-none">
          <option value="">All Sources</option>
          {Object.keys(sources).sort().map(s =>
            <option key={s} value={s}>{s.replace(/_/g, ' ')}</option>
          )}
        </select>
        <span className="text-xs text-gray-500 ml-auto">{filtered.length} events</span>
      </div>

      {/* Event List */}
      <div className={`${GLASS} overflow-hidden`}>
        <div className="max-h-[calc(100vh-260px)] overflow-y-auto">
          <table className="w-full text-sm">
            <thead className="sticky top-0 bg-gray-900/90 backdrop-blur z-10">
              <tr className="text-gray-500 text-xs border-b border-gray-800">
                <th className="text-left py-2.5 px-3">Timestamp</th>
                <th className="text-left py-2.5 px-3">Source</th>
                <th className="text-left py-2.5 px-3">Severity</th>
                <th className="text-left py-2.5 px-3">Event Type</th>
                <th className="text-left py-2.5 px-3">Asset</th>
                <th className="text-left py-2.5 px-3">User</th>
                <th className="text-left py-2.5 px-3">Message</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((event, i) => (
                <tr key={i} className="border-b border-gray-800/30 hover:bg-gray-800/20 transition-colors">
                  <td className="py-2 px-3 text-xs text-gray-500 font-mono whitespace-nowrap">
                    {event.timestamp?.slice(11, 19)}
                  </td>
                  <td className="py-2 px-3">
                    <span className="px-1.5 py-0.5 rounded text-xs font-medium bg-gray-800 text-gray-300">
                      {event.source?.replace(/_/g, ' ')}
                    </span>
                  </td>
                  <td className="py-2 px-3"><SeverityBadge severity={event.severity} /></td>
                  <td className="py-2 px-3 text-xs text-gray-400 font-mono">{event.event_type}</td>
                  <td className="py-2 px-3 text-xs text-cyan-400">{event.asset || '—'}</td>
                  <td className="py-2 px-3 text-xs text-gray-400">{event.username || '—'}</td>
                  <td className="py-2 px-3 text-xs text-gray-400 max-w-md truncate">{event.message}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
