/**
 * Attack Timeline Page - Visual event timeline for incidents
 */

import { useEffect, useState } from 'react';
import { getIncidents } from '../api';
import { SeverityBadge } from './Overview';
import { Clock, ChevronDown, ChevronRight } from 'lucide-react';

const GLASS = 'bg-gray-900/50 backdrop-blur-sm border border-gray-800/50 rounded-xl';

const SOURCE_COLORS = {
  vpn: '#06b6d4', firewall: '#f97316', windows_event: '#3b82f6',
  active_directory: '#8b5cf6', linux_auth: '#22c55e', web_server: '#ec4899',
  database: '#14b8a6', rasp: '#ef4444', scada: '#f59e0b', historian: '#6366f1',
  hmi: '#a855f7', engineering_workstation: '#d946ef', plc: '#dc2626',
  iec104: '#0891b2', modbus: '#059669', mms: '#7c3aed', ot_ids: '#e11d48',
};

export default function AttackTimeline() {
  const [incidents, setIncidents] = useState([]);
  const [expanded, setExpanded] = useState({});
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    getIncidents({ limit: 50 })
      .then(res => {
        const incs = res.data.incidents || [];
        setIncidents(incs);
        // Auto-expand the first incident to show timeline
        if (incs.length > 0) setExpanded({ 0: true });
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  // For each incident we need full detail to get events
  const [detailCache, setDetailCache] = useState({});
  const loadDetail = async (id, index) => {
    setExpanded(e => ({ ...e, [index]: !e[index] }));
    if (!detailCache[id]) {
      try {
        const { data } = await import('../api').then(m => m.getIncidentDetail(id));
        setDetailCache(c => ({ ...c, [id]: data }));
      } catch (err) {
        console.error("Failed to load incident detail:", err);
      }
    }
  };

  if (loading) return (
    <div className="flex items-center justify-center h-96">
      <div className="w-10 h-10 border-2 border-cyan-500/30 border-t-cyan-500 rounded-full animate-spin" />
    </div>
  );

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-white flex items-center gap-2">
          <Clock size={22} className="text-cyan-400" />
          Attack Timeline
        </h1>
        <p className="text-sm text-gray-400 mt-1">
          Chronological view of correlated attack events per incident
        </p>
      </div>

      {incidents.length === 0 ? (
        <div className={`${GLASS} p-10 text-center text-gray-500`}>No incidents to display</div>
      ) : (
        <div className="space-y-4">
          {incidents.map((inc, idx) => (
            <div key={idx} className={GLASS}>
              {/* Incident Header */}
              <button
                onClick={() => loadDetail(inc.id, idx)}
                className="w-full flex items-center justify-between p-4 text-left hover:bg-gray-800/30 transition rounded-xl"
              >
                <div className="flex items-center gap-3 min-w-0">
                  {expanded[idx] ? <ChevronDown size={16} className="text-cyan-400 flex-shrink-0" /> : <ChevronRight size={16} className="text-gray-500 flex-shrink-0" />}
                  <SeverityBadge severity={inc.severity} />
                  <span className="text-sm font-medium text-gray-200 truncate">{inc.title}</span>
                </div>
                <div className="flex items-center gap-4 flex-shrink-0">
                  <span className="text-xs text-gray-500">{inc.event_count} events</span>
                  <span className="text-xs text-gray-500">Risk: {inc.risk_score}</span>
                </div>
              </button>

              {/* Timeline */}
              {expanded[idx] && (
                <div className="px-4 pb-4">
                  <TimelineView detail={detailCache[inc.id]} />
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function TimelineView({ detail }) {
  const events = detail?.incident?.events || [];
  if (events.length === 0) {
    return <div className="text-sm text-gray-500 py-4 pl-8">Loading timeline...</div>;
  }

  const sorted = [...events].sort((a, b) => (a.timestamp || '').localeCompare(b.timestamp || ''));

  return (
    <div className="relative ml-6 border-l-2 border-gray-800 space-y-0">
      {sorted.map((event, i) => {
        const color = SOURCE_COLORS[event.source] || '#6b7280';
        return (
          <div key={i} className="relative pl-6 pb-4 group">
            {/* Dot */}
            <div
              className="absolute -left-[7px] top-1 w-3 h-3 rounded-full border-2 border-gray-900 transition-transform group-hover:scale-125"
              style={{ backgroundColor: color }}
            />
            {/* Content */}
            <div className="bg-gray-800/30 rounded-lg p-3 hover:bg-gray-800/50 transition">
              <div className="flex items-center gap-2 mb-1">
                <span className="text-[10px] text-gray-500 font-mono">{event.timestamp?.slice(11, 19)}</span>
                <span className="px-1.5 py-0.5 rounded text-[10px] font-medium" style={{ backgroundColor: color + '20', color }}>
                  {event.source?.replace(/_/g, ' ')}
                </span>
                <SeverityBadge severity={event.severity} />
              </div>
              <p className="text-sm text-gray-300">{event.message}</p>
              <div className="flex gap-4 mt-1">
                {event.asset && <span className="text-[10px] text-cyan-400">Asset: {event.asset}</span>}
                {event.username && <span className="text-[10px] text-gray-500">User: {event.username}</span>}
                {event.src_ip && <span className="text-[10px] text-gray-600">Src: {event.src_ip}</span>}
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
}
