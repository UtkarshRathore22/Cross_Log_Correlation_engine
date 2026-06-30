/**
 * Incidents Page - Correlated incident management
 */

import { useEffect, useState } from 'react';
import { getIncidents, getIncidentDetail } from '../api';
import { SeverityBadge, RiskBar } from './Overview';
import { AlertTriangle, Eye, X } from 'lucide-react';

const GLASS = 'bg-gray-900/50 backdrop-blur-sm border border-gray-800/50 rounded-xl';

export default function Incidents() {
  const [incidents, setIncidents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState(null);
  const [detail, setDetail] = useState(null);

  useEffect(() => {
    getIncidents({ limit: 100 })
      .then(res => setIncidents(res.data.incidents || []))
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  const openDetail = async (id) => {
    setSelected(id);
    try {
      const { data } = await getIncidentDetail(id);
      setDetail(data);
    } catch {
      setDetail(null);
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
          <AlertTriangle size={22} className="text-red-400" />
          Correlated Incidents
        </h1>
        <p className="text-sm text-gray-400 mt-1">
          {incidents.length} security incidents detected by the correlation engine
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        {/* Incident List */}
        <div className="xl:col-span-2 space-y-3">
          {incidents.map((inc, i) => (
            <div key={i} className={`${GLASS} p-4 hover:border-gray-700 transition cursor-pointer`}
              onClick={() => openDetail(inc.id)}>
              <div className="flex items-start justify-between mb-2">
                <div className="flex items-center gap-2 min-w-0">
                  <SeverityBadge severity={inc.severity} />
                  <h3 className="text-sm font-medium text-gray-200 truncate">{inc.title}</h3>
                </div>
                <Eye size={14} className="text-gray-600 flex-shrink-0" />
              </div>
              <div className="flex flex-wrap gap-4 text-xs text-gray-500 mt-2">
                <span>Risk: <RiskBar score={inc.risk_score} /></span>
                <span>Events: {inc.event_count}</span>
                <span>Status: {inc.status}</span>
                {inc.scenario_type && <span className="text-cyan-500">{inc.scenario_type}</span>}
              </div>
              {inc.affected_assets && (
                <div className="flex flex-wrap gap-1 mt-2">
                  {inc.affected_assets.slice(0, 5).map((a, j) => (
                    <span key={j} className="px-1.5 py-0.5 rounded text-[10px] bg-gray-800 text-gray-400">{a}</span>
                  ))}
                  {inc.affected_assets.length > 5 && (
                    <span className="text-[10px] text-gray-600">+{inc.affected_assets.length - 5} more</span>
                  )}
                </div>
              )}
            </div>
          ))}
        </div>

        {/* Detail Panel */}
        <div className="xl:col-span-1">
          {selected && detail ? (
            <div className={`${GLASS} p-5 sticky top-6`}>
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-sm font-bold text-white">Incident Detail</h3>
                <button onClick={() => { setSelected(null); setDetail(null); }}
                  className="text-gray-500 hover:text-gray-300"><X size={16} /></button>
              </div>

              <div className="space-y-4 text-sm">
                <div>
                  <span className="text-gray-500 text-xs">Title</span>
                  <p className="text-gray-200">{detail.incident?.title}</p>
                </div>

                <div className="flex gap-3">
                  <div>
                    <span className="text-gray-500 text-xs">Severity</span>
                    <div className="mt-1"><SeverityBadge severity={detail.incident?.severity} /></div>
                  </div>
                  <div>
                    <span className="text-gray-500 text-xs">Risk Score</span>
                    <p className="text-white font-bold text-lg">{detail.incident?.risk_score}</p>
                  </div>
                </div>

                {detail.incident?.affected_users?.length > 0 && (
                  <div>
                    <span className="text-gray-500 text-xs">Affected Users</span>
                    <div className="flex flex-wrap gap-1 mt-1">
                      {detail.incident.affected_users.map((u, i) => (
                        <span key={i} className="px-2 py-0.5 rounded bg-purple-500/10 text-purple-400 text-xs border border-purple-500/20">{u}</span>
                      ))}
                    </div>
                  </div>
                )}

                {detail.incident?.attack_techniques?.length > 0 && (
                  <div>
                    <span className="text-gray-500 text-xs">Attack Techniques</span>
                    <div className="flex flex-wrap gap-1 mt-1">
                      {detail.incident.attack_techniques.map((t, i) => (
                        <span key={i} className="px-2 py-0.5 rounded bg-red-500/10 text-red-400 text-xs border border-red-500/20">
                          {t.replace(/_/g, ' ')}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {detail.incident?.predicted_next_step && (
                  <div>
                    <span className="text-gray-500 text-xs">Predicted Next Step</span>
                    <p className="text-yellow-400 text-xs mt-1 leading-relaxed">{detail.incident.predicted_next_step}</p>
                  </div>
                )}

                {detail.prediction && (
                  <div>
                    <span className="text-gray-500 text-xs">AI Prediction</span>
                    <div className="mt-1 space-y-1">
                      {Object.entries(detail.prediction.predictions || {})
                        .sort((a, b) => b[1] - a[1])
                        .slice(0, 5)
                        .map(([tech, prob]) => (
                          <div key={tech} className="flex items-center gap-2">
                            <div className="w-20 h-1.5 bg-gray-800 rounded-full overflow-hidden">
                              <div className="h-full bg-emerald-500 rounded-full" style={{ width: `${prob * 100}%` }} />
                            </div>
                            <span className="text-[10px] text-gray-400">{tech.replace(/_/g, ' ')}</span>
                            <span className="text-[10px] text-emerald-400 ml-auto">{(prob * 100).toFixed(1)}%</span>
                          </div>
                        ))}
                    </div>
                  </div>
                )}

                {/* Timeline preview */}
                {detail.incident?.events?.length > 0 && (
                  <div>
                    <span className="text-gray-500 text-xs">Event Timeline ({detail.incident.events.length} events)</span>
                    <div className="mt-2 max-h-60 overflow-y-auto space-y-1">
                      {detail.incident.events.slice(0, 10).map((ev, i) => (
                        <div key={i} className="text-[10px] py-1 px-2 bg-gray-800/50 rounded flex gap-2">
                          <span className="text-gray-600 font-mono">{ev.timestamp?.slice(11, 19)}</span>
                          <span className="text-gray-400 truncate">{ev.message?.slice(0, 80)}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          ) : (
            <div className={`${GLASS} p-8 text-center text-gray-500 text-sm`}>
              Select an incident to view details
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
