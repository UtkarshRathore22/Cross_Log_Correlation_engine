/**
 * Risk Heatmap Page - Asset risk visualization by zone
 */

import { useEffect, useState } from 'react';
import { getRiskHeatmap } from '../api';
import { Flame } from 'lucide-react';

const GLASS = 'bg-gray-900/50 backdrop-blur-sm border border-gray-800/50 rounded-xl';

function getRiskColor(score) {
  if (score >= 75) return { bg: 'bg-red-500/20', border: 'border-red-500/30', text: 'text-red-400', glow: 'shadow-red-500/10' };
  if (score >= 50) return { bg: 'bg-orange-500/20', border: 'border-orange-500/30', text: 'text-orange-400', glow: 'shadow-orange-500/10' };
  if (score >= 25) return { bg: 'bg-yellow-500/20', border: 'border-yellow-500/30', text: 'text-yellow-400', glow: 'shadow-yellow-500/10' };
  if (score > 0) return { bg: 'bg-green-500/10', border: 'border-green-500/20', text: 'text-green-400', glow: '' };
  return { bg: 'bg-gray-800/30', border: 'border-gray-800', text: 'text-gray-600', glow: '' };
}

export default function RiskHeatmap() {
  const [heatmap, setHeatmap] = useState({});
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    getRiskHeatmap()
      .then(res => setHeatmap(res.data.heatmap || {}))
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  if (loading) return (
    <div className="flex items-center justify-center h-96">
      <div className="w-10 h-10 border-2 border-orange-500/30 border-t-orange-500 rounded-full animate-spin" />
    </div>
  );

  const zones = Object.entries(heatmap);

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-white flex items-center gap-2">
          <Flame size={22} className="text-orange-400" />
          Asset Risk Heatmap
        </h1>
        <p className="text-sm text-gray-400 mt-1">
          Visual risk assessment of all IT and OT assets by zone
        </p>
      </div>

      {/* Risk Legend */}
      <div className={`${GLASS} p-3 flex flex-wrap gap-4 text-xs`}>
        <span className="text-gray-500 font-medium">Risk Level:</span>
        <span className="flex items-center gap-1.5">
          <span className="w-4 h-4 rounded bg-red-500/30 border border-red-500/30" />
          <span className="text-gray-400">Critical (75+)</span>
        </span>
        <span className="flex items-center gap-1.5">
          <span className="w-4 h-4 rounded bg-orange-500/30 border border-orange-500/30" />
          <span className="text-gray-400">High (50-74)</span>
        </span>
        <span className="flex items-center gap-1.5">
          <span className="w-4 h-4 rounded bg-yellow-500/30 border border-yellow-500/30" />
          <span className="text-gray-400">Medium (25-49)</span>
        </span>
        <span className="flex items-center gap-1.5">
          <span className="w-4 h-4 rounded bg-green-500/20 border border-green-500/20" />
          <span className="text-gray-400">Low (1-24)</span>
        </span>
        <span className="flex items-center gap-1.5">
          <span className="w-4 h-4 rounded bg-gray-800 border border-gray-700" />
          <span className="text-gray-400">Safe (0)</span>
        </span>
      </div>

      {/* Zones */}
      {zones.map(([zone, assets]) => {
        const sorted = [...assets].sort((a, b) => b.risk_score - a.risk_score);
        const zoneRisk = sorted.length ? (sorted.reduce((s, a) => s + a.risk_score, 0) / sorted.length).toFixed(1) : 0;
        const zoneColor = zone === 'OT' ? 'text-red-400 border-red-500/30' : zone === 'DMZ' ? 'text-yellow-400 border-yellow-500/30' : 'text-blue-400 border-blue-500/30';

        return (
          <div key={zone}>
            <div className="flex items-center gap-3 mb-3">
              <span className={`px-3 py-1 rounded-lg text-sm font-bold border ${zoneColor}`}>{zone} Zone</span>
              <span className="text-xs text-gray-500">{sorted.length} assets · Avg Risk: {zoneRisk}</span>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-5 xl:grid-cols-6 gap-3">
              {sorted.map((asset, i) => {
                const risk = getRiskColor(asset.risk_score);
                return (
                  <div key={i}
                    className={`relative rounded-xl border p-3 transition-all hover:scale-105 ${risk.bg} ${risk.border} ${risk.glow} ${asset.risk_score > 50 ? 'shadow-lg' : ''}`}
                  >
                    {asset.risk_score >= 75 && (
                      <div className="absolute -top-1 -right-1 w-3 h-3 rounded-full bg-red-500 animate-pulse" />
                    )}
                    <p className="text-xs font-bold text-gray-200 truncate">{asset.hostname}</p>
                    <p className="text-[10px] text-gray-500 mt-0.5 capitalize">{asset.asset_type?.replace(/_/g, ' ')}</p>
                    <p className={`text-lg font-bold mt-1 ${risk.text}`}>{asset.risk_score}</p>
                    <div className="w-full h-1 bg-gray-800 rounded-full mt-1 overflow-hidden">
                      <div className="h-full rounded-full transition-all" style={{
                        width: `${asset.risk_score}%`,
                        backgroundColor: asset.risk_score >= 75 ? '#ef4444' : asset.risk_score >= 50 ? '#f97316' : asset.risk_score >= 25 ? '#eab308' : '#22c55e',
                      }} />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        );
      })}
    </div>
  );
}
