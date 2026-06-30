/**
 * Search Page - Cross-entity search across logs, incidents, assets, and RASP alerts
 */

import { useState } from 'react';
import { globalSearch } from '../api';
import { SeverityBadge } from './Overview';
import { Search as SearchIcon, Loader2, FileText, AlertTriangle, Server, Shield } from 'lucide-react';

const GLASS = 'bg-gray-900/50 backdrop-blur-sm border border-gray-800/50 rounded-xl';

export default function Search() {
  const [query, setQuery] = useState('');
  const [results, setResults] = useState(null);
  const [loading, setLoading] = useState(false);

  const handleSearch = async (e) => {
    e.preventDefault();
    if (query.length < 2) return;
    setLoading(true);
    try {
      const { data } = await globalSearch(query);
      setResults(data);
    } catch {
      setResults(null);
    }
    setLoading(false);
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-white flex items-center gap-2">
          <SearchIcon size={22} className="text-cyan-400" />
          Global Search
        </h1>
        <p className="text-sm text-gray-400 mt-1">
          Search across logs, incidents, assets, and RASP alerts
        </p>
      </div>

      {/* Search Bar */}
      <form onSubmit={handleSearch} className="flex gap-3">
        <div className="relative flex-1">
          <SearchIcon size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
          <input
            type="text"
            value={query}
            onChange={e => setQuery(e.target.value)}
            placeholder="Search for IPs, usernames, assets, events, attack types..."
            className="w-full pl-10 pr-4 py-3 rounded-xl bg-gray-800/50 border border-gray-700 text-gray-200 text-sm placeholder-gray-600 focus:border-cyan-500 focus:outline-none focus:ring-1 focus:ring-cyan-500/30 transition"
          />
        </div>
        <button type="submit" disabled={loading || query.length < 2}
          className="px-6 py-3 rounded-xl bg-gradient-to-r from-cyan-600 to-blue-600 text-white text-sm font-medium hover:from-cyan-500 hover:to-blue-500 disabled:opacity-50 transition flex items-center gap-2">
          {loading ? <Loader2 size={14} className="animate-spin" /> : <SearchIcon size={14} />}
          Search
        </button>
      </form>

      {/* Search Suggestions */}
      {!results && (
        <div className={`${GLASS} p-6 text-center`}>
          <p className="text-gray-500 text-sm mb-3">Try searching for:</p>
          <div className="flex flex-wrap justify-center gap-2">
            {['PLC', 'vpn_auth', 'j.sharma', 'sql_injection', 'SCADA', '10.100.2.101', 'ransomware', 'firewall'].map(term => (
              <button key={term} onClick={() => { setQuery(term); }}
                className="px-3 py-1.5 rounded-lg bg-gray-800 text-gray-400 text-xs hover:bg-gray-700 hover:text-gray-300 transition">
                {term}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Results */}
      {results && (
        <div className="space-y-5">
          <p className="text-sm text-gray-400">
            Found <span className="text-cyan-400 font-bold">{results.total_results}</span> results for "<span className="text-white">{results.query}</span>"
          </p>

          {/* Logs */}
          {results.results?.logs?.length > 0 && (
            <div className={GLASS}>
              <div className="px-4 py-3 border-b border-gray-800 flex items-center gap-2">
                <FileText size={14} className="text-blue-400" />
                <h3 className="text-sm font-medium text-gray-300">Logs ({results.results.logs.length})</h3>
              </div>
              <div className="max-h-60 overflow-y-auto">
                {results.results.logs.map((log, i) => (
                  <div key={i} className="px-4 py-2 border-b border-gray-800/30 hover:bg-gray-800/20 text-xs flex gap-3">
                    <span className="text-gray-600 font-mono w-16 flex-shrink-0">{log.timestamp?.slice(11, 19)}</span>
                    <SeverityBadge severity={log.severity} />
                    <span className="text-gray-400 truncate">{log.message}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Incidents */}
          {results.results?.incidents?.length > 0 && (
            <div className={GLASS}>
              <div className="px-4 py-3 border-b border-gray-800 flex items-center gap-2">
                <AlertTriangle size={14} className="text-red-400" />
                <h3 className="text-sm font-medium text-gray-300">Incidents ({results.results.incidents.length})</h3>
              </div>
              {results.results.incidents.map((inc, i) => (
                <div key={i} className="px-4 py-3 border-b border-gray-800/30 hover:bg-gray-800/20">
                  <div className="flex items-center gap-2 mb-1">
                    <SeverityBadge severity={inc.severity} />
                    <span className="text-sm text-gray-200">{inc.title}</span>
                  </div>
                  <p className="text-xs text-gray-500 truncate">{inc.description?.slice(0, 150)}</p>
                </div>
              ))}
            </div>
          )}

          {/* Assets */}
          {results.results?.assets?.length > 0 && (
            <div className={GLASS}>
              <div className="px-4 py-3 border-b border-gray-800 flex items-center gap-2">
                <Server size={14} className="text-cyan-400" />
                <h3 className="text-sm font-medium text-gray-300">Assets ({results.results.assets.length})</h3>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 p-3">
                {results.results.assets.map((asset, i) => (
                  <div key={i} className="flex items-center gap-3 p-2 bg-gray-800/30 rounded-lg">
                    <span className="text-sm font-medium text-cyan-400">{asset.hostname}</span>
                    <span className="text-xs text-gray-500">{asset.ip_address}</span>
                    <span className="text-xs text-gray-600 capitalize">{asset.asset_type?.replace(/_/g, ' ')}</span>
                    <span className={`text-xs px-1.5 py-0.5 rounded ${asset.zone === 'OT' ? 'bg-red-500/10 text-red-400' : 'bg-blue-500/10 text-blue-400'}`}>
                      {asset.zone}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* RASP */}
          {results.results?.rasp_alerts?.length > 0 && (
            <div className={GLASS}>
              <div className="px-4 py-3 border-b border-gray-800 flex items-center gap-2">
                <Shield size={14} className="text-orange-400" />
                <h3 className="text-sm font-medium text-gray-300">RASP Alerts ({results.results.rasp_alerts.length})</h3>
              </div>
              {results.results.rasp_alerts.map((alert, i) => (
                <div key={i} className="px-4 py-2 border-b border-gray-800/30 hover:bg-gray-800/20 text-xs flex gap-3 items-center">
                  <SeverityBadge severity={alert.severity} />
                  <span className="text-red-400">{alert.attack_type?.replace(/_/g, ' ')}</span>
                  <span className="text-gray-500">{alert.target_endpoint}</span>
                  <span className="text-gray-600 font-mono truncate">{alert.payload}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
