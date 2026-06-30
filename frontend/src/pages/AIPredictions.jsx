/**
 * AI Predictions Page - ML threat prediction visualization
 */

import { useEffect, useState } from 'react';
import { getPredictions, getPredictionSummary, retrainModel } from '../api';
import { Brain, AlertCircle, RefreshCw } from 'lucide-react';
import {
  Tooltip, ResponsiveContainer,
  RadarChart, PolarGrid, PolarAngleAxis, Radar, PieChart, Pie, Cell, Legend
} from 'recharts';

const GLASS = 'bg-gray-900/50 backdrop-blur-sm border border-gray-800/50 rounded-xl';

const TECH_COLORS = {
  lateral_movement: '#3b82f6', privilege_escalation: '#8b5cf6',
  plc_modification: '#ef4444', persistence: '#f97316',
  exfiltration: '#eab308', impact: '#dc2626',
  reconnaissance: '#06b6d4', command_and_control: '#ec4899',
};

export default function AIPredictions() {
  const [predictions, setPredictions] = useState([]);
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [retraining, setRetraining] = useState(false);
  const [message, setMessage] = useState(null);

  const loadData = () => {
    return Promise.all([
      getPredictions().then(r => r.data),
      getPredictionSummary().then(r => r.data),
    ])
      .then(([pred, sum]) => {
        setPredictions(pred.predictions || []);
        setSummary(sum.summary || {});
      })
      .catch((err) => console.error(err));
  };

  useEffect(() => {
    loadData().finally(() => setLoading(false));
  }, []);

  const handleRetrain = async () => {
    setRetraining(true);
    setMessage(null);
    try {
      const res = await retrainModel();
      await loadData();
      setMessage({
        type: 'success',
        text: `Model trained successfully! Sequences: ${res.data.sequences}. Train Acc: ${(res.data.train_accuracy * 100).toFixed(1)}%, Test Acc: ${(res.data.test_accuracy * 100).toFixed(1)}%.`
      });
    } catch (err) {
      console.error(err);
      setMessage({
        type: 'error',
        text: `Retraining failed: ${err.response?.data?.detail || err.message}`
      });
    } finally {
      setRetraining(false);
      setTimeout(() => setMessage(null), 8000);
    }
  };

  if (loading) return (
    <div className="flex items-center justify-center h-96">
      <div className="w-10 h-10 border-2 border-emerald-500/30 border-t-emerald-500 rounded-full animate-spin" />
    </div>
  );

  const techDist = Object.entries(summary?.technique_distribution || {}).map(
    ([name, count]) => ({ name: name.replace(/_/g, ' '), count, fill: TECH_COLORS[name] || '#6b7280' })
  );

  // Average prediction probabilities across all predictions
  const avgPredictions = {};
  predictions.forEach(p => {
    Object.entries(p.predictions || {}).forEach(([tech, prob]) => {
      if (!avgPredictions[tech]) avgPredictions[tech] = [];
      avgPredictions[tech].push(prob);
    });
  });
  const radarData = Object.entries(avgPredictions).map(([tech, probs]) => ({
    technique: tech.replace(/_/g, ' '),
    probability: +(probs.reduce((a, b) => a + b, 0) / probs.length * 100).toFixed(1),
  }));

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between flex-wrap gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-2">
            <Brain size={22} className="text-emerald-400" />
            AI Threat Predictions
          </h1>
          <p className="text-sm text-gray-400 mt-1">
            Machine learning-powered attack technique prediction using Random Forest & Isolation Forest
          </p>
        </div>
        <button
          onClick={handleRetrain}
          disabled={retraining}
          className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 disabled:bg-emerald-800/40 text-white rounded-lg text-sm font-semibold transition-all duration-200 flex items-center gap-2 shadow-lg shadow-emerald-900/20 active:scale-95 cursor-pointer disabled:cursor-not-allowed"
        >
          {retraining ? (
            <>
              <RefreshCw size={16} className="animate-spin" />
              Retraining...
            </>
          ) : (
            <>
              <Brain size={16} />
              Retrain Model
            </>
          )}
        </button>
      </div>

      {message && (
        <div className={`p-4 rounded-lg border text-sm transition-all duration-300 ${
          message.type === 'success'
            ? 'bg-emerald-950/30 border-emerald-800/50 text-emerald-400'
            : 'bg-red-950/30 border-red-800/50 text-red-400'
        }`}>
          {message.text}
        </div>
      )}

      {/* Stats */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className={`${GLASS} p-4`}>
          <p className="text-xs text-gray-500">Total Predictions</p>
          <p className="text-2xl font-bold text-white">{summary?.total_predictions || 0}</p>
        </div>
        <div className={`${GLASS} p-4`}>
          <p className="text-xs text-gray-500">Avg Confidence</p>
          <p className="text-2xl font-bold text-emerald-400">{((summary?.average_confidence || 0) * 100).toFixed(1)}%</p>
        </div>
        <div className={`${GLASS} p-4`}>
          <p className="text-xs text-gray-500">Anomalies Detected</p>
          <p className="text-2xl font-bold text-red-400">{summary?.anomaly_count || 0}</p>
        </div>
        <div className={`${GLASS} p-4`}>
          <p className="text-xs text-gray-500">Model Version</p>
          <p className="text-2xl font-bold text-cyan-400">v1.0</p>
        </div>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Technique Distribution */}
        <div className={`${GLASS} p-5`}>
          <h3 className="text-sm font-semibold text-gray-300 mb-4">Top Predicted Techniques</h3>
          <ResponsiveContainer width="100%" height={280}>
            <PieChart>
              <Pie data={techDist} cx="50%" cy="50%" innerRadius={60} outerRadius={100}
                dataKey="count" stroke="none" paddingAngle={3}>
                {techDist.map((entry, i) => (
                  <Cell key={i} fill={entry.fill} />
                ))}
              </Pie>
              <Tooltip contentStyle={{ background: '#1f2937', border: '1px solid #374151', borderRadius: '8px', fontSize: '12px' }}
                itemStyle={{ color: '#e5e7eb' }} />
              <Legend formatter={(val) => <span className="text-xs text-gray-400">{val}</span>} />
            </PieChart>
          </ResponsiveContainer>
        </div>

        {/* Radar Chart */}
        <div className={`${GLASS} p-5`}>
          <h3 className="text-sm font-semibold text-gray-300 mb-4">Average Prediction Probabilities</h3>
          <ResponsiveContainer width="100%" height={280}>
            <RadarChart data={radarData}>
              <PolarGrid stroke="#374151" />
              <PolarAngleAxis dataKey="technique" tick={{ fill: '#9ca3af', fontSize: 9 }} />
              <Radar dataKey="probability" stroke="#10b981" fill="#10b981" fillOpacity={0.15} strokeWidth={2} />
              <Tooltip contentStyle={{ background: '#1f2937', border: '1px solid #374151', borderRadius: '8px', fontSize: '12px' }}
                itemStyle={{ color: '#e5e7eb' }} />
            </RadarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Prediction Details */}
      <div className={`${GLASS} p-5`}>
        <h3 className="text-sm font-semibold text-gray-300 mb-4">Individual Predictions</h3>
        <div className="space-y-3">
          {predictions.map((pred, i) => (
            <div key={i} className="bg-gray-800/30 rounded-lg p-4 hover:bg-gray-800/50 transition">
              <div className="flex items-center justify-between mb-2">
                <div className="flex items-center gap-2">
                  <span className="px-2 py-0.5 rounded text-xs font-bold"
                    style={{ backgroundColor: (TECH_COLORS[pred.top_prediction] || '#6b7280') + '20',
                             color: TECH_COLORS[pred.top_prediction] || '#6b7280' }}>
                    {pred.top_prediction?.replace(/_/g, ' ')}
                  </span>
                  <span className="text-xs text-gray-500">
                    Confidence: <span className="text-emerald-400">{(pred.confidence * 100).toFixed(1)}%</span>
                  </span>
                  {pred.is_anomaly && (
                    <span className="flex items-center gap-1 text-xs text-red-400">
                      <AlertCircle size={10} /> Anomaly
                    </span>
                  )}
                </div>
                <span className="text-[10px] text-gray-600 font-mono">{pred.timestamp?.slice(11, 19)}</span>
              </div>
              {/* Probability bars */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-2 mt-2">
                {Object.entries(pred.predictions || {})
                  .sort((a, b) => b[1] - a[1])
                  .map(([tech, prob]) => (
                    <div key={tech} className="flex items-center gap-1.5">
                      <div className="w-12 h-1 bg-gray-800 rounded-full overflow-hidden">
                        <div className="h-full rounded-full" style={{
                          width: `${prob * 100}%`,
                          backgroundColor: TECH_COLORS[tech] || '#6b7280',
                        }} />
                      </div>
                      <span className="text-[9px] text-gray-500 truncate">{tech.replace(/_/g, ' ')}</span>
                    </div>
                  ))}
              </div>
              {pred.recommended_action && (
                <p className="text-xs text-yellow-400/80 mt-2 leading-relaxed">💡 {pred.recommended_action}</p>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
