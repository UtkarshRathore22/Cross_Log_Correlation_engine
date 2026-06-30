/**
 * ONGC Cybersecurity Platform - API Service
 * ===========================================
 * Axios-based API client for communicating with the FastAPI backend.
 */

import axios from 'axios';

const API_BASE = '/api/v1';

const api = axios.create({
  baseURL: API_BASE,
  timeout: 30000,
  headers: { 'Content-Type': 'application/json' },
});

// Dashboard
export const getDashboard = () => api.get('/dashboard');

// Logs
export const getLogs = (params = {}) => api.get('/logs', { params });
export const getLogSources = () => api.get('/logs/sources');
export const getLogStats = () => api.get('/logs/stats');

// Events
export const getLiveEvents = (limit = 50) => api.get('/events', { params: { limit } });
export const getEventTimeline = (hours = 24) => api.get('/events/timeline', { params: { hours } });

// Incidents
export const getIncidents = (params = {}) => api.get('/incidents', { params });
export const getIncidentDetail = (id) => api.get(`/incidents/${id}`);
export const getIncidentTimeline = (id) => api.get(`/incidents/${id}/timeline`);

// Correlations
export const getCorrelations = () => api.get('/correlations');
export const runCorrelation = () => api.post('/correlations/run');

// Predictions
export const getPredictions = () => api.get('/predictions');
export const getPredictionSummary = () => api.get('/predictions/summary');
export const retrainModel = (datasetPath) => api.post('/predictions/train', null, { params: datasetPath ? { dataset_path: datasetPath } : {} });

// Assets
export const getAssets = (params = {}) => api.get('/assets', { params });
export const getAssetDetail = (hostname) => api.get(`/assets/${hostname}`);
export const getRiskHeatmap = () => api.get('/assets/risk-heatmap');

// Attack Graph
export const getAttackGraph = () => api.get('/attack_graph');
export const getScenarioGraph = (id) => api.get(`/attack_graph/scenario/${id}`);
export const getNetworkTopology = () => api.get('/attack_graph/topology');

// RASP
export const getRaspAlerts = (params = {}) => api.get('/rasp', { params });
export const getRaspStats = () => api.get('/rasp/stats');

// Search
export const globalSearch = (q) => api.get('/search', { params: { q } });

// Simulation
export const simulateRandom = (count = 10) => api.post(`/simulate/random?count=${count}`);
export const simulateScenario = (name) => api.post(`/simulate/scenario/${name}`);
export const listScenarios = () => api.get('/simulate/scenarios');

export default api;
