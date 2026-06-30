import { BrowserRouter, Routes, Route } from 'react-router-dom';
import Layout from './components/Layout';
import Overview from './pages/Overview';
import LiveEvents from './pages/LiveEvents';
import AttackTimeline from './pages/AttackTimeline';
import AttackGraph from './pages/AttackGraph';
import Incidents from './pages/Incidents';
import AIPredictions from './pages/AIPredictions';
import RiskHeatmap from './pages/RiskHeatmap';
import RaspAlerts from './pages/RaspAlerts';
import Search from './pages/Search';

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Layout />}>
          <Route index element={<Overview />} />
          <Route path="events" element={<LiveEvents />} />
          <Route path="timeline" element={<AttackTimeline />} />
          <Route path="graph" element={<AttackGraph />} />
          <Route path="incidents" element={<Incidents />} />
          <Route path="predictions" element={<AIPredictions />} />
          <Route path="heatmap" element={<RiskHeatmap />} />
          <Route path="rasp" element={<RaspAlerts />} />
          <Route path="search" element={<Search />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}
