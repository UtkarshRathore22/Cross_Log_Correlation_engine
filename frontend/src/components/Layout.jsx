/**
 * ONGC Cybersecurity Platform - Layout Component
 * =================================================
 * Main application shell with sidebar navigation and dark theme.
 */

import { NavLink, Outlet } from 'react-router-dom';
import {
  LayoutDashboard, Activity, Clock, GitBranch, AlertTriangle,
  Brain, Flame, Shield, Search, ChevronLeft, ChevronRight, Zap
} from 'lucide-react';
import { useState } from 'react';

const navItems = [
  { path: '/', label: 'Overview', icon: LayoutDashboard },
  { path: '/events', label: 'Live Events', icon: Activity },
  { path: '/timeline', label: 'Attack Timeline', icon: Clock },
  { path: '/graph', label: 'Attack Graph', icon: GitBranch },
  { path: '/incidents', label: 'Incidents', icon: AlertTriangle },
  { path: '/predictions', label: 'AI Predictions', icon: Brain },
  { path: '/heatmap', label: 'Risk Heatmap', icon: Flame },
  { path: '/rasp', label: 'RASP Alerts', icon: Shield },
  { path: '/search', label: 'Search', icon: Search },
];

export default function Layout() {
  const [collapsed, setCollapsed] = useState(false);

  return (
    <div className="flex h-screen bg-[#0a0e1a] text-gray-100 overflow-hidden">
      {/* Sidebar */}
      <aside
        className={`${collapsed ? 'w-16' : 'w-60'} flex flex-col border-r border-gray-800/50 bg-[#0d1117] transition-all duration-300 ease-in-out`}
      >
        {/* Logo */}
        <div className="flex items-center gap-3 px-4 py-5 border-b border-gray-800/50">
          <div className="flex items-center justify-center w-9 h-9 rounded-lg bg-gradient-to-br from-cyan-500 to-blue-600 shadow-lg shadow-cyan-500/20">
            <Zap size={20} className="text-white" />
          </div>
          {!collapsed && (
            <div className="overflow-hidden">
              <h1 className="text-sm font-bold tracking-wide text-white">ONGC</h1>
              <p className="text-[10px] text-cyan-400 tracking-wider">CYBER DEFENSE</p>
            </div>
          )}
        </div>

        {/* Navigation */}
        <nav className="flex-1 py-4 space-y-1 px-2 overflow-y-auto">
          {navItems.map(({ path, label, icon: Icon }) => (
            <NavLink
              key={path}
              to={path}
              end={path === '/'}
              className={({ isActive }) =>
                `flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-all duration-200
                ${isActive
                  ? 'bg-cyan-500/10 text-cyan-400 shadow-sm shadow-cyan-500/5 border border-cyan-500/20'
                  : 'text-gray-400 hover:text-gray-200 hover:bg-gray-800/50 border border-transparent'
                }`
              }
            >
              <Icon size={18} className="flex-shrink-0" />
              {!collapsed && <span>{label}</span>}
            </NavLink>
          ))}
        </nav>

        {/* Collapse toggle */}
        <button
          onClick={() => setCollapsed(!collapsed)}
          className="flex items-center justify-center py-3 border-t border-gray-800/50 text-gray-500 hover:text-gray-300 transition"
        >
          {collapsed ? <ChevronRight size={16} /> : <ChevronLeft size={16} />}
        </button>
      </aside>

      {/* Main Content */}
      <main className="flex-1 overflow-y-auto">
        <div className="p-6">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
