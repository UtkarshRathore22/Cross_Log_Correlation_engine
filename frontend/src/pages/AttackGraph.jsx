/**
 * Attack Graph Page - Interactive force-directed graph visualization
 */

import { useEffect, useState, useCallback } from 'react';
import { getAttackGraph } from '../api';
import { GitBranch, ZoomIn, ZoomOut, Maximize2 } from 'lucide-react';

const GLASS = 'bg-gray-900/50 backdrop-blur-sm border border-gray-800/50 rounded-xl';

const NODE_COLORS = {
  user: '#8b5cf6',
  asset: '#06b6d4',
  event: '#f59e0b',
};

const SEVERITY_NODE_COLORS = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#eab308',
  info: '#3b82f6',
};

const ZONE_COLORS = {
  IT: '#3b82f6',
  OT: '#ef4444',
  DMZ: '#f59e0b',
};

export default function AttackGraph() {
  const [graphData, setGraphData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [transform, setTransform] = useState({ x: 0, y: 0, scale: 1 });
  const [nodes, setNodes] = useState([]);
  const [hoveredNode, setHoveredNode] = useState(null);

  const layoutGraph = useCallback((data) => {
    if (!data?.nodes) return;
    const width = 1200;
    const height = 700;
    const positioned = data.nodes.map((node, i) => {
      const angle = (2 * Math.PI * i) / data.nodes.length;
      const radius = Math.min(width, height) * 0.35;
      // Cluster by type
      let cx = width / 2, cy = height / 2;
      if (node.node_type === 'user') { cx -= 200; cy -= 100; }
      if (node.node_type === 'event') { cx += 50; }
      if (node.metadata?.zone === 'OT') { cy += 150; }
      if (node.metadata?.zone === 'IT') { cy -= 150; }

      return {
        ...node,
        x: cx + radius * Math.cos(angle) * 0.6 + (Math.random() - 0.5) * 100,
        y: cy + radius * Math.sin(angle) * 0.6 + (Math.random() - 0.5) * 100,
      };
    });
    setNodes(positioned);
  }, []);

  useEffect(() => {
    getAttackGraph()
      .then(res => {
        setGraphData(res.data);
        layoutGraph(res.data);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, [layoutGraph]);

  const getNodeColor = (node) => {
    if (node.node_type === 'event' && node.severity) {
      return SEVERITY_NODE_COLORS[node.severity] || NODE_COLORS.event;
    }
    if (node.metadata?.zone) {
      return ZONE_COLORS[node.metadata.zone] || NODE_COLORS[node.node_type];
    }
    return NODE_COLORS[node.node_type] || '#6b7280';
  };

  const getNodeSize = (node) => {
    if (node.node_type === 'user') return 12;
    if (node.node_type === 'asset') return 10;
    return 7;
  };

  if (loading) return (
    <div className="flex items-center justify-center h-96">
      <div className="w-10 h-10 border-2 border-cyan-500/30 border-t-cyan-500 rounded-full animate-spin" />
    </div>
  );

  const nodeMap = {};
  nodes.forEach(n => { nodeMap[n.id] = n; });

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-2">
            <GitBranch size={22} className="text-cyan-400" />
            Attack Graph
          </h1>
          <p className="text-sm text-gray-400 mt-1">
            Interactive attack path visualization — {nodes.length} nodes, {graphData?.edges?.length || 0} edges
          </p>
        </div>
        <div className="flex gap-2">
          <button onClick={() => setTransform(t => ({ ...t, scale: Math.min(t.scale + 0.2, 3) }))}
            className="p-2 rounded-lg bg-gray-800 text-gray-300 hover:bg-gray-700 transition"><ZoomIn size={16} /></button>
          <button onClick={() => setTransform(t => ({ ...t, scale: Math.max(t.scale - 0.2, 0.3) }))}
            className="p-2 rounded-lg bg-gray-800 text-gray-300 hover:bg-gray-700 transition"><ZoomOut size={16} /></button>
          <button onClick={() => setTransform({ x: 0, y: 0, scale: 1 })}
            className="p-2 rounded-lg bg-gray-800 text-gray-300 hover:bg-gray-700 transition"><Maximize2 size={16} /></button>
        </div>
      </div>

      {/* Legend */}
      <div className={`${GLASS} p-3 flex flex-wrap gap-4 text-xs`}>
        <span className="text-gray-500 font-medium">Legend:</span>
        {Object.entries(NODE_COLORS).map(([type, color]) => (
          <span key={type} className="flex items-center gap-1.5">
            <span className="w-3 h-3 rounded-full" style={{ backgroundColor: color }} />
            <span className="text-gray-400 capitalize">{type}</span>
          </span>
        ))}
        <span className="text-gray-600">|</span>
        {Object.entries(ZONE_COLORS).map(([zone, color]) => (
          <span key={zone} className="flex items-center gap-1.5">
            <span className="w-3 h-3 rounded border" style={{ borderColor: color, backgroundColor: color + '30' }} />
            <span className="text-gray-400">{zone} Zone</span>
          </span>
        ))}
      </div>

      {/* Graph SVG */}
      <div className={`${GLASS} overflow-hidden`} style={{ height: '600px' }}>
        <svg
          width="100%" height="100%"
          viewBox={`${-transform.x} ${-transform.y} ${1200 / transform.scale} ${600 / transform.scale}`}
          className="cursor-grab active:cursor-grabbing"
          onMouseDown={(e) => {
            const startX = e.clientX, startY = e.clientY;
            const startTX = transform.x, startTY = transform.y;
            const onMove = (ev) => {
              setTransform(t => ({
                ...t,
                x: startTX - (ev.clientX - startX) / transform.scale,
                y: startTY - (ev.clientY - startY) / transform.scale,
              }));
            };
            const onUp = () => {
              window.removeEventListener('mousemove', onMove);
              window.removeEventListener('mouseup', onUp);
            };
            window.addEventListener('mousemove', onMove);
            window.addEventListener('mouseup', onUp);
          }}
        >
          {/* Edges */}
          {(graphData?.edges || []).map((edge, i) => {
            const src = nodeMap[edge.source];
            const tgt = nodeMap[edge.target];
            if (!src || !tgt) return null;
            const isAttackFlow = edge.label === 'then';
            return (
              <g key={`e${i}`}>
                <line
                  x1={src.x} y1={src.y} x2={tgt.x} y2={tgt.y}
                  stroke={isAttackFlow ? '#ef4444' : '#374151'}
                  strokeWidth={isAttackFlow ? 2 : 1}
                  strokeDasharray={isAttackFlow ? '' : '4,4'}
                  opacity={0.5}
                  markerEnd={isAttackFlow ? 'url(#arrow)' : ''}
                />
              </g>
            );
          })}

          {/* Arrow marker */}
          <defs>
            <marker id="arrow" viewBox="0 0 10 10" refX="10" refY="5"
              markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" fill="#ef4444" />
            </marker>
          </defs>

          {/* Nodes */}
          {nodes.map((node, i) => {
            const color = getNodeColor(node);
            const size = getNodeSize(node);
            const isHovered = hoveredNode === node.id;
            return (
              <g key={`n${i}`}
                onMouseEnter={() => setHoveredNode(node.id)}
                onMouseLeave={() => setHoveredNode(null)}
                className="cursor-pointer"
              >
                {/* Glow effect */}
                {isHovered && (
                  <circle cx={node.x} cy={node.y} r={size + 8}
                    fill={color} opacity={0.15} />
                )}
                <circle cx={node.x} cy={node.y} r={isHovered ? size + 2 : size}
                  fill={color} stroke={isHovered ? '#fff' : color}
                  strokeWidth={isHovered ? 2 : 1} opacity={0.9} />
                {/* Label */}
                {(isHovered || node.node_type !== 'event' || transform.scale > 1.2) && (
                  <text x={node.x} y={node.y + size + 12}
                    textAnchor="middle" fill="#9ca3af" fontSize="9"
                    fontFamily="monospace">
                    {node.label?.slice(0, 20)}
                  </text>
                )}
              </g>
            );
          })}
        </svg>
      </div>

      {/* Hovered Node Info */}
      {hoveredNode && (
        <div className={`${GLASS} p-4`}>
          {(() => {
            const node = nodes.find(n => n.id === hoveredNode);
            if (!node) return null;
            return (
              <div className="flex items-center gap-4 text-sm">
                <span className="w-3 h-3 rounded-full" style={{ backgroundColor: getNodeColor(node) }} />
                <span className="text-gray-300 font-medium">{node.label}</span>
                <span className="text-gray-500 capitalize">Type: {node.node_type}</span>
                {node.severity && <span className="text-gray-500">Severity: {node.severity}</span>}
                {node.metadata?.zone && <span className="text-gray-500">Zone: {node.metadata.zone}</span>}
                {node.metadata?.asset_type && <span className="text-gray-500">Asset: {node.metadata.asset_type}</span>}
              </div>
            );
          })()}
        </div>
      )}
    </div>
  );
}
