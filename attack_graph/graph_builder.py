"""
ONGC Cybersecurity Platform - Attack Graph Module
===================================================
Builds visual attack path graphs.
Represents events, users, and assets as nodes,
with edges showing the progression of attack chains.

Pure Python implementation — no external graph library required.

Output: Graph data suitable for D3.js visualization.
"""

from typing import List, Dict, Any, Optional
from collections import defaultdict, deque
from datetime import datetime
import json


class SimpleDigraph:
    """
    Lightweight directed graph — replaces networkx.DiGraph.
    Supports nodes with attributes, edges with attributes,
    shortest path, and betweenness centrality.
    """

    def __init__(self):
        self._nodes: Dict[str, Dict] = {}       # node_id -> attributes
        self._adj: Dict[str, Dict[str, Dict]] = defaultdict(dict)  # src -> {dst -> attrs}

    @property
    def nodes(self):
        return self._nodes

    def add_node(self, node_id: str, **attrs):
        self._nodes[node_id] = attrs

    def has_node(self, node_id: str) -> bool:
        return node_id in self._nodes

    def add_edge(self, src: str, dst: str, **attrs):
        # Ensure both nodes exist
        if src not in self._nodes:
            self._nodes[src] = {}
        if dst not in self._nodes:
            self._nodes[dst] = {}
        self._adj[src][dst] = attrs

    def iter_nodes(self):
        """Iterate over (node_id, attributes) pairs."""
        return self._nodes.items()

    def iter_edges(self):
        """Iterate over (src, dst, attributes) triples."""
        for src, targets in self._adj.items():
            for dst, attrs in targets.items():
                yield src, dst, attrs

    def shortest_path(self, source: str, target: str) -> List[str]:
        """BFS shortest path from source to target."""
        if source not in self._nodes or target not in self._nodes:
            return []

        visited = {source}
        queue = deque([(source, [source])])

        while queue:
            current, path = queue.popleft()
            if current == target:
                return path
            for neighbor in self._adj.get(current, {}):
                if neighbor not in visited:
                    visited.add(neighbor)
                    queue.append((neighbor, path + [neighbor]))
        return []

    def betweenness_centrality(self) -> Dict[str, float]:
        """
        Approximate betweenness centrality.
        For each pair (s, t), find shortest path and increment
        centrality for intermediate nodes.
        """
        centrality = {n: 0.0 for n in self._nodes}
        node_list = list(self._nodes.keys())
        n = len(node_list)

        for source in node_list:
            # BFS from source to find shortest paths
            dist = {source: 0}
            pred: Dict[str, List[str]] = {source: []}
            sigma = {source: 1.0}
            queue = deque([source])
            order = []

            while queue:
                v = queue.popleft()
                order.append(v)
                for w in self._adj.get(v, {}):
                    if w not in dist:
                        dist[w] = dist[v] + 1
                        queue.append(w)
                        sigma[w] = 0.0
                        pred[w] = []
                    if dist[w] == dist[v] + 1:
                        sigma[w] = sigma.get(w, 0) + sigma[v]
                        pred.setdefault(w, []).append(v)

            delta = {n: 0.0 for n in order}
            for w in reversed(order):
                for v in pred.get(w, []):
                    if sigma.get(w, 0) > 0:
                        delta[v] += (sigma.get(v, 0) / sigma[w]) * (1 + delta[w])
                if w != source:
                    centrality[w] += delta[w]

        # Normalize
        norm = max(1, (n - 1) * (n - 2))
        for node in centrality:
            centrality[node] /= norm

        return centrality


class AttackGraphBuilder:
    """
    Constructs attack path graphs from correlated incidents.
    Nodes represent users, assets, and events.
    Edges represent the flow of the attack chain.
    """

    def __init__(self):
        self.graph = SimpleDigraph()
        self.node_counter = 0

    def _make_node_id(self, prefix: str, label: str) -> str:
        """Generate a unique node ID."""
        return f"{prefix}_{label}".replace(" ", "_").replace("-", "_").lower()

    def build_from_events(self, events: List[Dict], scenario_label: str = None) -> Dict:
        """
        Build an attack graph from a sequence of correlated events.

        Each event becomes a node connected to:
          - The user who triggered it
          - The asset where it occurred
          - The previous event in the chain (temporal edge)
        """
        self.graph = SimpleDigraph()
        prev_event_node = None

        for i, event in enumerate(events):
            # ── Create event node ────────────────────────────────
            event_id = f"event_{i}"
            event_label = f"{event.get('event_type', 'unknown')}"
            self.graph.add_node(event_id, **{
                "label": event_label,
                "node_type": "event",
                "severity": event.get("severity", "info"),
                "source": event.get("source", ""),
                "timestamp": event.get("timestamp", ""),
                "message": event.get("message", "")[:200],
            })

            # ── Create user node if applicable ───────────────────
            username = event.get("username")
            if username:
                user_id = self._make_node_id("user", username)
                if not self.graph.has_node(user_id):
                    self.graph.add_node(user_id, **{
                        "label": username,
                        "node_type": "user",
                        "severity": None,
                    })
                self.graph.add_edge(user_id, event_id, **{
                    "label": "performed",
                    "timestamp": event.get("timestamp"),
                    "weight": 1.0,
                })

            # ── Create asset node if applicable ──────────────────
            asset = event.get("asset")
            if asset:
                asset_id = self._make_node_id("asset", asset)
                if not self.graph.has_node(asset_id):
                    zone = self._get_zone(asset)
                    self.graph.add_node(asset_id, **{
                        "label": asset,
                        "node_type": "asset",
                        "severity": None,
                        "zone": zone,
                    })
                self.graph.add_edge(event_id, asset_id, **{
                    "label": "targeted",
                    "timestamp": event.get("timestamp"),
                    "weight": 1.0,
                })

            # ── Connect to previous event (attack flow) ──────────
            if prev_event_node is not None:
                self.graph.add_edge(prev_event_node, event_id, **{
                    "label": "then",
                    "timestamp": event.get("timestamp"),
                    "weight": 2.0,  # Higher weight for temporal flow
                })

            prev_event_node = event_id

        return self.to_d3_format(scenario_label)

    def build_from_incidents(self, incidents: List[Dict]) -> Dict:
        """Build a combined attack graph from multiple correlated incidents."""
        self.graph = SimpleDigraph()

        all_nodes = []
        all_edges = []

        for incident in incidents:
            events = incident.get("events", [])
            if not events:
                continue

            scenario = incident.get("scenario_type", incident.get("title", "Unknown"))
            sub_graph = self.build_from_events(events, scenario_label=scenario)
            all_nodes.extend(sub_graph.get("nodes", []))
            all_edges.extend(sub_graph.get("edges", []))

        # Deduplicate nodes by ID
        seen_ids = set()
        unique_nodes = []
        for node in all_nodes:
            if node["id"] not in seen_ids:
                seen_ids.add(node["id"])
                unique_nodes.append(node)

        scenarios = list(set(
            inc.get("scenario_type", inc.get("title", ""))
            for inc in incidents
        ))

        return {
            "nodes": unique_nodes,
            "edges": all_edges,
            "scenarios": scenarios,
        }

    def build_asset_graph(self) -> Dict:
        """Build a graph showing asset relationships in the IT/OT network."""
        from simulators.log_simulator import ALL_ASSETS

        g = SimpleDigraph()

        # Add all assets as nodes
        for name, info in ALL_ASSETS.items():
            g.add_node(name, **{
                "label": name,
                "node_type": "asset",
                "ip": info["ip"],
                "asset_type": info["type"],
                "zone": info["zone"],
            })

        # Define network connectivity
        connectivity = [
            # IT connections
            ("VPN-GW01", "FW-CORE", "vpn_to_fw"),
            ("FW-CORE", "JUMP-SRV01", "fw_to_jump"),
            ("FW-CORE", "DC01", "fw_to_dc"),
            ("FW-CORE", "DC02", "fw_to_dc"),
            ("JUMP-SRV01", "DC01", "jump_to_dc"),
            ("JUMP-SRV01", "WEB-SRV01", "jump_to_web"),
            ("JUMP-SRV01", "DB-SRV01", "jump_to_db"),
            ("JUMP-SRV01", "FILE-SRV01", "jump_to_file"),
            ("DC01", "DC02", "dc_replication"),
            ("WEB-SRV01", "DB-SRV01", "web_to_db"),
            ("WEB-SRV02", "DB-SRV01", "web_to_db"),
            ("WS-IT-001", "FW-CORE", "ws_to_fw"),
            ("WS-IT-002", "FW-CORE", "ws_to_fw"),
            # IT-OT boundary
            ("FW-CORE", "FW-OT", "it_ot_boundary"),
            ("JUMP-SRV01", "FW-OT", "jump_to_ot_fw"),
            # OT connections
            ("FW-OT", "SCADA-SRV01", "fw_to_scada"),
            ("FW-OT", "SCADA-SRV02", "fw_to_scada"),
            ("FW-OT", "ENG-WS-01", "fw_to_ews"),
            ("FW-OT", "ENG-WS-02", "fw_to_ews"),
            ("SCADA-SRV01", "HIST-SRV01", "scada_to_hist"),
            ("SCADA-SRV01", "HMI-01", "scada_to_hmi"),
            ("SCADA-SRV01", "HMI-02", "scada_to_hmi"),
            ("SCADA-SRV01", "PLC-TURBINE-01", "scada_to_plc"),
            ("SCADA-SRV01", "PLC-TURBINE-02", "scada_to_plc"),
            ("SCADA-SRV01", "PLC-PUMP-01", "scada_to_plc"),
            ("SCADA-SRV01", "PLC-VALVE-01", "scada_to_plc"),
            ("SCADA-SRV01", "RTU-FIELD-01", "scada_to_rtu"),
            ("SCADA-SRV01", "RTU-FIELD-02", "scada_to_rtu"),
            ("ENG-WS-01", "PLC-TURBINE-01", "ews_to_plc"),
            ("ENG-WS-01", "PLC-PUMP-01", "ews_to_plc"),
            ("ENG-WS-01", "PLC-VALVE-01", "ews_to_plc"),
            ("ENG-WS-01", "RELAY-01", "ews_to_relay"),
            ("ENG-WS-01", "RELAY-02", "ews_to_relay"),
            ("ENG-WS-01", "IED-01", "ews_to_ied"),
            ("ENG-WS-02", "PLC-TURBINE-02", "ews_to_plc"),
        ]

        for src, dst, label in connectivity:
            if g.has_node(src) and g.has_node(dst):
                g.add_edge(src, dst, label=label)

        # Convert to D3 format
        nodes = []
        for node_id, data in g.iter_nodes():
            nodes.append({
                "id": node_id,
                "label": data.get("label", node_id),
                "node_type": data.get("node_type", "asset"),
                "severity": None,
                "metadata": {
                    "ip": data.get("ip"),
                    "asset_type": data.get("asset_type"),
                    "zone": data.get("zone"),
                },
            })

        edges = []
        for src, dst, data in g.iter_edges():
            edges.append({
                "source": src,
                "target": dst,
                "label": data.get("label", "connected"),
                "weight": 1.0,
            })

        return {"nodes": nodes, "edges": edges, "scenarios": ["network_topology"]}

    def to_d3_format(self, scenario_label: str = None) -> Dict:
        """Convert the graph to D3.js-compatible format."""
        nodes = []
        for node_id, data in self.graph.iter_nodes():
            nodes.append({
                "id": node_id,
                "label": data.get("label", node_id),
                "node_type": data.get("node_type", "unknown"),
                "severity": data.get("severity"),
                "metadata": {k: v for k, v in data.items()
                             if k not in ("label", "node_type", "severity")},
            })

        edges = []
        for src, dst, data in self.graph.iter_edges():
            edges.append({
                "source": src,
                "target": dst,
                "label": data.get("label", ""),
                "timestamp": data.get("timestamp"),
                "weight": data.get("weight", 1.0),
            })

        return {
            "nodes": nodes,
            "edges": edges,
            "scenarios": [scenario_label] if scenario_label else [],
        }

    def get_shortest_attack_path(self, source_node: str, target_node: str) -> List[str]:
        """Find the shortest attack path between two nodes."""
        return self.graph.shortest_path(source_node, target_node)

    def get_critical_nodes(self) -> List[Dict]:
        """Find nodes with highest betweenness centrality (critical chokepoints)."""
        if len(self.graph.nodes) < 2:
            return []

        centrality = self.graph.betweenness_centrality()
        sorted_nodes = sorted(centrality.items(), key=lambda x: x[1], reverse=True)

        return [
            {"node": node, "centrality": score, **self.graph.nodes[node]}
            for node, score in sorted_nodes[:10]
        ]

    @staticmethod
    def _get_zone(asset_name: str) -> str:
        """Determine the zone of an asset by name."""
        ot_indicators = ["SCADA", "PLC", "HMI", "ENG", "RTU", "RELAY", "IED", "HIST"]
        if any(ind in asset_name.upper() for ind in ot_indicators):
            return "OT"
        if "FW-OT" in asset_name:
            return "OT"
        if "DMZ" in asset_name or "WEB" in asset_name.upper():
            return "DMZ"
        return "IT"


# ── Singleton instance ───────────────────────────────────────────
attack_graph_builder = AttackGraphBuilder()
