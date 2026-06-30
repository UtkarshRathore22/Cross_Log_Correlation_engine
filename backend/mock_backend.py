import sys
import os
import json
import re
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
import asyncio

# Setup paths
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)
sys.path.insert(0, os.path.join(PROJECT_ROOT, "backend", "mocks"))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "backend"))

from app.services.data_service import data_store, initialize_demo_data

# Ensure data store is initialized
print("Initializing demo data...")
asyncio.run(initialize_demo_data())

class MockAPIHandler(BaseHTTPRequestHandler):
    def end_headers(self):
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type, Authorization')
        super().end_headers()

    def do_OPTIONS(self):
        self.send_response(200)
        self.end_headers()

    def do_GET(self):
        parsed_url = urlparse(self.path)
        path = parsed_url.path
        query = parse_qs(parsed_url.query)

        # Helper to convert query list to single value
        def get_param(name):
            val = query.get(name)
            return val[0] if val else None

        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()

        # ── Health check ──
        if path == "/health" or path == "/api/v1/health":
            self.wfile.write(json.dumps({"status": "healthy", "service": "ONGC Mock Backend", "version": "1.0.0"}).encode())
            return

        # ── Dashboard ──
        if path == "/api/v1/dashboard":
            from collections import Counter, defaultdict
            
            # Severity distribution
            severity_dist = Counter(l.get("severity") for l in data_store.logs)
            
            # Source distribution
            source_dist = Counter(l.get("source") for l in data_store.logs)
            
            # Events timeline
            hourly = defaultdict(int)
            for log in data_store.logs:
                ts = log.get("timestamp", "")
                if ts:
                    hour = ts[:13]
                    hourly[hour] += 1
            events_timeline = [{"hour": k, "count": v} for k, v in sorted(hourly.items())]

            # Recent incidents
            recent_incidents = []
            for inc in sorted(data_store.incidents, key=lambda x: x.get("created_at", ""), reverse=True)[:10]:
                recent_incidents.append({k: v for k, v in inc.items() if k != "events"})

            # Top assets
            asset_hit_counts = Counter()
            for inc in data_store.incidents:
                for asset in inc.get("affected_assets", []):
                    asset_hit_counts[asset] += 1
            top_assets = [{"asset": a, "incident_count": c} for a, c in asset_hit_counts.most_common(10)]

            # Predictions summary
            pred_summary = {}
            if data_store.predictions:
                for pred in data_store.predictions:
                    for technique, prob in pred.get("predictions", {}).items():
                        if technique not in pred_summary:
                            pred_summary[technique] = []
                        pred_summary[technique].append(prob)
                pred_summary = {k: round(sum(v) / len(v), 3) for k, v in pred_summary.items()}

            # Risk by zone
            zone_risk = defaultdict(list)
            for asset in data_store.assets:
                zone_risk[asset.get("zone", "IT")].append(asset.get("risk_score", 0))
            zone_avg_risk = {z: round(sum(scores) / max(len(scores), 1), 1) for z, scores in zone_risk.items()}

            response = {
                "total_events": len(data_store.logs),
                "total_incidents": len(data_store.incidents),
                "critical_incidents": len([i for i in data_store.incidents if i.get("severity") == "critical"]),
                "high_incidents": len([i for i in data_store.incidents if i.get("severity") == "high"]),
                "active_threats": len([i for i in data_store.incidents if i.get("status") == "new"]),
                "rasp_alerts": len(data_store.rasp_alerts),
                "assets_at_risk": len([a for a in data_store.assets if a.get("risk_score", 0) > 0]),
                "avg_risk_score": round(sum(a.get("risk_score", 0) for a in data_store.assets) / max(len(data_store.assets), 1), 1),
                "severity_distribution": dict(severity_dist),
                "source_distribution": dict(source_dist),
                "events_timeline": events_timeline[-48:],
                "recent_incidents": recent_incidents,
                "top_attacked_assets": top_assets,
                "prediction_summary": pred_summary,
                "zone_risk": zone_avg_risk,
                "total_predictions": len(data_store.predictions),
                "total_assets": len(data_store.assets),
            }
            self.wfile.write(json.dumps(response).encode())
            return

        # ── Logs List ──
        if path == "/api/v1/logs":
            source = get_param("source")
            severity = get_param("severity")
            username = get_param("username")
            asset = get_param("asset")
            src_ip = get_param("src_ip")
            search = get_param("search")
            limit = int(get_param("limit") or 100)
            offset = int(get_param("offset") or 0)

            logs = data_store.logs
            if source:
                logs = [l for l in logs if l.get("source") == source]
            if severity:
                logs = [l for l in logs if l.get("severity") == severity]
            if username:
                logs = [l for l in logs if l.get("username") == username]
            if asset:
                logs = [l for l in logs if l.get("asset") == asset]
            if src_ip:
                logs = [l for l in logs if l.get("src_ip") == src_ip]
            if search:
                s_lower = search.lower()
                logs = [l for l in logs if s_lower in l.get("message", "").lower() or s_lower in l.get("event_type", "").lower() or s_lower in l.get("source", "").lower()]

            paginated = logs[offset:offset + limit]
            self.wfile.write(json.dumps({"total": len(logs), "offset": offset, "limit": limit, "data": paginated}).encode())
            return

        # ── Log Sources ──
        if path == "/api/v1/logs/sources":
            from collections import Counter
            source_counts = Counter(l.get("source") for l in data_store.logs)
            self.wfile.write(json.dumps({"sources": dict(source_counts)}).encode())
            return

        # ── Log Stats ──
        if path == "/api/v1/logs/stats":
            from collections import Counter, defaultdict
            severity_counts = Counter(l.get("severity") for l in data_store.logs)
            source_counts = Counter(l.get("source") for l in data_store.logs)
            self.wfile.write(json.dumps({
                "total_logs": len(data_store.logs),
                "severity_distribution": dict(severity_counts),
                "source_distribution": dict(source_counts),
            }).encode())
            return

        # ── Live Events ──
        if path == "/api/v1/events":
            limit = int(get_param("limit") or 50)
            recent = sorted(data_store.logs, key=lambda x: x.get("timestamp", ""), reverse=True)[:limit]
            self.wfile.write(json.dumps({"events": recent, "count": len(recent)}).encode())
            return

        # ── Event Timeline ──
        if path == "/api/v1/events/timeline":
            from collections import defaultdict
            from datetime import datetime, timedelta
            hours = int(get_param("hours") or 24)
            cutoff = (datetime.utcnow() - timedelta(hours=hours)).isoformat()
            relevant = [l for l in data_store.logs if l.get("timestamp", "") >= cutoff]

            intervals = defaultdict(lambda: {"count": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})
            for log in relevant:
                ts = log.get("timestamp", "")
                if ts:
                    interval_key = ts[:15] + "0"
                    intervals[interval_key]["count"] += 1
                    sev = log.get("severity", "info")
                    if sev in intervals[interval_key]:
                        intervals[interval_key][sev] += 1

            timeline = [{"time": k, **v} for k, v in sorted(intervals.items())]
            self.wfile.write(json.dumps({"timeline": timeline, "total_events": len(relevant)}).encode())
            return

        # ── Incidents List ──
        if path == "/api/v1/incidents":
            severity = get_param("severity")
            status = get_param("status")
            limit = int(get_param("limit") or 50)

            incidents = data_store.incidents
            if severity:
                incidents = [i for i in incidents if i.get("severity") == severity]
            if status:
                incidents = [i for i in incidents if i.get("status") == status]

            result = []
            for inc in incidents[:limit]:
                inc_copy = {k: v for k, v in inc.items() if k != "events"}
                inc_copy["event_count"] = len(inc.get("events", []))
                result.append(inc_copy)

            self.wfile.write(json.dumps({"incidents": result, "total": len(data_store.incidents)}).encode())
            return

        # ── Incident Detail ──
        m = re.match(r"^/api/v1/incidents/([^/]+)$", path)
        if m:
            incident_id = m.group(1)
            incident = next((i for i in data_store.incidents if i.get("id") == incident_id), None)
            if not incident:
                self.send_error(404, "Incident not found")
                return

            prediction = next((p for p in data_store.predictions if p.get("incident_id") == incident_id), None)
            self.wfile.write(json.dumps({
                "incident": incident,
                "prediction": prediction,
                "event_count": len(incident.get("events", [])),
            }).encode())
            return

        # ── Incident Timeline ──
        m = re.match(r"^/api/v1/incidents/([^/]+)/timeline$", path)
        if m:
            incident_id = m.group(1)
            incident = next((i for i in data_store.incidents if i.get("id") == incident_id), None)
            if not incident:
                self.send_error(404, "Incident not found")
                return

            events = sorted(incident.get("events", []), key=lambda e: e.get("timestamp", ""))
            timeline = [{
                "timestamp": e.get("timestamp"),
                "event_type": e.get("event_type"),
                "source": e.get("source"),
                "asset": e.get("asset"),
                "message": e.get("message"),
                "severity": e.get("severity"),
                "username": e.get("username"),
            } for e in events]
            self.wfile.write(json.dumps({"incident_id": incident_id, "timeline": timeline}).encode())
            return

        # ── Correlations ──
        if path == "/api/v1/correlations":
            self.wfile.write(json.dumps({"rules": data_store.correlation_rules, "total_rules": len(data_store.correlation_rules)}).encode())
            return

        # ── Predictions ──
        if path == "/api/v1/predictions":
            self.wfile.write(json.dumps({"predictions": data_store.predictions, "total": len(data_store.predictions)}).encode())
            return

        # ── Prediction Summary ──
        if path == "/api/v1/predictions/summary":
            from collections import defaultdict
            if not data_store.predictions:
                self.wfile.write(json.dumps({"summary": {}, "total": 0}).encode())
                return

            technique_counts = defaultdict(int)
            total_confidence = 0
            anomaly_count = 0

            for pred in data_store.predictions:
                technique_counts[pred.get("top_prediction", "unknown")] += 1
                total_confidence += pred.get("confidence", 0)
                if pred.get("is_anomaly"):
                    anomaly_count += 1

            avg_confidence = total_confidence / len(data_store.predictions) if data_store.predictions else 0
            self.wfile.write(json.dumps({
                "summary": {
                    "technique_distribution": dict(technique_counts),
                    "average_confidence": round(avg_confidence, 3),
                    "anomaly_count": anomaly_count,
                    "total_predictions": len(data_store.predictions),
                }
            }).encode())
            return

        # ── Assets List ──
        if path == "/api/v1/assets":
            zone = get_param("zone")
            asset_type = get_param("asset_type")
            criticality = get_param("criticality")

            assets = data_store.assets
            if zone:
                assets = [a for a in assets if a.get("zone", "").upper() == zone.upper()]
            if asset_type:
                assets = [a for a in assets if a.get("asset_type") == asset_type]
            if criticality:
                assets = [a for a in assets if a.get("criticality") == criticality]

            self.wfile.write(json.dumps({"assets": assets, "total": len(assets)}).encode())
            return

        # ── Assets Risk Heatmap ──
        if path == "/api/v1/assets/risk-heatmap":
            from collections import defaultdict
            zones = defaultdict(list)
            for asset in data_store.assets:
                zones[asset.get("zone", "IT")].append({
                    "hostname": asset.get("hostname"),
                    "risk_score": asset.get("risk_score", 0),
                    "asset_type": asset.get("asset_type"),
                    "criticality": asset.get("criticality"),
                })
            self.wfile.write(json.dumps({"heatmap": dict(zones)}).encode())
            return

        # ── Asset Detail ──
        m = re.match(r"^/api/v1/assets/([^/]+)$", path)
        if m:
            hostname = m.group(1)
            asset = next((a for a in data_store.assets if a.get("hostname") == hostname), None)
            if not asset:
                self.send_error(404, "Asset not found")
                return

            related_logs = [l for l in data_store.logs if l.get("asset") == hostname][-20:]
            related_incidents = [i for i in data_store.incidents if hostname in (i.get("affected_assets") or [])]

            self.wfile.write(json.dumps({
                "asset": asset,
                "recent_logs": related_logs,
                "related_incidents": [{k: v for k, v in i.items() if k != "events"} for i in related_incidents],
            }).encode())
            return

        # ── Attack Graph ──
        if path == "/api/v1/attack_graph":
            self.wfile.write(json.dumps(data_store.attack_graph).encode())
            return

        # ── Scenario Attack Graph ──
        m = re.match(r"^/api/v1/attack_graph/scenario/([^/]+)$", path)
        if m:
            scenario_id = m.group(1)
            incident = next((i for i in data_store.incidents if scenario_id in str(i.get("scenario_type", ""))), None)
            if not incident:
                self.send_error(404, "Scenario not found")
                return

            from attack_graph.graph_builder import AttackGraphBuilder
            builder = AttackGraphBuilder()
            graph = builder.build_from_events(incident.get("events", []), scenario_label=incident.get("title", ""))
            self.wfile.write(json.dumps(graph).encode())
            return

        # ── Network Topology ──
        if path == "/api/v1/attack_graph/topology":
            from attack_graph.graph_builder import AttackGraphBuilder
            builder = AttackGraphBuilder()
            topology = builder.build_asset_graph()
            self.wfile.write(json.dumps(topology).encode())
            return

        # ── RASP Alerts ──
        if path == "/api/v1/rasp":
            attack_type = get_param("attack_type")
            severity = get_param("severity")

            alerts = data_store.rasp_alerts
            if attack_type:
                alerts = [a for a in alerts if a.get("attack_type") == attack_type]
            if severity:
                alerts = [a for a in alerts if a.get("severity") == severity]

            self.wfile.write(json.dumps({"alerts": alerts, "total": len(alerts)}).encode())
            return

        # ── RASP Stats ──
        if path == "/api/v1/rasp/stats":
            from collections import Counter
            type_counts = Counter(a.get("attack_type") for a in data_store.rasp_alerts)
            severity_counts = Counter(a.get("severity") for a in data_store.rasp_alerts)
            self.wfile.write(json.dumps({
                "total_alerts": len(data_store.rasp_alerts),
                "attack_type_distribution": dict(type_counts),
                "severity_distribution": dict(severity_counts),
                "blocked_count": sum(1 for a in data_store.rasp_alerts if a.get("blocked")),
            }).encode())
            return

        # ── Global Search ──
        if path == "/api/v1/search":
            q = get_param("q")
            if not q or len(q) < 2:
                self.send_error(400, "Query too short")
                return

            query_lower = q.lower()
            results = {"logs": [], "incidents": [], "assets": [], "rasp_alerts": []}

            # logs
            for log in data_store.logs:
                if (query_lower in log.get("message", "").lower() or
                    query_lower in log.get("event_type", "").lower() or
                    query_lower in log.get("source", "").lower() or
                    query_lower in (log.get("username") or "").lower() or
                    query_lower in (log.get("asset") or "").lower()):
                    results["logs"].append(log)
                    if len(results["logs"]) >= 20: break

            # incidents
            for inc in data_store.incidents:
                if (query_lower in inc.get("title", "").lower() or
                    query_lower in inc.get("description", "").lower() or
                    query_lower in str(inc.get("affected_assets", [])).lower() or
                    query_lower in str(inc.get("affected_users", [])).lower()):
                    results["incidents"].append({k: v for k, v in inc.items() if k != "events"})
                    if len(results["incidents"]) >= 10: break

            # assets
            for asset in data_store.assets:
                if (query_lower in asset.get("hostname", "").lower() or
                    query_lower in asset.get("ip_address", "").lower() or
                    query_lower in asset.get("asset_type", "").lower()):
                    results["assets"].append(asset)
                    if len(results["assets"]) >= 10: break

            # rasp
            for alert in data_store.rasp_alerts:
                if (query_lower in alert.get("attack_type", "").lower() or
                    query_lower in alert.get("payload", "").lower() or
                    query_lower in alert.get("target_endpoint", "").lower()):
                    results["rasp_alerts"].append(alert)
                    if len(results["rasp_alerts"]) >= 10: break

            total = sum(len(v) for v in results.values())
            self.wfile.write(json.dumps({"query": q, "total_results": total, "results": results}).encode())
            return

        # ── Scenario list ──
        if path == "/api/v1/simulate/scenarios":
            from simulators.attack_scenarios import SCENARIOS
            response = {
                "scenarios": {
                    name: {
                        "title": info["title"],
                        "severity": info["severity"],
                        "attack_type": info["attack_type"],
                        "techniques": info["techniques"],
                    } for name, info in SCENARIOS.items()
                }
            }
            self.wfile.write(json.dumps(response).encode())
            return

        # Wildcard / 404
        self.send_error(404, "Endpoint not found")

    def do_POST(self):
        parsed_url = urlparse(self.path)
        path = parsed_url.path
        query = parse_qs(parsed_url.query)

        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()

        # Helper to trigger correlations and update store
        def run_recorrelation():
            from correlation_engine.engine import CorrelationEngine
            from attack_graph.graph_builder import AttackGraphBuilder
            from ai_engine.predictor import ThreatPredictor
            import uuid

            # Run correlation
            engine = CorrelationEngine()
            engine.ingest_batch(data_store.logs)
            detected_incidents = engine.correlate()
            data_store.incidents = detected_incidents

            # Update assets
            from app.services.data_service import _update_asset_risk_scores
            _update_asset_risk_scores()

            # Update graph
            builder = AttackGraphBuilder()
            if detected_incidents:
                data_store.attack_graph = builder.build_from_incidents(detected_incidents)
            topology = builder.build_asset_graph()
            existing_ids = {n["id"] for n in data_store.attack_graph.get("nodes", [])}
            for node in topology.get("nodes", []):
                if node["id"] not in existing_ids:
                    data_store.attack_graph["nodes"].append(node)
            data_store.attack_graph["edges"].extend(topology.get("edges", []))

            # Update predictions
            predictor = ThreatPredictor()
            if not predictor.load_model():
                predictor.train()
            
            for incident in detected_incidents:
                events = incident.get("events", [])
                if events:
                    prediction = predictor.predict(events)
                    pred_record = {
                        "id": str(uuid.uuid4()),
                        "incident_id": incident.get("id"),
                        "timestamp": incident.get("created_at"),
                        "predictions": prediction.get("predictions", {}),
                        "top_prediction": prediction.get("top_prediction", "unknown"),
                        "confidence": prediction.get("confidence", 0.0),
                        "model_version": prediction.get("model_version", "1.0"),
                        "recommended_action": prediction.get("recommended_action", ""),
                        "anomaly_score": prediction.get("anomaly_score", 0.0),
                        "is_anomaly": prediction.get("is_anomaly", False),
                    }
                    # check if already exists
                    if not any(p.get("incident_id") == incident.get("id") for p in data_store.predictions):
                        data_store.predictions.append(pred_record)
                    incident["predicted_next_step"] = prediction.get("recommended_action", "")

        # ── Manual correlation trigger ──
        if path == "/api/v1/correlations/run":
            run_recorrelation()
            self.wfile.write(json.dumps({
                "message": "Correlation engine executed",
                "incidents_detected": len(data_store.incidents)
            }).encode())
            return

        # ── Retrain model trigger ──
        if path == "/api/v1/predictions/train":
            dataset_path = query.get("dataset_path", ["data/sample_dataset.csv"])[0]
            
            content_length = int(self.headers.get('Content-Length', 0))
            if content_length > 0:
                try:
                    post_data = self.rfile.read(content_length)
                    body = json.loads(post_data.decode('utf-8'))
                    if "dataset_path" in body:
                        dataset_path = body["dataset_path"]
                except Exception as e:
                    print(f"Error parsing request body: {e}")
            
            if not os.path.isabs(dataset_path):
                dataset_path = os.path.join(PROJECT_ROOT, dataset_path)
                
            if not os.path.exists(dataset_path):
                self.wfile.write(json.dumps({"detail": f"Dataset file not found: {dataset_path}", "error": "file_not_found"}).encode())
                return

            from ai_engine.dataset_parser import parse_log_dataset
            from ai_engine.predictor import ThreatPredictor

            try:
                X, y = parse_log_dataset(dataset_path)
            except Exception as e:
                self.wfile.write(json.dumps({"detail": f"Failed to parse dataset: {str(e)}", "error": "parse_error"}).encode())
                return

            if len(X) < 2:
                self.wfile.write(json.dumps({"detail": "Dataset does not contain enough sequences for training.", "error": "insufficient_data"}).encode())
                return

            try:
                predictor = ThreatPredictor()
                results = predictor.train_on_data(X, y)
                predictor.save_model()

                # Update predictions for active incidents
                for incident in data_store.incidents:
                    events = incident.get("events", [])
                    if events:
                        prediction = predictor.predict(events)
                        incident["predicted_next_step"] = prediction.get("recommended_action", "")

                        pred_record = next((p for p in data_store.predictions if p.get("incident_id") == incident.get("id")), None)
                        if pred_record:
                            pred_record["predictions"] = prediction.get("predictions", {})
                            pred_record["top_prediction"] = prediction.get("top_prediction", "unknown")
                            pred_record["confidence"] = prediction.get("confidence", 0.0)
                            pred_record["recommended_action"] = prediction.get("recommended_action", "")
                            pred_record["anomaly_score"] = prediction.get("anomaly_score", 0.0)
                            pred_record["is_anomaly"] = prediction.get("is_anomaly", False)

                self.wfile.write(json.dumps({
                    "message": "AI prediction models trained successfully",
                    "sequences": len(X),
                    "train_accuracy": results["train_accuracy"],
                    "test_accuracy": results["test_accuracy"],
                }).encode())
            except Exception as e:
                self.wfile.write(json.dumps({"detail": f"Training failed: {str(e)}", "error": "training_error"}).encode())
            return

        # ── Random simulation ──
        if path == "/api/v1/simulate/random":
            count = int(query.get("count", [10])[0])
            from simulators.log_simulator import generate_batch_logs
            new_logs = generate_batch_logs(count=count, time_range_hours=1)
            data_store.logs.extend(new_logs)
            run_recorrelation()
            self.wfile.write(json.dumps({"message": f"Generated {count} random logs", "count": count}).encode())
            return

        # ── Scenario simulation ──
        m = re.match(r"^/api/v1/simulate/scenario/([^/]+)$", path)
        if m:
            scenario_name = m.group(1)
            from simulators.attack_scenarios import generate_scenario, SCENARIOS
            if scenario_name not in SCENARIOS:
                self.send_response(400)
                self.wfile.write(json.dumps({"detail": f"Unknown scenario: {scenario_name}"}).encode())
                return
            
            from datetime import datetime
            new_logs = generate_scenario(scenario_name, base_time=datetime.utcnow())
            data_store.logs.extend(new_logs)
            data_store.logs.sort(key=lambda x: x.get("timestamp", ""))
            run_recorrelation()

            self.wfile.write(json.dumps({
                "message": f"Scenario '{scenario_name}' generated",
                "scenario": SCENARIOS[scenario_name]["title"],
                "event_count": len(new_logs)
            }).encode())
            return

        self.send_error(404, "Endpoint not found")

def run(port=8000):
    server_address = ('', port)
    httpd = HTTPServer(server_address, MockAPIHandler)
    print(f"Mock API Server running on port {port}...")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    print("Stopping server...")
    httpd.server_close()

if __name__ == '__main__':
    run()
