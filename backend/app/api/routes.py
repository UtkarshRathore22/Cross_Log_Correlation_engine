"""
ONGC Cybersecurity Platform - API Routes
==========================================
All REST API endpoints for the platform:
  /logs        - Log event management
  /events      - Live event stream
  /correlations - Correlation engine results
  /incidents   - Security incident management
  /predictions - AI threat predictions
  /assets      - Asset inventory and risk
  /attack_graph - Attack path visualization
  /rasp        - RASP alert management
  /dashboard   - Aggregated dashboard data
  /search      - Cross-entity search
"""

import sys
import os
from datetime import datetime, timedelta
from typing import Optional, List
from fastapi import APIRouter, Query, HTTPException
from collections import defaultdict, Counter

# Ensure project root is in path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, PROJECT_ROOT)

router = APIRouter()


# ═══════════════════════════════════════════════════════════════════
# Helper: Get data store
# ═══════════════════════════════════════════════════════════════════

def _get_store():
    from ..services.data_service import data_store
    return data_store


# ═══════════════════════════════════════════════════════════════════
# /logs - Log Event Management
# ═══════════════════════════════════════════════════════════════════

@router.get("/logs", tags=["Logs"])
async def get_logs(
    source: Optional[str] = None,
    severity: Optional[str] = None,
    username: Optional[str] = None,
    event_type: Optional[str] = None,
    asset: Optional[str] = None,
    src_ip: Optional[str] = None,
    search: Optional[str] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    limit: int = Query(default=100, le=1000),
    offset: int = 0,
):
    """Retrieve normalized logs with optional filtering."""
    store = _get_store()
    logs = store.logs

    # Apply filters
    if source:
        logs = [l for l in logs if l.get("source") == source]
    if severity:
        logs = [l for l in logs if l.get("severity") == severity]
    if username:
        logs = [l for l in logs if l.get("username") == username]
    if event_type:
        logs = [l for l in logs if event_type.lower() in (l.get("event_type", "")).lower()]
    if asset:
        logs = [l for l in logs if l.get("asset") == asset]
    if src_ip:
        logs = [l for l in logs if l.get("src_ip") == src_ip]
    if search:
        search_lower = search.lower()
        logs = [l for l in logs if search_lower in (l.get("message", "")).lower()
                or search_lower in (l.get("event_type", "")).lower()
                or search_lower in (l.get("source", "")).lower()]
    if start_time:
        logs = [l for l in logs if l.get("timestamp", "") >= start_time]
    if end_time:
        logs = [l for l in logs if l.get("timestamp", "") <= end_time]

    total = len(logs)
    paginated = logs[offset:offset + limit]

    return {
        "total": total,
        "offset": offset,
        "limit": limit,
        "data": paginated,
    }


@router.get("/logs/sources", tags=["Logs"])
async def get_log_sources():
    """List all available log sources with counts."""
    store = _get_store()
    source_counts = Counter(l.get("source") for l in store.logs)
    return {"sources": dict(source_counts)}


@router.get("/logs/stats", tags=["Logs"])
async def get_log_stats():
    """Get log statistics."""
    store = _get_store()
    severity_counts = Counter(l.get("severity") for l in store.logs)
    source_counts = Counter(l.get("source") for l in store.logs)
    hourly_counts = defaultdict(int)
    for log in store.logs:
        ts = log.get("timestamp", "")
        if ts:
            hour = ts[:13]  # YYYY-MM-DDTHH
            hourly_counts[hour] += 1

    return {
        "total_logs": len(store.logs),
        "severity_distribution": dict(severity_counts),
        "source_distribution": dict(source_counts),
        "hourly_distribution": dict(sorted(hourly_counts.items())),
    }


# ═══════════════════════════════════════════════════════════════════
# /events - Live Event Stream
# ═══════════════════════════════════════════════════════════════════

@router.get("/events", tags=["Events"])
async def get_live_events(limit: int = Query(default=50, le=200)):
    """Get the most recent events (simulating live stream)."""
    store = _get_store()
    # Return most recent events
    recent = sorted(store.logs, key=lambda x: x.get("timestamp", ""), reverse=True)[:limit]
    return {"events": recent, "count": len(recent)}


@router.get("/events/timeline", tags=["Events"])
async def get_event_timeline(hours: int = 24):
    """Get events grouped by time intervals for timeline visualization."""
    store = _get_store()
    now = datetime.utcnow()
    cutoff = (now - timedelta(hours=hours)).isoformat()

    relevant_logs = [l for l in store.logs if l.get("timestamp", "") >= cutoff]

    # Group by 30-minute intervals
    intervals = defaultdict(lambda: {"count": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})
    for log in relevant_logs:
        ts = log.get("timestamp", "")
        if ts:
            # Round to 30-minute interval
            interval_key = ts[:15] + "0"  # Approximate
            intervals[interval_key]["count"] += 1
            sev = log.get("severity", "info")
            if sev in intervals[interval_key]:
                intervals[interval_key][sev] += 1

    timeline = [{"time": k, **v} for k, v in sorted(intervals.items())]
    return {"timeline": timeline, "total_events": len(relevant_logs)}


# ═══════════════════════════════════════════════════════════════════
# /correlations - Correlation Engine
# ═══════════════════════════════════════════════════════════════════

@router.get("/correlations", tags=["Correlations"])
async def get_correlations():
    """Get correlation rules and their status."""
    store = _get_store()
    return {
        "rules": store.correlation_rules,
        "total_rules": len(store.correlation_rules),
    }


@router.post("/correlations/run", tags=["Correlations"])
async def run_correlation():
    """Manually trigger the correlation engine."""
    store = _get_store()
    from correlation_engine.engine import CorrelationEngine

    engine = CorrelationEngine()
    engine.ingest_batch(store.logs)
    incidents = engine.correlate()

    store.incidents = incidents
    summary = engine.get_summary()

    return {
        "message": "Correlation engine executed",
        "summary": summary,
        "incidents_detected": len(incidents),
    }


# ═══════════════════════════════════════════════════════════════════
# /incidents - Incident Management
# ═══════════════════════════════════════════════════════════════════

@router.get("/incidents", tags=["Incidents"])
async def get_incidents(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = Query(default=50, le=200),
):
    """Get all correlated security incidents."""
    store = _get_store()
    incidents = store.incidents

    if severity:
        incidents = [i for i in incidents if i.get("severity") == severity]
    if status:
        incidents = [i for i in incidents if i.get("status") == status]

    # Remove raw events from list response (too large)
    result = []
    for inc in incidents[:limit]:
        inc_copy = {k: v for k, v in inc.items() if k != "events"}
        inc_copy["event_count"] = len(inc.get("events", []))
        result.append(inc_copy)

    return {"incidents": result, "total": len(store.incidents)}


@router.get("/incidents/{incident_id}", tags=["Incidents"])
async def get_incident_detail(incident_id: str):
    """Get detailed information about a specific incident including its event timeline."""
    store = _get_store()
    incident = next((i for i in store.incidents if i.get("id") == incident_id), None)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    # Get associated prediction
    prediction = next(
        (p for p in store.predictions if p.get("incident_id") == incident_id),
        None
    )

    return {
        "incident": incident,
        "prediction": prediction,
        "event_count": len(incident.get("events", [])),
    }


@router.get("/incidents/{incident_id}/timeline", tags=["Incidents"])
async def get_incident_timeline(incident_id: str):
    """Get the event timeline for a specific incident."""
    store = _get_store()
    incident = next((i for i in store.incidents if i.get("id") == incident_id), None)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    events = sorted(incident.get("events", []), key=lambda e: e.get("timestamp", ""))
    timeline = [
        {
            "timestamp": e.get("timestamp"),
            "event_type": e.get("event_type"),
            "source": e.get("source"),
            "asset": e.get("asset"),
            "message": e.get("message"),
            "severity": e.get("severity"),
            "username": e.get("username"),
        }
        for e in events
    ]

    return {"incident_id": incident_id, "timeline": timeline}


# ═══════════════════════════════════════════════════════════════════
# /predictions - AI Threat Predictions
# ═══════════════════════════════════════════════════════════════════

@router.get("/predictions", tags=["Predictions"])
async def get_predictions():
    """Get all AI-generated threat predictions."""
    store = _get_store()
    return {"predictions": store.predictions, "total": len(store.predictions)}


@router.post("/predictions/train", tags=["Predictions"])
async def train_model(dataset_path: str = "data/sample_dataset.csv"):
    """Retrain AI models on a custom dataset from a file path."""
    from ai_engine.dataset_parser import parse_log_dataset
    from ai_engine.predictor import threat_predictor
    import os

    store = _get_store()
    
    # Resolve relative path if needed
    if not os.path.isabs(dataset_path):
        dataset_path = os.path.join(PROJECT_ROOT, dataset_path)

    if not os.path.exists(dataset_path):
        raise HTTPException(status_code=400, detail=f"Dataset file not found: {dataset_path}")

    try:
        X, y = parse_log_dataset(dataset_path)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to parse dataset: {str(e)}")

    if len(X) < 2:
        raise HTTPException(status_code=400, detail="Dataset does not contain enough sequences for training.")

    try:
        # Train on dataset
        results = threat_predictor.train_on_data(X, y)
        threat_predictor.save_model()

        # Update predictions for active incidents
        for incident in store.incidents:
            events = incident.get("events", [])
            if events:
                prediction = threat_predictor.predict(events)
                incident["predicted_next_step"] = prediction.get("recommended_action", "")

                # Update the corresponding prediction record
                pred_record = next((p for p in store.predictions if p.get("incident_id") == incident.get("id")), None)
                if pred_record:
                    pred_record["predictions"] = prediction.get("predictions", {})
                    pred_record["top_prediction"] = prediction.get("top_prediction", "unknown")
                    pred_record["confidence"] = prediction.get("confidence", 0.0)
                    pred_record["recommended_action"] = prediction.get("recommended_action", "")
                    pred_record["anomaly_score"] = prediction.get("anomaly_score", 0.0)
                    pred_record["is_anomaly"] = prediction.get("is_anomaly", False)

        return {
            "message": "AI prediction models trained successfully",
            "sequences": len(X),
            "train_accuracy": results["train_accuracy"],
            "test_accuracy": results["test_accuracy"],
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Training failed: {str(e)}")


@router.post("/predictions/analyze", tags=["Predictions"])
async def analyze_events(events: List[dict]):
    """Run AI prediction on a set of events."""
    from ai_engine.predictor import ThreatPredictor

    predictor = ThreatPredictor()
    if not predictor.load_model():
        predictor.train()

    result = predictor.predict(events)
    return {"prediction": result}


@router.get("/predictions/summary", tags=["Predictions"])
async def get_prediction_summary():
    """Get aggregated prediction statistics."""
    store = _get_store()
    if not store.predictions:
        return {"summary": {}, "total": 0}

    technique_counts = defaultdict(int)
    total_confidence = 0
    anomaly_count = 0

    for pred in store.predictions:
        technique_counts[pred.get("top_prediction", "unknown")] += 1
        total_confidence += pred.get("confidence", 0)
        if pred.get("is_anomaly"):
            anomaly_count += 1

    avg_confidence = total_confidence / len(store.predictions) if store.predictions else 0

    return {
        "summary": {
            "technique_distribution": dict(technique_counts),
            "average_confidence": round(avg_confidence, 3),
            "anomaly_count": anomaly_count,
            "total_predictions": len(store.predictions),
        }
    }


# ═══════════════════════════════════════════════════════════════════
# /assets - Asset Inventory & Risk
# ═══════════════════════════════════════════════════════════════════

@router.get("/assets", tags=["Assets"])
async def get_assets(
    zone: Optional[str] = None,
    asset_type: Optional[str] = None,
    criticality: Optional[str] = None,
):
    """Get all assets with optional filtering."""
    store = _get_store()
    assets = store.assets

    if zone:
        assets = [a for a in assets if a.get("zone", "").upper() == zone.upper()]
    if asset_type:
        assets = [a for a in assets if a.get("asset_type") == asset_type]
    if criticality:
        assets = [a for a in assets if a.get("criticality") == criticality]

    return {"assets": assets, "total": len(assets)}


@router.get("/assets/risk-heatmap", tags=["Assets"])
async def get_risk_heatmap():
    """Get asset risk scores formatted for heatmap visualization."""
    store = _get_store()

    # Group by zone
    zones = defaultdict(list)
    for asset in store.assets:
        zones[asset.get("zone", "IT")].append({
            "hostname": asset.get("hostname"),
            "risk_score": asset.get("risk_score", 0),
            "asset_type": asset.get("asset_type"),
            "criticality": asset.get("criticality"),
        })

    return {"heatmap": dict(zones)}


@router.get("/assets/{hostname}", tags=["Assets"])
async def get_asset_detail(hostname: str):
    """Get detailed information about a specific asset."""
    store = _get_store()
    asset = next((a for a in store.assets if a.get("hostname") == hostname), None)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")

    # Get related logs
    related_logs = [l for l in store.logs if l.get("asset") == hostname][-20:]

    # Get related incidents
    related_incidents = [
        i for i in store.incidents
        if hostname in (i.get("affected_assets") or [])
    ]

    return {
        "asset": asset,
        "recent_logs": related_logs,
        "related_incidents": [{k: v for k, v in i.items() if k != "events"}
                               for i in related_incidents],
    }


# ═══════════════════════════════════════════════════════════════════
# /attack_graph - Attack Path Visualization
# ═══════════════════════════════════════════════════════════════════

@router.get("/attack_graph", tags=["Attack Graph"])
async def get_attack_graph():
    """Get the complete attack graph for visualization."""
    store = _get_store()
    return store.attack_graph


@router.get("/attack_graph/scenario/{scenario_id}", tags=["Attack Graph"])
async def get_scenario_graph(scenario_id: str):
    """Get attack graph for a specific scenario."""
    store = _get_store()
    incident = next(
        (i for i in store.incidents if scenario_id in str(i.get("scenario_type", ""))),
        None
    )
    if not incident:
        raise HTTPException(status_code=404, detail="Scenario not found")

    from attack_graph.graph_builder import AttackGraphBuilder
    builder = AttackGraphBuilder()
    graph = builder.build_from_events(
        incident.get("events", []),
        scenario_label=incident.get("title", "")
    )
    return graph


@router.get("/attack_graph/topology", tags=["Attack Graph"])
async def get_network_topology():
    """Get the IT/OT network topology graph."""
    from attack_graph.graph_builder import AttackGraphBuilder
    builder = AttackGraphBuilder()
    return builder.build_asset_graph()


# ═══════════════════════════════════════════════════════════════════
# /rasp - RASP Alert Management
# ═══════════════════════════════════════════════════════════════════

@router.get("/rasp", tags=["RASP"])
async def get_rasp_alerts(
    attack_type: Optional[str] = None,
    severity: Optional[str] = None,
):
    """Get all RASP alerts."""
    store = _get_store()
    alerts = store.rasp_alerts

    if attack_type:
        alerts = [a for a in alerts if a.get("attack_type") == attack_type]
    if severity:
        alerts = [a for a in alerts if a.get("severity") == severity]

    return {"alerts": alerts, "total": len(alerts)}


@router.get("/rasp/stats", tags=["RASP"])
async def get_rasp_stats():
    """Get RASP alert statistics."""
    store = _get_store()
    type_counts = Counter(a.get("attack_type") for a in store.rasp_alerts)
    severity_counts = Counter(a.get("severity") for a in store.rasp_alerts)

    return {
        "total_alerts": len(store.rasp_alerts),
        "attack_type_distribution": dict(type_counts),
        "severity_distribution": dict(severity_counts),
        "blocked_count": sum(1 for a in store.rasp_alerts if a.get("blocked")),
    }


# ═══════════════════════════════════════════════════════════════════
# /dashboard - Aggregated Dashboard Data
# ═══════════════════════════════════════════════════════════════════

@router.get("/dashboard", tags=["Dashboard"])
async def get_dashboard():
    """Get aggregated statistics for the main dashboard."""
    store = _get_store()

    # Severity distribution
    severity_dist = Counter(l.get("severity") for l in store.logs)

    # Source distribution
    source_dist = Counter(l.get("source") for l in store.logs)

    # Events per hour timeline
    hourly = defaultdict(int)
    for log in store.logs:
        ts = log.get("timestamp", "")
        if ts:
            hour = ts[:13]
            hourly[hour] += 1
    events_timeline = [{"hour": k, "count": v} for k, v in sorted(hourly.items())]

    # Recent incidents (without events payload)
    recent_incidents = []
    for inc in sorted(store.incidents, key=lambda x: x.get("created_at", ""), reverse=True)[:10]:
        recent_incidents.append({
            k: v for k, v in inc.items() if k != "events"
        })

    # Top attacked assets
    asset_hit_counts = Counter()
    for inc in store.incidents:
        for asset in inc.get("affected_assets", []):
            asset_hit_counts[asset] += 1
    top_assets = [{"asset": a, "incident_count": c} for a, c in asset_hit_counts.most_common(10)]

    # Prediction summary
    pred_summary = {}
    if store.predictions:
        for pred in store.predictions:
            for technique, prob in pred.get("predictions", {}).items():
                if technique not in pred_summary:
                    pred_summary[technique] = []
                pred_summary[technique].append(prob)
        pred_summary = {k: round(sum(v) / len(v), 3) for k, v in pred_summary.items()}

    # Risk by zone
    zone_risk = defaultdict(list)
    for asset in store.assets:
        zone_risk[asset.get("zone", "IT")].append(asset.get("risk_score", 0))
    zone_avg_risk = {z: round(sum(scores) / max(len(scores), 1), 1) for z, scores in zone_risk.items()}

    return {
        "total_events": len(store.logs),
        "total_incidents": len(store.incidents),
        "critical_incidents": len([i for i in store.incidents if i.get("severity") == "critical"]),
        "high_incidents": len([i for i in store.incidents if i.get("severity") == "high"]),
        "active_threats": len([i for i in store.incidents if i.get("status") == "new"]),
        "rasp_alerts": len(store.rasp_alerts),
        "assets_at_risk": len([a for a in store.assets if a.get("risk_score", 0) > 0]),
        "avg_risk_score": round(
            sum(a.get("risk_score", 0) for a in store.assets) / max(len(store.assets), 1), 1
        ),
        "severity_distribution": dict(severity_dist),
        "source_distribution": dict(source_dist),
        "events_timeline": events_timeline[-48:],  # Last 48 intervals
        "recent_incidents": recent_incidents,
        "top_attacked_assets": top_assets,
        "prediction_summary": pred_summary,
        "zone_risk": zone_avg_risk,
        "total_predictions": len(store.predictions),
        "total_assets": len(store.assets),
    }


# ═══════════════════════════════════════════════════════════════════
# /search - Cross-Entity Search
# ═══════════════════════════════════════════════════════════════════

@router.get("/search", tags=["Search"])
async def global_search(q: str = Query(..., min_length=2)):
    """Search across logs, incidents, assets, and RASP alerts."""
    store = _get_store()
    query = q.lower()
    results = {"logs": [], "incidents": [], "assets": [], "rasp_alerts": []}

    # Search logs
    for log in store.logs:
        if (query in (log.get("message", "")).lower() or
            query in (log.get("event_type", "")).lower() or
            query in (log.get("source", "")).lower() or
            query in (log.get("username", "") or "").lower() or
            query in (log.get("asset", "") or "").lower()):
            results["logs"].append(log)
            if len(results["logs"]) >= 20:
                break

    # Search incidents
    for inc in store.incidents:
        if (query in (inc.get("title", "")).lower() or
            query in (inc.get("description", "")).lower() or
            query in str(inc.get("affected_assets", [])).lower() or
            query in str(inc.get("affected_users", [])).lower()):
            results["incidents"].append({k: v for k, v in inc.items() if k != "events"})
            if len(results["incidents"]) >= 10:
                break

    # Search assets
    for asset in store.assets:
        if (query in (asset.get("hostname", "")).lower() or
            query in (asset.get("ip_address", "")).lower() or
            query in (asset.get("asset_type", "")).lower()):
            results["assets"].append(asset)
            if len(results["assets"]) >= 10:
                break

    # Search RASP alerts
    for alert in store.rasp_alerts:
        if (query in (alert.get("attack_type", "")).lower() or
            query in (alert.get("payload", "")).lower() or
            query in (alert.get("target_endpoint", "")).lower()):
            results["rasp_alerts"].append(alert)
            if len(results["rasp_alerts"]) >= 10:
                break

    total = sum(len(v) for v in results.values())
    return {"query": q, "total_results": total, "results": results}


# ═══════════════════════════════════════════════════════════════════
# /simulate - Log Generation (for demo)
# ═══════════════════════════════════════════════════════════════════

@router.post("/simulate/random", tags=["Simulation"])
async def simulate_random_logs(count: int = Query(default=10, le=100)):
    """Generate random log events."""
    from simulators.log_simulator import generate_batch_logs
    store = _get_store()

    new_logs = generate_batch_logs(count=count, time_range_hours=1)
    store.logs.extend(new_logs)

    return {"message": f"Generated {count} random logs", "new_logs": new_logs}


@router.post("/simulate/scenario/{scenario_name}", tags=["Simulation"])
async def simulate_scenario(scenario_name: str):
    """Generate logs for a specific attack scenario."""
    from simulators.attack_scenarios import generate_scenario, SCENARIOS
    store = _get_store()

    try:
        new_logs = generate_scenario(scenario_name)
        store.logs.extend(new_logs)
        store.logs.sort(key=lambda x: x.get("timestamp", ""))

        return {
            "message": f"Scenario '{scenario_name}' generated",
            "scenario": SCENARIOS[scenario_name]["title"],
            "event_count": len(new_logs),
            "events": new_logs,
        }
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/simulate/scenarios", tags=["Simulation"])
async def list_scenarios():
    """List all available attack scenarios."""
    from simulators.attack_scenarios import SCENARIOS
    return {
        "scenarios": {
            name: {
                "title": info["title"],
                "severity": info["severity"],
                "attack_type": info["attack_type"],
                "techniques": info["techniques"],
            }
            for name, info in SCENARIOS.items()
        }
    }
