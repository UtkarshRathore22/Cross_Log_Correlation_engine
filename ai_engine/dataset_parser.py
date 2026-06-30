"""
ONGC Cybersecurity Platform - ML Dataset Parser
=================================================
Ingests, normalizes, and parses log datasets (CSV/JSON)
into training sequences (X, y) for model training.
"""

import csv
import json
import os
from datetime import datetime
from typing import List, Dict, Tuple, Any

from ai_engine.predictor import extract_features, TECHNIQUE_LABELS

# Normalization maps for severities and sources
SEVERITY_MAP = {"critical", "high", "medium", "low", "info"}

def parse_log_dataset(file_path: str, window_max_size: int = 8) -> Tuple[List[List[float]], List[int]]:
    """
    Parse a CSV or JSON log dataset file, group events into sequences,
    and extract features and labels for ML model training.

    Args:
        file_path: Path to the dataset file (.csv or .json)
        window_max_size: Maximum size of the event sequence window

    Returns:
        X: List of feature vectors (24 floats each)
        y: List of target label indices
    """
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Dataset file not found: {file_path}")

    # ── 1. Load and parse raw logs ──────────────────────────────────────────
    events = []
    _, ext = os.path.splitext(file_path.lower())

    if ext == ".csv":
        with open(file_path, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                events.append(dict(row))
    elif ext == ".json":
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            events = data if isinstance(data, list) else data.get("logs", [])
    else:
        raise ValueError(f"Unsupported dataset file extension: {ext}. Use CSV or JSON.")

    if not events:
        raise ValueError("Dataset is empty or has no logs.")

    # ── 2. Normalize events ──────────────────────────────────────────────────
    normalized_events = []
    for idx, raw in enumerate(events):
        # Normalize header keys to lowercase
        ev = {k.lower(): v for k, v in raw.items()}
        
        # Core fields mapping
        normalized = {
            "timestamp": ev.get("timestamp") or datetime.utcnow().isoformat(),
            "source": ev.get("source", "unknown"),
            "event_type": ev.get("event_type") or ev.get("event") or "unknown",
            "severity": (ev.get("severity") or "info").lower(),
            "username": ev.get("username") or ev.get("user"),
            "asset": ev.get("asset") or ev.get("hostname") or ev.get("host"),
            "src_ip": ev.get("src_ip") or ev.get("source_ip") or ev.get("ip"),
            "label": ev.get("label") or ev.get("target_label"),
        }

        # Keep severity within allowed bounds
        if normalized["severity"] not in SEVERITY_MAP:
            normalized["severity"] = "info"

        normalized_events.append(normalized)

    # ── 3. Group events by user/session ──────────────────────────────────────
    # Group by username (fallback to src_ip, fallback to 'anonymous')
    groups = {}
    for ev in normalized_events:
        session_key = ev["username"] or ev["src_ip"] or "anonymous"
        if session_key not in groups:
            groups[session_key] = []
        groups[session_key].append(ev)

    X = []
    y = []

    # ── 4. Generate sequences & extract features ─────────────────────────────
    for session_key, session_events in groups.items():
        # Sort session events chronologically
        session_events.sort(key=lambda e: e["timestamp"])

        n_events = len(session_events)
        if n_events < 2:
            # We need at least 2 events to construct a sequence prediction
            continue

        # Slide a window of sizes from 2 up to window_max_size
        for i in range(n_events):
            for size in range(2, window_max_size + 1):
                if i + size > n_events:
                    break

                sequence = session_events[i : i + size]
                
                # Check target label of the last event in sequence
                last_event = sequence[-1]
                label_name = last_event.get("label")

                if not label_name or label_name not in TECHNIQUE_LABELS:
                    # Skip sequences without a valid target label
                    continue

                label_idx = TECHNIQUE_LABELS.index(label_name)

                # Extract features from the sequence prefix (all except last, or the whole sequence)
                # We extract features from the events leading up to/including the sequence
                features = extract_features(sequence)
                
                X.append(features)
                y.append(label_idx)

    return X, y
