"""
ONGC Cybersecurity Platform - AI Threat Prediction Engine
==========================================================
Machine learning module for predicting attacker's next actions.
Uses:
  - Naive Bayes-style classifier: Multi-class classification of attack techniques
  - Statistical anomaly detector: Identifies unusual patterns via z-score analysis
  - Feature engineering from log event sequences

Pure Python implementation — no external ML dependencies required.

Input: Sequence of normalized log events
Output: Probabilities for each attack technique category:
  - Lateral Movement
  - Privilege Escalation
  - PLC Modification
  - Persistence
  - Exfiltration
  - Impact
  - Reconnaissance
  - Command & Control
"""

import math
import random
import json
import os
import pickle
import logging
from typing import List, Dict, Any, Tuple, Optional

try:
    import structlog
    logger = structlog.get_logger(__name__)
except ImportError:
    logger = logging.getLogger(__name__)

# ═══════════════════════════════════════════════════════════════════
# Feature Engineering
# ═══════════════════════════════════════════════════════════════════

SEVERITY_MAP = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

SOURCE_MAP = {
    "windows_event": 0, "active_directory": 1, "vpn": 2, "firewall": 3,
    "linux_auth": 4, "web_server": 5, "database": 6, "rasp": 7,
    "scada": 8, "historian": 9, "hmi": 10, "engineering_workstation": 11,
    "plc": 12, "iec104": 13, "modbus": 14, "mms": 15, "ot_ids": 16,
}

TECHNIQUE_LABELS = [
    "lateral_movement",
    "privilege_escalation",
    "plc_modification",
    "persistence",
    "exfiltration",
    "impact",
    "reconnaissance",
    "command_and_control",
]


def extract_features(events: List[Dict]) -> List[float]:
    """
    Extract numerical features from a sequence of log events.
    Features capture:
      - Event source distribution
      - Severity progression
      - Temporal patterns
      - Zone crossing indicators
      - IT/OT ratio

    Returns a list of 24 floats.
    """
    N_FEATURES = 24  # 17 source + 3 severity + 1 zone + 1 count + 1 users + 1 ot_ratio
    if not events:
        return [0.0] * N_FEATURES

    features = []

    # ── Source distribution (17 features) ────────────────────────
    source_counts = [0] * 17
    for event in events:
        src_idx = SOURCE_MAP.get(event.get("source", ""), 0)
        source_counts[src_idx] += 1
    # Normalize
    total = max(sum(source_counts), 1)
    source_dist = [c / total for c in source_counts]
    features.extend(source_dist)

    # ── Severity statistics (3 features) ─────────────────────────
    severities = [SEVERITY_MAP.get(e.get("severity", "info"), 0) for e in events]
    mean_sev = sum(severities) / max(len(severities), 1)
    max_sev = max(severities) if severities else 0
    if len(severities) > 1:
        variance = sum((s - mean_sev) ** 2 for s in severities) / len(severities)
        std_sev = math.sqrt(variance)
    else:
        std_sev = 0.0
    features.append(mean_sev)
    features.append(float(max_sev))
    features.append(std_sev)

    # ── Zone crossing indicator (1 feature) ──────────────────────
    it_sources = {"windows_event", "active_directory", "vpn", "firewall",
                  "linux_auth", "web_server", "database", "rasp"}
    ot_sources = {"scada", "historian", "hmi", "engineering_workstation",
                  "plc", "iec104", "modbus", "mms", "ot_ids"}
    has_it = any(e.get("source") in it_sources for e in events)
    has_ot = any(e.get("source") in ot_sources for e in events)
    features.append(1.0 if (has_it and has_ot) else 0.0)

    # ── Event count (1 feature) ──────────────────────────────────
    features.append(min(len(events) / 20.0, 1.0))  # Normalized

    # ── Unique users (1 feature) ─────────────────────────────────
    unique_users = len(set(e.get("username", "") for e in events if e.get("username")))
    features.append(min(unique_users / 5.0, 1.0))

    # ── OT ratio (1 feature) ────────────────────────────────────
    ot_count = sum(1 for e in events if e.get("source") in ot_sources)
    features.append(ot_count / max(len(events), 1))

    return features


# ═══════════════════════════════════════════════════════════════════
# Pure-Python ML Implementations
# ═══════════════════════════════════════════════════════════════════

class StandardScaler:
    """Pure-Python feature scaler (z-score normalization)."""

    def __init__(self):
        self.means: List[float] = []
        self.stds: List[float] = []

    def fit_transform(self, X: List[List[float]]) -> List[List[float]]:
        n_features = len(X[0]) if X else 0
        n_samples = len(X)

        self.means = [0.0] * n_features
        self.stds = [1.0] * n_features

        for j in range(n_features):
            col = [X[i][j] for i in range(n_samples)]
            m = sum(col) / max(n_samples, 1)
            self.means[j] = m
            var = sum((v - m) ** 2 for v in col) / max(n_samples, 1)
            self.stds[j] = math.sqrt(var) if var > 0 else 1.0

        return self.transform(X)

    def transform(self, X: List[List[float]]) -> List[List[float]]:
        result = []
        for row in X:
            scaled = [(row[j] - self.means[j]) / self.stds[j] for j in range(len(row))]
            result.append(scaled)
        return result

    def transform_single(self, x: List[float]) -> List[float]:
        return [(x[j] - self.means[j]) / self.stds[j] for j in range(len(x))]


class NaiveBayesClassifier:
    """
    Gaussian Naive Bayes classifier — pure Python.
    Learns per-class mean/variance for each feature and predicts
    using Bayes' theorem with Gaussian likelihood.
    """

    def __init__(self):
        self.class_stats: Dict[int, Dict] = {}  # {label: {means, variances, prior}}
        self.classes: List[int] = []
        self.feature_importances_: List[float] = []

    def fit(self, X: List[List[float]], y: List[int]):
        from collections import defaultdict

        class_data = defaultdict(list)
        for i, label in enumerate(y):
            class_data[label].append(X[i])

        self.classes = sorted(class_data.keys())
        n_total = len(y)
        n_features = len(X[0]) if X else 0

        # Track per-feature variance for importance
        global_var = [0.0] * n_features

        for label in self.classes:
            samples = class_data[label]
            n = len(samples)
            means = [0.0] * n_features
            variances = [0.0] * n_features

            for j in range(n_features):
                col = [s[j] for s in samples]
                m = sum(col) / max(n, 1)
                means[j] = m
                var = sum((v - m) ** 2 for v in col) / max(n, 1)
                variances[j] = max(var, 1e-9)  # Floor to prevent div by zero
                global_var[j] += var

            self.class_stats[label] = {
                "means": means,
                "variances": variances,
                "prior": n / n_total,
            }

        # Feature importance: normalized inverse of average within-class variance
        # (features with low within-class variance are more discriminative)
        total_var = sum(global_var) if sum(global_var) > 0 else 1.0
        raw_importance = [1.0 / max(v, 1e-9) for v in global_var]
        imp_sum = sum(raw_importance) if sum(raw_importance) > 0 else 1.0
        self.feature_importances_ = [r / imp_sum for r in raw_importance]

    def predict_proba(self, x: List[float]) -> List[float]:
        """Return class probabilities for a single sample."""
        log_probs = []

        for label in self.classes:
            stats = self.class_stats[label]
            log_p = math.log(max(stats["prior"], 1e-9))

            for j in range(len(x)):
                mean = stats["means"][j]
                var = stats["variances"][j]
                # Gaussian log-likelihood
                diff = x[j] - mean
                log_p += -0.5 * math.log(2 * math.pi * var) - (diff ** 2) / (2 * var)

            log_probs.append(log_p)

        # Convert log-probs to probabilities via softmax
        max_log = max(log_probs)
        exp_probs = [math.exp(lp - max_log) for lp in log_probs]
        total = sum(exp_probs)
        return [p / total for p in exp_probs]

    def score(self, X: List[List[float]], y: List[int]) -> float:
        """Return classification accuracy."""
        correct = 0
        for i, x in enumerate(X):
            probs = self.predict_proba(x)
            pred = self.classes[probs.index(max(probs))]
            if pred == y[i]:
                correct += 1
        return correct / max(len(y), 1)


class StatisticalAnomalyDetector:
    """
    Anomaly detector based on Mahalanobis-style distance.
    Flags samples whose feature-wise z-scores exceed a threshold
    as anomalies.
    """

    def __init__(self, contamination: float = 0.1):
        self.means: List[float] = []
        self.stds: List[float] = []
        self.threshold: float = 0.0
        self.contamination = contamination

    def fit(self, X: List[List[float]]):
        n_features = len(X[0]) if X else 0
        n_samples = len(X)

        self.means = [0.0] * n_features
        self.stds = [1.0] * n_features

        for j in range(n_features):
            col = [X[i][j] for i in range(n_samples)]
            m = sum(col) / max(n_samples, 1)
            self.means[j] = m
            var = sum((v - m) ** 2 for v in col) / max(n_samples, 1)
            self.stds[j] = math.sqrt(var) if var > 0 else 1.0

        # Compute anomaly scores for all training data
        scores = [self.decision_function(x) for x in X]
        scores.sort()

        # Set threshold at the contamination percentile
        idx = int(len(scores) * self.contamination)
        self.threshold = scores[max(idx, 0)]

    def decision_function(self, x: List[float]) -> float:
        """
        Return anomaly score. Lower (more negative) = more anomalous.
        """
        if not self.means:
            return 0.0

        # Average z-score distance (negated so lower = more anomalous)
        z_scores = [abs((x[j] - self.means[j]) / self.stds[j]) for j in range(len(x))]
        avg_z = sum(z_scores) / max(len(z_scores), 1)

        # Return negated distance (sklearn convention: negative = anomaly)
        return -avg_z

    def predict(self, x: List[float]) -> int:
        """Return -1 for anomaly, 1 for normal."""
        score = self.decision_function(x)
        return -1 if score < self.threshold else 1


# ═══════════════════════════════════════════════════════════════════
# Training Data Generation
# ═══════════════════════════════════════════════════════════════════

def generate_training_data(n_samples: int = 2000) -> Tuple[List[List[float]], List[int]]:
    """
    Generate synthetic training data by simulating attack sequences
    and labeling them with the expected next attack technique.
    """
    from simulators.attack_scenarios import (
        scenario_vpn_compromise, scenario_insider_attack,
        scenario_engineering_ws_compromise, scenario_plc_modification,
        scenario_ransomware, scenario_rasp_sqli,
    )
    from datetime import datetime, timedelta

    X = []
    y = []

    scenario_mappings = [
        (scenario_vpn_compromise, "lateral_movement"),
        (scenario_insider_attack, "plc_modification"),
        (scenario_engineering_ws_compromise, "privilege_escalation"),
        (scenario_plc_modification, "impact"),
        (scenario_ransomware, "exfiltration"),
        (scenario_rasp_sqli, "reconnaissance"),
    ]

    samples_per_scenario = n_samples // len(scenario_mappings)

    for scenario_fn, label in scenario_mappings:
        for i in range(samples_per_scenario):
            base_time = datetime.utcnow() - timedelta(hours=random.randint(1, 100))
            events = scenario_fn(base_time=base_time)

            # Take a random prefix of the event chain (simulating partial observation)
            prefix_len = random.randint(2, len(events))
            partial_events = events[:prefix_len]

            # Add some noise
            for event in partial_events:
                if random.random() < 0.1:
                    event["severity"] = random.choice(["info", "low", "medium", "high", "critical"])

            features = extract_features(partial_events)
            X.append(features)

            # Label: what technique comes next
            label_idx = TECHNIQUE_LABELS.index(label)
            y.append(label_idx)

    # Add random noise samples with random labels
    for _ in range(n_samples // 5):
        noise_features = [random.random() * 0.5 for _ in range(24)]
        X.append(noise_features)
        y.append(random.randint(0, len(TECHNIQUE_LABELS) - 1))

    return X, y


def _train_test_split(X, y, test_size=0.2, random_state=42):
    """Simple train/test split."""
    rng = random.Random(random_state)
    indices = list(range(len(X)))
    rng.shuffle(indices)
    split_idx = int(len(indices) * (1 - test_size))
    train_idx = indices[:split_idx]
    test_idx = indices[split_idx:]
    X_train = [X[i] for i in train_idx]
    y_train = [y[i] for i in train_idx]
    X_test = [X[i] for i in test_idx]
    y_test = [y[i] for i in test_idx]
    return X_train, X_test, y_train, y_test


# ═══════════════════════════════════════════════════════════════════
# Threat Predictor
# ═══════════════════════════════════════════════════════════════════

_CUR_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_MODEL_DIR = os.path.join(os.path.dirname(_CUR_DIR), "models", "trained")


class ThreatPredictor:
    """
    AI-powered threat prediction engine.
    Predicts the likely next attack technique based on observed events.
    """

    def __init__(self, model_dir: Optional[str] = None):
        self.model_dir = model_dir or DEFAULT_MODEL_DIR
        self.classifier: Optional[NaiveBayesClassifier] = None
        self.anomaly_detector: Optional[StatisticalAnomalyDetector] = None
        self.scaler: Optional[StandardScaler] = None
        self.is_trained = False
        self.model_version = "1.0"

    def train(self, n_samples: int = 2000):
        """Train the prediction models on synthetic data."""
        logger.info("Training threat prediction models", n_samples=n_samples)

        X, y = generate_training_data(n_samples)

        # Scale features
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X)

        # Split data
        X_train, X_test, y_train, y_test = _train_test_split(
            X_scaled, y, test_size=0.2, random_state=42
        )

        # ── Train Naive Bayes classifier ─────────────────────────
        self.classifier = NaiveBayesClassifier()
        self.classifier.fit(X_train, y_train)
        train_acc = self.classifier.score(X_train, y_train)
        test_acc = self.classifier.score(X_test, y_test)
        logger.info("Naive Bayes classifier trained",
                     train_acc=f"{train_acc:.3f}", test_acc=f"{test_acc:.3f}")

        # ── Train anomaly detector ───────────────────────────────
        self.anomaly_detector = StatisticalAnomalyDetector(contamination=0.1)
        self.anomaly_detector.fit(X_scaled)
        logger.info("Statistical anomaly detector trained")

        self.is_trained = True
        return {"train_accuracy": train_acc, "test_accuracy": test_acc}

    def train_on_data(self, X: List[List[float]], y: List[int], test_size: float = 0.2):
        """Train the prediction models on custom training data (X, y)."""
        logger.info("Training threat prediction models on custom dataset", n_samples=len(X))

        # Scale features
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X)

        # Split data
        X_train, X_test, y_train, y_test = _train_test_split(
            X_scaled, y, test_size=test_size, random_state=42
        )

        # ── Train Naive Bayes classifier ─────────────────────────
        self.classifier = NaiveBayesClassifier()
        self.classifier.fit(X_train, y_train)
        train_acc = self.classifier.score(X_train, y_train)
        test_acc = self.classifier.score(X_test, y_test)
        logger.info("Naive Bayes classifier trained on custom dataset",
                    train_acc=f"{train_acc:.3f}", test_acc=f"{test_acc:.3f}")

        # ── Train anomaly detector ───────────────────────────────
        self.anomaly_detector = StatisticalAnomalyDetector(contamination=0.1)
        self.anomaly_detector.fit(X_scaled)
        logger.info("Statistical anomaly detector trained on custom dataset")

        self.is_trained = True
        return {"train_accuracy": train_acc, "test_accuracy": test_acc}

    def predict(self, events: List[Dict]) -> Dict[str, Any]:
        """
        Predict the next likely attack technique from a sequence of events.

        Returns:
            Dictionary with technique probabilities, top prediction,
            anomaly score, and recommended action.
        """
        if not self.is_trained:
            self.train()

        features = extract_features(events)
        features_scaled = self.scaler.transform_single(features)

        # ── Get class probabilities ──────────────────────────────
        probabilities = self.classifier.predict_proba(features_scaled)

        # Map probabilities to technique labels
        predictions = {}
        for i, technique in enumerate(TECHNIQUE_LABELS):
            if i < len(probabilities):
                predictions[technique] = round(probabilities[i], 4)
            else:
                predictions[technique] = 0.0

        top_idx = probabilities.index(max(probabilities))
        top_prediction = TECHNIQUE_LABELS[top_idx]
        confidence = probabilities[top_idx]

        # ── Anomaly detection ────────────────────────────────────
        anomaly_score = self.anomaly_detector.decision_function(features_scaled)
        is_anomaly = self.anomaly_detector.predict(features_scaled) == -1

        # ── Generate recommendation ─────────────────────────────
        recommendation = self._generate_recommendation(
            top_prediction, confidence, is_anomaly, events
        )

        return {
            "predictions": predictions,
            "top_prediction": top_prediction,
            "confidence": round(confidence, 4),
            "anomaly_score": round(anomaly_score, 4),
            "is_anomaly": is_anomaly,
            "model_version": self.model_version,
            "recommended_action": recommendation,
            "feature_importances": self._get_feature_importance(),
        }

    def detect_anomalies(self, events_batch: List[List[Dict]]) -> List[Dict]:
        """
        Run anomaly detection on a batch of event sequences.
        Returns anomaly scores for each sequence.
        """
        if not self.is_trained:
            self.train()

        results = []
        for events in events_batch:
            features = extract_features(events)
            features_scaled = self.scaler.transform_single(features)
            score = self.anomaly_detector.decision_function(features_scaled)
            is_anomaly = self.anomaly_detector.predict(features_scaled) == -1
            results.append({
                "anomaly_score": round(score, 4),
                "is_anomaly": is_anomaly,
                "event_count": len(events),
            })
        return results

    def save_model(self):
        """Persist trained models to disk."""
        os.makedirs(self.model_dir, exist_ok=True)
        model_state = {
            "classifier": self.classifier,
            "anomaly_detector": self.anomaly_detector,
            "scaler": self.scaler,
            "model_version": self.model_version,
        }
        with open(os.path.join(self.model_dir, "model_state.pkl"), "wb") as f:
            pickle.dump(model_state, f)
        logger.info("Models saved", path=self.model_dir)

    def load_model(self) -> bool:
        """Load pre-trained models from disk."""
        try:
            model_path = os.path.join(self.model_dir, "model_state.pkl")
            if not os.path.exists(model_path):
                logger.warning("No saved models found, training required")
                return False

            with open(model_path, "rb") as f:
                state = pickle.load(f)

            self.classifier = state.get("classifier")
            self.anomaly_detector = state.get("anomaly_detector")
            self.scaler = state.get("scaler")
            self.model_version = state.get("model_version", "1.0")

            # Validate loaded objects
            if not all([self.classifier, self.anomaly_detector, self.scaler]):
                logger.warning("Loaded model state is incomplete, retraining")
                return False

            self.is_trained = True
            logger.info("Models loaded from disk")
            return True
        except Exception as e:
            logger.warning("Failed to load models, training required", error=str(e))
            return False

    def _generate_recommendation(
        self, technique: str, confidence: float, is_anomaly: bool, events: List[Dict]
    ) -> str:
        """Generate a human-readable recommended action."""
        recommendations = {
            "lateral_movement": "Isolate affected systems and block lateral traffic. Review firewall rules for cross-segment access. Enable enhanced logging on jump servers.",
            "privilege_escalation": "Audit privileged account usage. Enable MFA for all admin accounts. Review recent group policy changes and service installations.",
            "plc_modification": "CRITICAL: Engage OT security team immediately. Isolate affected PLCs. Verify PLC logic integrity against known-good baselines. Check safety systems.",
            "persistence": "Hunt for unauthorized services, scheduled tasks, and registry modifications. Review startup programs and system drivers.",
            "exfiltration": "Monitor outbound traffic for large data transfers. Block suspicious external IPs. Review DLP policy violations.",
            "impact": "CRITICAL: Activate incident response plan. Isolate affected OT systems. Verify safety system integrity. Prepare for potential process disruption.",
            "reconnaissance": "Increase monitoring sensitivity. Deploy honeypots. Review authentication logs for scanning behavior.",
            "command_and_control": "Block known C2 indicators. Inspect DNS queries for tunneling. Review proxy logs for beaconing patterns.",
        }

        rec = recommendations.get(technique, "Investigate the identified attack pattern and escalate to SOC Tier 2.")

        if is_anomaly:
            rec = "⚠️ ANOMALOUS BEHAVIOR DETECTED. " + rec

        if confidence > 0.8:
            rec = "🔴 HIGH CONFIDENCE: " + rec
        elif confidence > 0.5:
            rec = "🟡 MODERATE CONFIDENCE: " + rec

        return rec

    def _get_feature_importance(self) -> Dict[str, float]:
        """Return feature importance scores from the classifier."""
        if not self.classifier:
            return {}

        feature_names = (
            [f"source_{s}" for s in SOURCE_MAP.keys()] +
            ["sev_mean", "sev_max", "sev_std",
             "zone_crossing", "event_count", "unique_users", "ot_ratio"]
        )

        importances = self.classifier.feature_importances_
        result = {}
        for i, name in enumerate(feature_names):
            if i < len(importances):
                result[name] = round(importances[i], 4)
        return dict(sorted(result.items(), key=lambda x: x[1], reverse=True)[:10])


# ── Singleton instance ───────────────────────────────────────────
threat_predictor = ThreatPredictor()
