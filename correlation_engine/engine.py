"""
ONGC Cybersecurity Platform - Correlation Engine
==================================================
Rule-based and temporal correlation engine that links individual
log events into attack chains. Uses:
  - Rule-based pattern matching
  - Time-window correlation
  - Asset relationship mapping
  - User behavior tracking

The engine processes normalized logs and generates incidents
when attack patterns are detected.
"""

import uuid
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional, Tuple
from collections import defaultdict
import logging

try:
    import structlog
    logger = structlog.get_logger(__name__)
except ImportError:
    logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════
# Correlation Rules Definition
# ═══════════════════════════════════════════════════════════════════

CORRELATION_RULES = [
    {
        "name": "VPN Compromise Chain",
        "description": "Detects VPN login followed by lateral movement toward OT systems",
        "severity": "critical",
        "attack_type": "External Compromise",
        "mitre_techniques": ["T1133", "T1021", "T1078"],
        "time_window_seconds": 900,
        "min_events": 4,
        "event_sequence": [
            {"source": "vpn", "event_type_pattern": "vpn_auth"},
            {"source": "linux_auth", "event_type_pattern": "ssh_login"},
            {"source": "windows_event", "event_type_pattern": "EventID_4648|EventID_4672"},
            {"source": "firewall", "event_type_pattern": "fw_zone_violation"},
        ],
        "same_user": True,
    },
    {
        "name": "Insider OT Sabotage",
        "description": "Detects legitimate user performing suspicious OT modifications",
        "severity": "critical",
        "attack_type": "Insider Threat",
        "mitre_techniques": ["T0839", "T0821", "T0831"],
        "time_window_seconds": 1200,
        "min_events": 4,
        "event_sequence": [
            {"source": "engineering_workstation", "event_type_pattern": "ews_login"},
            {"source": "engineering_workstation", "event_type_pattern": "ews_project"},
            {"source": "plc", "event_type_pattern": "plc_mode_change|plc_program_change"},
            {"source": "mms", "event_type_pattern": "mms_setting_change"},
        ],
        "same_user": True,
    },
    {
        "name": "Engineering Workstation Compromise",
        "description": "Detects workstation compromise followed by OT system access",
        "severity": "critical",
        "attack_type": "Supply Chain / Phishing",
        "mitre_techniques": ["T1566", "T1059", "T1021", "T0843"],
        "time_window_seconds": 1800,
        "min_events": 4,
        "event_sequence": [
            {"source": "windows_event", "event_type_pattern": "EventID_4688|EventID_7045"},
            {"source": "windows_event", "event_type_pattern": "EventID_4672"},
            {"source": "firewall", "event_type_pattern": "fw_zone_violation"},
            {"source": "engineering_workstation|scada|plc", "event_type_pattern": ".*"},
        ],
        "same_user": False,
    },
    {
        "name": "PLC Logic Manipulation",
        "description": "Detects unauthorized PLC programming changes",
        "severity": "critical",
        "attack_type": "OT Attack",
        "mitre_techniques": ["T0839", "T0831", "T0836"],
        "time_window_seconds": 600,
        "min_events": 3,
        "event_sequence": [
            {"source": "engineering_workstation", "event_type_pattern": "ews_project"},
            {"source": "plc", "event_type_pattern": "plc_mode_change"},
            {"source": "plc", "event_type_pattern": "plc_program_change"},
        ],
        "same_user": False,
    },
    {
        "name": "Ransomware Propagation",
        "description": "Detects ransomware-like lateral movement and encryption activity",
        "severity": "critical",
        "attack_type": "Ransomware",
        "mitre_techniques": ["T1486", "T1490", "T1021", "T1048"],
        "time_window_seconds": 1200,
        "min_events": 4,
        "event_sequence": [
            {"source": "windows_event", "event_type_pattern": "EventID_7045"},
            {"source": "firewall", "event_type_pattern": "fw_alert"},
            {"source": "windows_event", "event_type_pattern": "EventID_4648"},
            {"source": "database|windows_event", "event_type_pattern": "db_bulk_export|EventID_4688"},
        ],
        "same_user": False,
    },
    {
        "name": "Web Application Attack (RASP)",
        "description": "Detects web application attacks identified by RASP",
        "severity": "high",
        "attack_type": "Web Application Attack",
        "mitre_techniques": ["T1190", "T1059"],
        "time_window_seconds": 300,
        "min_events": 2,
        "event_sequence": [
            {"source": "rasp", "event_type_pattern": "rasp_"},
            {"source": "web_server|database|firewall", "event_type_pattern": ".*"},
        ],
        "same_user": False,
    },
    {
        "name": "Brute Force to Lateral Movement",
        "description": "Detects authentication brute force followed by successful access",
        "severity": "high",
        "attack_type": "Credential Attack",
        "mitre_techniques": ["T1110", "T1078", "T1021"],
        "time_window_seconds": 600,
        "min_events": 3,
        "event_sequence": [
            {"source": "vpn|linux_auth|active_directory", "event_type_pattern": ".*failure.*"},
            {"source": "vpn|linux_auth|active_directory", "event_type_pattern": ".*success.*"},
            {"source": "windows_event|linux_auth", "event_type_pattern": ".*login.*|EventID_4624|EventID_4648"},
        ],
        "same_user": True,
    },
    {
        "name": "Cross-Zone Access Violation",
        "description": "Detects unauthorized traffic from IT to OT zone",
        "severity": "high",
        "attack_type": "Zone Violation",
        "mitre_techniques": ["T0886"],
        "time_window_seconds": 300,
        "min_events": 2,
        "event_sequence": [
            {"source": "firewall", "event_type_pattern": "fw_zone_violation"},
            {"source": "scada|hmi|engineering_workstation|plc", "event_type_pattern": ".*login.*|.*access.*"},
        ],
        "same_user": False,
    },
]


class CorrelationEngine:
    """
    Cross-log correlation engine that connects individual events
    into attack chains using rule-based pattern matching and
    temporal analysis.
    """

    def __init__(self, rules: List[Dict] = None):
        self.rules = rules or CORRELATION_RULES
        self.incidents: List[Dict] = []
        self.event_buffer: List[Dict] = []
        self.user_events: Dict[str, List[Dict]] = defaultdict(list)
        self.asset_events: Dict[str, List[Dict]] = defaultdict(list)
        self.ip_events: Dict[str, List[Dict]] = defaultdict(list)

    def ingest_event(self, event: Dict):
        """Add a single event to the correlation buffer."""
        self.event_buffer.append(event)

        # Index by user, asset, and IP for fast lookups
        if event.get("username"):
            self.user_events[event["username"]].append(event)
        if event.get("asset"):
            self.asset_events[event["asset"]].append(event)
        if event.get("src_ip"):
            self.ip_events[event["src_ip"]].append(event)

    def ingest_batch(self, events: List[Dict]):
        """Add a batch of events to the correlation buffer."""
        for event in events:
            self.ingest_event(event)

    def correlate(self) -> List[Dict]:
        """
        Run all correlation rules against the event buffer.
        Returns a list of detected incidents.
        """
        detected_incidents = []

        for rule in self.rules:
            matches = self._match_rule(rule)
            for match in matches:
                incident = self._create_incident(rule, match)
                detected_incidents.append(incident)

        # Also try scenario-based correlation (for demo scenarios)
        scenario_incidents = self._correlate_by_scenario()
        detected_incidents.extend(scenario_incidents)

        # Deduplicate
        seen_keys = set()
        unique_incidents = []
        for inc in detected_incidents:
            key = (inc.get("correlation_rule", ""), tuple(sorted(inc.get("affected_users", []))))
            if key not in seen_keys:
                seen_keys.add(key)
                unique_incidents.append(inc)

        self.incidents = unique_incidents
        return unique_incidents

    def _match_rule(self, rule: Dict) -> List[List[Dict]]:
        """
        Match a correlation rule against the event buffer.
        Returns lists of event groups that match the rule's event sequence.
        """
        import re

        sequence = rule["event_sequence"]
        time_window = timedelta(seconds=rule["time_window_seconds"])
        min_events = rule.get("min_events", len(sequence))
        same_user = rule.get("same_user", False)

        # Group events by user if same_user constraint
        if same_user:
            event_groups = self.user_events
        else:
            # Group all events together
            event_groups = {"__all__": self.event_buffer}

        matched_chains = []

        for group_key, events in event_groups.items():
            if not events:
                continue

            # Sort by timestamp
            sorted_events = sorted(events, key=lambda e: e.get("timestamp", ""))

            # Try to find the event sequence
            chain = []
            for step in sequence:
                source_pattern = step.get("source", ".*")
                event_pattern = step.get("event_type_pattern", ".*")

                for event in sorted_events:
                    if event in chain:
                        continue

                    # Check source match (supports | for OR)
                    source_match = any(
                        re.match(s.strip(), event.get("source", ""), re.IGNORECASE)
                        for s in source_pattern.split("|")
                    )

                    # Check event type match
                    type_match = re.search(
                        event_pattern, event.get("event_type", ""), re.IGNORECASE
                    )

                    if source_match and type_match:
                        # Check time window constraint
                        if chain:
                            first_ts = chain[0].get("timestamp", "")
                            event_ts = event.get("timestamp", "")
                            try:
                                t1 = datetime.fromisoformat(first_ts) if isinstance(first_ts, str) else first_ts
                                t2 = datetime.fromisoformat(event_ts) if isinstance(event_ts, str) else event_ts
                                if abs(t2 - t1) > time_window:
                                    continue
                            except (ValueError, TypeError):
                                pass

                        chain.append(event)
                        break

            if len(chain) >= min_events:
                matched_chains.append(chain)

        return matched_chains

    def _correlate_by_scenario(self) -> List[Dict]:
        """
        Correlate events by scenario_id tag (for demo scenarios).
        Groups events with the same scenario_id into incidents.
        """
        scenario_groups = defaultdict(list)
        for event in self.event_buffer:
            sid = event.get("scenario_id")
            if sid:
                scenario_groups[sid].append(event)

        incidents = []
        for scenario_id, events in scenario_groups.items():
            if len(events) >= 3:
                sorted_events = sorted(events, key=lambda e: e.get("timestamp", ""))

                # Determine scenario metadata
                users = list(set(e.get("username") for e in events if e.get("username")))
                assets = list(set(e.get("asset") for e in events if e.get("asset")))
                severities = [e.get("severity", "info") for e in events]
                max_severity = self._max_severity(severities)

                # Compute risk score based on severity distribution
                risk_score = self._compute_risk_score(events)

                incident = {
                    "id": str(uuid.uuid4()),
                    "title": f"Correlated Attack Chain: {scenario_id}",
                    "description": self._generate_description(events),
                    "severity": max_severity,
                    "status": "new",
                    "risk_score": risk_score,
                    "affected_assets": assets,
                    "affected_users": users,
                    "attack_techniques": self._extract_techniques(events),
                    "scenario_type": scenario_id,
                    "timeline_start": sorted_events[0].get("timestamp"),
                    "timeline_end": sorted_events[-1].get("timestamp"),
                    "predicted_next_step": self._predict_next(events),
                    "correlation_rule": f"scenario_{scenario_id}",
                    "created_at": datetime.utcnow().isoformat(),
                    "events": [e for e in sorted_events],
                    "event_count": len(events),
                }
                incidents.append(incident)

        return incidents

    def _create_incident(self, rule: Dict, matched_events: List[Dict]) -> Dict:
        """Create an incident from a rule match."""
        sorted_events = sorted(matched_events, key=lambda e: e.get("timestamp", ""))
        users = list(set(e.get("username") for e in matched_events if e.get("username")))
        assets = list(set(e.get("asset") for e in matched_events if e.get("asset")))
        risk_score = self._compute_risk_score(matched_events)

        return {
            "id": str(uuid.uuid4()),
            "title": f"Detected: {rule['name']}",
            "description": rule.get("description", "") + "\n" + self._generate_description(matched_events),
            "severity": rule.get("severity", "high"),
            "status": "new",
            "risk_score": risk_score,
            "affected_assets": assets,
            "affected_users": users,
            "attack_techniques": rule.get("mitre_techniques", []),
            "scenario_type": rule.get("attack_type"),
            "timeline_start": sorted_events[0].get("timestamp") if sorted_events else None,
            "timeline_end": sorted_events[-1].get("timestamp") if sorted_events else None,
            "predicted_next_step": self._predict_next(matched_events),
            "correlation_rule": rule["name"],
            "created_at": datetime.utcnow().isoformat(),
            "events": matched_events,
            "event_count": len(matched_events),
        }

    @staticmethod
    def _compute_risk_score(events: List[Dict]) -> float:
        """Compute a risk score (0-100) based on event severities and count."""
        severity_weights = {
            "critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1
        }
        total = sum(severity_weights.get(e.get("severity", "info"), 1) for e in events)
        # Normalize to 0-100 scale, capped
        score = min(100.0, total * 2.5)
        return round(score, 1)

    @staticmethod
    def _max_severity(severities: List[str]) -> str:
        """Return the highest severity level from a list."""
        order = ["critical", "high", "medium", "low", "info"]
        for sev in order:
            if sev in severities:
                return sev
        return "info"

    @staticmethod
    def _extract_techniques(events: List[Dict]) -> List[str]:
        """Extract likely attack techniques from event types."""
        techniques = set()
        for event in events:
            et = event.get("event_type", "").lower()
            source = event.get("source", "").lower()

            if "vpn" in source or "ssh" in et:
                techniques.add("initial_access")
            if "4648" in et or "lateral" in et:
                techniques.add("lateral_movement")
            if "4672" in et or "privilege" in et or "sudo" in et:
                techniques.add("privilege_escalation")
            if "plc" in source or "plc" in et:
                techniques.add("plc_modification")
            if "mms" in source and "setting" in et:
                techniques.add("impact")
            if "exfil" in et or "bulk_export" in et:
                techniques.add("exfiltration")
            if "rasp" in source:
                techniques.add("initial_access")
            if "zone_violation" in et:
                techniques.add("lateral_movement")
            if "7045" in et or "service" in et:
                techniques.add("persistence")
            if "ransomware" in et or "malware" in et:
                techniques.add("impact")

        return list(techniques)

    @staticmethod
    def _generate_description(events: List[Dict]) -> str:
        """Generate a human-readable description of the attack chain."""
        if not events:
            return "No events to describe."

        sources = list(set(e.get("source", "unknown") for e in events))
        assets = list(set(e.get("asset", "unknown") for e in events if e.get("asset")))

        desc = f"Correlated attack chain spanning {len(events)} events "
        desc += f"across {len(sources)} log sources ({', '.join(sources[:5])}). "
        if assets:
            desc += f"Affected assets: {', '.join(assets[:8])}. "

        # Add key events
        critical_events = [e for e in events if e.get("severity") in ("critical", "high")]
        if critical_events:
            desc += f"Key events: "
            desc += "; ".join(e.get("message", "")[:100] for e in critical_events[:3])

        return desc

    @staticmethod
    def _predict_next(events: List[Dict]) -> str:
        """Predict the likely next attacker action based on the chain so far."""
        event_types = [e.get("event_type", "") for e in events]
        sources = [e.get("source", "") for e in events]

        # Simple rule-based prediction
        if any("plc_program_change" in et for et in event_types):
            return "Process manipulation or safety system bypass"
        if any("zone_violation" in et for et in event_types):
            return "OT system access and potential PLC modification"
        if any("ransomware" in et or "malware" in et for et in event_types):
            return "Data encryption and ransom demand"
        if any("bulk_export" in et for et in event_types):
            return "Data exfiltration to external C2 server"
        if any("4672" in et for et in event_types):
            return "Lateral movement using elevated privileges"
        if any("rasp" in s for s in sources):
            return "Continued web application exploitation or pivot to internal systems"
        if any("vpn" in s for s in sources):
            return "Internal reconnaissance and lateral movement"

        return "Further reconnaissance and privilege escalation"

    def get_summary(self) -> Dict[str, Any]:
        """Return a summary of correlation results."""
        return {
            "total_events_processed": len(self.event_buffer),
            "incidents_detected": len(self.incidents),
            "rules_count": len(self.rules),
            "unique_users": len(self.user_events),
            "unique_assets": len(self.asset_events),
            "severity_breakdown": {
                sev: len([i for i in self.incidents if i.get("severity") == sev])
                for sev in ["critical", "high", "medium", "low"]
            },
        }

    def reset(self):
        """Clear all buffers and results."""
        self.event_buffer.clear()
        self.user_events.clear()
        self.asset_events.clear()
        self.ip_events.clear()
        self.incidents.clear()


# ── Singleton instance ───────────────────────────────────────────
correlation_engine = CorrelationEngine()
