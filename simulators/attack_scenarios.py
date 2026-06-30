"""
ONGC Cybersecurity Platform - Attack Scenario Simulators
=========================================================
Generates realistic attack chain sequences for demonstration.
Each scenario produces a time-ordered series of correlated events
that the correlation engine should detect and link.

Scenarios:
  1. VPN Compromise
  2. Insider Attack
  3. Engineering Workstation Compromise
  4. PLC Modification
  5. Ransomware Propagation
  6. RASP SQL Injection Detection
"""

from datetime import datetime, timedelta
from typing import List, Dict
from .log_simulator import _normalized_log, USERS, IT_ASSETS, OT_ASSETS, ALL_ASSETS
import random
try:
    from faker import Faker
    fake = Faker()
except ImportError:
    class _FakeFallback:
        """Minimal fallback when faker is not installed."""
        def ipv4_public(self):
            return f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
    fake = _FakeFallback()


def scenario_vpn_compromise(base_time: datetime = None) -> List[Dict]:
    """
    Scenario 1: VPN Compromise
    ──────────────────────────
    Attacker uses stolen VPN credentials to gain initial access,
    then moves laterally through the IT network toward OT systems.

    Chain: External → VPN → Jump Server → DC → Engineering WS → SCADA
    """
    t = base_time or datetime.utcnow()
    attacker_ip = fake.ipv4_public()
    user = "j.sharma"
    scenario_id = "SC-001-VPN-COMPROMISE"

    return [
        _normalized_log(
            source="vpn", event_type="vpn_auth_failure", severity="medium",
            message=f"VPN: Failed authentication attempt for {user} from {attacker_ip}",
            username=user, asset="VPN-GW01", src_ip=attacker_ip,
            dst_ip=IT_ASSETS["VPN-GW01"]["ip"], device="VPN-GW01",
            timestamp=t, scenario_id=scenario_id,
        ),
        _normalized_log(
            source="vpn", event_type="vpn_auth_failure", severity="medium",
            message=f"VPN: Failed authentication attempt for {user} from {attacker_ip}",
            username=user, asset="VPN-GW01", src_ip=attacker_ip,
            dst_ip=IT_ASSETS["VPN-GW01"]["ip"], device="VPN-GW01",
            timestamp=t + timedelta(seconds=15), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="vpn", event_type="vpn_auth_success", severity="info",
            message=f"VPN: Authentication successful for {user} from {attacker_ip}",
            username=user, asset="VPN-GW01", src_ip=attacker_ip,
            dst_ip=IT_ASSETS["VPN-GW01"]["ip"], device="VPN-GW01",
            timestamp=t + timedelta(seconds=30), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="vpn", event_type="vpn_mfa_success", severity="info",
            message=f"VPN: MFA verification passed for {user}",
            username=user, asset="VPN-GW01", src_ip=attacker_ip,
            dst_ip=IT_ASSETS["VPN-GW01"]["ip"], device="VPN-GW01",
            timestamp=t + timedelta(seconds=45), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="vpn", event_type="vpn_connect", severity="info",
            message=f"VPN: Session established - User {user} assigned IP 192.168.100.55",
            username=user, asset="VPN-GW01", src_ip=attacker_ip,
            dst_ip="192.168.100.55", device="VPN-GW01",
            timestamp=t + timedelta(minutes=1), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="firewall", event_type="fw_allow", severity="info",
            message=f"Firewall: Allowed 192.168.100.55 -> {IT_ASSETS['JUMP-SRV01']['ip']} (SSH/22)",
            asset="FW-CORE", src_ip="192.168.100.55",
            dst_ip=IT_ASSETS["JUMP-SRV01"]["ip"], device="FW-CORE",
            timestamp=t + timedelta(minutes=2), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="linux_auth", event_type="ssh_login_success", severity="info",
            message=f"Linux Auth: SSH login successful for {user} on JUMP-SRV01",
            username=user, asset="JUMP-SRV01", src_ip="192.168.100.55",
            dst_ip=IT_ASSETS["JUMP-SRV01"]["ip"], device="JUMP-SRV01",
            timestamp=t + timedelta(minutes=2, seconds=30), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="windows_event", event_type="EventID_4648", severity="medium",
            message=f"Windows Event 4648: Explicit credential logon by {user} - target: DC01",
            username=user, asset="DC01", src_ip=IT_ASSETS["JUMP-SRV01"]["ip"],
            dst_ip=IT_ASSETS["DC01"]["ip"], device="DC01",
            timestamp=t + timedelta(minutes=5), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="active_directory", event_type="ad_logon", severity="info",
            message=f"AD: User logon to domain - User: {user} via DC01",
            username=user, asset="DC01", src_ip=IT_ASSETS["JUMP-SRV01"]["ip"],
            dst_ip=IT_ASSETS["DC01"]["ip"], device="DC01",
            timestamp=t + timedelta(minutes=5, seconds=10), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="windows_event", event_type="EventID_4672", severity="high",
            message=f"Windows Event 4672: Special privileges assigned to {user} on DC01",
            username=user, asset="DC01", src_ip=IT_ASSETS["JUMP-SRV01"]["ip"],
            dst_ip=IT_ASSETS["DC01"]["ip"], device="DC01",
            timestamp=t + timedelta(minutes=5, seconds=30), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="firewall", event_type="fw_zone_violation", severity="critical",
            message=f"Firewall FW-OT: Cross-zone traffic detected IT -> OT (JUMP-SRV01 -> ENG-WS-01)",
            asset="FW-OT", src_ip=IT_ASSETS["JUMP-SRV01"]["ip"],
            dst_ip=OT_ASSETS["ENG-WS-01"]["ip"], device="FW-OT",
            timestamp=t + timedelta(minutes=7), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="engineering_workstation", event_type="ews_login", severity="info",
            message=f"Eng WS: Engineering workstation login - Engineer: {user} on ENG-WS-01",
            username=user, asset="ENG-WS-01", src_ip=IT_ASSETS["JUMP-SRV01"]["ip"],
            dst_ip=OT_ASSETS["ENG-WS-01"]["ip"], device="ENG-WS-01",
            timestamp=t + timedelta(minutes=7, seconds=30), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="scada", event_type="scada_login", severity="info",
            message=f"SCADA: SCADA system login by {user} from ENG-WS-01",
            username=user, asset="SCADA-SRV01", src_ip=OT_ASSETS["ENG-WS-01"]["ip"],
            dst_ip=OT_ASSETS["SCADA-SRV01"]["ip"], device="SCADA-SRV01",
            timestamp=t + timedelta(minutes=8), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="ot_ids", event_type="ot_ids_policy_violation", severity="critical",
            message=f"OT IDS: IT-to-OT policy violation - {user} accessing SCADA from IT network",
            asset="FW-OT", src_ip=IT_ASSETS["JUMP-SRV01"]["ip"],
            dst_ip=OT_ASSETS["SCADA-SRV01"]["ip"], device="FW-OT",
            timestamp=t + timedelta(minutes=8, seconds=30), scenario_id=scenario_id,
        ),
    ]


def scenario_insider_attack(base_time: datetime = None) -> List[Dict]:
    """
    Scenario 2: Insider Attack
    ──────────────────────────
    A disgruntled employee uses legitimate credentials to
    access OT systems and modify PLC configurations.

    Chain: AD Login → Engineering WS → PLC Project Download → PLC Modification → Relay Change
    """
    t = base_time or datetime.utcnow()
    user = "ot_engineer1"
    scenario_id = "SC-002-INSIDER-ATTACK"

    return [
        _normalized_log(
            source="active_directory", event_type="ad_logon", severity="info",
            message=f"AD: User logon to domain - User: {user} via DC01",
            username=user, asset="DC01", src_ip=OT_ASSETS["ENG-WS-01"]["ip"],
            dst_ip=IT_ASSETS["DC01"]["ip"], device="DC01",
            timestamp=t, scenario_id=scenario_id,
        ),
        _normalized_log(
            source="engineering_workstation", event_type="ews_login", severity="info",
            message=f"Eng WS: Login after-hours by {user} on ENG-WS-01",
            username=user, asset="ENG-WS-01", src_ip=OT_ASSETS["ENG-WS-01"]["ip"],
            dst_ip=OT_ASSETS["ENG-WS-01"]["ip"], device="ENG-WS-01",
            timestamp=t + timedelta(minutes=1), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="engineering_workstation", event_type="ews_usb_detected", severity="high",
            message=f"Eng WS: USB device connected to ENG-WS-01 by {user}",
            username=user, asset="ENG-WS-01", src_ip=OT_ASSETS["ENG-WS-01"]["ip"],
            dst_ip=OT_ASSETS["ENG-WS-01"]["ip"], device="ENG-WS-01",
            timestamp=t + timedelta(minutes=2), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="engineering_workstation", event_type="ews_project_open", severity="medium",
            message=f"Eng WS: PLC project file opened for PLC-TURBINE-01 by {user}",
            username=user, asset="ENG-WS-01", src_ip=OT_ASSETS["ENG-WS-01"]["ip"],
            dst_ip=OT_ASSETS["PLC-TURBINE-01"]["ip"], device="ENG-WS-01",
            timestamp=t + timedelta(minutes=3), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="engineering_workstation", event_type="ews_project_download", severity="high",
            message=f"Eng WS: PLC program downloaded from PLC-TURBINE-01 by {user}",
            username=user, asset="ENG-WS-01", src_ip=OT_ASSETS["ENG-WS-01"]["ip"],
            dst_ip=OT_ASSETS["PLC-TURBINE-01"]["ip"], device="ENG-WS-01",
            timestamp=t + timedelta(minutes=5), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="plc", event_type="plc_mode_change", severity="critical",
            message=f"PLC: PLC-TURBINE-01 mode changed from RUN to PROGRAM",
            asset="PLC-TURBINE-01", src_ip=OT_ASSETS["ENG-WS-01"]["ip"],
            dst_ip=OT_ASSETS["PLC-TURBINE-01"]["ip"], device="PLC-TURBINE-01",
            timestamp=t + timedelta(minutes=7), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="plc", event_type="plc_program_change", severity="critical",
            message=f"PLC: Program modified on PLC-TURBINE-01",
            asset="PLC-TURBINE-01", src_ip=OT_ASSETS["ENG-WS-01"]["ip"],
            dst_ip=OT_ASSETS["PLC-TURBINE-01"]["ip"], device="PLC-TURBINE-01",
            timestamp=t + timedelta(minutes=7, seconds=30), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="engineering_workstation", event_type="ews_project_upload", severity="critical",
            message=f"Eng WS: Modified PLC program uploaded to PLC-TURBINE-01 by {user}",
            username=user, asset="ENG-WS-01", src_ip=OT_ASSETS["ENG-WS-01"]["ip"],
            dst_ip=OT_ASSETS["PLC-TURBINE-01"]["ip"], device="ENG-WS-01",
            timestamp=t + timedelta(minutes=8), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="mms", event_type="mms_setting_change", severity="critical",
            message=f"MMS: Protection relay setting changed on RELAY-01 via MMS",
            asset="RELAY-01", src_ip=OT_ASSETS["ENG-WS-01"]["ip"],
            dst_ip=OT_ASSETS["RELAY-01"]["ip"], device="RELAY-01",
            timestamp=t + timedelta(minutes=9), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="scada", event_type="scada_alarm", severity="high",
            message=f"SCADA: Process alarm - Turbine 01 parameters out of range",
            username="svc_scada", asset="SCADA-SRV01",
            src_ip=OT_ASSETS["PLC-TURBINE-01"]["ip"],
            dst_ip=OT_ASSETS["SCADA-SRV01"]["ip"], device="SCADA-SRV01",
            timestamp=t + timedelta(minutes=10), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="historian", event_type="historian_anomaly", severity="high",
            message=f"Historian: Anomalous value detected: TURBINE_01_RPM exceeded safety threshold",
            username="svc_historian", asset="HIST-SRV01",
            src_ip=OT_ASSETS["HIST-SRV01"]["ip"],
            dst_ip=OT_ASSETS["HIST-SRV01"]["ip"], device="HIST-SRV01",
            timestamp=t + timedelta(minutes=10, seconds=30), scenario_id=scenario_id,
        ),
    ]


def scenario_engineering_ws_compromise(base_time: datetime = None) -> List[Dict]:
    """
    Scenario 3: Engineering Workstation Compromise
    ───────────────────────────────────────────────
    Attacker compromises an engineering workstation via phishing,
    then uses it to access OT systems directly.

    Chain: Phishing → WS Compromise → Eng WS Access → SCADA → PLC
    """
    t = base_time or datetime.utcnow()
    user = "r.patel"
    scenario_id = "SC-003-EWS-COMPROMISE"

    return [
        _normalized_log(
            source="web_server", event_type="http_200", severity="info",
            message=f"HTTP GET /download/update.exe -> 200 on WEB-SRV01 (phishing payload delivery)",
            asset="WEB-SRV01", src_ip="10.10.5.101",
            dst_ip=IT_ASSETS["WEB-SRV01"]["ip"], device="WEB-SRV01",
            timestamp=t, scenario_id=scenario_id,
        ),
        _normalized_log(
            source="windows_event", event_type="EventID_4688", severity="info",
            message=f"Windows Event 4688: Process update.exe created by {user} on WS-IT-001",
            username=user, asset="WS-IT-001", src_ip="10.10.5.101",
            dst_ip="10.10.5.101", device="WS-IT-001",
            timestamp=t + timedelta(minutes=1), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="windows_event", event_type="EventID_7045", severity="high",
            message=f"Windows Event 7045: New service 'WindowsUpdateSvc' installed on WS-IT-001",
            username=user, asset="WS-IT-001", src_ip="10.10.5.101",
            dst_ip="10.10.5.101", device="WS-IT-001",
            timestamp=t + timedelta(minutes=2), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="windows_event", event_type="EventID_4672", severity="high",
            message=f"Windows Event 4672: Special privileges assigned to {user}",
            username=user, asset="WS-IT-001", src_ip="10.10.5.101",
            dst_ip="10.10.5.101", device="WS-IT-001",
            timestamp=t + timedelta(minutes=3), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="active_directory", event_type="ad_password_change", severity="medium",
            message=f"AD: Password changed for ot_engineer2 by {user}",
            username=user, asset="DC01", src_ip="10.10.5.101",
            dst_ip=IT_ASSETS["DC01"]["ip"], device="DC01",
            timestamp=t + timedelta(minutes=5), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="firewall", event_type="fw_zone_violation", severity="critical",
            message=f"Firewall FW-OT: Cross-zone traffic IT -> OT (WS-IT-001 -> ENG-WS-02)",
            asset="FW-OT", src_ip="10.10.5.101",
            dst_ip=OT_ASSETS["ENG-WS-02"]["ip"], device="FW-OT",
            timestamp=t + timedelta(minutes=7), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="engineering_workstation", event_type="ews_login", severity="info",
            message=f"Eng WS: Login using ot_engineer2 credentials on ENG-WS-02",
            username="ot_engineer2", asset="ENG-WS-02",
            src_ip="10.10.5.101",
            dst_ip=OT_ASSETS["ENG-WS-02"]["ip"], device="ENG-WS-02",
            timestamp=t + timedelta(minutes=8), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="scada", event_type="scada_config_change", severity="critical",
            message=f"SCADA: Configuration modified on SCADA-SRV01 by ot_engineer2",
            username="ot_engineer2", asset="SCADA-SRV01",
            src_ip=OT_ASSETS["ENG-WS-02"]["ip"],
            dst_ip=OT_ASSETS["SCADA-SRV01"]["ip"], device="SCADA-SRV01",
            timestamp=t + timedelta(minutes=10), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="plc", event_type="plc_program_change", severity="critical",
            message=f"PLC: Program modified on PLC-PUMP-01 via SCADA",
            asset="PLC-PUMP-01", src_ip=OT_ASSETS["SCADA-SRV01"]["ip"],
            dst_ip=OT_ASSETS["PLC-PUMP-01"]["ip"], device="PLC-PUMP-01",
            timestamp=t + timedelta(minutes=12), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="ot_ids", event_type="ot_ids_anomaly", severity="high",
            message=f"OT IDS: Anomalous traffic pattern - multiple PLC write commands in short window",
            asset="FW-OT", src_ip=OT_ASSETS["SCADA-SRV01"]["ip"],
            dst_ip=OT_ASSETS["PLC-PUMP-01"]["ip"], device="FW-OT",
            timestamp=t + timedelta(minutes=12, seconds=30), scenario_id=scenario_id,
        ),
    ]


def scenario_plc_modification(base_time: datetime = None) -> List[Dict]:
    """
    Scenario 4: PLC Modification
    ─────────────────────────────
    Direct PLC logic modification through compromised engineering station.

    Chain: Eng WS → PLC Download → Logic Modification → Upload → Process Impact
    """
    t = base_time or datetime.utcnow()
    user = "ot_engineer1"
    scenario_id = "SC-004-PLC-MODIFICATION"

    return [
        _normalized_log(
            source="engineering_workstation", event_type="ews_login", severity="info",
            message=f"Eng WS: Login by {user} on ENG-WS-01",
            username=user, asset="ENG-WS-01", src_ip=OT_ASSETS["ENG-WS-01"]["ip"],
            dst_ip=OT_ASSETS["ENG-WS-01"]["ip"], device="ENG-WS-01",
            timestamp=t, scenario_id=scenario_id,
        ),
        _normalized_log(
            source="engineering_workstation", event_type="ews_project_download", severity="high",
            message=f"Eng WS: PLC program downloaded from PLC-VALVE-01",
            username=user, asset="ENG-WS-01", src_ip=OT_ASSETS["ENG-WS-01"]["ip"],
            dst_ip=OT_ASSETS["PLC-VALVE-01"]["ip"], device="ENG-WS-01",
            timestamp=t + timedelta(minutes=2), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="modbus", event_type="modbus_write_multiple", severity="high",
            message=f"Modbus: Write Multiple Registers (FC16) on PLC-VALVE-01",
            asset="PLC-VALVE-01", src_ip=OT_ASSETS["ENG-WS-01"]["ip"],
            dst_ip=OT_ASSETS["PLC-VALVE-01"]["ip"], device="PLC-VALVE-01",
            timestamp=t + timedelta(minutes=5), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="plc", event_type="plc_mode_change", severity="critical",
            message=f"PLC: PLC-VALVE-01 mode changed to PROGRAM",
            asset="PLC-VALVE-01", src_ip=OT_ASSETS["ENG-WS-01"]["ip"],
            dst_ip=OT_ASSETS["PLC-VALVE-01"]["ip"], device="PLC-VALVE-01",
            timestamp=t + timedelta(minutes=6), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="plc", event_type="plc_program_change", severity="critical",
            message=f"PLC: Ladder logic modified on PLC-VALVE-01 - safety interlock bypassed",
            asset="PLC-VALVE-01", src_ip=OT_ASSETS["ENG-WS-01"]["ip"],
            dst_ip=OT_ASSETS["PLC-VALVE-01"]["ip"], device="PLC-VALVE-01",
            timestamp=t + timedelta(minutes=7), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="engineering_workstation", event_type="ews_project_upload", severity="critical",
            message=f"Eng WS: Modified PLC program uploaded to PLC-VALVE-01",
            username=user, asset="ENG-WS-01", src_ip=OT_ASSETS["ENG-WS-01"]["ip"],
            dst_ip=OT_ASSETS["PLC-VALVE-01"]["ip"], device="ENG-WS-01",
            timestamp=t + timedelta(minutes=8), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="plc", event_type="plc_mode_change", severity="critical",
            message=f"PLC: PLC-VALVE-01 mode changed back to RUN",
            asset="PLC-VALVE-01", src_ip=OT_ASSETS["ENG-WS-01"]["ip"],
            dst_ip=OT_ASSETS["PLC-VALVE-01"]["ip"], device="PLC-VALVE-01",
            timestamp=t + timedelta(minutes=9), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="scada", event_type="scada_alarm", severity="high",
            message=f"SCADA: Process alarm - Valve 01 safety interlock status: BYPASSED",
            username="svc_scada", asset="SCADA-SRV01",
            src_ip=OT_ASSETS["PLC-VALVE-01"]["ip"],
            dst_ip=OT_ASSETS["SCADA-SRV01"]["ip"], device="SCADA-SRV01",
            timestamp=t + timedelta(minutes=10), scenario_id=scenario_id,
        ),
    ]


def scenario_ransomware(base_time: datetime = None) -> List[Dict]:
    """
    Scenario 5: Ransomware Propagation
    ────────────────────────────────────
    Ransomware enters through a compromised IT workstation and propagates
    to servers and potentially OT systems.

    Chain: Phishing → Execution → Lateral Movement → Encryption → Impact
    """
    t = base_time or datetime.utcnow()
    user = "s.kumar"
    scenario_id = "SC-005-RANSOMWARE"

    return [
        _normalized_log(
            source="web_server", event_type="http_200", severity="info",
            message=f"HTTP GET /attachments/invoice.pdf.exe -> 200 (malicious download)",
            asset="WEB-SRV01", src_ip="10.10.5.102",
            dst_ip=IT_ASSETS["WEB-SRV01"]["ip"], device="WEB-SRV01",
            timestamp=t, scenario_id=scenario_id,
        ),
        _normalized_log(
            source="windows_event", event_type="EventID_4688", severity="info",
            message=f"Windows Event 4688: Process invoice.pdf.exe created by {user}",
            username=user, asset="WS-IT-002", src_ip="10.10.5.102",
            dst_ip="10.10.5.102", device="WS-IT-002",
            timestamp=t + timedelta(minutes=1), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="windows_event", event_type="EventID_7045", severity="high",
            message=f"Windows Event 7045: Suspicious service 'CryptoSvc' installed on WS-IT-002",
            username=user, asset="WS-IT-002", src_ip="10.10.5.102",
            dst_ip="10.10.5.102", device="WS-IT-002",
            timestamp=t + timedelta(minutes=2), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="firewall", event_type="fw_alert", severity="high",
            message=f"Firewall: C2 callback detected - WS-IT-002 -> external IP",
            asset="FW-CORE", src_ip="10.10.5.102",
            dst_ip=fake.ipv4_public(), device="FW-CORE",
            timestamp=t + timedelta(minutes=3), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="windows_event", event_type="EventID_4648", severity="medium",
            message=f"Windows Event 4648: Lateral movement - {user} credentials used on FILE-SRV01",
            username=user, asset="FILE-SRV01", src_ip="10.10.5.102",
            dst_ip=IT_ASSETS["FILE-SRV01"]["ip"], device="FILE-SRV01",
            timestamp=t + timedelta(minutes=5), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="windows_event", event_type="EventID_4648", severity="medium",
            message=f"Windows Event 4648: Lateral movement - {user} credentials used on DB-SRV01",
            username=user, asset="DB-SRV01", src_ip="10.10.5.102",
            dst_ip=IT_ASSETS["DB-SRV01"]["ip"], device="DB-SRV01",
            timestamp=t + timedelta(minutes=6), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="database", event_type="db_bulk_export", severity="high",
            message=f"Database: Large data export detected on DB-SRV01 by {user}",
            username=user, asset="DB-SRV01",
            src_ip="10.10.5.102",
            dst_ip=IT_ASSETS["DB-SRV01"]["ip"], device="DB-SRV01",
            timestamp=t + timedelta(minutes=7), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="windows_event", event_type="EventID_4688", severity="high",
            message=f"Windows Event 4688: vssadmin.exe delete shadows - shadow copy deletion on FILE-SRV01",
            username=user, asset="FILE-SRV01", src_ip="10.10.5.102",
            dst_ip=IT_ASSETS["FILE-SRV01"]["ip"], device="FILE-SRV01",
            timestamp=t + timedelta(minutes=8), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="firewall", event_type="fw_zone_violation", severity="critical",
            message=f"Firewall FW-OT: Ransomware attempting to spread IT -> OT",
            asset="FW-OT", src_ip="10.10.5.102",
            dst_ip=OT_ASSETS["HIST-SRV01"]["ip"], device="FW-OT",
            timestamp=t + timedelta(minutes=10), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="ot_ids", event_type="ot_ids_malware", severity="critical",
            message=f"OT IDS: Known ransomware signature detected attempting OT zone entry",
            asset="FW-OT", src_ip="10.10.5.102",
            dst_ip=OT_ASSETS["HIST-SRV01"]["ip"], device="FW-OT",
            timestamp=t + timedelta(minutes=10, seconds=5), scenario_id=scenario_id,
        ),
    ]


def scenario_rasp_sqli(base_time: datetime = None) -> List[Dict]:
    """
    Scenario 6: RASP SQL Injection Detection
    ──────────────────────────────────────────
    Web application attack detected by RASP, correlated with
    subsequent suspicious database activity.

    Chain: SQLi Attempts → RASP Detection → Database Anomaly → Data Exfiltration
    """
    t = base_time or datetime.utcnow()
    attacker_ip = fake.ipv4_public()
    scenario_id = "SC-006-RASP-SQLI"

    return [
        _normalized_log(
            source="web_server", event_type="http_200", severity="info",
            message=f"HTTP GET /api/v1/users?id=1 -> 200 (reconnaissance)",
            asset="WEB-SRV01", src_ip=attacker_ip,
            dst_ip=IT_ASSETS["WEB-SRV01"]["ip"], device="WEB-SRV01",
            timestamp=t, scenario_id=scenario_id,
        ),
        _normalized_log(
            source="web_server", event_type="http_400", severity="medium",
            message=f"HTTP GET /api/v1/users?id=1' -> 400 (SQLi probe)",
            asset="WEB-SRV01", src_ip=attacker_ip,
            dst_ip=IT_ASSETS["WEB-SRV01"]["ip"], device="WEB-SRV01",
            timestamp=t + timedelta(seconds=30), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="rasp", event_type="rasp_sql_injection", severity="critical",
            message=f"RASP: SQL injection detected - Payload: ' OR 1=1 UNION SELECT * FROM users --",
            asset="WEB-SRV01", src_ip=attacker_ip,
            dst_ip=IT_ASSETS["WEB-SRV01"]["ip"], device="WEB-SRV01",
            timestamp=t + timedelta(minutes=1), scenario_id=scenario_id,
            raw_log={"attack_type": "sql_injection", "payload": "' OR 1=1 UNION SELECT * FROM users --", "blocked": True},
        ),
        _normalized_log(
            source="rasp", event_type="rasp_sql_injection", severity="critical",
            message=f"RASP: SQL injection detected - Payload: ' UNION SELECT username,password FROM admin --",
            asset="WEB-SRV01", src_ip=attacker_ip,
            dst_ip=IT_ASSETS["WEB-SRV01"]["ip"], device="WEB-SRV01",
            timestamp=t + timedelta(minutes=1, seconds=30), scenario_id=scenario_id,
            raw_log={"attack_type": "sql_injection", "payload": "' UNION SELECT username,password FROM admin --", "blocked": True},
        ),
        _normalized_log(
            source="rasp", event_type="rasp_command_injection", severity="critical",
            message=f"RASP: Command injection detected - Payload: ; cat /etc/passwd",
            asset="WEB-SRV01", src_ip=attacker_ip,
            dst_ip=IT_ASSETS["WEB-SRV01"]["ip"], device="WEB-SRV01",
            timestamp=t + timedelta(minutes=2), scenario_id=scenario_id,
            raw_log={"attack_type": "command_injection", "payload": "; cat /etc/passwd", "blocked": True},
        ),
        _normalized_log(
            source="firewall", event_type="fw_alert", severity="high",
            message=f"Firewall: Multiple blocked requests from {attacker_ip}",
            asset="FW-CORE", src_ip=attacker_ip,
            dst_ip=IT_ASSETS["WEB-SRV01"]["ip"], device="FW-CORE",
            timestamp=t + timedelta(minutes=3), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="database", event_type="db_login_failure", severity="medium",
            message=f"Database: Failed login attempt from WEB-SRV01 (potential SQLi bypass)",
            asset="DB-SRV01", src_ip=IT_ASSETS["WEB-SRV01"]["ip"],
            dst_ip=IT_ASSETS["DB-SRV01"]["ip"], device="DB-SRV01",
            timestamp=t + timedelta(minutes=4), scenario_id=scenario_id,
        ),
        _normalized_log(
            source="web_server", event_type="http_403", severity="medium",
            message=f"HTTP POST /api/v1/admin -> 403 (blocked by RASP)",
            asset="WEB-SRV01", src_ip=attacker_ip,
            dst_ip=IT_ASSETS["WEB-SRV01"]["ip"], device="WEB-SRV01",
            timestamp=t + timedelta(minutes=5), scenario_id=scenario_id,
        ),
    ]


# ═══════════════════════════════════════════════════════════════════
# Scenario Registry
# ═══════════════════════════════════════════════════════════════════

SCENARIOS = {
    "vpn_compromise": {
        "generator": scenario_vpn_compromise,
        "title": "VPN Credential Compromise & Lateral Movement to OT",
        "severity": "critical",
        "attack_type": "External Compromise",
        "techniques": ["initial_access", "lateral_movement", "credential_access"],
    },
    "insider_attack": {
        "generator": scenario_insider_attack,
        "title": "Insider Threat - OT System Sabotage",
        "severity": "critical",
        "attack_type": "Insider Threat",
        "techniques": ["persistence", "plc_modification", "impact"],
    },
    "ews_compromise": {
        "generator": scenario_engineering_ws_compromise,
        "title": "Engineering Workstation Compromise via Phishing",
        "severity": "critical",
        "attack_type": "Supply Chain / Phishing",
        "techniques": ["initial_access", "privilege_escalation", "lateral_movement", "plc_modification"],
    },
    "plc_modification": {
        "generator": scenario_plc_modification,
        "title": "Direct PLC Logic Modification",
        "severity": "critical",
        "attack_type": "OT Attack",
        "techniques": ["plc_modification", "impact"],
    },
    "ransomware": {
        "generator": scenario_ransomware,
        "title": "Ransomware Propagation IT to OT",
        "severity": "critical",
        "attack_type": "Ransomware",
        "techniques": ["initial_access", "lateral_movement", "exfiltration", "impact"],
    },
    "rasp_sqli": {
        "generator": scenario_rasp_sqli,
        "title": "Web Application SQL Injection (RASP Detected)",
        "severity": "high",
        "attack_type": "Web Application Attack",
        "techniques": ["initial_access", "credential_access"],
    },
}


def generate_all_scenarios(base_time: datetime = None) -> List[Dict]:
    """Generate logs for all attack scenarios."""
    t = base_time or datetime.utcnow() - timedelta(hours=2)
    all_logs = []
    offset = timedelta(0)
    for name, scenario in SCENARIOS.items():
        logs = scenario["generator"](base_time=t + offset)
        all_logs.extend(logs)
        offset += timedelta(minutes=20)  # Space scenarios apart
    all_logs.sort(key=lambda x: x["timestamp"])
    return all_logs


def generate_scenario(name: str, base_time: datetime = None) -> List[Dict]:
    """Generate logs for a specific attack scenario."""
    if name not in SCENARIOS:
        raise ValueError(f"Unknown scenario: {name}. Available: {list(SCENARIOS.keys())}")
    return SCENARIOS[name]["generator"](base_time=base_time)
