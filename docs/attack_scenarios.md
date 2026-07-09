# Simulated Attack Scenarios

This document provides a detailed, step-by-step breakdown of the **6 built-in attack scenarios** orchestrated by the telemetry simulator (defined in [attack_scenarios.py](file:///home/kripton/Projects/ongc-cybersecurity/simulators/attack_scenarios.py)).

---

## 💻 Scenario 1: VPN Compromise (`SC-001-VPN-COMPROMISE`)
*   **Theme**: An external attacker uses stolen VPN credentials of user `j.sharma` to breach the corporate network, pivots laterally, crosses the OT boundary, and establishes access to SCADA control servers.
*   **MITRE ATT&CK Techniques**: `T1133` (External Remote Services), `T1021` (Lateral Movement), `T1078` (Valid Accounts), `T0886` (Lateral Movement Between Zones).

### Attack Chain Steps

```mermaid
chronology
    title Scenario 1 Sequence
    2026-07-09T12:00:00 : VPN Auth Failure (Attacker tries credentials)
    2026-07-09T12:00:15 : VPN Auth Failure (Retry)
    2026-07-09T12:00:30 : VPN Auth Success (Correct password used)
    2026-07-09T12:00:45 : VPN MFA Success (MFA bypass or push fatigue)
    2026-07-09T12:01:00 : VPN Session Connected (IP 192.168.100.55 assigned)
    2026-07-09T12:02:00 : FW Core Allow (Traffic to JUMP-SRV01:22 allowed)
    2026-07-09T12:02:30 : SSH Logon Success (Logged in to JUMP-SRV01)
    2026-07-09T12:05:00 : explicit Logon (EventID 4648 targeting DC01)
    2026-07-09T12:05:10 : AD Domain Logon (Registered on Domain Controller)
    2026-07-09T12:05:30 : Privilege Assigned (EventID 4672 on DC01)
    2026-07-09T12:07:00 : FW Zone Violation (Traffic JUMP-SRV01 -> ENG-WS-01)
    2026-07-09T12:07:30 : EWS Logon (Session established on ENG-WS-01)
    2026-07-09T12:08:00 : SCADA Login (Accessing SCADA-SRV01 from ENG-WS-01)
    2026-07-09T12:08:30 : OT IDS Policy Alert (Cross-Zone violation flagged)
```

---

## 🧑‍💻 Scenario 2: Insider Threat Sabotage (`SC-002-INSIDER-ATTACK`)
*   **Theme**: A disgruntled OT engineer (`ot_engineer1`) uses legitimate credentials during off-hours to infect an engineering station, modify PLC logic on a turbine system, and alter safety relay configurations.
*   **MITRE ATT&CK Techniques**: `T0839` (Modify Program), `T0831` (Parameter Modification), `T1091` (Replication Through Removable Media), `T0809` (Data Destruction).

### Attack Chain Steps
1.  **Domain Login**: Active Directory logs domain authentication for `ot_engineer1` via `DC01` from engineering workstation `ENG-WS-01`.
2.  **EWS Local Login**: Local login recorded on `ENG-WS-01` flag off-hours access.
3.  **Removable Media Ingress**: USB drive insertion event detected (`ews_usb_detected`) on the engineering workstation.
4.  **PLC Project Access**: PLC programming tool opens the logic file targeting `PLC-TURBINE-01`.
5.  **PLC Logic Download**: Reads current logic state from `PLC-TURBINE-01` to workstation.
6.  **PLC Mode Switch**: PLC state is changed from RUN to PROGRAM mode.
7.  **PLC Logic upload**: Modified program uploaded to `PLC-TURBINE-01` (overwriting existing logic).
8.  **Industrial MMS setting change**: Relays parameters on `RELAY-01` are altered via MMS protocols to bypass protection settings.
9.  **SCADA Alarm**: Turbine physical parameters exceed safe thresholds.
10. **Historian Anomaly**: Process historian flags an RPM safety threshold breach.

---

## 🎣 Scenario 3: Workstation Compromise via Phishing (`SC-003-EWS-COMPROMISE`)
*   **Theme**: An external attacker targets user `r.patel` with a phishing email. The victim downloads a malicious executable, giving the attacker corporate access. The attacker then resets credentials on the domain controller, moves laterally to the OT zone, and overrides a PLC pump system.
*   **MITRE ATT&CK Techniques**: `T1566` (Phishing), `T1059` (Execution), `T1078` (Valid Accounts), `T0839` (Modify Program).

### Attack Chain Steps
1.  **Reconnaissance & Phishing Delivery**: Web Server logs HTTP GET request for a payload disguised as a Windows update (`update.exe`) from IT workstation `WS-IT-001`.
2.  **Execution**: Local Windows Event ID `4688` logs process creation for `update.exe`.
3.  **Persistence**: Event ID `7045` logs installation of a new background service (`WindowsUpdateSvc`).
4.  **Privilege Escalation**: Special privileges are assigned (`EventID_4672`) on `WS-IT-001`.
5.  **Credential Access**: Active Directory logs password reset for user `ot_engineer2` initiated from `WS-IT-001`.
6.  **Zone Crossing**: OT firewall blocks or flags cross-zone communication between IT `WS-IT-001` and OT `ENG-WS-02`.
7.  **OT Logon**: Remote desktop session initiated on `ENG-WS-02` using the hijacked `ot_engineer2` account.
8.  **SCADA Tampering**: Operator overrides configurations on `SCADA-SRV01` via the HMI interface.
9.  **PLC Manipulation**: SCADA pushes logic modifications to `PLC-PUMP-01`.
10. **OT IDS Alert**: OT network intrusion system flags anomalous Modbus/TCP write parameters.

---

## 🎛️ Scenario 4: Direct PLC Modification (`SC-004-PLC-MODIFICATION`)
*   **Theme**: An attacker compromises an engineering workstation and interacts directly with a field device using industrial protocols (Modbus), bypassing SCADA security controls.
*   **MITRE ATT&CK Techniques**: `T0839` (Modify Program), `T0831` (Parameter Modification), `T0836` (Modify Parameter).

### Attack Chain Steps
1.  **Workstation Access**: Local login recorded on Engineering Workstation `ENG-WS-01` by `ot_engineer1`.
2.  **Logic Pull**: Downloads the PLC backup program from `PLC-VALVE-01` to EWS tool.
3.  **Direct Modbus Write**: Modbus protocol log records a direct "Write Multiple Registers" (`FC16`) query sent to `PLC-VALVE-01` from `ENG-WS-01`.
4.  **PLC State Override**: PLC mode is toggled to PROGRAM mode.
5.  **Interlock Bypassed**: Logic program modified to bypass standard safety interlocks on `PLC-VALVE-01`.
6.  **PLC Program Upload**: Commits the bypass logic to the physical controller memory.
7.  **PLC RUN Toggled**: Restores PLC state to RUN.
8.  **SCADA Event**: SCADA queries the device registers and generates a warning alarm indicating the safety interlock is BYPASSED.

---

## 🦠 Scenario 5: Ransomware Propagation (`SC-005-RANSOMWARE`)
*   **Theme**: Ransomware enters through a phishing attachment on IT workstation `WS-IT-002`, propagates to key corporate database and file servers, and attempts to spread into the OT historian server.
*   **MITRE ATT&CK Techniques**: `T1486` (Data Encrypted for Impact), `T1490` (Inhibit System Recovery), `T1021` (Lateral Movement), `T1048` (Exfiltration Over Alternative Protocol).

### Attack Chain Steps
1.  **Attachment Download**: Malicious file `invoice.pdf.exe` downloaded from external web server on `WS-IT-002`.
2.  **Ransomware Execution**: Process creation log recorded for the executable.
3.  **Encrypter Service**: Suspicious service `CryptoSvc` installed locally.
4.  **C2 Beaconing**: Core Firewall flags suspicious outgoing network beacons to a command-and-control server.
5.  **Lateral Propagation (File Server)**: Windows Event log flags network logon using compromised `s.kumar` credentials to `FILE-SRV01`.
6.  **Lateral Propagation (Database)**: Network logon using compromised `s.kumar` credentials to `DB-SRV01`.
7.  **Data Harvesting**: Large database export operation (`db_bulk_export`) recorded on `DB-SRV01`.
8.  **Backup Destruction**: System executes shadow copy deletion command `vssadmin.exe delete shadows` on `FILE-SRV01`.
9.  **Zone Traversal**: Firewall OT flags incoming ransomware packets traversing from IT `WS-IT-002` targeting `HIST-SRV01` (Historian).
10. **OT IDS Block**: OT Intrusion Detection System triggers a signature match for known industrial ransomware strains.

---

## 🛡️ Scenario 6: RASP SQL Injection Detection (`SC-006-RASP-SQLI`)
*   **Theme**: An external attacker attempts to exploit SQL injection vulnerabilities in a public-facing corporate web portal. The portal is protected by RASP middleware, which blocks the injection. The attacker then attempts command injection and probes database logins directly.
*   **MITRE ATT&CK Techniques**: `T1190` (Exploit Public-Facing Application), `T1059` (Execution), `T1110` (Brute Force).

### Attack Chain Steps
1.  **HTTP Reconnaissance**: Web Server logs normal HTTP GET request for a user ID from external attacker IP.
2.  **SQLi Probing**: Web Server returns HTTP 400 (Bad Request) after receiving a single quote character in parameter fields.
3.  **RASP SQLi Blocking**: RASP middleware blocks SQLi query containing `' OR 1=1 UNION SELECT * FROM users --` and generates a critical alert.
4.  **RASP SQLi Blocking (Retry)**: RASP blocks a second credential injection attempt targeting the login endpoint.
5.  **RASP Command Injection Block**: RASP blocks a command injection query containing shell characters `; cat /etc/passwd`.
6.  **Firewall Ingress Alert**: Firewall detects anomalous connection rates from the attacker's IP.
7.  **Database Direct Probe**: Audit log flags failed database login attempts coming directly from `WEB-SRV01` server (representing the attacker trying to bypass web filters).
8.  **Final block**: Web server drops further attacker requests with an HTTP 403 Forbidden status.
