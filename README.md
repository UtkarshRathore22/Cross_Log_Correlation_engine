# ONGC Cybersecurity Platform
### AI-Powered Cross-Log Correlation and Attack Path Reconstruction Engine

The **ONGC Cybersecurity Platform** is a state-of-the-art security monitoring dashboard designed for converged Information Technology (IT) and Operational Technology (OT) networks. It is tailored for industrial critical infrastructure environments—such as oil refineries, natural gas distribution centers, and drilling rigs—where cyber threats can move laterally from corporate IT networks into critical physical control processes.

The platform ingests multi-source logs, normalizes them into a unified schema, correlates temporal event chains to identify multi-stage attacks, visualizes the progression of the intrusion in a directed attack graph, and applies machine learning to predict the attacker's next likely action and recommend response actions.

---

## 🚀 Key Features

*   **Converged IT/OT Telemetry Simulator**: Simulates high-fidelity telemetry from 17 distinct log sources, spanning corporate IT (Active Directory, VPN, Firewall, Web Servers, Database, RASP) and industrial OT (SCADA, HMI, Historian, PLC, IEC-104, Modbus, MMS, OT-IDS).
*   **Temporal Cross-Log Correlation Engine**: Rule-based engine that links isolated events from disparate devices and log sources into unified, multi-stage attack scenarios within sliding time windows.
*   **D3.js-Compatible Attack Graph Builder**: Automatically constructs topological and temporal directed graphs representing attack paths. Nodes represent users, assets, and events, allowing analysts to visualize exactly how an attack progressed and pinpoint critical chokepoints.
*   **Pure-Python AI Threat Predictor**: A lightweight, zero-dependency machine learning engine implementing:
    *   **Gaussian Naive Bayes Classifier** to predict the next MITRE ATT&CK technique in the intrusion chain.
    *   **Statistical Anomaly Detector** based on feature-wise z-score analysis to flag highly anomalous event sequences.
*   **Runtime Application Self-Protection (RASP) Middleware**: Native FastAPI middleware that blocks web application attacks (SQLi, Path Traversal, Command Injection) at the application layer and feeds telemetry to the correlator.
*   **React Dashboard**: A modern web interface displaying real-time events, risk heatmaps, interactive attack graphs, AI-predicted risks, global search, and interactive controls to trigger simulated scenarios.

---

## 📂 Repository Structure

```directory
ongc-cybersecurity/
├── ai_engine/                # Machine Learning engine (features, Naive Bayes, anomaly detection)
│   ├── dataset_parser.py     # Parses JSON/CSV datasets into ML sequence formats
│   └── predictor.py          # ThreatPredictor class, Gaussian NB, anomaly classifier
├── attack_graph/             # Directed attack path graph construction
│   └── graph_builder.py      # SimpleDigraph structure & D3 formats
├── backend/                  # FastAPI web server and database connectors
│   ├── app/
│   │   ├── api/routes.py     # REST endpoints (logs, incidents, graphs, predictions)
│   │   ├── core/             # Configuration, database setup, Redis caching
│   │   ├── middleware/rasp.py# RASP blocking middleware
│   │   └── services/         # In-memory data store for prototype runs
│   ├── mock_backend.py       # Standalone mock server
│   └── Dockerfile.backend    # Docker image definition for backend
├── correlation_engine/       # Log correlation engine
│   └── engine.py             # Rule definitions & temporal matching logic
├── data/                     # Raw datasets & CSV samples for training
├── database/                 # Database scripts & migration plans
│   └── schema.sql            # PostgreSQL schema (normalized logs, incidents, predictions, etc.)
├── docs/                     # Detailed architectural and user guides
├── frontend/                 # React Vite dashboard
│   ├── src/                  # React source files, components, and views
│   └── Dockerfile.frontend   # Docker image definition for frontend
├── simulators/               # IT/OT log generators & scenarios
│   ├── log_simulator.py      # Core generators for 17 telemetry logs
│   └── attack_scenarios.py   # Multi-stage attack chain simulators
└── docker-compose.yml        # Orchestrates Postgres, Redis, Backend, and Frontend
```

---

## 🧭 Documentation Index

For in-depth explanations of the system components and instructions on how to run them, refer to the following specialized guides:

1.  📄 **[Architecture & Unified Schema](file:///home/kripton/Projects/ongc-cybersecurity/docs/architecture.md)**: Details the microservice communication, system components, and the unified schema used to normalize IT and OT logs.
2.  📄 **[Correlation Engine & Rules](file:///home/kripton/Projects/ongc-cybersecurity/docs/correlation_rules.md)**: Explains the rule matching engine, temporal windows, and lists all predefined rules (e.g., VPN compromise, insider sabotage).
3.  📄 **[AI Threat Prediction Engine](file:///home/kripton/Projects/ongc-cybersecurity/docs/ai_threat_prediction.md)**: Breaks down the feature extraction (24 features), custom classifier mathematics, anomaly detection logic, and retraining process.
4.  📄 **[Simulated Attack Scenarios](file:///home/kripton/Projects/ongc-cybersecurity/docs/attack_scenarios.md)**: Maps out the multi-stage event chains of the 6 simulated scenarios, detailing the threat progression from corporate ingress to physical process impact.
5.  📄 **[Installation & Usage Guide](file:///home/kripton/Projects/ongc-cybersecurity/docs/installation_and_usage.md)**: Detailed commands for running the platform via Docker Compose or locally inside a virtual environment.

---

## 🛠️ Quick Start

To run the entire platform including the PostgreSQL database, Redis cache, FastAPI backend, and React frontend:

### Prerequisites
Make sure you have [Docker](https://docs.docker.com/get-docker/) and [Docker Compose](https://docs.docker.com/compose/install/) installed.

### Start the Services
Run the following command at the root of the repository:
```bash
docker-compose up --build
```

Once all containers are running:
*   **Web Dashboard**: Access at `http://localhost:5173`
*   **FastAPI Interactive Swagger Docs**: Access at `http://localhost:8000/docs`
*   **PostgreSQL Database**: Accessible at `localhost:5432` (user: `ongc`, password: `ongc_secure_2024`, db: `ongc_cybersecurity`)
