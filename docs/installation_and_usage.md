# Installation & Usage Guide

This document provides step-by-step setup guides to deploy the **ONGC Cybersecurity Platform** in both containerized and local development environments.

---

## 📋 Prerequisites

Before starting, ensure that your system meets the following software requirements:

*   **Operating System**: Linux (recommended), macOS, or Windows 10/11 (with WSL2).
*   **Docker**: Docker Desktop or Docker Engine version 20.10+ (for Docker deployments).
*   **Docker Compose**: Version 2.0+ (for Docker deployments).
*   **Python**: Version 3.10 or 3.11 (for local virtual environment setup).
*   **Node.js**: Version 18+ and `npm` package manager (for local frontend building).

---

## 🐳 Option A: Deployment via Docker Compose (Recommended)

Docker Compose orchestrates the entire multi-service stack (PostgreSQL, Redis, FastAPI Backend, and React Frontend) with a single command. It maps persistent volumes for the database and mounts local directory paths for dynamic source reloading.

### Step 1: Spin Up the Stack
Navigate to the root directory of the project and execute:
```bash
docker-compose up --build
```
*   The `--build` flag forces Docker to rebuild the backend and frontend image containers, ensuring code modifications are active.
*   To run the containers in detached (background) mode, append `-d`:
```bash
docker-compose up -d --build
```

### Step 2: Access the Services
Once all containers show a status of `healthy` in your terminal logs:
*   **Frontend Dashboard**: Open your browser to `http://localhost:5173`.
*   **Interactive Swagger Documentation**: Open `http://localhost:8000/docs`.
*   **Re-doc API Reference**: Open `http://localhost:8000/redoc`.
*   **PostgreSQL Port**: Port `5432` is exposed on `localhost`.
*   **Redis Port**: Port `6379` is exposed on `localhost`.

### Step 3: Tear Down the Stack
To stop and clean up containers, networks, and volumes:
```bash
docker-compose down -v
```

---

## 💻 Option B: Manual Local Setup (Development)

If you are developing locally or do not want to use Docker, you can run the services manually. The system will fall back to using an in-memory mock store if a PostgreSQL database or Redis cache is unavailable.

### 🐍 1. Backend Service Setup

#### Step 1: Create a Python Virtual Environment
Run the following from the project root directory:
```bash
python -m venv venv
```
Activate the environment:
*   **Linux / macOS**:
    ```bash
    source venv/bin/activate
    ```
*   **Windows (Command Prompt)**:
    ```cmd
    venv\Scripts\activate.bat
    ```

#### Step 2: Install Python Dependencies
```bash
pip install --upgrade pip
pip install -r backend/requirements.txt
```

#### Step 3: Configure Environment Variables
Copy or create a `.env` file at the project root directory:
```ini
APP_NAME="ONGC Cross-Log Correlation Engine"
APP_VERSION="1.0.0"
DEBUG=True
HOST=0.0.0.0
PORT=8000

# Set these if running local PostgreSQL / Redis instances
DATABASE_URL=postgresql+asyncpg://ongc:ongc_secure_2024@localhost:5432/ongc_cybersecurity
DATABASE_SYNC_URL=postgresql+psycopg2://ongc:ongc_secure_2024@localhost:5432/ongc_cybersecurity
REDIS_URL=redis://localhost:6379/0

SIMULATION_INTERVAL=2.0
ENABLE_LIVE_SIMULATION=True
RASP_ENABLED=True
```
*Note: If no database/Redis URL parameters are configured or reachable, the backend will auto-initialize in prototype mock mode.*

#### Step 4: Run the FastAPI Web Application
Start the Uvicorn ASGI server:
```bash
uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --reload
```

---

### ⚛️ 2. Frontend Dashboard Setup

#### Step 1: Navigate and Install Node Packages
In a new terminal window, navigate to the `frontend/` directory:
```bash
cd frontend
npm install
```

#### Step 2: Launch the Vite Dev Server
```bash
npm run dev
```
Open your browser and navigate to `http://localhost:5173` to access the React interface.

---

## 🕹️ Interacting with the Platform API

The platform exposes several interactive REST endpoints via the Swagger UI (`http://localhost:8000/docs`). Analysts can use these to manually test features and triggers:

### 1. Trigger Simulation Scenarios
*   `POST /api/v1/simulate/scenario/{scenario_name}`: Triggers the generation of an attack event chain. Replace `{scenario_name}` with one of the following:
    *   `vpn_compromise`
    *   `insider_attack`
    *   `ews_compromise`
    *   `plc_modification`
    *   `ransomware`
    *   `rasp_sqli`
*   `POST /api/v1/simulate/random?count=20`: Generates background noise events to populate the dashboard metrics.

### 2. Run the Correlation Engine
*   `POST /api/v1/correlations/run`: Triggers manual log aggregation and correlates new event patterns in the event buffer, generating new incidents.

### 3. Retrain AI Models
*   `POST /api/v1/predictions/train`: Retrains the pure-Python Gaussian Naive Bayes and Statistical Anomaly models using logs from a specified dataset.
    *   **Parameters**: `dataset_path` (default: `data/sample_dataset.csv`)
    *   **Returns**: Train and test accuracy percentages.
