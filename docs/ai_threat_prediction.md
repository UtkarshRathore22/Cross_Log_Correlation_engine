# AI Threat Prediction Engine

This document explains the pure-Python machine learning modules, feature engineering process, mathematical models, and retraining procedures implemented in the **AI Threat Prediction Engine**.

---

## 🧠 Overview & Pure-Python Design

To ensure high performance, low latency, and zero dependency issues in restricted critical infrastructure environments, the threat prediction engine (located in the [ai_engine/](file:///home/kripton/Projects/ongc-cybersecurity/ai_engine/) directory) is written entirely in pure Python. It avoids external machine learning frameworks (such as scikit-learn, numpy, or tensorflow) while implementing feature scaling, statistical anomaly detection, and classification.

---

## 🛠️ Feature Engineering

Before training or inference, log event sequences are converted into a **24-dimensional feature vector** by [extract_features](file:///home/kripton/Projects/ongc-cybersecurity/ai_engine/predictor.py#L63-L124). The features capture:

1.  **Source Distribution (Features 0–16)**: The ratio of events belonging to each of the 17 normalized log sources:
    *   *IT Sources*: `windows_event`, `active_directory`, `vpn`, `firewall`, `linux_auth`, `web_server`, `database`, `rasp`.
    *   *OT Sources*: `scada`, `historian`, `hmi`, `engineering_workstation`, `plc`, `iec104`, `modbus`, `mms`, `ot_ids`.
2.  **Severity Statistics (Features 17–19)**:
    *   *Mean Severity*: Numerical average of severity mappings (`critical: 4`, `high: 3`, `medium: 2`, `low: 1`, `info: 0`).
    *   *Max Severity*: The highest severity mapping in the sequence.
    *   *Standard Deviation*: Dispersion of severity across the event sequence.
3.  **Zone Crossing (Feature 20)**: Binary flag (`1.0` or `0.0`) indicating if the sequence contains both IT and OT event sources, reflecting corporate-to-control network traversal.
4.  **Event Count (Feature 21)**: Log sequence length normalized by a scaling factor of 20: $\min(\text{length}/20, 1.0)$.
5.  **Unique Users (Feature 22)**: Number of unique usernames involved in the sequence, normalized: $\min(\text{users}/5, 1.0)$.
6.  **OT Ratio (Feature 23)**: Ratio of OT events to the total number of events in the sequence.

---

## 🔬 Mathematical Models

### 1. StandardScaler (Feature Scaling)
Normalizes features using Z-score standardization so that each feature has a mean ($\mu$) of 0 and a standard deviation ($\sigma$) of 1.
For each sample feature $x_j$:
$$x'_j = \frac{x_j - \mu_j}{\sigma_j}$$

### 2. Gaussian Naive Bayes Classifier
Classifies event sequences into one of 8 potential next-technique categories:
*   `lateral_movement`
*   `privilege_escalation`
*   `plc_modification`
*   `persistence`
*   `exfiltration`
*   `impact`
*   `reconnaissance`
*   `command_and_control`

#### Mathematical Formula
The classifier uses Bayes' theorem to calculate the probability of class $C_k$ given feature vector $\mathbf{x}$:
$$P(C_k | \mathbf{x}) \propto P(C_k) \prod_{j=1}^{d} P(x_j | C_k)$$

Where:
*   $P(C_k)$ is the class prior probability (number of training samples in class $C_k$ divided by total training samples).
*   $P(x_j | C_k)$ is the conditional probability of feature $x_j$ given class $C_k$, modeled as a Gaussian distribution:
$$P(x_j | C_k) = \frac{1}{\sqrt{2\pi\sigma^2_{k,j}}} \exp\left( - \frac{(x_j - \mu_{k,j})^2}{2\sigma^2_{k,j}} \right)$$

To prevent floating-point underflow, calculations are performed in log-space:
$$\ln P(C_k | \mathbf{x}) \propto \ln P(C_k) - \sum_{j=1}^{d} \left( 0.5 \ln(2\pi\sigma^2_{k,j}) + \frac{(x_j - \mu_{k,j})^2}{2\sigma^2_{k,j}} \right)$$

Class probabilities are subsequently computed via the Softmax function over the log probabilities.

### 3. Statistical Anomaly Detector
Identifies anomalous event sequences. It computes an anomaly score based on feature-wise Z-score distance:
$$\text{Score}(\mathbf{x}) = - \frac{1}{d} \sum_{j=1}^{d} \left| \frac{x_j - \mu_j}{\sigma_j} \right|$$

*   The training dataset anomaly scores are sorted.
*   The threshold is set at the $N$-th percentile based on a `contamination` factor (default: `0.1` or 10%).
*   An incoming sequence is flagged as an anomaly (`is_anomaly: true`) if its score is below the threshold.

---

## 📈 Model Inference & Recommended Actions

During inference, the predictor outputs a detailed dictionary (via `predict(events)`):
```json
{
  "predictions": {
    "lateral_movement": 0.0512,
    "plc_modification": 0.8123,
    ...
  },
  "top_prediction": "plc_modification",
  "confidence": 0.8123,
  "anomaly_score": -1.242,
  "is_anomaly": false,
  "model_version": "1.0",
  "recommended_action": "🔴 HIGH CONFIDENCE: CRITICAL: Engage OT security team immediately. Isolate affected PLCs. Verify PLC logic integrity against known-good baselines. Check safety systems.",
  "feature_importances": {
    "ot_ratio": 0.2312,
    "source_plc": 0.1843,
    ...
  }
}
```

---

## 🔄 Retraining & Dataset Ingestion

The engine supports dynamic retraining via the web API.

```mermaid
sequenceDiagram
    participant Analyst
    participant API as API Router
    participant Parser as Dataset Parser
    participant Predictor as Threat Predictor
    participant Disk as Saved State (PKL)

    Analyst->>API: POST /api/v1/predictions/train?dataset_path=data/sample_dataset.csv
    API->>Parser: parse_log_dataset(dataset_path)
    Parser->>Parser: Group logs by User/IP
    Parser->>Parser: Extract sliding window sequences
    Parser-->>API: Returns X (features) and y (labels)
    API->>Predictor: train_on_data(X, y)
    Predictor->>Predictor: Standardize & Split Data
    Predictor->>Predictor: Fit Gaussian GNB & Anomaly thresholds
    Predictor->>Disk: save_model()
    Predictor-->>API: Returns accuracy scores
    API-->>Analyst: HTTP 200 (Success summary)
```

### Ingestion Dataset Format
The training parser accepts CSV and JSON formats containing raw log lines. The dataset parser slides a window across chronologically sorted sessions (grouped by user/IP) and associates features with the target label of the final event in the window.

Example CSV structure:
```csv
timestamp,source,event_type,severity,username,asset,src_ip,message,label
2026-07-09T12:00:00Z,vpn,vpn_auth_success,info,j.sharma,VPN-GW01,1.1.1.1,VPN login success,lateral_movement
2026-07-09T12:05:00Z,linux_auth,ssh_login_success,info,j.sharma,JUMP-SRV01,10.10.1.1,SSH login successful,lateral_movement
```
*   `label` specifies the MITRE technique category target.
