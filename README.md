# TriSight

> *"One eye is machine learning, one is deep learning, the third is explainable AI — it detects threats and tells you why."*

A real-time network intrusion detection system built as an AI Engineering capstone project (2026).  
Trinetra watches live network traffic, raises alerts the moment something looks suspicious, and **explains every decision** — which features triggered it, how confident the model is, and which MITRE ATT&CK technique the attacker was likely using.

---

## What it does

| Capability | Detail |
|---|---|
| **Detect 9 attack types** | DDoS, DoS Hulk, PortScan, Bot, FTP-Patator, SSH-Patator, Web Brute Force, SQL Injection — plus Unknown Anomaly |
| **Explain every alert** | SHAP shows *which* of 77 packet features drove the decision; LIME gives a second cross-check |
| **Map to MITRE ATT&CK** | Every alert links to a technique ID, tactic, and recommended countermeasures |
| **Live dashboard** | Real-time traffic chart, severity cards, full alerts table, MITRE matrix — no page reloads |
| **Works without admin rights** | Built-in simulation mode demos everything without a network card or Npcap |

---

## Quick start

```powershell
# 1. Clone and set up
git clone https://github.com/<your-username>/trisight
cd trisight
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt

# 2. Run
uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

Open **http://127.0.0.1:8000**, click **Train Models**, then **Start Capture**.  
API docs: **http://127.0.0.1:8000/docs**

> **Windows live capture:** install [Npcap](https://npcap.com) with *WinPcap API-compatible mode* enabled, then run the server as Administrator.  
> **Python 3.11+** required.

---

## The three eyes

| Eye | Component | What it does |
|---|---|---|
| 👁️ **ML** | Random Forest | Supervised classifier — identifies the specific attack type. Fires only when confidence ≥ 65 %. |
| 👁️ **DL** | Autoencoder (PyTorch) | Trained on normal traffic only. Flags anything that reconstructs poorly — catches attacks the classifier has never seen. |
| 👁️ **XAI** | SHAP + LIME | Not a detector. For every alert, SHAP computes per-feature contribution scores; LIME provides a model-agnostic local explanation as a second opinion. |

**Isolation Forest** runs alongside the Autoencoder as a consensus partner. When *both* agree a flow is anomalous, the system raises an "Unknown Anomaly" alert. One detector firing alone produces no alert — this keeps false positives manageable.

---

## How it works

```
Network card
    → Packet queue (Scapy / Npcap)
    → Flow aggregator (groups packets into conversations)
    → Feature extractor (77 CIC-IDS2017 features per flow)
    → Tiered ensemble decision:
         Tier 1 — RF spots known attack (≥65% confidence) → Full alert
         Tier 2 — RF says benign, but AE + IF both flag it → Unknown Anomaly alert
         Tier 3 — Only one anomaly detector fires → Logged, no alert
    → SHAP + LIME explanation
    → MITRE ATT&CK mapping
    → Alert stored in SQLite, pushed to browser over SSE
```

---

## Architecture

```mermaid
flowchart TD
    subgraph Capture["Packet Capture (Scapy / Npcap)"]
        NIC[Network Interface] --> PQ[Packet Queue]
        PQ --> FA[Flow Aggregator]
        FA -->|completed flow| FE["Feature Extraction\n77 CIC-IDS2017 features"]
    end

    subgraph Detection["Detection Layer"]
        FE --> RF["👁️ ML — Random Forest\nSupervised · 9 attack classes"]
        FE --> AE["👁️ DL — Autoencoder\nReconstruction error · normal traffic only"]
        FE --> IF["Supporting — Isolation Forest\nConsensus partner for Autoencoder"]
        RF --> MM["Tiered Ensemble\n(ModelManager)"]
        AE --> MM
        IF --> MM
    end

    subgraph XAI["👁️ XAI — Explainability"]
        MM -->|flagged flow| SH["SHAP TreeExplainer\nPer-feature contribution"]
        MM -->|flagged flow| LM["LIME Tabular\nModel-agnostic explanation"]
    end

    subgraph Alert["Alert Pipeline"]
        SH --> AG["Alert Generator\nSummary + severity + actions"]
        LM --> AG
        AG --> MI["MITRE ATT&CK Mapper\nTechnique · Tactic · URL"]
        MI --> DB[("SQLite\nAlert store")]
    end

    subgraph UI["Web Dashboard (FastAPI + Chart.js)"]
        DB -->|REST API| Dash[Alerts / Stats / MITRE matrix]
        MM -->|SSE stream| Live[Live traffic chart]
    end
```

---

## Results

> All metrics below are **training-set figures** on a 5 000-sample synthetic subsample of CIC-IDS2017. There is no held-out test set yet — treat these as proof-of-concept numbers, not production benchmarks.

| Component | Metric | Value |
|---|---|---|
| Random Forest | Training accuracy | **99.8 %** |
| Random Forest | Training time | 0.86 s |
| Isolation Forest | Mean anomaly score | 0.026 |
| Isolation Forest | Training time | 0.45 s |
| Autoencoder | Final reconstruction loss | 0.74 MSE |
| Autoencoder | Anomaly threshold (95th pct) | 0.93 |
| Autoencoder | Training time | 8.1 s (30 epochs) |
| **All three combined** | **Total training time** | **< 12 s** |

**What these numbers don't show** (and would matter for a real deployment):
- Per-class precision, recall, F1 on a held-out test set
- False-positive rate on pure-BENIGN traffic
- Coverage of the remaining 6 CIC-IDS2017 classes (Heartbleed, Infiltration, XSS…)

---

## Project structure

```
trisight/
├── main.py                     # FastAPI app, lifespan, CORS, static mount
├── config.py                   # Settings (model dir, debug flag, version)
├── database.py                 # SQLite schema and async alert CRUD
├── requirements.txt
│
├── api/
│   ├── routes.py               # /train, /predict, /alerts, /mitre, /monitor/stream
│   └── schemas.py              # Pydantic request/response models
│
├── capture/
│   ├── packet_capture.py       # Scapy loop, BPF filter, packet queue
│   ├── flow_aggregator.py      # Packet → flow statistics
│   └── network_monitor.py      # Ties capture → models → alerts
│
├── data/
│   ├── feature_extractor.py    # Flow → 77-feature CIC-IDS2017 vector
│   ├── loaders.py              # Synthetic sample generator + CSV loader
│   └── preprocessor.py        # Scaler, encoder, train/val split
│
├── models/
│   ├── model_manager.py        # Tiered ensemble: train, save, load, predict
│   ├── random_forest.py        # sklearn RandomForest wrapper
│   ├── isolation_forest.py     # sklearn IsolationForest wrapper
│   └── autoencoder.py          # PyTorch Autoencoder (77→128→64→32→64→128→77)
│
├── explainability/
│   ├── alert_generator.py      # Builds plain-English alerts with MITRE links
│   ├── shap_explainer.py       # SHAP TreeExplainer for Random Forest
│   └── lime_explainer.py       # LIME tabular explainer (model-agnostic)
│
├── mitre/
│   ├── attack_db.py            # MITRE ATT&CK technique database (14 types)
│   └── mapper.py               # IDS label → technique ID → full record
│
└── static/
    ├── index.html              # Single-page dashboard
    ├── css/dashboard.css
    └── js/dashboard.js         # Chart.js, SSE client, all API calls
```

---

## Tech stack

Python 3.11 · FastAPI · Scapy · scikit-learn · PyTorch · SHAP · LIME · aiosqlite · Chart.js · CIC-IDS2017

---

## Limitations

- **Synthetic training data.** The 5 000-sample set is generated from statistical distributions, not real captures. Training on the full CIC-IDS2017 CSVs would give more reliable metrics.
- **No held-out evaluation.** 99.8 % is a training-set number. Per-class recall and false-positive rate on unseen data are still missing.
- **9 of 15 attack classes.** The other 6 require the full CSV dataset.
- **Consensus trade-off.** Requiring two anomaly detectors to agree (Tier 2) reduces false positives but may miss some novel zero-days caught by only one detector.
- **SHAP latency.** TreeExplainer can take 100–500 ms per sample; it is best-effort and skipped if unavailable.
- **Admin rights needed** for live packet capture on Windows (Npcap + run as Administrator).
