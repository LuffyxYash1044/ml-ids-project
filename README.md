# SentinelIDS — AI-Powered SIEM & Network Intrusion Detection System

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-Socket.IO-000000?style=flat-square&logo=flask&logoColor=white)
![React](https://img.shields.io/badge/React-Vite%20%2B%20Tailwind-61DAFB?style=flat-square&logo=react&logoColor=black)
![Scikit-Learn](https://img.shields.io/badge/ML-Random%20Forest%20%2B%20SHAP-F7931E?style=flat-square&logo=scikitlearn&logoColor=white)
![Gemini](https://img.shields.io/badge/AI%20Copilot-Gemini%20RAG-4285F4?style=flat-square&logo=google&logoColor=white)

**SentinelIDS** is a full-stack Security Information and Event Management (SIEM) and active Intrusion Detection & Prevention platform (IDS/IPS). Built around a Random Forest classifier trained on the 41-feature **NSL-KDD** benchmark dataset, it combines real-time WebSocket packet streaming, Explainable AI (SHAP), autonomous SOAR firewall containment, and a SQLite-grounded RAG Security Copilot inside an Apple Frosted Glass SOC interface.

---

## System Workflow

```text
  [Batch CSV / Live Socket.IO Stream]
                  │
                  ▼
     ┌─────────────────────────┐
     │  Random Forest Pipeline │  ──► Classifies 41 NSL-KDD features (Normal vs. Attack)
     └────────────┬────────────┘
                  │
        ┌─────────┼─────────┐
        ▼         ▼         ▼
   [SHAP XAI] [SOAR IPS] [SQLite Telemetry]
   Top 3 Row   iptables       │
    Drivers    Synthesis      ▼
                     [Gemini RAG Copilot]

Core Capabilities
1.Command Overview Dashboard (/dashboard): Real-time SOC KPI cards (tabular-nums aligned), recent scan volume area charts, benign-vs-intrusion distribution splits, and forensic run summaries.

2.Batch Traffic Analysis (/workspace): Upload 41-feature NSL-KDD CSV datasets for batch Random Forest classification with searchable, paginated packet results and one-click manual containment.

3.Live Network Threat Monitor (/live): Real-time bidirectional packet streaming via Flask-SocketIO with live anomaly counters and automatic SOAR containment alert banners.

4.Explainable AI — Global & Local SHAP (/insights): Visualizes global feature importance (src_bytes, flag, serror_rate, count) alongside clickable row-level local SHAP explanations showing the top 3 features driving any individual alert.

5.Autonomous SOAR & IPS Engine (/soar): Configurable automated containment playbooks, custom Linux iptables rule synthesis (DROP_FLOW, SYN_RATE_LIMIT, QUARANTINE_PORT), manual rule injection, and a rollback audit ledger.

6.AI Security Copilot (SecurityCopilot): Floating RAG assistant drawer grounded in live SQLite scan logs and NSL-KDD mitigation playbooks via the Google Gemini API.

7.Forensic Archive & Analyst Profile (/history, /profile): Persistent SQLite scan history, JWT-authenticated analyst sessions, personal audit metrics, credential rotation, and customizable bot-avatars.

Project Structure
SentinelIDS/
├── backend/
│   ├── app.py                          # Flask REST API, Socket.IO server, ML/SOAR/RAG routes
│   ├── database.py                     # SQLite schema initialization & persistence helpers
│   ├── check_db.py                     # Database inspection utility
│   ├── random_forest_pipeline.joblib   # Trained NSL-KDD Random Forest classification pipeline
│   ├── smoke_test.py                   # Automated 11-step end-to-end API & WebSocket test suite
│   ├── requirements.txt                # Python dependencies
│   └── .env.example                    # Environment variable template
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── GlassCard.jsx           # GPU-composited Apple Frosted Glass surface component
│   │   │   ├── ResultsTable.jsx        # Paginated packet table with inline SHAP drawer
│   │   │   └── SecurityCopilot.jsx     # SQLite-grounded RAG Copilot drawer
│   │   ├── pages/
│   │   │   ├── Dashboard.jsx           # SOC command overview & Recharts telemetry
│   │   │   ├── Workspace.jsx           # CSV batch upload & inspection workspace
│   │   │   ├── LiveMonitor.jsx         # Real-time WebSocket threat stream
│   │   │   ├── ModelInsights.jsx       # Global feature attribution & class matrix
│   │   │   ├── SoarCenter.jsx          # Automated playbooks & iptables enforcement ledger
│   │   │   ├── History.jsx             # Forensic scan archive
│   │   │   └── Profile.jsx             # Analyst session metrics, password rotation & bot avatars
│   │   └── services/
│   │       └── api.js                  # Axios client with JWT interceptor
│   └── package.json
├── .gitignore
└── README.md
