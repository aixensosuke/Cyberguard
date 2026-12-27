# CyberGuard-IR: Offline Autonomous Incident Response Agent

CyberGuard-IR is an offline-oriented student prototype for security orchestration, automation, and response (SOAR). It ingests raw logs, normalizes them, detects multi-stage threats using an unsupervised Machine Learning ensemble, maps activities to the MITRE ATT&CK kill chain using entity graphs, prioritizes incidents via a Composite Fidelity Ranking (CFR) score, and generates step-by-step containment playbooks using LangGraph and localized LLMs.

The intended architecture uses local services and does not require external LLM APIs for the demonstration. Initial dependency and model installation may require a network connection. The project has not been independently audited for production use, regulatory compliance, or zero-egress guarantees.

---

## 🏗️ 7-Layer Architecture Pipeline

1. **Ingestion & Normalization:** Translates arbitrary inputs (Active Directory, SSH logins, proxy events) into a unified JSON Pydantic schema (`CanonicalEvent`) while deduplicating repeating events.
2. **Persistence:** Connects to a local Elasticsearch cluster via Docker, falling back automatically to a local SQLite database (`cyberguard.db`) for lightweight development.
3. **Anomaly Detection:** An unsupervised ensemble utilizing scikit-learn preprocessing and PyOD models (**Isolation Forest** + **Local Outlier Factor**) to flag statistical outliers.
4. **Behavioral Analytics (UEBA):** Builds historical hourly metrics (e.g. data transfer volumes, log counts) and calculates Z-scores and novelty flags (new processes/destination IPs) per host and user.
5. **Correlation & Kill-Chain:** Construct NetworkX directed entity relationship graphs to link users, IPs, ports, and files. Collapses isolated anomalies into consolidated incidents and maps signatures to MITRE ATT&CK stages.
6. **Fidelity Ranking (CFR):** Evaluates threat criticality from `0.0` to `10.0` using a composite score weighting ML scores, UEBA deviations, graph size, MITRE progress, and asset criticality tiers.
7. **Orchestration & Response:** State-machine control flow powered by **LangGraph** and **FastMCP** containment tools. Queries a local Ollama LLM (falling back to a smart mock template generator if offline) to construct actionable playbooks.

---

## 📋 Security and compliance context

The prototype explores concepts relevant to organizational incident-response
requirements, including traceable incident analysis, incident categorization,
and containment recommendations. These are design goals, not a determination
of compliance with RBI CSCRF, EU DORA or PCI-DSS. A local audit-log file alone
does not establish immutable logging, and generated playbooks require
authorized review before use in a real environment.

Use synthetic examples for development and evaluation. Do not enter real
customer logs, credentials, or other sensitive records into the demo or commit
generated audit logs, databases, or playbooks.

---

## 🚀 Setup & Execution

Run the following commands from the `Autonomous agent` directory, not the repository root.

### 1. Prerequisites
* Python 3.11
* Optional: Docker (for Elasticsearch)

### 2. Install Dependencies
```bash
python -m pip install -r requirements.txt
```

### 3. Spin Up Storage (Elasticsearch)
If you wish to use Elasticsearch:
```bash
docker-compose up -d
```
*(If Docker is not running, the system will seamlessly run and store events inside `cyberguard.db` SQLite database).*

### 4. Run the Pipeline Demo
To run the local demonstration with synthetic events only:
```bash
python run_pipeline.py
```

### 5. Run the Test Suite
Verify component logic and integrations using pytest:
```bash
pytest -v
```

For dashboard-only regression checks without real telemetry or an Elasticsearch
service, run these commands from the project directory:

```bash
python -m unittest discover -s tests -p test_dashboard_sqlite.py -v
node --test tests/test_dashboard_scores.js
```

The dashboard treats a score outside the documented 0–10 range or an
unavailable score as unknown, not as zero. `/api/stats` reports
`scored_incidents` alongside the total; its average includes measured scores
only (including a real zero). The UI shows a dash when no score is available.
