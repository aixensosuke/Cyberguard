"""
CyberGuard-IR Analyst Dashboard — FastAPI Backend
Serves the dashboard UI and exposes REST endpoints backed by Elasticsearch (SQLite fallback).
"""
import json
import math
import sqlite3
from contextlib import closing
import sys
from pathlib import Path
from typing import List, Dict, Any, Optional

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
import uvicorn

from src.config import Config
from src.utils.logging import get_logger

logger = get_logger("dashboard")

app = FastAPI(title="CyberGuard-IR Dashboard", version="1.0.0")

# ── Database helpers ──────────────────────────────────────────────────────────

def _get_es_client():
    try:
        from elasticsearch import Elasticsearch
        es = Elasticsearch(Config.ELASTICSEARCH_URL, request_timeout=10)
        if es.ping():
            return es
    except Exception:
        pass
    return None


def _query_sqlite(table: str, query: str, params: tuple = ()) -> List[sqlite3.Row]:
    """Read an available table without creating a database during dashboard startup."""
    db_path = Path(Config.SQLITE_PATH)
    if not db_path.exists():
        return []

    # The pipeline owns schema creation. An existing file can still be empty
    # or have only some tables while initialization is in progress.
    uri = db_path.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        if conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (table,),
        ).fetchone() is None:
            return []
        return conn.execute(query, params).fetchall()


def _valid_cfr_score(value: Any) -> Optional[float]:
    """Return a measured score in its documented range, or None if unavailable."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not 0 <= value <= 10 or not math.isfinite(value):
        return None
    return float(value)


def _normalize_incident_labels(incident: Dict[str, Any]) -> None:
    """Keep malformed stage and entity labels from breaking dashboard consumers."""
    entities = incident.get("entities")
    incident["entities"] = (
        [value.strip() for value in entities if isinstance(value, str) and value.strip()]
        if isinstance(entities, list) else []
    )
    # Both older SQLite rows and Elasticsearch documents may use mitre_stage.
    for key in ("highest_mitre_stage", "mitre_stage"):
        value = incident.get(key)
        if isinstance(value, str) and value.strip():
            incident["highest_mitre_stage"] = value.strip()
            return
    incident["highest_mitre_stage"] = "Unknown"


def get_incidents() -> List[Dict[str, Any]]:
    es = _get_es_client()
    if es:
        try:
            res = es.search(
                index="cg-incidents",
                body={"query": {"match_all": {}}, "size": 100,
                      "sort": [{"cfr_score": {"order": "desc"}}]}
            )
            results = [dict(h["_source"]) for h in res["hits"]["hits"]]
            for incident in results:
                incident["cfr_score"] = _valid_cfr_score(incident.get("cfr_score"))
                _normalize_incident_labels(incident)
            return results
        except Exception as e:
            logger.error("ES incidents query failed", error=str(e))

    # SQLite fallback
    rows = _query_sqlite("incidents", "SELECT * FROM incidents ORDER BY cfr_score DESC")
    results = []
    for r in rows:
        d = dict(r)
        d["cfr_score"] = _valid_cfr_score(d.get("cfr_score"))
        try:
            entities = json.loads(d.get("entities") or "[]")
        except (TypeError, ValueError):
            entities = []
        d["entities"] = entities if isinstance(entities, list) else []
        try:
            details = json.loads(d.get("details") or "{}")
        except (TypeError, ValueError):
            details = {}
        # The details payload duplicates persisted columns. Keep the row's
        # incident identity, score, timestamp and decoded entities authoritative.
        if isinstance(details, dict):
            for key, value in details.items():
                d.setdefault(key, value)
        _normalize_incident_labels(d)
        results.append(d)
    return results


def get_playbook(incident_id: str) -> Optional[Dict[str, Any]]:
    es = _get_es_client()
    if es:
        try:
            res = es.search(
                index="cg-playbooks",
                body={"query": {"term": {"incident_id": incident_id}}, "size": 1}
            )
            hits = res["hits"]["hits"]
            if hits:
                return hits[0]["_source"]
        except Exception as e:
            logger.error("ES playbook query failed", error=str(e))

    # SQLite fallback
    rows = _query_sqlite(
        "playbooks", "SELECT * FROM playbooks WHERE incident_id = ? LIMIT 1", (incident_id,)
    )
    if rows:
        d = dict(rows[0])
        try:
            d["mitigation_actions"] = json.loads(d.get("mitigation_actions", "[]"))
        except Exception:
            d["mitigation_actions"] = []
        return d
    return None


def get_stats() -> Dict[str, Any]:
    incidents = get_incidents()
    total = len(incidents)
    scores = [i["cfr_score"] for i in incidents if i["cfr_score"] is not None]
    avg_cfr = round(sum(scores) / len(scores), 2) if scores else 0
    stages = {}
    for inc in incidents:
        stage = inc.get("highest_mitre_stage", "Unknown")
        stages[stage] = stages.get(stage, 0) + 1

    # Event count
    es = _get_es_client()
    event_count = 0
    if es:
        try:
            res = es.count(index="cg-events")
            event_count = res["count"]
        except Exception:
            pass
    else:
        rows = _query_sqlite("events", "SELECT COUNT(*) FROM events")
        if rows:
            event_count = rows[0][0]

    return {
        "total_incidents": total,
        "avg_cfr_score": avg_cfr,
        "scored_incidents": len(scores),
        "total_events": event_count,
        "mitre_stage_counts": stages,
        "persistence_backend": "Elasticsearch" if es else "SQLite"
    }


# ── API Routes ─────────────────────────────────────────────────────────────────

@app.get("/api/stats")
def api_stats():
    return get_stats()


@app.get("/api/incidents")
def api_incidents():
    return get_incidents()


@app.get("/api/incidents/{incident_id}/playbook")
def api_playbook(incident_id: str):
    pb = get_playbook(incident_id)
    if not pb:
        raise HTTPException(status_code=404, detail="Playbook not found")
    return pb


# ── Serve Dashboard HTML ───────────────────────────────────────────────────────

DASHBOARD_HTML = Path(__file__).parent / "index.html"

@app.get("/", response_class=HTMLResponse)
def serve_dashboard():
    if not DASHBOARD_HTML.exists():
        return HTMLResponse("<h1>Dashboard HTML not found</h1>", status_code=500)
    return HTMLResponse(DASHBOARD_HTML.read_text(encoding="utf-8"))


if __name__ == "__main__":
    print("\n" + "=" * 60)
    print("  CyberGuard-IR Analyst Dashboard")
    print("  http://localhost:8080")
    print("=" * 60 + "\n")
    uvicorn.run(app, host="0.0.0.0", port=8080, log_level="warning")
