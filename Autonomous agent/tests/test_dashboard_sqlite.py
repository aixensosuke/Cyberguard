"""Regression tests for decoding synthetic SQLite incident rows."""
import importlib
import json
import sqlite3
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient

# Import the real dashboard and config, but prevent audit-log writes by the
# logging module during these tests. No real telemetry is read.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
log_stub = types.ModuleType("src.utils.logging")
log_stub.get_logger = lambda name: Mock()
with patch.dict(sys.modules, {"src.utils.logging": log_stub}):
    server = importlib.import_module("dashboard.server")


class SQLiteIncidentTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db = Path(directory.name) / "synthetic.db"
        with sqlite3.connect(self.db) as conn:
            conn.execute(
                "CREATE TABLE incidents (incident_id TEXT PRIMARY KEY, "
                "timestamp TEXT, entities TEXT, cfr_score REAL, "
                "mitre_stage TEXT, details TEXT)"
            )
            conn.execute("CREATE TABLE events (event_id TEXT PRIMARY KEY)")
        db_patch = patch.object(server.Config, "SQLITE_PATH", self.db)
        es_patch = patch.object(server, "_get_es_client", return_value=None)
        db_patch.start()
        self.addCleanup(db_patch.stop)
        es_patch.start()
        self.addCleanup(es_patch.stop)
        self.client = TestClient(server.app)
        self.addCleanup(self.client.close)

    def add_incident(self, entities, details, stage="Discovery", score=4.5):
        with sqlite3.connect(self.db) as conn:
            conn.execute(
                "INSERT INTO incidents VALUES (?, ?, ?, ?, ?, ?)",
                ("synthetic-1", "2026-01-01T12:00:00", entities, score, stage, details),
            )

    def test_row_columns_override_duplicate_detail_fields(self):
        self.add_incident(
            json.dumps(["fictional-host"]),
            json.dumps({
                "incident_id": "different-id",
                "timestamp": "different-timestamp",
                "entities": {"invalid": "type"},
                "cfr_score": "wrong-type",
                "highest_mitre_stage": "Discovery",
                "evidence_count": 2,
            }),
        )
        response = self.client.get("/api/incidents")
        self.assertEqual(response.status_code, 200)
        row = response.json()[0]
        self.assertEqual(row["incident_id"], "synthetic-1")
        self.assertEqual(row["timestamp"], "2026-01-01T12:00:00")
        self.assertEqual(row["entities"], ["fictional-host"])
        self.assertEqual(row["cfr_score"], 4.5)
        self.assertEqual(row["evidence_count"], 2)
        stats = self.client.get("/api/stats")
        self.assertEqual(stats.status_code, 200)
        self.assertEqual(stats.json()["avg_cfr_score"], 4.5)

    def test_legacy_stage_and_wrong_json_shapes(self):
        self.add_incident('{"not": "a list"}', '[["extra", "untrusted"]]')
        row = self.client.get("/api/incidents").json()[0]
        self.assertEqual(row["entities"], [])
        self.assertEqual(row["highest_mitre_stage"], "Discovery")
        self.assertNotIn("extra", row)
        stats = self.client.get("/api/stats").json()
        self.assertEqual(stats["mitre_stage_counts"], {"Discovery": 1})

    def test_malformed_json_preserves_available_stage(self):
        self.add_incident("invalid json", "invalid json", stage=None)
        row = self.client.get("/api/incidents").json()[0]
        self.assertEqual(row["entities"], [])
        self.assertEqual(row["highest_mitre_stage"], "Unknown")
        self.assertEqual(self.client.get("/api/stats").json()["mitre_stage_counts"], {"Unknown": 1})

    def test_valid_highest_stage_remains_visible(self):
        self.add_incident('["fictional-host"]', '{"highest_mitre_stage":"Discovery"}', stage="Unknown")
        row = self.client.get("/api/incidents").json()[0]
        self.assertEqual(row["highest_mitre_stage"], "Discovery")
        self.assertEqual(self.client.get("/api/stats").json()["mitre_stage_counts"], {"Discovery": 1})


    def test_existing_empty_database_returns_empty_dashboard(self):
        # SQLite may create the file before the pipeline initializes its tables.
        with sqlite3.connect(self.db) as conn:
            conn.execute("DROP TABLE incidents")
            conn.execute("DROP TABLE events")

        self.assertEqual(self.client.get("/api/incidents").json(), [])
        stats = self.client.get("/api/stats")
        self.assertEqual(stats.status_code, 200)
        self.assertEqual(stats.json(), {
            "total_incidents": 0,
            "avg_cfr_score": 0,
            "scored_incidents": 0,
            "total_events": 0,
            "mitre_stage_counts": {},
            "persistence_backend": "SQLite",
        })
        self.assertEqual(
            self.client.get("/api/incidents/synthetic-1/playbook").status_code, 404
        )

    def test_partial_schema_retains_available_data(self):
        self.add_incident('["fictional-host"]', '{}')
        with sqlite3.connect(self.db) as conn:
            conn.execute("DROP TABLE events")
            conn.execute(
                "CREATE TABLE playbooks (incident_id TEXT, mitigation_actions TEXT)"
            )
            conn.execute(
                "INSERT INTO playbooks VALUES (?, ?)",
                ("synthetic-1", '["Review synthetic incident"]'),
            )

        stats = self.client.get("/api/stats")
        self.assertEqual(stats.status_code, 200)
        self.assertEqual(stats.json()["total_incidents"], 1)
        self.assertEqual(stats.json()["total_events"], 0)
        self.assertEqual(stats.json()["avg_cfr_score"], 4.5)
        playbook = self.client.get("/api/incidents/synthetic-1/playbook")
        self.assertEqual(playbook.status_code, 200)
        self.assertEqual(playbook.json()["mitigation_actions"], ["Review synthetic incident"])

    def test_invalid_scores_remain_unknown_and_do_not_bias_average(self):
        samples = [
            ("finite", 4.5), ("zero", 0.0), ("missing", None),
            ("malformed", "not measured"), ("infinite", float("inf")),
            ("outside-low", -1), ("outside-high", 11),
        ]
        with sqlite3.connect(self.db) as conn:
            conn.executemany(
                "INSERT INTO incidents VALUES (?, ?, ?, ?, ?, ?)",
                [(key, "2026-01-01T12:00:00", "[]", score, "Unknown", "{}")
                 for key, score in samples],
            )

        response = self.client.get("/api/incidents")
        self.assertEqual(response.status_code, 200)
        scores = {row["incident_id"]: row["cfr_score"] for row in response.json()}
        self.assertEqual(scores, {
            "finite": 4.5, "zero": 0.0, "missing": None,
            "malformed": None, "infinite": None,
            "outside-low": None, "outside-high": None,
        })
        stats = self.client.get("/api/stats")
        self.assertEqual(stats.status_code, 200)
        self.assertEqual(stats.json()["total_incidents"], len(samples))
        self.assertEqual(stats.json()["avg_cfr_score"], 2.25)
        self.assertEqual(stats.json()["scored_incidents"], 2)

    def test_no_valid_scores_still_returns_numeric_average(self):
        self.add_incident("[]", "{}", score=None)
        stats = self.client.get("/api/stats")
        self.assertEqual(stats.status_code, 200)
        self.assertEqual(stats.json()["total_incidents"], 1)
        self.assertEqual(stats.json()["avg_cfr_score"], 0)
        self.assertEqual(stats.json()["scored_incidents"], 0)

    def test_elasticsearch_scores_follow_same_display_contract(self):
        es = Mock()
        records = [
            {"incident_id": "zero", "cfr_score": 0, "highest_mitre_stage": "Unknown"},
            {"incident_id": "finite", "cfr_score": 8, "highest_mitre_stage": "Unknown"},
            {"incident_id": "boolean", "cfr_score": True, "highest_mitre_stage": "Unknown"},
            {"incident_id": "missing", "highest_mitre_stage": "Unknown"},
        ]
        es.search.return_value = {"hits": {"hits": [{"_source": r} for r in records]}}
        es.count.return_value = {"count": 3}
        with patch.object(server, "_get_es_client", return_value=es):
            result = self.client.get("/api/incidents")
            self.assertEqual(result.status_code, 200)
            self.assertEqual([r["cfr_score"] for r in result.json()], [0, 8, None, None])
            stats = self.client.get("/api/stats").json()
            self.assertEqual(stats["total_incidents"], 4)
            self.assertEqual(stats["scored_incidents"], 2)
            self.assertEqual(stats["avg_cfr_score"], 4)
            self.assertEqual(stats["total_events"], 3)
        self.assertIs(records[2]["cfr_score"], True)
        self.assertNotIn("cfr_score", records[3])

    def test_sqlite_stage_and_entity_labels_are_normalized(self):
        self.add_incident(
            json.dumps([" fictional-host ", None, 42, {}, "", " "]),
            json.dumps({"highest_mitre_stage": " ", "mitre_stage": "Wrong"}),
            stage=" Discovery ",
        )
        response = self.client.get("/api/incidents")
        self.assertEqual(response.status_code, 200)
        row = response.json()[0]
        self.assertEqual(row["entities"], ["fictional-host"])
        self.assertEqual(row["highest_mitre_stage"], "Discovery")
        self.assertEqual(
            self.client.get("/api/stats").json()["mitre_stage_counts"],
            {"Discovery": 1},
        )

    def test_elasticsearch_invalid_labels_do_not_break_dashboard(self):
        es = Mock()
        records = [
            {"incident_id": "first", "cfr_score": 1, "highest_mitre_stage": ["Discovery"],
             "mitre_stage": " Discovery ", "entities": {"not": "a list"}},
            {"incident_id": "second", "cfr_score": 2, "highest_mitre_stage": None,
             "mitre_stage": {}, "entities": [" host-2 ", None, ""]},
            {"incident_id": "third", "cfr_score": 3, "highest_mitre_stage": "Discovery",
             "mitre_stage": "Unknown", "entities": "host-3"},
            {"incident_id": "fourth", "cfr_score": 0, "highest_mitre_stage": " ",
             "entities": ["   ", 7, False]},
        ]
        es.search.return_value = {"hits": {"hits": [{"_source": record} for record in records]}}
        es.count.return_value = {"count": 4}
        with patch.object(server, "_get_es_client", return_value=es):
            result = self.client.get("/api/incidents")
            self.assertEqual(result.status_code, 200)
            rows = result.json()
            self.assertEqual([r["highest_mitre_stage"] for r in rows],
                             ["Discovery", "Unknown", "Discovery", "Unknown"])
            self.assertEqual([r["entities"] for r in rows], [[], ["host-2"], [], []])
            stats = self.client.get("/api/stats")
            self.assertEqual(stats.status_code, 200)
            self.assertEqual(stats.json()["mitre_stage_counts"], {"Discovery": 2, "Unknown": 2})
        self.assertEqual(records[0]["highest_mitre_stage"], ["Discovery"])
        self.assertEqual(records[1]["entities"], [" host-2 ", None, ""])

    def test_absent_database_is_not_created_by_dashboard_reads(self):
        self.db.unlink()
        self.assertEqual(self.client.get("/api/incidents").json(), [])
        self.assertEqual(self.client.get("/api/stats").json()["total_events"], 0)
        self.assertEqual(
            self.client.get("/api/incidents/synthetic-1/playbook").status_code, 404
        )
        self.assertFalse(self.db.exists())


if __name__ == "__main__":
    unittest.main()
