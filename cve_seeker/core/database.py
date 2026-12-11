"""SQLite persistence layer.

Stores projects, runs, assets, relationships, port observations, CVEs, POC
references and a response cache. Enables incremental enrichment and historical
comparison between runs. All writes go through parameterised queries.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..logging import get_logger
from ..utils.helpers import utc_now_iso

log = get_logger("database")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id),
    started_at TEXT NOT NULL,
    finished_at TEXT,
    summary TEXT
);
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id),
    run_id INTEGER REFERENCES runs(id),
    original TEXT NOT NULL,
    normalized TEXT NOT NULL,
    asset_type TEXT NOT NULL,
    resolution_status TEXT,
    collection_status TEXT,
    data TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id),
    run_id INTEGER REFERENCES runs(id),
    ip TEXT NOT NULL,
    port INTEGER NOT NULL,
    source TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cves (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id),
    run_id INTEGER REFERENCES runs(id),
    cve TEXT NOT NULL,
    data TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id),
    run_id INTEGER REFERENCES runs(id),
    cve TEXT NOT NULL,
    url TEXT NOT NULL,
    data TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cache (
    namespace TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    fetched_at REAL NOT NULL,
    PRIMARY KEY (namespace, key)
);
CREATE INDEX IF NOT EXISTS idx_assets_project ON assets(project_id, run_id);
CREATE INDEX IF NOT EXISTS idx_cves_project ON cves(project_id, run_id);
CREATE INDEX IF NOT EXISTS idx_pocs_project ON pocs(project_id, run_id);
"""


class Database:
    """Thin DAO over SQLite. Thread-safe via a lock around a single connection."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "Database":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- projects & runs ----------------------------------------------------
    def get_or_create_project(self, name: str) -> int:
        with self._lock:
            cur = self._conn.execute("SELECT id FROM projects WHERE name = ?", (name,))
            row = cur.fetchone()
            if row:
                return int(row["id"])
            cur = self._conn.execute(
                "INSERT INTO projects(name, created_at) VALUES (?, ?)", (name, utc_now_iso())
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def start_run(self, project_id: int) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO runs(project_id, started_at) VALUES (?, ?)",
                (project_id, utc_now_iso()),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def finish_run(self, run_id: int, summary: Dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE runs SET finished_at = ?, summary = ? WHERE id = ?",
                (utc_now_iso(), json.dumps(summary), run_id),
            )
            self._conn.commit()

    def list_projects(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT p.name, p.created_at,
                       (SELECT COUNT(*) FROM runs r WHERE r.project_id = p.id) AS runs
                FROM projects p ORDER BY p.created_at DESC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def run_count(self, project_id: int) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS n FROM runs WHERE project_id = ? AND finished_at IS NOT NULL",
                (project_id,),
            ).fetchone()
            return int(row["n"]) if row else 0

    def previous_run_id(self, project_id: int, before_run_id: int) -> Optional[int]:
        with self._lock:
            row = self._conn.execute(
                "SELECT id FROM runs WHERE project_id = ? AND id < ? AND finished_at IS NOT NULL "
                "ORDER BY id DESC LIMIT 1",
                (project_id, before_run_id),
            ).fetchone()
            return int(row["id"]) if row else None

    def latest_finished_run_id(self, project_id: int) -> Optional[int]:
        with self._lock:
            row = self._conn.execute(
                "SELECT id FROM runs WHERE project_id = ? AND finished_at IS NOT NULL "
                "ORDER BY id DESC LIMIT 1",
                (project_id,),
            ).fetchone()
            return int(row["id"]) if row else None

    # -- writes -------------------------------------------------------------
    def save_asset(self, project_id: int, run_id: int, asset: Dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO assets(project_id, run_id, original, normalized, asset_type, "
                "resolution_status, collection_status, data, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    project_id, run_id, asset.get("original"), asset.get("normalized"),
                    asset.get("asset_type"), asset.get("resolution_status"),
                    asset.get("collection_status"), json.dumps(asset), utc_now_iso(),
                ),
            )
            self._conn.commit()

    def save_port(self, project_id: int, run_id: int, ip: str, port: int, source: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO ports(project_id, run_id, ip, port, source, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (project_id, run_id, ip, int(port), source, utc_now_iso()),
            )
            self._conn.commit()

    def save_cve(self, project_id: int, run_id: int, cve: str, data: Dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO cves(project_id, run_id, cve, data, created_at) VALUES (?, ?, ?, ?, ?)",
                (project_id, run_id, cve, json.dumps(data), utc_now_iso()),
            )
            self._conn.commit()

    def save_poc(self, project_id: int, run_id: int, cve: str, url: str, data: Dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO pocs(project_id, run_id, cve, url, data, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (project_id, run_id, cve, url, json.dumps(data), utc_now_iso()),
            )
            self._conn.commit()

    # -- reads --------------------------------------------------------------
    def cves_for_run(self, run_id: int) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT cve, data FROM cves WHERE run_id = ?", (run_id,)
            ).fetchall()
            return {r["cve"]: json.loads(r["data"]) for r in rows}

    def assets_for_run(self, run_id: int) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT data FROM assets WHERE run_id = ?", (run_id,)
            ).fetchall()
            return [json.loads(r["data"]) for r in rows]

    def ports_for_run(self, run_id: int) -> Dict[str, List[int]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT ip, port FROM ports WHERE run_id = ?", (run_id,)
            ).fetchall()
        out: Dict[str, List[int]] = {}
        for r in rows:
            out.setdefault(r["ip"], [])
            if r["port"] not in out[r["ip"]]:
                out[r["ip"]].append(r["port"])
        return out

    def pocs_for_run(self, run_id: int) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT cve, url, data FROM pocs WHERE run_id = ?", (run_id,)
            ).fetchall()
            out = []
            for r in rows:
                d = json.loads(r["data"]) if r["data"] else {}
                d.setdefault("cve", r["cve"])
                d.setdefault("url", r["url"])
                out.append(d)
            return out

    # -- cache backend ------------------------------------------------------
    def cache_get(self, namespace: str, key: str) -> Optional[tuple]:
        with self._lock:
            row = self._conn.execute(
                "SELECT value, fetched_at FROM cache WHERE namespace = ? AND key = ?",
                (namespace, key),
            ).fetchone()
            if not row:
                return None
            return json.loads(row["value"]), float(row["fetched_at"])

    def cache_set(self, namespace: str, key: str, value: Any, fetched_at: float) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO cache(namespace, key, value, fetched_at) VALUES (?, ?, ?, ?)",
                (namespace, key, json.dumps(value), fetched_at),
            )
            self._conn.commit()

    def cache_stats(self) -> Dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS n, MIN(fetched_at) AS oldest, MAX(fetched_at) AS newest FROM cache"
            ).fetchone()
            by_ns = self._conn.execute(
                "SELECT namespace, COUNT(*) AS n FROM cache GROUP BY namespace ORDER BY n DESC"
            ).fetchall()
        return {
            "entries": row["n"] or 0,
            "oldest": row["oldest"],
            "newest": row["newest"],
            "by_namespace": {r["namespace"]: r["n"] for r in by_ns},
        }

    def clear_cache(self, namespace: Optional[str] = None) -> int:
        """Delete cached responses (all, or one namespace). Returns rows removed."""
        with self._lock:
            if namespace:
                cur = self._conn.execute("DELETE FROM cache WHERE namespace = ?", (namespace,))
            else:
                cur = self._conn.execute("DELETE FROM cache")
            self._conn.commit()
            return cur.rowcount if cur.rowcount is not None else 0
