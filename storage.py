"""Records for the portal: service requests, leads, rate limits and the activity log.

With DATABASE_URL set, records live in PostgreSQL and survive restarts.
Without it they are held in an in-memory SQLite database and are lost.
Every query is parameterised.
"""
from __future__ import annotations

import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone

STATUSES = ("New", "Under Review", "Approved", "Rejected", "Completed")

TABLES = {
    "service_requests": """
        id TEXT PRIMARY KEY, created_at TEXT NOT NULL, name TEXT NOT NULL,
        organisation TEXT NOT NULL, email TEXT NOT NULL, phone TEXT NOT NULL,
        service TEXT NOT NULL, domain TEXT NOT NULL, description TEXT NOT NULL,
        status TEXT NOT NULL, admin_notes TEXT NOT NULL, authorised INTEGER NOT NULL,
        reviewed_by TEXT NOT NULL, reviewed_at TEXT NOT NULL""",
    "leads": """
        time TEXT NOT NULL, name TEXT NOT NULL, email TEXT NOT NULL, phone TEXT NOT NULL,
        domain TEXT NOT NULL, score TEXT NOT NULL, risk TEXT NOT NULL, ownership TEXT NOT NULL,
        PRIMARY KEY (email, domain)""",
    "rate_events": "kind TEXT NOT NULL, subject TEXT NOT NULL, at DOUBLE PRECISION NOT NULL",
    "activity": "at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL",
}
LEAD_FIELDS = ["time", "name", "email", "phone", "domain", "score", "risk", "ownership"]


def now_text() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


class Store:
    def __init__(self, database_url: str = ""):
        self.url = database_url
        self.persistent = bool(database_url)
        self._lock = threading.Lock()
        self._memory = None
        if not self.persistent:
            self._memory = sqlite3.connect(":memory:", check_same_thread=False)
        with self._db() as run:
            for name, columns in TABLES.items():
                run(f"CREATE TABLE IF NOT EXISTS {name} ({columns})")
                if self.persistent:
                    # Supabase exposes tables through its web API unless this is on.
                    # The table owner (this app) is not affected.
                    run(f"ALTER TABLE {name} ENABLE ROW LEVEL SECURITY")

    @contextmanager
    def _db(self):
        """One transaction. Yields run(sql, params) returning rows as dicts."""
        if self.persistent:
            import psycopg

            # prepare_threshold=None keeps connection poolers happy.
            connection = psycopg.connect(self.url, connect_timeout=8, prepare_threshold=None)
        else:
            connection = self._memory
        with self._lock:
            try:
                def run(sql: str, params: tuple = ()):
                    if self.persistent:
                        sql = sql.replace("?", "%s")
                    cursor = connection.execute(sql, params)
                    if cursor.description is None:
                        return cursor.rowcount
                    names = [c[0] for c in cursor.description]
                    return [dict(zip(names, row)) for row in cursor.fetchall()]

                yield run
                connection.commit()
            except BaseException:
                connection.rollback()
                raise
            finally:
                if self.persistent:
                    connection.close()

    # ------------------------------------------------------------ rate limits
    def count(self, kind: str, subject: str | None, window: int) -> int:
        sql = "SELECT COUNT(*) AS n FROM rate_events WHERE kind = ? AND at > ?"
        params = (kind, time.time() - window)
        if subject is not None:
            sql, params = sql + " AND subject = ?", params + (subject,)
        with self._db() as run:
            return run(sql, params)[0]["n"]

    def take(self, kind: str, subject: str, window: int, per_subject: int, overall: int) -> bool:
        """Record one use if both limits allow it."""
        now = time.time()
        with self._db() as run:
            if self.persistent:
                run("SELECT pg_advisory_xact_lock(hashtext(?))", (kind,))
            run("DELETE FROM rate_events WHERE at < ?", (now - 86400 * 2,))
            rows = run("SELECT subject FROM rate_events WHERE kind = ? AND at > ?", (kind, now - window))
            if len(rows) >= overall or sum(r["subject"] == subject for r in rows) >= per_subject:
                return False
            run("INSERT INTO rate_events VALUES (?, ?, ?)", (kind, subject, now))
        return True

    # ------------------------------------------------------- service requests
    def add_request(self, **fields) -> str:
        record = {
            "id": uuid.uuid4().hex[:12], "created_at": now_text(), "status": "New", "admin_notes": "",
            "authorised": 1, "reviewed_by": "", "reviewed_at": "", **fields,
        }
        columns = ", ".join(record)
        marks = ", ".join("?" * len(record))
        with self._db() as run:
            run(f"INSERT INTO service_requests ({columns}) VALUES ({marks})", tuple(record.values()))
        return record["id"]

    def requests(self) -> list:
        with self._db() as run:
            return run("SELECT * FROM service_requests ORDER BY created_at DESC, id")

    def update_request(self, request_id: str, status: str, notes: str, reviewer: str) -> None:
        if status not in STATUSES:
            raise ValueError("Unknown status.")
        with self._db() as run:
            run("UPDATE service_requests SET status = ?, admin_notes = ?, reviewed_by = ?, "
                "reviewed_at = ? WHERE id = ?", (status, notes[:4000], reviewer, now_text(), request_id))

    def delete_request(self, request_id: str) -> None:
        with self._db() as run:
            run("DELETE FROM service_requests WHERE id = ?", (request_id,))

    # ------------------------------------------------------------------ leads
    def save_lead(self, lead: dict) -> None:
        values = tuple(lead[k] for k in LEAD_FIELDS)
        updates = ", ".join(f"{k} = excluded.{k}" for k in LEAD_FIELDS if k not in ("email", "domain"))
        with self._db() as run:
            run(f"INSERT INTO leads ({', '.join(LEAD_FIELDS)}) VALUES ({', '.join('?' * len(values))}) "
                f"ON CONFLICT (email, domain) DO UPDATE SET {updates}", values)

    def leads(self) -> list:
        with self._db() as run:
            return run(f"SELECT {', '.join(LEAD_FIELDS)} FROM leads ORDER BY time DESC")

    # --------------------------------------------------------------- activity
    def log(self, actor: str, action: str, detail: str = "") -> None:
        with self._db() as run:
            run("INSERT INTO activity VALUES (?, ?, ?, ?)", (now_text(), actor, action, detail[:200]))

    def activity(self, limit: int = 200) -> list:
        with self._db() as run:
            return run("SELECT * FROM activity ORDER BY at DESC LIMIT ?", (limit,))
