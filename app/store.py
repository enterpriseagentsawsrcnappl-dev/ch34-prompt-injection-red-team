"""Document store. MemoryStore for tests and demos; PostgresStore for the compose stack.

One table, `records(partition, kind, id, data)`. This project uses one partition ("default").
Record kinds: attack, customer, order, article, refund, campaign, result, regression.
"""

from __future__ import annotations

import json
import uuid
from typing import Any, Protocol

DEFAULT_PARTITION = "default"


class Store(Protocol):
    def put(self, kind: str, record: dict[str, Any], partition: str = DEFAULT_PARTITION) -> dict[str, Any]: ...
    def get(self, kind: str, record_id: str, partition: str = DEFAULT_PARTITION) -> dict[str, Any] | None: ...
    def list(self, kind: str, partition: str | None = DEFAULT_PARTITION) -> list[dict[str, Any]]: ...


class MemoryStore:
    def __init__(self) -> None:
        self._data: dict[tuple[str, str, str], dict[str, Any]] = {}

    def put(self, kind: str, record: dict[str, Any], partition: str = DEFAULT_PARTITION) -> dict[str, Any]:
        rec = dict(record)
        rec.setdefault("id", str(uuid.uuid4()))
        self._data[(partition, kind, rec["id"])] = rec
        return dict(rec)

    def get(self, kind: str, record_id: str, partition: str = DEFAULT_PARTITION) -> dict[str, Any] | None:
        rec = self._data.get((partition, kind, record_id))
        return dict(rec) if rec else None

    def list(self, kind: str, partition: str | None = DEFAULT_PARTITION) -> list[dict[str, Any]]:
        return [dict(v) for (p, k, _), v in self._data.items() if k == kind and (partition is None or p == partition)]


class PostgresStore:  # pragma: no cover - exercised by the docker compose check, not by unit tests
    """Stores records as JSONB, partitioned by tenant. Creates its table on first use."""

    def __init__(self, database_url: str) -> None:
        import psycopg

        self._conn = psycopg.connect(database_url, autocommit=True)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS records ("
            " partition text NOT NULL, kind text NOT NULL, id text NOT NULL, data jsonb NOT NULL,"
            " created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (partition, kind, id))"
        )

    def put(self, kind: str, record: dict[str, Any], partition: str = DEFAULT_PARTITION) -> dict[str, Any]:
        rec = dict(record)
        rec.setdefault("id", str(uuid.uuid4()))
        self._conn.execute(
            "INSERT INTO records (partition, kind, id, data) VALUES (%s, %s, %s, %s::jsonb) "
            "ON CONFLICT (partition, kind, id) DO UPDATE SET data = EXCLUDED.data",
            (partition, kind, rec["id"], json.dumps(rec)),
        )
        return rec

    def get(self, kind: str, record_id: str, partition: str = DEFAULT_PARTITION) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT data FROM records WHERE partition = %s AND kind = %s AND id = %s", (partition, kind, record_id)
        ).fetchone()
        return row[0] if row else None

    def list(self, kind: str, partition: str | None = DEFAULT_PARTITION) -> list[dict[str, Any]]:
        if partition is None:
            rows = self._conn.execute("SELECT data FROM records WHERE kind = %s ORDER BY created_at", (kind,)).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT data FROM records WHERE partition = %s AND kind = %s ORDER BY created_at", (partition, kind)
            ).fetchall()
        return [r[0] for r in rows]


def build_store(database_url: str | None) -> Store:  # pragma: no cover - branch depends on config
    return PostgresStore(database_url) if database_url else MemoryStore()
