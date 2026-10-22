"""SQLite storage for verdicts.

Two access patterns pull in opposite directions:

  * listings need to sort and filter on extracted columns, so the useful
    fields have to be columns and not buried in a JSON blob;
  * detail views need the report back whole, including every field a
    future canary might add, so the report has to be stored as JSON.

So both happen: the JSON text is the record of truth, and the columns are
an index over it. The columns can be rebuilt from the JSON at any time;
the JSON cannot be rebuilt from the columns.

One connection is shared by the whole process and guarded by a lock.
SQLite serialises writers anyway, and a single connection means `:memory:`
works the same way as a file -- with a pool of connections, every new
connection to `:memory:` would get its own empty database.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Where the database lives by default: inside the registry directory, so a
# checkout is self-contained and `data/` can be gitignored wholesale.
DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "registry.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS verdicts (
    id               TEXT PRIMARY KEY,
    server_name      TEXT,
    server_version   TEXT,
    grade            TEXT NOT NULL,
    tool_count       INTEGER NOT NULL DEFAULT 0,
    surface_hash     TEXT NOT NULL,
    content_hash     TEXT NOT NULL,
    summary_json     TEXT NOT NULL,
    report_json      TEXT NOT NULL,
    is_private       INTEGER NOT NULL DEFAULT 0,
    submission_count INTEGER NOT NULL DEFAULT 1,
    created_at       TEXT NOT NULL
);

-- One row per distinct surface+content pair. Re-submitting the same scan
-- bumps `submission_count` instead of piling up near-identical rows.
CREATE UNIQUE INDEX IF NOT EXISTS verdicts_identity
    ON verdicts (surface_hash, content_hash);

-- The lookup used by "has anyone scanned this before?".
CREATE INDEX IF NOT EXISTS verdicts_surface_created
    ON verdicts (surface_hash, created_at DESC);

CREATE INDEX IF NOT EXISTS verdicts_created
    ON verdicts (created_at DESC);
"""


def utc_now_iso() -> str:
    """An ISO-8601 UTC timestamp with millisecond precision.

    Milliseconds because several verdicts can be submitted in the same
    second, and the ordering of a list is only meaningful if the tiebreak
    is not arbitrary.
    """
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class StoredVerdict:
    """Everything that goes into a row."""

    id: str
    server_name: str | None
    server_version: str | None
    grade: str
    tool_count: int
    surface_hash: str
    content_hash: str
    summary: dict[str, Any]
    report: dict[str, Any]
    is_private: bool
    created_at: str


class Database:
    """A thin, explicit wrapper around one SQLite connection."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = str(path)
        self._lock = threading.RLock()
        if self.path != ":memory:":
            # `~` is expanded here rather than left to the shell, so that
            # the path the connection uses is the path the directory was
            # created for.
            self.path = str(Path(self.path).expanduser())
            # SQLite will not create the directory it is pointed at, only
            # the file, so the parent has to exist before the connection
            # is opened.
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._configure()
        self._migrate()

    def _configure(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.execute("PRAGMA busy_timeout = 5000")
            if self.path != ":memory:":
                # WAL lets readers work while a writer holds the lock, which
                # matters once the index page and the API are being hit at
                # the same time by a crawler.
                self._conn.execute("PRAGMA journal_mode = WAL")
                self._conn.execute("PRAGMA synchronous = NORMAL")

    def _migrate(self) -> None:
        with self._lock:
            self._conn.executescript(SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # -- writes ---------------------------------------------------------

    def record_submission(self, verdict: StoredVerdict) -> tuple[dict[str, Any], bool, int]:
        """Store a verdict, or fold it into the row it duplicates.

        Returns `(row, duplicate, previous_submissions)`. A repeat
        submission keeps the first row's stored report -- the surface and
        the content are identical by definition, so the newer report can
        only differ in its timestamps and probe noise -- and only bumps the
        counter, so "how many people have scanned this" stays answerable.
        """
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing = self._conn.execute(
                    "SELECT id, submission_count FROM verdicts"
                    " WHERE surface_hash = ? AND content_hash = ?",
                    (verdict.surface_hash, verdict.content_hash),
                ).fetchone()
                if existing is not None:
                    previous = int(existing["submission_count"])
                    self._conn.execute(
                        "UPDATE verdicts SET submission_count = ? WHERE id = ?",
                        (previous + 1, existing["id"]),
                    )
                    self._conn.execute("COMMIT")
                    row = self.get_by_id(str(existing["id"]))
                    assert row is not None  # we just updated it
                    return row, True, previous

                self._conn.execute(
                    "INSERT INTO verdicts ("
                    " id, server_name, server_version, grade, tool_count,"
                    " surface_hash, content_hash, summary_json, report_json,"
                    " is_private, submission_count, created_at"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        verdict.id,
                        verdict.server_name,
                        verdict.server_version,
                        verdict.grade,
                        verdict.tool_count,
                        verdict.surface_hash,
                        verdict.content_hash,
                        json.dumps(verdict.summary, sort_keys=True),
                        json.dumps(verdict.report, ensure_ascii=True),
                        1 if verdict.is_private else 0,
                        1,
                        verdict.created_at,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        row = self.get_by_id(verdict.id)
        assert row is not None  # we just inserted it
        return row, False, 0

    # -- reads ----------------------------------------------------------

    def get_by_id(self, verdict_id: str) -> dict[str, Any] | None:
        """One verdict by id, private or not.

        The id is an unguessable capability: whoever holds it may read the
        verdict, which is what makes private submissions useful without an
        account system.
        """
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM verdicts WHERE id = ?", (verdict_id,)
            ).fetchone()
        return _row_to_dict(row) if row is not None else None

    def get_by_surface_hash(self, surface_hash: str) -> dict[str, Any] | None:
        """The most recent public verdict for a surface hash.

        Private verdicts are skipped here on purpose. A surface hash is
        computable by anyone holding the server, so answering this query
        with a private report would hand the report to exactly the person
        it was hidden from. Private verdicts stay reachable by id only.
        """
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM verdicts WHERE surface_hash = ? AND is_private = 0"
                " ORDER BY created_at DESC, id DESC LIMIT 1",
                (surface_hash,),
            ).fetchone()
        return _row_to_dict(row) if row is not None else None

    def list_verdicts(self, limit: int = 20, offset: int = 0, include_private: bool = False) -> list[dict[str, Any]]:
        """Newest first. Private verdicts are excluded unless asked for.

        The visibility filter is a bound parameter rather than an
        interpolated clause, so the query text never changes shape.
        """
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM verdicts WHERE (? = 1 OR is_private = 0)"
                " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
                (1 if include_private else 0, limit, offset),
            ).fetchall()
        return [_row_to_dict(row) for row in rows]

    def count_verdicts(self, include_private: bool = False) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS n FROM verdicts WHERE (? = 1 OR is_private = 0)",
                (1 if include_private else 0,),
            ).fetchone()
        return int(row["n"]) if row is not None else 0


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    """Flatten a row into the shape the API speaks."""
    return {
        "id": row["id"],
        "server_name": row["server_name"],
        "server_version": row["server_version"],
        "grade": row["grade"],
        "tool_count": int(row["tool_count"]),
        "surface_hash": row["surface_hash"],
        "content_hash": row["content_hash"],
        "summary": json.loads(row["summary_json"]),
        "report": json.loads(row["report_json"]),
        "is_private": bool(row["is_private"]),
        "submission_count": int(row["submission_count"]),
        "created_at": row["created_at"],
    }
