"""
Arbiter local state: a single SQLite database.

Holds everything that lives on the arbiter and never crosses the privacy
gateway: the token-to-real mapping that backs Pseudonymize (recipient
destinations are the recipient address registry per §4.7, which is
also the destination gate for state-changing calls), the pending HITL
approval queue, and pending action+result deferrals.

This module is the framework only. Each subsystem (recipient registry,
HITL, timing layer, scale cloak) declares its own table schema by
calling register_schema() at import time; migrate() applies all
registered fragments idempotently. Subsystems reach the database via
the connect() context manager.

Per design-docs/origin/05--2026-05-05-0948-architecture-overview.md §4.4.
"""
import fcntl
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from threading import RLock

# Default lives under arbiter/state/ (gitignored per 06-- §3) so the
# continuous git snapshot does not churn on every SQLite WAL tick.
# Resolved relative to this module's install location: src/ -> ../state/.
DEFAULT_PATH = Path(__file__).resolve().parent.parent / "state" / "state.db"

_lock = RLock()
_path = None
_schemas = []
_claim = None


def configure(path=None):
    """Set the database path. If path is None, falls back to STATE_DB_PATH
    env var, then DEFAULT_PATH. Idempotent."""
    global _path
    _path = Path(path or os.environ.get("STATE_DB_PATH", DEFAULT_PATH))
    _path.parent.mkdir(parents=True, exist_ok=True)


def claim():
    """Make this process the only arbiter on this database, until it
    ends. Two would run every action twice. Raises OSError when there is
    one already. The operator's commands may run beside an arbiter: they
    use the registry, not this database."""
    global _claim
    lock_path = _path.with_name(_path.name + ".lock")
    _claim = open(lock_path, "w")
    try:
        fcntl.flock(_claim, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise OSError(f"another arbiter is running on {_path}") from None


def register_schema(sql):
    """Register a SQL schema fragment to apply on the next migrate().
    Subsystems call this at module-import time. Fragments must be
    idempotent (use CREATE TABLE IF NOT EXISTS, CREATE INDEX IF NOT
    EXISTS, etc.)."""
    _schemas.append(sql)


def migrate():
    """Apply every registered schema fragment. Safe to call repeatedly:
    idempotent fragments produce no change on re-application."""
    if _path is None:
        configure()
    with _lock:
        conn = sqlite3.connect(_path, isolation_level=None)  # autocommit
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            for sql in _schemas:
                conn.executescript(sql)
        finally:
            conn.close()


@contextmanager
def connect():
    """Yield a sqlite3 connection. Commits on successful exit, rolls
    back on exception, closes either way.

    One connection at a time in this process. SQLite could sort that out
    itself, but before version 3.51.3 (Debian 13 has 3.46.1) two WAL
    connections that write or clean up at the same instant can, rarely,
    damage the database.

    synchronous = FULL: a commit returns only when it is on disk. In
    WAL mode some builds of SQLite default to less, and then a power
    cut can take back the record that a payment was started."""
    if _path is None:
        configure()
    with _lock:
        conn = sqlite3.connect(_path, timeout=30)
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA synchronous = FULL")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def path():
    """Return the currently-configured database path, or None if not
    configured yet."""
    return _path


if __name__ == "__main__":
    # Smoke test: register a tiny schema, migrate, insert/query, verify.
    import subprocess
    import sys
    import tempfile

    tmp = Path(tempfile.gettempdir()) / "arbiter-state-smoke.db"
    if tmp.exists():
        tmp.unlink()
    configure(tmp)
    register_schema(
        """
        CREATE TABLE IF NOT EXISTS smoke (
            id    INTEGER PRIMARY KEY,
            label TEXT NOT NULL
        );
        """
    )
    migrate()
    # Re-running migrate must be a no-op.
    migrate()
    with connect() as c:
        c.execute("INSERT INTO smoke (label) VALUES (?)", ("alpha",))
        c.execute("INSERT INTO smoke (label) VALUES (?)", ("beta",))
    with connect() as c:
        rows = c.execute("SELECT id, label FROM smoke ORDER BY id").fetchall()
    assert rows == [(1, "alpha"), (2, "beta")], f"unexpected rows: {rows!r}"
    # Roll-back path: an exception inside the context must not commit.
    try:
        with connect() as c:
            c.execute("INSERT INTO smoke (label) VALUES (?)", ("gamma",))
            raise RuntimeError("simulated failure")
    except RuntimeError:
        pass
    with connect() as c:
        n = c.execute("SELECT COUNT(*) FROM smoke").fetchone()[0]
    assert n == 2, f"rollback failed: row count is {n}, expected 2"

    # One arbiter at a time, and the next one when it has ended.
    other = [sys.executable, "-c", "import state; state.configure(); state.claim()"]
    env = {**os.environ, "STATE_DB_PATH": str(tmp)}
    here = Path(__file__).parent
    claim()
    refused = subprocess.run(other, env=env, cwd=here, capture_output=True, text=True)
    assert "another arbiter is running" in refused.stderr, refused
    _claim.close()
    assert subprocess.run(other, env=env, cwd=here).returncode == 0
    print(f"OK: state framework round-trips at {tmp}")
    sys.exit(0)
