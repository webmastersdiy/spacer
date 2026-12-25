"""
Arbiter audit log: append-only JSONL.

Every AI request and every arbiter decision (allow, deny, redact, band,
defer-to-human) is appended here as one JSON object per line, with a
UTC timestamp. The file is opened with O_APPEND and fsynced after every
write. There is no code path in this module that edits or deletes
existing records; immutability rests on that absence and on the fact
that the petitioner cannot reach the arbiter's filesystem at all.

Per design-docs/origin/05--2026-05-05-0948-architecture-overview.md §4.5.
"""
import json
import os
import time
from pathlib import Path
from threading import Lock

# Default lives under arbiter/state/ (gitignored per 06-- §3): the log
# is append-only but it changes constantly, so it belongs outside the
# snapshot history. Its own integrity rests on the §4.5 mechanism, not
# on the snapshot. Resolved relative to install location: src/ -> ../state/.
DEFAULT_PATH = Path(__file__).resolve().parent.parent / "state" / "audit.log"

_lock = Lock()
_fd = None
_path = None


def configure(path=None):
    """Open the audit log at the given path. Closes any previously-open
    log. If path is None, falls back to AUDIT_LOG_PATH env var, then
    DEFAULT_PATH."""
    global _fd, _path
    target = Path(path or os.environ.get("AUDIT_LOG_PATH", DEFAULT_PATH))
    target.parent.mkdir(parents=True, exist_ok=True)
    with _lock:
        if _fd is not None:
            os.close(_fd)
        _fd = os.open(target, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
        _path = target


def record(event, payload=None):
    """Append one record. event is a short string (e.g., "request_received",
    "decision_allow", "decision_deny"); payload must be JSON-serializable.
    Returns only after fsync, so a successful return means the record is
    on disk. Raises OSError if it is not (a full disk)."""
    if _fd is None:
        configure()
    line = json.dumps(
        {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event": event,
            "payload": payload or {},
        },
        separators=(",", ":"),
        sort_keys=True,
    ) + "\n"
    data = line.encode("utf-8")
    # The lock serializes the writers in this process; the arbiter is
    # single-process by design (§4.1).
    with _lock:
        # A power cut or a full disk can leave half a line behind. End
        # it, or this record would be glued to it and lost with it.
        size = os.fstat(_fd).st_size
        if size and os.pread(_fd, 1, size - 1) != b"\n":
            data = b"\n" + data
        if os.write(_fd, data) != len(data):
            raise OSError("the audit log took only a part of the record")
        os.fsync(_fd)


def path():
    """Return the currently-configured log path, or None if the log has
    not been opened yet."""
    return _path


if __name__ == "__main__":
    # Smoke test: write 2 records to a temp file, read them back, verify.
    import sys
    import tempfile

    tmp = Path(tempfile.gettempdir()) / "arbiter-audit-smoke.log"
    if tmp.exists():
        tmp.unlink()
    configure(tmp)
    record("smoke_test", {"hello": "world"})
    record("smoke_test", {"sequence": 2})
    with open(tmp) as f:
        lines = f.readlines()
    assert len(lines) == 2, f"expected 2 lines, got {len(lines)}: {lines!r}"
    rec0 = json.loads(lines[0])
    assert rec0["event"] == "smoke_test"
    assert rec0["payload"] == {"hello": "world"}
    assert "ts" in rec0 and rec0["ts"].endswith("Z")
    rec1 = json.loads(lines[1])
    assert rec1["payload"] == {"sequence": 2}

    # Half a line, as after a power cut: only that line is lost.
    with open(tmp, "a") as f:
        f.write('{"event":"torn","pay')
    record("smoke_test", {"sequence": 3})
    assert json.loads(tmp.read_text().splitlines()[-1])["payload"] == {"sequence": 3}

    # A record that did not reach the disk whole is an error.
    os_write = os.write
    os.write = lambda fd, data: os_write(fd, data[:5])
    try:
        record("smoke_test", {"sequence": 4})
        raise AssertionError("expected OSError")
    except OSError:
        pass
    os.write = os_write
    record("smoke_test", {"sequence": 5})
    assert json.loads(tmp.read_text().splitlines()[-1])["payload"] == {"sequence": 5}
    print(f"OK: audit log keeps every whole record, at {tmp}")
    sys.exit(0)
