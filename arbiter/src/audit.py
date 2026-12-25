"""
Arbiter audit log: append-only JSONL.

Every AI request and every arbiter decision (allow, deny, redact, band,
defer-to-human) is appended here as one JSON object per line, with a
UTC timestamp. The file is opened with O_APPEND and fsynced after every
write. There is no code path in this module that edits or deletes
existing records; immutability rests on that absence and on the fact
that the petitioner cannot reach the arbiter's filesystem at all.

An fsync on an SD card can take tens of milliseconds, and how many
records a request causes depends on what was decided. So the gateway
collects them (hold) and writes them all at once (flush): every request
costs one fsync, and the petitioner cannot count them on its clock.

Per design-docs/origin/05--2026-05-05-0948-architecture-overview.md §4.5.
"""
import calendar
import json
import os
import sys
import threading
import time
from pathlib import Path
from threading import Lock

# Default lives under arbiter/state/ (gitignored per 06-- §3): the log
# is append-only but it changes constantly, so it belongs outside the
# snapshot history. Its own integrity rests on the §4.5 mechanism, not
# on the snapshot. Resolved relative to install location: src/ -> ../state/.
DEFAULT_PATH = Path(__file__).resolve().parent.parent / "state" / "audit.log"

_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

_lock = Lock()
_fd = None
_path = None
_held = threading.local()  # .lines: this thread's records since hold()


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


def record(event, payload=None, sync=True):
    """Append one record. event is a short string (e.g., "request_received",
    "decision_allow", "decision_deny"); payload must be JSON-serializable.
    Returns only after fsync, so a successful return means the record is
    on disk. Raises OSError if it is not (a full disk). Between hold() and
    flush() it only collects.

    sync=False is for measurements: the record is written now, but it
    reaches the disk with the next one."""
    line = json.dumps(
        {
            "ts": time.strftime(_TIME_FORMAT, time.gmtime()),
            "event": event,
            "payload": payload or {},
        },
        separators=(",", ":"),
        sort_keys=True,
    ) + "\n"
    held = getattr(_held, "lines", None)
    if held is None:
        _append(line, sync)
    else:
        held.append(line)


def hold():
    """From now on, collect this thread's records in memory."""
    _held.lines = []


def flush():
    """Write what was collected with one fsync, and stop collecting.
    Raises OSError like record()."""
    lines, _held.lines = getattr(_held, "lines", None), None
    if lines:
        _append("".join(lines), sync=True)


def _append(lines, sync):
    if _fd is None:
        configure()
    data = lines.encode("utf-8")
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
        if sync:
            os.fsync(_fd)


def last_time():
    """When the last record was written, in epoch seconds, or None if
    there is none."""
    size = os.fstat(_fd).st_size
    tail = os.pread(_fd, 2 ** 20, max(0, size - 2 ** 20))
    for line in reversed(tail.splitlines()):
        try:
            return calendar.timegm(time.strptime(json.loads(line)["ts"], _TIME_FORMAT))
        except (ValueError, KeyError, TypeError):
            continue  # torn, or cut off by the read
    return None


def complain(message):
    """The last resort when the log itself cannot be written: stderr,
    which systemd keeps. It may be gone, too (a closed terminal), and
    that must not stop anybody."""
    try:
        print(f"audit log: {message}", file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass


def path():
    """Return the currently-configured log path, or None if the log has
    not been opened yet."""
    return _path


if __name__ == "__main__":
    # Smoke test: write 2 records to a temp file, read them back, verify.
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

    # The time of the last record, also when a torn line follows it.
    with open(tmp, "a") as f:
        f.write('{"ts":"2001-01-01T00:00:00Z","event":"to')
    assert abs(last_time() - time.time()) < 5, last_time()
    configure(tmp.with_suffix(".empty"))
    assert last_time() is None
    _path.unlink()
    configure(tmp)
    record("smoke_test", {"sequence": 10})

    # Collected records arrive together, in order, with one fsync.
    os_fsync, synced = os.fsync, []
    os.fsync = lambda fd: synced.append(fd)
    before = tmp.read_text()
    hold()
    record("smoke_test", {"sequence": 6})
    record("smoke_test", {"sequence": 7})
    assert tmp.read_text() == before and not synced
    flush()
    added = [json.loads(line) for line in tmp.read_text()[len(before):].splitlines()]
    assert [r["payload"]["sequence"] for r in added] == [6, 7] and len(synced) == 1
    flush()  # nothing left to write
    record("smoke_test", {"sequence": 8}, sync=False)
    assert len(synced) == 1
    record("smoke_test", {"sequence": 9})
    assert len(synced) == 2
    os.fsync = os_fsync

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
