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

Two things never get into the log whole: eCash, which is money for
whoever reads it, and long strings, with which a petitioner could fill
the disk.

Per design-docs/origin/05--2026-05-05-0948-architecture-overview.md §4.5.
"""
import calendar
import errno
import hashlib
import json
import os
import re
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

# With less than this free, the log behaves as if the disk were full, and
# nothing is paid. The rest is for others on it that must not run out of
# space in the middle of something: this arbiter's database, the node.
RESERVE_BYTES = 10 ** 9

_LONGEST = 500
_ECASH = re.compile(r"cashu[AB][\w+/=-]{20,}")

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


def _shorten(text):
    """Enough to tell one string from the others."""
    digest = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
    return f"{text[:16]}...({len(text)} characters, sha256 {digest[:16]})"


def _printable(value):
    """The value as it may be written down."""
    if isinstance(value, dict):
        return {key: _printable(v) for key, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_printable(v) for v in value]
    if isinstance(value, str):
        value = _ECASH.sub(lambda token: _shorten(token[0]), value)
        if len(value) > _LONGEST:
            value = _shorten(value)
    return value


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
            "payload": _printable(payload or {}),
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
        disk = os.fstatvfs(_fd)
        if disk.f_bavail * disk.f_frsize < RESERVE_BYTES:
            raise OSError(errno.ENOSPC, "less than 1 GB is free on the disk")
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


def check_clock():
    """Raise ValueError if the clock is behind this log. Every delay and
    every expiry is measured with it. A Raspberry Pi keeps no time while
    it is off: it starts with an old one and learns the right one from
    the network, maybe after us."""
    last, now = last_time(), time.time()
    if last is not None and now < last - 60:
        def show(t):
            return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t))
        raise ValueError(
            f"the clock says {show(now)}, but the audit log goes on until {show(last)}. "
            f"Set the clock. If the log is wrong, rename {_path} and keep it"
        )


def visible(text):
    """Printable ASCII as it is, everything else as \\x1b, \\u202e and so
    on. The petitioner and the mint choose parts of what the operator is
    shown. An escape sequence could rewrite the screen, a wide or
    invisible character could shift the columns, and a lone surrogate
    would end the program that prints it."""
    return "".join(
        c if " " <= c <= "~" else c.encode("unicode_escape").decode("ascii") for c in text
    )


def complain(message):
    """The last resort when the log itself cannot be written: stderr,
    which systemd keeps. It may be gone, too (a closed terminal), and
    that must not stop anybody."""
    try:
        print(f"audit log: {visible(_printable(str(message)))}", file=sys.stderr, flush=True)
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
    check_clock()
    # Only the operator's account can read it, whatever the umask is.
    assert tmp.stat().st_mode & 0o777 == 0o600, oct(tmp.stat().st_mode)
    time_time, time.time = time.time, lambda: time_time() - 120
    try:
        check_clock()
        raise AssertionError("expected ValueError")
    except ValueError:
        pass
    time.time = time_time
    configure(tmp.with_suffix(".empty"))
    assert last_time() is None
    check_clock()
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

    # eCash and long strings leave a trace, but not themselves.
    token = "cashuBo2F0gaJhaUgA2k" + "x" * 900
    record("smoke_test", {"a": {"token": token}, "b": ["it says " + token], "c": "y" * 501, "d": "z" * 500})
    payload = json.loads(tmp.read_text().splitlines()[-1])["payload"]
    assert payload["a"]["token"].startswith("cashuBo2F0gaJhaU...(920 characters, sha256 "), payload
    assert payload["b"] == ["it says " + payload["a"]["token"]] and len(payload["c"]) < 80, payload
    assert payload["d"] == "z" * 500 and "x" * 20 not in str(payload), payload

    # The last gigabyte belongs to others.
    reserve, RESERVE_BYTES = RESERVE_BYTES, 10 ** 18
    try:
        record("smoke_test", {"sequence": 11})
        raise AssertionError("expected OSError")
    except OSError as e:
        assert e.errno == errno.ENOSPC
    RESERVE_BYTES = reserve

    # Nothing in a complaint can move the cursor or start a new line.
    import contextlib
    import io
    with contextlib.redirect_stderr(io.StringIO()) as said:
        complain("it's \x1b[2J\n" + token)
    assert said.getvalue().startswith("audit log: it's \\x1b[2J\\ncashuBo2F0gaJhaU...(920"), said.getvalue()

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
