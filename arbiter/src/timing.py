"""
Timing layer: enforces action delay and result delay (§4.6).

Two delays apply to every state-changing call:
- Action delay: between the petitioner submitting a state-changing
  action and the arbiter actually executing it against bitcoind / LND.
- Result delay: between the arbiter completing the action and the
  petitioner being able to learn the result via the result registry
  poll path.

A request that a gate refuses (e.g., the recipient address registry's
"destination unavailable", §4.7) has no action to wait for, but it waits
as long: for both delays. If it were faster, the petitioner could tell
"not allowed" from "allowed, but the node could not pay", and so learn
from requests that cost nothing how much is in the wallet.

Mode selection (SPACER_TIMING_MODE):
- Test mode (SPACER_TIMING_MODE=test): windows compressed for
  iteration. Action 5-15s, result 5-15s. (§10.)
- Production mode (any other value, including unset): windows are
  computed dynamically against observed global activity, with a ~12h
  floor. Production windows are blocked on sp-77lxs.3 (dynamic window
  calculation), so every production-mode call raises
  NotImplementedError. This is intentional: the safe failure mode for
  a misconfigured environment is "does not run" rather than "runs
  with the wrong window". An environment that has not explicitly
  opted into test mode therefore cannot accidentally use test-mode
  timing, and an environment that has not opted out of production
  cannot run at all until sp-77lxs.3 lands.

Nothing here is lost or done twice when the power goes out. An action
stays in its table until its result is queued, and start_action() is
on disk before the payment begins. So after a power cut every action is
either untouched, and runs later, or marked as started, and never runs
again. A result stays in its table until it was delivered.

Nor does a clock that is set back stop anything. A date further ahead
than the longest delay was written before that: it counts as due.

Several threads use these tables (the request path enqueues, the
executor's threads drain). Every function is one SQLite transaction,
so they need no locks of their own.

Per design-docs/origin/05--2026-05-05-0948-architecture-overview.md §4.6, §4.7,
§10.
"""
import json
import os
import random
import time

import state

# Delays come from random.SystemRandom: the petitioner sees when things
# arrive, and Python's default generator can be computed in advance by
# someone who has seen enough of its output.

# Test-mode window bounds (§10).
_TEST_ACTION_MIN_S = 5.0
_TEST_ACTION_MAX_S = 15.0
_TEST_RESULT_MIN_S = 5.0
_TEST_RESULT_MAX_S = 15.0
_LONGEST_DELAY_S = _TEST_ACTION_MAX_S + _TEST_RESULT_MAX_S
# Mint-boundary intra-execution gap (design doc 07 §6 T1). The eCash
# executor sleeps one of these between each pair of mint-facing steps
# in a fund/defund execution (quote -> pay -> issue; swap -> melt) so
# the sub-second cadence of back-to-back automation does not
# fingerprint every arbiter funding event as one caller to the mint.
# The gap rides INSIDE the action-delay window - it shapes the
# micro-timing of the steps, not the macro placement of the execution.
# The test window clears the sub-second automation signature while
# keeping exit-loop runs fast.
_TEST_MINT_GAP_MIN_S = 0.5
_TEST_MINT_GAP_MAX_S = 2.0

# Three tables are keyed by the opaque handle returned at submission
# time (§3). pending_actions holds calls awaiting execution against
# bitcoind/LND; started_actions marks those whose payment has begun;
# pending_results holds outcomes awaiting delivery to the petitioner via
# the result registry. ready_at is wall-clock epoch seconds; the arbiter
# is a controlled host so we trust the system clock at this scale of
# delay.
#
# used_destinations says for good which request has used a one-time
# destination. config/destinations.yaml says so, too, but the operator
# edits that file: an older copy of it must not get anybody paid twice.
#
# known_handles has every request that was ever accepted here, also for
# good. Whoever got no answer sends the same one again, and must not get
# anybody paid twice either.
_SCHEMA = """
CREATE TABLE IF NOT EXISTS pending_actions (
    handle      TEXT PRIMARY KEY,
    op          TEXT NOT NULL,
    params_json TEXT NOT NULL,
    ready_at    REAL NOT NULL,
    created_at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pending_actions_ready_at
    ON pending_actions(ready_at);

CREATE TABLE IF NOT EXISTS started_actions (
    handle     TEXT PRIMARY KEY,
    started_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_results (
    handle      TEXT PRIMARY KEY,
    result_json TEXT NOT NULL,
    kind        TEXT NOT NULL CHECK (kind IN ('result', 'rejection')),
    ready_at    REAL NOT NULL,
    created_at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pending_results_ready_at
    ON pending_results(ready_at);

CREATE TABLE IF NOT EXISTS used_destinations (
    token  TEXT PRIMARY KEY,
    handle TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS known_handles (
    handle TEXT PRIMARY KEY
) WITHOUT ROWID;
"""
state.register_schema(_SCHEMA)


def _mode():
    """Return "test" if and only if SPACER_TIMING_MODE=test; otherwise
    "production". Test mode is an explicit opt-in so no environment can
    accidentally use compressed windows."""
    return "test" if os.environ.get("SPACER_TIMING_MODE") == "test" else "production"


def _action_window_s():
    """Pick a randomized action delay in seconds for the active mode."""
    if _mode() == "test":
        return random.SystemRandom().uniform(_TEST_ACTION_MIN_S, _TEST_ACTION_MAX_S)
    raise NotImplementedError(
        "production action-delay window is blocked on sp-77lxs.3 "
        "(dynamic window calculation); set SPACER_TIMING_MODE=test "
        "to use the test-mode 5-15s window for iteration"
    )


def _result_window_s(kind):
    """Pick a randomized result-side delay in seconds for the active
    mode. kind is 'result' (the outcome of an action, which has had its
    action delay) or 'rejection' (a refusal at a gate, which has not)."""
    if _mode() != "test":
        raise NotImplementedError(
            "production result-delay window is blocked on sp-77lxs.3 "
            "(dynamic window calculation); set SPACER_TIMING_MODE=test "
            "to use the test-mode 5-15s window for iteration"
        )
    if kind not in ("result", "rejection"):
        raise ValueError(f"unknown kind {kind!r}; expected 'result' or 'rejection'")
    delay_s = random.SystemRandom().uniform(_TEST_RESULT_MIN_S, _TEST_RESULT_MAX_S)
    return delay_s + (_action_window_s() if kind == "rejection" else 0)


def mint_gap_s():
    """Pick a randomized mint-boundary gap in seconds for the active
    mode (design doc 07 §6 T1; see _TEST_MINT_GAP_* above).

    Production gaps are blocked on the mint-activity question (doc 07
    §10.1: a mint's swap volume is not publicly observable, so the
    adequate gap cannot be computed yet) and raise NotImplementedError
    exactly like the action/result windows - the safe failure mode
    carries over to every rail (doc 07 §7)."""
    if _mode() == "test":
        return random.SystemRandom().uniform(_TEST_MINT_GAP_MIN_S, _TEST_MINT_GAP_MAX_S)
    raise NotImplementedError(
        "production mint-boundary gap is blocked on the mint-activity "
        "source question (design doc 07 §10.1); set "
        "SPACER_TIMING_MODE=test to use the test-mode 0.5-2s gap for "
        "iteration"
    )


def enqueue_action(handle, op, params):
    """Defer a state-changing action by the action-delay window.

    Records the call in pending_actions and returns the wall-clock
    epoch timestamp at which the executor should run it.
    """
    delay_s = _action_window_s()
    now = time.time()
    ready_at = now + delay_s
    with state.connect() as conn:
        conn.execute("INSERT INTO known_handles VALUES (?)", (handle,))
        conn.execute(
            "INSERT INTO pending_actions "
            "(handle, op, params_json, ready_at, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                handle,
                op,
                json.dumps(params, separators=(",", ":"), sort_keys=True),
                ready_at,
                now,
            ),
        )
    return ready_at


def enqueue_rejection(handle, result):
    """Defer the refusal of a request that did not pass the gates.

    Records it in pending_results and returns the wall-clock epoch
    timestamp at which it becomes deliverable. The executor's result
    drainer (executor.deliver_due_results) moves due entries into the
    result registry so the petitioner's poll picks them up. The outcome
    of an action comes through finish_action() instead.
    """
    with state.connect() as conn:
        conn.execute("INSERT INTO known_handles VALUES (?)", (handle,))
        return _insert_result(conn, handle, result, "rejection")


def knows(handle):
    """Whether a request with this handle was accepted before, now or
    years ago: it waits, it is running, or it has its outcome."""
    with state.connect() as conn:
        return conn.execute(
            "SELECT 1 FROM known_handles WHERE handle = ?", (handle,)
        ).fetchone() is not None


def _insert_result(conn, handle, result, kind):
    now = time.time()
    ready_at = now + _result_window_s(kind)
    conn.execute(
        "INSERT INTO pending_results "
        "(handle, result_json, kind, ready_at, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (
            handle,
            json.dumps(result, separators=(",", ":"), sort_keys=True),
            kind,
            ready_at,
            now,
        ),
    )
    return ready_at


def due_actions(now=None):
    """Every action whose delay is over and whose payment has not
    begun, as (handle, op, params), oldest first. The rows stay until
    finish_action()."""
    cutoff = time.time() if now is None else now
    with state.connect() as conn:
        rows = conn.execute(
            "SELECT handle, op, params_json FROM pending_actions "
            "WHERE (ready_at <= ? OR ready_at > ?) "
            "AND handle NOT IN (SELECT handle FROM started_actions) "
            "ORDER BY ready_at ASC",
            (cutoff, cutoff + _LONGEST_DELAY_S),
        ).fetchall()
    return [(handle, op, json.loads(params)) for handle, op, params in rows]


def postpone_action(handle):
    """Give a due action a fresh random delay. Returns its new ready_at."""
    ready_at = time.time() + _action_window_s()
    with state.connect() as conn:
        conn.execute(
            "UPDATE pending_actions SET ready_at = ? WHERE handle = ?",
            (ready_at, handle),
        )
    return ready_at


def waiting_actions():
    """How many actions have not come to an end."""
    with state.connect() as conn:
        return conn.execute("SELECT COUNT(*) FROM pending_actions").fetchone()[0]


def start_action(handle, destination=None):
    """Write down that the payment for this action begins now, and that
    it uses this one-time destination (a registry token). Once this
    returns, the action is never handed out again, whatever happens.
    Returns False, and writes nothing, if the destination was used
    before."""
    with state.connect() as conn:
        if conn.execute(
            "SELECT 1 FROM used_destinations WHERE token = ?", (destination,)
        ).fetchone():
            return False
        conn.execute(
            "INSERT INTO started_actions (handle, started_at) VALUES (?, ?)",
            (handle, time.time()),
        )
        if destination is not None:
            conn.execute(
                "INSERT INTO used_destinations (token, handle) VALUES (?, ?)",
                (destination, handle),
            )
    return True


def started_actions():
    """(handle, op) of every action whose payment has begun and whose
    outcome is not queued yet. Right after a boot these are the payments
    that the last run left unfinished."""
    with state.connect() as conn:
        return conn.execute(
            "SELECT handle, op FROM started_actions JOIN pending_actions "
            "USING (handle) ORDER BY started_at"
        ).fetchall()


def finish_action(handle, result, nothing_paid=False):
    """Queue the outcome of an action and forget the action. If nothing
    was paid, its destination is free again. One transaction: a power
    cut leaves all of it done, or nothing."""
    with state.connect() as conn:
        _insert_result(conn, handle, result, "result")
        conn.execute("DELETE FROM pending_actions WHERE handle = ?", (handle,))
        conn.execute("DELETE FROM started_actions WHERE handle = ?", (handle,))
        if nothing_paid:
            conn.execute("DELETE FROM used_destinations WHERE handle = ?", (handle,))


def due_results(now=None):
    """Every result whose delay is over, as (handle, result, kind),
    oldest first. The rows stay until drop_result()."""
    cutoff = time.time() if now is None else now
    with state.connect() as conn:
        rows = conn.execute(
            "SELECT handle, result_json, kind FROM pending_results "
            "WHERE ready_at <= ? OR ready_at > ? ORDER BY ready_at ASC",
            (cutoff, cutoff + _LONGEST_DELAY_S),
        ).fetchall()
    return [(handle, json.loads(result), kind) for handle, result, kind in rows]


def drop_result(handle):
    """Forget a result that was delivered."""
    with state.connect() as conn:
        conn.execute("DELETE FROM pending_results WHERE handle = ?", (handle,))


def pending_action(handle):
    """Return (ready_at, op, params) for the named pending action, or
    None. Arbiter-internal inspection; never crosses the privacy
    gateway."""
    with state.connect() as conn:
        row = conn.execute(
            "SELECT ready_at, op, params_json FROM pending_actions "
            "WHERE handle = ?",
            (handle,),
        ).fetchone()
    if row is None:
        return None
    ready_at, op, params_json = row
    return (ready_at, op, json.loads(params_json))


def pending_result(handle):
    """Return (ready_at, result, kind) for the named pending result, or
    None. Arbiter-internal inspection; never crosses the privacy
    gateway."""
    with state.connect() as conn:
        row = conn.execute(
            "SELECT ready_at, result_json, kind FROM pending_results "
            "WHERE handle = ?",
            (handle,),
        ).fetchone()
    if row is None:
        return None
    ready_at, result_json, kind = row
    return (ready_at, json.loads(result_json), kind)


if __name__ == "__main__":
    # Smoke test: register schema, enqueue one of each kind, verify
    # nothing is due immediately, drain with a future cutoff, verify
    # production mode raises with no SPACER_TIMING_MODE.
    import sys
    import tempfile
    from pathlib import Path

    os.environ["SPACER_TIMING_MODE"] = "test"

    tmp = Path(tempfile.gettempdir()) / "arbiter-timing-smoke.db"
    if tmp.exists():
        tmp.unlink()
    state.configure(tmp)
    state.migrate()
    # Re-running migrate must be a no-op.
    state.migrate()

    # Every delay stays inside its bounds and uses all the room between
    # them: one that is always the same hides nothing.
    for pick, low, high in (
        (_action_window_s, _TEST_ACTION_MIN_S, _TEST_ACTION_MAX_S),
        (lambda: _result_window_s("result"), _TEST_RESULT_MIN_S, _TEST_RESULT_MAX_S),
        # A refusal at a gate takes as long as a payment that fails.
        (lambda: _result_window_s("rejection"), _TEST_ACTION_MIN_S + _TEST_RESULT_MIN_S, _LONGEST_DELAY_S),
        (mint_gap_s, _TEST_MINT_GAP_MIN_S, _TEST_MINT_GAP_MAX_S),
    ):
        picked = sorted(pick() for _ in range(200))
        fifth = (high - low) / 5
        assert low <= picked[0] < low + fifth and high - fifth < picked[-1] <= high, picked

    # Enqueue one of each kind.
    h_action = "smoke-action"
    h_reject = "smoke-rejection"
    assert not knows(h_action) and not knows(h_reject)
    ra = enqueue_action(h_action, "send", {"to": "tok_X", "amount": 1000})
    rj = enqueue_rejection(h_reject, {"status": "failed"})
    now = time.time()
    assert ra > now, f"action ready_at must be in the future: {ra} <= {now}"
    assert rj > now, f"rejection ready_at must be in the future: {rj} <= {now}"

    # Nothing is due yet at the moment of enqueue.
    assert due_actions(now=now) == [], "action must not be due yet"
    assert due_results(now=now) == [], "result must not be due yet"

    # Inspection round-trip.
    pa = pending_action(h_action)
    assert pa is not None and pa[1] == "send" and pa[2] == {"to": "tok_X", "amount": 1000}
    pr = pending_result(h_reject)
    assert pr is not None and pr[1] == {"status": "failed"} and pr[2] == "rejection"

    # Results stay until they are dropped.
    far = time.time() + 60.0
    assert [d[0] for d in due_results(now=far)] == [h_reject]
    assert [d[0] for d in due_results(now=far)] == [h_reject]
    drop_result(h_reject)
    assert due_results(now=far) == []

    # No handle is taken twice, whatever became of its first request.
    for again in (lambda: enqueue_action(h_reject, "send", {}), lambda: enqueue_rejection(h_action, {})):
        try:
            again()
            raise AssertionError("a handle was taken twice")
        except state.sqlite3.IntegrityError:
            pass
    assert knows(h_action) and knows(h_reject)
    assert waiting_actions() == 1 and due_results(now=far) == []

    # An action stays, too. Once started it is never due again, but it
    # is remembered as unfinished; finishing it queues the outcome.
    assert due_actions(now=far) == [(h_action, "send", {"to": "tok_X", "amount": 1000})]
    assert postpone_action(h_action) > time.time()
    assert due_actions() == []
    assert started_actions() == []
    start_action(h_action)
    assert due_actions(now=far) == []
    assert started_actions() == [(h_action, "send")]
    finish_action(h_action, {"status": "failed"})
    assert started_actions() == []
    assert pending_action(h_action) is None
    assert pending_result(h_action)[1:] == ({"status": "failed"}, "result")

    # A one-time destination is used once, unless nothing was paid.
    for n, (nothing_paid, starts) in enumerate(((True, True), (False, True), (False, False))):
        enqueue_action(f"h_dest{n}", "send", {})
        assert start_action(f"h_dest{n}", "TOKEN1") is starts, n
        assert (started_actions() == [(f"h_dest{n}", "send")]) is starts
        finish_action(f"h_dest{n}", {}, nothing_paid=nothing_paid)
        drop_result(f"h_dest{n}")

    # The clock is set back by an hour: everything waiting is due.
    enqueue_action("h_clock", "send", {})
    enqueue_rejection("h_clock2", {})
    hour_ago = time.time() - 3600.0
    assert [d[0] for d in due_actions(now=hour_ago)] == ["h_clock"]
    assert "h_clock2" in [d[0] for d in due_results(now=hour_ago)]
    finish_action("h_clock", {})
    drop_result("h_clock")
    drop_result("h_clock2")

    # An outcome that cannot be queued leaves the action where it was.
    enqueue_action("h_whole", "send", {})
    start_action("h_whole")
    with state.connect() as conn:
        _insert_result(conn, "h_whole", {}, "result")
    try:
        finish_action("h_whole", {})
        raise AssertionError("a second result for one handle must raise")
    except state.sqlite3.IntegrityError:
        pass
    assert started_actions() == [("h_whole", "send")]

    # Bad kind must raise.
    raised = False
    try:
        _result_window_s("bogus")
    except ValueError:
        raised = True
    assert raised, "unknown kind must raise ValueError"

    # Production mode (any other env value, including unset) must
    # raise on every enqueue path. This is the structural guarantee
    # that an environment which has not opted into test mode cannot
    # use the timing layer until sp-77lxs.3 lands.
    del os.environ["SPACER_TIMING_MODE"]
    for op_name, fn in (
        ("enqueue_action", lambda: enqueue_action("nope", "send", {})),
        ("finish_action", lambda: finish_action("h_whole", {})),
        ("enqueue_rejection", lambda: enqueue_rejection("nope", {})),
        ("mint_gap_s", mint_gap_s),
    ):
        raised = False
        try:
            fn()
        except NotImplementedError:
            raised = True
        assert raised, f"production {op_name} must raise NotImplementedError (sp-77lxs.3)"

    # An unrelated SPACER_TIMING_MODE value (typo, "TEST" miscased,
    # etc.) must also land in production mode rather than silently
    # fall through to test windows.
    os.environ["SPACER_TIMING_MODE"] = "TEST"
    raised = False
    try:
        enqueue_action("nope", "send", {})
    except NotImplementedError:
        raised = True
    assert raised, "non-exact SPACER_TIMING_MODE value must not enable test mode"

    print(f"OK: timing layer round-trips at {tmp}")
    sys.exit(0)
