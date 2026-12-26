"""
Result registry (§4.8).

Arbiter-side storage for completed results - and for delayed
rejections - awaiting petitioner pickup. After the result-delay
window elapses on a valid action, or after the rejection-delivery
window elapses on a §4.7 "destination unavailable" outcome, the
(filtered, banded, tokenized) result is deposited into this
registry against the original handle. The petitioner retrieves it
by polling the privacy gateway for that handle.

Per design-docs/origin/05--2026-05-05-0948-architecture-overview.md §4.8.

Four properties:

1. Pull-only. The arbiter never initiates contact with the
   petitioner. There is no callback, no push, no notification
   channel. Implemented by absence: nothing in this module reaches
   outward; results sit in storage until the petitioner asks.

2. Binary state. Every poll returns either ("result", payload, kind)
   or ("not_yet", None, None). There is no "in progress", no
   progress percentage, no estimated time remaining. The petitioner
   reasons about elapsed time entirely from its own local estimate
   (§5.2).

3. 10-minute poll floor. Successive polls for the same handle are
   throttled to a minimum interval of poll_floor_s() seconds (10 s
   in test mode, where the delays are seconds, too). Polls
   issued faster than the floor get the same "not yet" response
   without consulting the results table, so a polling cadence
   faster than 10 min reveals nothing the cadence at 10 min would
   not. The floor (a) matches bitcoin block cadence, (b) caps
   inference precision against the multi-hour delay window, (c)
   flattens result-shape-specific cadences so chain-vs-LN cannot
   be inferred from polling rhythm, (d) caps the load the AI can
   put on the gateway by poll-storming.

4. Repeatable retrieval, for a day. A reply can get lost on the way
   (a tunnel over Wi-Fi), and an eCash token exists nowhere else. So
   the same result is handed out again for REDELIVERY_S after the
   first retrieval, always under the poll floor. It tells the
   petitioner nothing new. Then the payload is erased, because it may
   be cash, and the handle looks like one that never existed.

The petitioner-visible payload shape inside "result" is open
(sp-77lxs.1); this module is agnostic to it. Whatever JSON-
serializable value the deposit caller passes is what the polling
caller gets back. The kind parameter ("result" / "rejection") is
recorded for audit triage but is not part of the petitioner-visible
poll response - the deposited payload is self-describing on its own.

Stdlib only.
"""
import json
import os
import sqlite3
import time

import audit
import state


# §4.8: 10-minute poll floor. Aligned with bitcoin block cadence so
# polling resolution sits well below any inference precision useful
# against the multi-hour delay window.
_POLL_FLOOR_S = 600.0
_TEST_POLL_FLOOR_S = 10.0

# How long after its first retrieval a result can be fetched again.
REDELIVERY_S = 86400.0


def poll_floor_s():
    """The minimum time between two polls for one handle. Same opt-in
    as the windows of timing.py."""
    if os.environ.get("SPACER_TIMING_MODE") == "test":
        return _TEST_POLL_FLOOR_S
    return _POLL_FLOOR_S


# Two tables.
#
# results holds the deposited outcome, one row per handle.
# UNIQUE-by-PRIMARY-KEY enforces that a handle has one outcome; the
# timing layer deletes its pending entry once the deposit is here.
# consumed flips from 0 to 1 on the first successful poll and never
# flips back; consumed_at says when, and REDELIVERY_S counts from there.
#
# result_poll_floor holds the wall-clock timestamp of the most
# recent poll that was NOT throttled by the floor. Throttled polls
# do not update this row, so the floor is measured from the last
# "real" poll: a petitioner cannot push the next real check
# arbitrarily far out by repeated probing. A row older than the floor
# means nothing any more and is deleted, or made-up handles would fill
# the disk. The floor is keyed by
# handle alone, not (handle, petitioner): the handle itself is the
# petitioner-binding identifier (§4.8 caveat on handle leakage),
# and the arbiter has no notion of petitioner identity at this
# layer (transport-layer authentication is configured outside this
# codebase, §4.1).
_SCHEMA = """
CREATE TABLE IF NOT EXISTS results (
    handle       TEXT PRIMARY KEY,
    result_json  TEXT NOT NULL,
    kind         TEXT NOT NULL CHECK (kind IN ('result', 'rejection')),
    created_at   REAL NOT NULL,
    consumed     INTEGER NOT NULL DEFAULT 0,
    consumed_at  REAL
);

CREATE TABLE IF NOT EXISTS result_poll_floor (
    handle       TEXT PRIMARY KEY,
    last_poll_at REAL NOT NULL
);
"""
state.register_schema(_SCHEMA)


class DepositError(Exception):
    """Raised on operator-internal deposit failures: bad input shape,
    duplicate handle, or non-JSON-serializable payload. The petitioner-
    facing path never sees this - deposit happens behind the gateway,
    on the arbiter-internal side of the trust boundary."""


def deposit(handle, result, kind="result"):
    """Deposit a completed outcome against handle.

    Called by the timing-layer drainer after the result-delay window
    elapses on a regular result, or after the rejection-delivery
    window elapses on a §4.7 "destination unavailable" rejection.

    Arguments:
      handle: opaque acknowledgment string returned at submission time.
              Must be a non-empty string.
      result: the (filtered, banded, tokenized) outcome body. Must be
              JSON-serializable; the petitioner sees this verbatim on
              the next non-throttled poll.
      kind:   "result" for regular outcomes, "rejection" for the
              §4.7 destination-unavailable flow. Recorded for audit
              triage; not exposed in the petitioner-visible response.

    Returns the wall-clock timestamp at which the entry was deposited.
    Depositing the same outcome again is fine: that happens when the
    arbiter stopped before it could note the first time. A different
    outcome for a known handle is a logic bug in the caller and raises
    DepositError, like bad input or a non-JSON payload.
    """
    if not isinstance(handle, str) or not handle:
        raise DepositError("handle must be a non-empty string")
    if kind not in ("result", "rejection"):
        raise DepositError(
            f"unknown kind {kind!r}; expected 'result' or 'rejection'"
        )
    try:
        encoded = json.dumps(result, separators=(",", ":"), sort_keys=True)
    except (TypeError, ValueError) as e:
        raise DepositError(f"result is not JSON-serializable: {e}")
    now = time.time()
    try:
        with state.connect() as conn:
            conn.execute(
                "INSERT INTO results "
                "(handle, result_json, kind, created_at) "
                "VALUES (?, ?, ?, ?)",
                (handle, encoded, kind, now),
            )
    except sqlite3.IntegrityError as e:
        with state.connect() as conn:
            known = conn.execute(
                "SELECT result_json, kind FROM results WHERE handle = ?", (handle,)
            ).fetchone()
        if known != (encoded, kind):
            # Audit-log full detail so the operator can investigate;
            # raise so the bug surfaces immediately.
            audit.record(
                "result_deposit_duplicate",
                {"handle": handle, "kind": kind, "error": str(e)},
            )
            raise DepositError(f"duplicate deposit for handle {handle!r}: {e}")
    audit.record(
        "result_deposit",
        {"handle": handle, "kind": kind, "created_at": now},
    )
    return now


def poll(handle, now=None):
    """Petitioner-side poll, called from the privacy gateway.

    Returns one of:
      ("result", payload, kind)   - the outcome, for the first time or
                                    again within REDELIVERY_S.
      ("not_yet", None, None)     - one of:
                                    - input was not a non-empty string
                                    - poll floor not yet elapsed
                                    - handle has no entry in registry
                                    - handle was retrieved long ago

    All "not_yet" cases are indistinguishable to the petitioner: the
    caller (gateway) emits a uniform response shape regardless of
    which subcase fired. The audit log differentiates the cause for
    operator triage.

    The now parameter is for testability (smoke test injects elapsed
    time without sleeping); production callers leave it None.
    """
    if not isinstance(handle, str) or not handle:
        # Bad input never reaches the floor or the results table; we
        # treat it the same as a never-existed handle on the wire.
        # No floor row is recorded so a bad-input poll is invisible
        # to the floor (we cannot key the floor by a non-string).
        audit.record(
            "result_poll_refuse",
            {"reason": "bad_handle", "type": type(handle).__name__},
        )
        return ("not_yet", None, None)
    cutoff = time.time() if now is None else now
    floor_s = poll_floor_s()
    with state.connect() as conn:
        conn.execute(
            "UPDATE results SET result_json = '' "
            "WHERE consumed_at < ? AND result_json != ''",
            (cutoff - REDELIVERY_S,),
        )
        conn.execute(
            "DELETE FROM result_poll_floor WHERE last_poll_at < ?",
            (cutoff - floor_s,),
        )
        # Floor check first. Any poll within the floor of the last
        # non-throttled poll returns "not yet" without consulting the
        # results table - this is the §4.8 invariant ("without
        # consulting registry state").
        row = conn.execute(
            "SELECT last_poll_at FROM result_poll_floor WHERE handle = ?",
            (handle,),
        ).fetchone()
        if row is not None:
            last = row[0]
            since = cutoff - last
            # Below 0, the clock was set back since.
            if 0 <= since < floor_s:
                audit.record(
                    "result_poll_throttled",
                    {"handle": handle, "since_last_s": since},
                )
                return ("not_yet", None, None)
        # Floor cleared (or first poll for this handle). Anchor the
        # floor at now BEFORE consulting registry state, so a crash
        # between this UPSERT and the consume UPDATE cannot leave the
        # next poll bypassing the floor.
        conn.execute(
            "INSERT INTO result_poll_floor (handle, last_poll_at) "
            "VALUES (?, ?) "
            "ON CONFLICT(handle) DO UPDATE SET "
            "last_poll_at = excluded.last_poll_at",
            (handle, cutoff),
        )
        # Look up the result.
        row = conn.execute(
            "SELECT result_json, kind, consumed FROM results "
            "WHERE handle = ?",
            (handle,),
        ).fetchone()
        if row is None:
            # Never-existed handle. Indistinguishable on the wire from
            # already-consumed; the audit log records the difference.
            audit.record("result_poll_unknown", {"handle": handle})
            return ("not_yet", None, None)
        result_json, kind, consumed = row
        if not result_json:
            audit.record("result_poll_already_consumed", {"handle": handle})
            return ("not_yet", None, None)
        conn.execute(
            "UPDATE results SET consumed = 1, consumed_at = ? "
            "WHERE handle = ? AND consumed = 0",
            (cutoff, handle),
        )
        audit.record(
            "result_poll_ok",
            {"handle": handle, "kind": kind, "again": bool(consumed)},
        )
        return ("result", json.loads(result_json), kind)


if __name__ == "__main__":
    # Smoke test. Exercises every documented status path: floor
    # enforcement, repeated retrieval, never-existed handle,
    # rejection kind, duplicate deposit, bad input. Uses the now=
    # injection on poll() to step through the 10-minute floor without
    # actually sleeping; deposit always uses real time.time().
    import sys
    import tempfile
    from pathlib import Path

    tmp_audit = Path(tempfile.gettempdir()) / "arbiter-results-smoke.log"
    tmp_state = Path(tempfile.gettempdir()) / "arbiter-results-smoke.db"
    for p in (tmp_audit, tmp_state):
        if p.exists():
            p.unlink()
    audit.configure(tmp_audit)
    state.configure(tmp_state)
    state.migrate()

    os.environ["SPACER_TIMING_MODE"] = "test"
    assert poll_floor_s() == 10.0
    del os.environ["SPACER_TIMING_MODE"]
    POLL_FLOOR_S = poll_floor_s()
    assert POLL_FLOOR_S == 600.0

    # --- Bad input on poll: never-string and empty-string both refuse
    # uniformly without touching either table.
    for bad in (None, b"abc", 42, "", []):
        status, payload, kind = poll(bad)
        assert (status, payload, kind) == ("not_yet", None, None), (bad, status)

    # --- Bad input on deposit: empty handle, non-string, bad kind,
    # non-JSON payload all raise DepositError.
    for bad_handle in ("", None, 42):
        raised = False
        try:
            deposit(bad_handle, {"ok": True})
        except DepositError:
            raised = True
        assert raised, f"deposit must reject bad handle {bad_handle!r}"
    raised = False
    try:
        deposit("h_kind", {}, kind="bogus")
    except DepositError:
        raised = True
    assert raised, "deposit must reject unknown kind"
    raised = False
    try:
        deposit("h_json", {"x": object()})
    except DepositError:
        raised = True
    assert raised, "deposit must reject non-JSON-serializable payload"

    # --- Happy path: deposit + immediate poll returns the result and
    # marks consumed.
    H = "handle_alpha"
    payload = {"txid": "deadbeef", "confirmations": 1}
    t_dep = deposit(H, payload, kind="result")
    assert t_dep > 0
    # Poll at t_dep + 0.1s (just after deposit, well inside the floor
    # since this is the first poll on H).
    status, got, kind = poll(H, now=t_dep + 0.1)
    assert status == "result", status
    assert got == payload, got
    assert kind == "result", kind

    # --- A second poll within the floor returns not_yet. After it the
    # same result comes again, for a day. Then it is gone, also from the
    # disk.
    poll("another_handle", now=t_dep + 1.0)
    status, got, kind = poll(H, now=t_dep + 1.0)  # 0.9s after first poll
    assert (status, got, kind) == ("not_yet", None, None), "floor must throttle"
    assert poll(H, now=t_dep + 0.1 + POLL_FLOOR_S + 1.0) == ("result", payload, "result")
    assert poll(H, now=t_dep + REDELIVERY_S) == ("result", payload, "result")
    assert poll(H, now=t_dep + 2 * REDELIVERY_S) == ("not_yet", None, None)
    with state.connect() as conn:
        assert conn.execute("SELECT result_json FROM results").fetchall() == [("",)]
        # Only the last poll still has a floor row.
        assert conn.execute("SELECT handle FROM result_poll_floor").fetchall() == [(H,)]

    # --- Never-existed handle: poll returns not_yet. The floor is
    # anchored after the first poll, so a second poll within the floor
    # is throttled (no registry consultation), and a third poll past
    # the floor still returns not_yet.
    H2 = "handle_never"
    t_first = time.time()
    status, *_ = poll(H2, now=t_first)
    assert status == "not_yet", "never-existed must return not_yet"
    status, *_ = poll(H2, now=t_first + 1.0)
    assert status == "not_yet", "second poll within floor must throttle"
    status, *_ = poll(H2, now=t_first + POLL_FLOOR_S + 1.0)
    assert status == "not_yet", "still not_yet (no deposit ever happened)"

    # --- Floor anchoring on a never-existed handle blocks late
    # deposits from being picked up before the floor clears: deposit
    # happens 1 second after the first poll, and a poll inside the
    # floor must still throttle even though a result is now present.
    H3 = "handle_late_deposit"
    t_pre = time.time()
    status, *_ = poll(H3, now=t_pre)  # anchor floor at t_pre
    assert status == "not_yet"
    deposit(H3, {"x": 1}, kind="result")  # deposit AFTER first poll
    status, *_ = poll(H3, now=t_pre + 1.0)  # still inside floor
    assert status == "not_yet", "late deposit must still be floor-throttled"
    status, got, kind = poll(H3, now=t_pre + POLL_FLOOR_S + 1.0)
    assert status == "result" and got == {"x": 1} and kind == "result", (
        "result must be retrievable after floor clears"
    )

    # --- Rejection kind round-trip: deposit kind=rejection, poll
    # returns kind=rejection in the tuple. The petitioner-visible
    # payload is whatever was passed; the kind field is internal.
    H4 = "handle_reject"
    rej_payload = {"status": "destination_unavailable"}
    deposit(H4, rej_payload, kind="rejection")
    status, got, kind = poll(H4)
    assert status == "result", "rejection still returns 'result' status"
    assert got == rej_payload, got
    assert kind == "rejection", kind

    # --- The same deposit again is fine, a different one raises.
    deposit(H4, rej_payload, kind="rejection")
    raised = False
    try:
        deposit(H4, {"x": 2}, kind="rejection")
    except DepositError as e:
        raised = "duplicate" in str(e)
    assert raised, "duplicate deposit must raise DepositError"

    # --- Floor violation does NOT advance the floor anchor: a
    # throttled poll at T+1 leaves the anchor at T, so a poll at
    # T+POLL_FLOOR_S+epsilon still passes (computed against T,
    # not T+1).
    H5 = "handle_anchor"
    t_anchor = time.time()
    deposit(H5, {"v": 1})
    status, *_ = poll(H5, now=t_anchor)  # anchor at t_anchor; consumes
    assert status == "result"
    # Throttled poll: anchor must NOT advance to t_anchor + 1.0
    status, *_ = poll(H5, now=t_anchor + 1.0)
    assert status == "not_yet"
    # Poll at t_anchor + POLL_FLOOR_S clears the floor measured against
    # t_anchor; if the throttled poll had moved the anchor, this would
    # still be inside the floor and we would see not_yet for a
    # different reason. Verify by direct table inspection.
    with state.connect() as conn:
        anchor = conn.execute(
            "SELECT last_poll_at FROM result_poll_floor WHERE handle = ?",
            (H5,),
        ).fetchone()[0]
    assert abs(anchor - t_anchor) < 0.001, (
        f"throttled poll must not advance the floor anchor: "
        f"anchor={anchor}, expected={t_anchor}"
    )

    # --- After the clock was set back by an hour the floor of an old
    # poll must not hold for an hour.
    assert poll(H5, now=t_anchor - 3600.0)[0] == "result"
    assert poll(H5, now=t_anchor - 3599.0)[0] == "not_yet"

    # --- Audit log differentiates every status path. We've exercised
    # bad_handle, throttled, unknown, ok, already_consumed, deposit,
    # deposit_duplicate; check all appear in the recorded events.
    with open(tmp_audit) as f:
        events = [json.loads(line)["event"] for line in f if line.strip()]
    for required in (
        "result_poll_refuse",
        "result_poll_throttled",
        "result_poll_unknown",
        "result_poll_ok",
        "result_poll_already_consumed",
        "result_deposit",
        "result_deposit_duplicate",
    ):
        assert required in events, (
            f"audit log missing event {required!r}: {sorted(set(events))!r}"
        )

    print(f"OK: result registry round-trips at audit={tmp_audit}, state={tmp_state}")
    sys.exit(0)
