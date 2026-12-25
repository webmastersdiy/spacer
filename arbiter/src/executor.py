"""
Timing-layer executor: runs due actions against the backends and moves
due results into the result registry (doc 05 §4.6, §4.8).

Flow of every state-changing call:

  submit -> gateway gates -> timing.enqueue_action(handle, op, params)
         -> [action delay] -> execute_due_actions() runs the op handler
         -> timing.finish_action(handle, result)
         -> [result delay] -> deliver_due_results() -> results.deposit()
         -> petitioner polls the handle and learns the outcome.

How a payment is made. The gateway may refuse early, but its yes is
minutes or hours old by the time an action is due. So right before any
money moves, this module asks everything again: the mode, the standing
approval, the allowance, the amount that the invoice really asks for,
the fee, and the node itself (reachable, synced, on the configured
network). Then:

  1. timing.start_action()  - on disk: this payment has begun
  2. registry.consume()     - on disk: this destination is used up
  3. audit "action_started" - with what is needed to look the payment up
  4. the node pays
  5. timing.finish_action() - on disk: the outcome

There are three ways to fail, and the operator can tell them apart:

- NotSent: nothing was paid. Audited as action_not_sent, with the
  reason. Before step 1 any error means this.
- Any other error after step 1: nobody knows. A node can pay and its
  answer can still get lost. Audited as action_outcome_unknown; the
  operator has to look at the node, where on-chain sends carry the
  handle as their label. The destination stays used and the allowance
  stays spent, so nothing here can pay a second time.
- The arbiter itself stopped half-way (a power cut, a full disk). The
  next pass finds an action that was started and never finished, audits
  action_interrupted, and treats it like the case before.

The petitioner is told "failed" in the first case and "unknown" in the
other two, never why. "failed" for a payment that may have gone out
would invite it to ask for the same payment again.

An action whose node is not ready is not failed: it gets a fresh delay
and is tried again, for up to an hour.

Threads. The gateway's request path does no work of this kind. Three
daemon threads do, one each for actions, results and read snapshots
(doc 15), so that a payment that takes a minute shifts neither the
delivery of another result nor a snapshot refresh: both are visible to
the petitioner. They share the database (one connection per call) and
the audit log (one lock) with the gateway.

Mint-boundary timing (doc 07 §6 T1). The eCash handlers sleep
timing.mint_gap_s() between mint-facing steps so back-to-back
automation does not fingerprint every funding event as one caller to
the mint. Those gaps ride INSIDE the action-delay window (they shape
micro-timing, not macro placement).

Lazy backend imports. bitcoin.py / lnd.py / ecash.py are imported
INSIDE the functions that need them, never at module top. An onchain
deployment thus never imports lnd.py or ecash.py, and a lightning
deployment never imports ecash.py - preserving the exit loop's
no-lnd-import / no-ecash-import gates (doc 07 §9).

Hide-secrets discipline (doc 05 §4.1). The petitioner-facing result
payloads are constructed here deliberately and carry only AI-
appropriate fields: a fund returns its handoff token (the AI's float,
by design) and the requested amount (which the AI chose); a defund
returns success and the gross amount; a send returns success and the
amount. Txids, preimages, fees, quote ids and error texts are
audit-logged for the operator only.

Stdlib only.
"""
import json
import math
import os
import re
import sys
import threading
import time

import audit
import registry
import results
import snapshots
import standing_approvals
import timing


class NotSent(Exception):
    """Nothing was paid for this action, and nothing will be. The
    message is for the operator."""


# === nutshell stdout parsers ========================================
#
# The cashu wrapper (ecash.py) returns raw human-oriented stdout and
# defers parsing to here (doc 07 §2). They are tested against the version
# in config/cashu-pin.yaml by ops/mint_contract_test.py.
# A shape a parser cannot read raises EcashParseError, which the
# handler turns into a uniform failed result plus an audit event,
# rather than guessing a wrong amount.

class EcashParseError(Exception):
    """A cashu stdout shape the executor could not parse. Stays
    arbiter-internal; the petitioner only ever sees a uniform failed
    result."""


# `cashu invoice <amt> --no-check` prints (amid mnemonic/balance noise)
# an `Invoice: <bolt11>` line - the funding invoice to pay - and a
# `... cashu invoice <amt> --id <quote_id>` hint line carrying the
# quote id to issue against. Match both anywhere in stdout.
_BOLT11_RE = re.compile(r"Invoice:\s*(ln[a-z0-9]+)", re.IGNORECASE)
_QUOTE_ID_RE = re.compile(r"--id\s+(\S+)")
# A serialized token: `cashuB...` (V4/CBOR) or `cashuA...` (V3/JSON),
# followed by base64url. Require a run so the literal word "cashuB" in
# prose never matches.
_TOKEN_RE = re.compile(r"(cashu[AB][A-Za-z0-9_=-]{20,})")


def _parse_mint_quote(stdout):
    """Return (bolt11, quote_id) from `cashu invoice <amt> --no-check`.
    Raises EcashParseError if either is absent."""
    m_inv = _BOLT11_RE.search(stdout)
    m_id = _QUOTE_ID_RE.search(stdout)
    if not m_inv or not m_id:
        raise EcashParseError("could not parse mint quote bolt11 / quote id")
    return m_inv.group(1), m_id.group(1)


def _parse_token(stdout):
    """Return the serialized cashu token from `cashu send` output. The
    longest match wins, defensive against surrounding words."""
    matches = _TOKEN_RE.findall(stdout)
    if not matches:
        raise EcashParseError("could not parse cashu token from send output")
    return max(matches, key=len)


def _norm_mint_url(url):
    """Normalize a mint URL for the pin comparison: trim, drop a
    trailing slash, lowercase. Mint URLs are scheme+host(+port); this
    folds the cosmetic differences (trailing slash, host case) that
    must not let a same-mint token read as foreign."""
    return (url or "").strip().rstrip("/").lower()


# === fees ===========================================================
#
# Fees are paid to strangers and cannot be claimed back, so every
# payment has a ceiling. The operator can change all three numbers.

def max_onchain_fee_sats():
    """The most that one on-chain transaction may cost. 3000 sats is a
    plain payment at about 20 sat/vB."""
    return int(os.environ.get("SPACER_MAX_FEE_SATS", 3000))


def max_lightning_fee_sats(amount_sats):
    """The most that one Lightning payment may cost: a percentage of the
    amount, but never less than 10 sats, or small payments would find
    no route."""
    percent = float(os.environ.get("SPACER_MAX_LN_FEE_PCT", 1))
    return max(10, int(amount_sats * percent / 100))


def _melt_fee_reserve(amount_sats):
    """What a defund leaves in the wallet for the mint's Lightning fee.

    The mint must make a payment to reach us and holds back a reserve
    for its fee, commonly 1 or 2 %. We learn the exact figure too late:
    by the time the mint says "balance too low", the petitioner's token
    is already spent. So this is a generous guess; what the mint does
    not use stays in the arbiter's eCash wallet. funded != received and
    defunded != credited by exactly these fees (doc 07 §10.4)."""
    percent = float(os.environ.get("SPACER_MELT_RESERVE_PCT", 3))
    return max(10, math.ceil(amount_sats * percent / 100))


def fee_settings():
    """The three ceilings, the last two for a payment of 10,000 sats.
    Raises ValueError for a setting that is not a number."""
    return {
        "max_onchain_fee_sats": max_onchain_fee_sats(),
        "max_lightning_fee_sats_per_10000": max_lightning_fee_sats(10_000),
        "melt_reserve_sats_per_10000": _melt_fee_reserve(10_000),
    }


# === before the payment ============================================

# Ops that belong to an extension, and the modes that switch it on
# (gateway.py explains the modes).
_EXTENSION_MODES = {
    "manage_lightning": ("lightning", "full", "ecash"),
    "fund_ecash": ("ecash",),
    "defund_ecash": ("ecash",),
}


def _mode():
    return os.environ.get("SPACER_MODE", "onchain").strip().lower()


def _on_lnd():
    """True iff LND holds the on-chain wallet: whenever a Lightning /
    eCash extension is on, bitcoind otherwise - the same split
    query_balance makes (snapshots._read_backend)."""
    return _mode() in ("lightning", "full", "ecash")


def _ask_gates_again(op, params):
    """The gateway's decisions, taken again now. In the meantime the
    operator may have withdrawn an approval, or another request may have
    used up the allowance."""
    if op in _EXTENSION_MODES and _mode() not in _EXTENSION_MODES[op]:
        raise NotSent("this extension is switched off")
    destination = params.get("recipient_token", "mint")
    if not standing_approvals.matches(op, destination, params.get("amount_sats")):
        raise NotSent("no standing approval covers this any more")
    if op == "fund_ecash":
        import ecash
        if ecash.outstanding_sats() + params["amount_sats"] > ecash.allowance_sats():
            raise NotSent("the eCash allowance does not cover this any more")


def _node_problem(op):
    """Why our node cannot pay right now, or None if it can."""
    try:
        if _on_lnd():
            import lnd
            return lnd.not_ready(channels=op != "manage_bitcoin")
        import bitcoin
        return bitcoin.not_ready()
    except Exception as e:
        return str(e)[:200]


def _check_invoice(lnd, bolt11, amount_sats):
    """Let our own node read the invoice before it is paid: LND pays
    what the invoice asks for, not what was approved. Returns the
    payment hash."""
    asked = lnd.decodepayreq(bolt11)
    if int(asked["num_msat"]) != amount_sats * 1000:
        raise NotSent(
            f"the invoice asks for {asked['num_msat']} msat, not for {amount_sats} sats"
        )
    if int(asked["timestamp"]) + int(asked["expiry"]) <= time.time():
        raise NotSent("the invoice has expired")
    return asked["payment_hash"]


def _start(handle, op, params, **look_up):
    """The last step before money moves (steps 1 to 3 in the module
    docstring). look_up is what the operator needs to find the payment
    if this process never gets to report on it."""
    timing.start_action(handle)
    if "recipient_address" in params and not registry.consume(
        params["recipient_token"], params["recipient_address"], handle
    ):
        raise NotSent("its one-time destination is used, changed or gone")
    audit.record("action_started", {"handle": handle, "op": op, **look_up})


# === op handlers ====================================================
#
# Each handler takes (handle, params), calls _start() right before the
# first step that cannot be taken back, and returns the petitioner-
# facing result payload. Raising is allowed; the module docstring says
# what it means.

def _pay_invoice(lnd, bolt11, amount_sats):
    """Pay a checked invoice. Returns the routing fee in msat."""
    pay = lnd.payinvoice(bolt11, max_lightning_fee_sats(amount_sats))
    if pay.get("status") == "FAILED":
        raise NotSent(f"LND gave up: {pay.get('failure_reason')}")
    if pay.get("status") != "SUCCEEDED":
        raise lnd.LndError(f"payment status {pay.get('status')!r}")
    return int(pay.get("fee_msat") or 0)


def _execute_manage_bitcoin(handle, params):
    """manage_bitcoin (doc 05 §4.6): an on-chain payment to the
    registry-resolved address. The node runs coin selection, change
    derivation, signing, and broadcast internally; only the txid
    returns, and it stays operator-side: it would link the petitioner's
    request to a public chain entry."""
    address, amount_sats = params["recipient_address"], params["amount_sats"]
    if _on_lnd():
        import lnd as node
        send = node.sendcoins
    else:
        import bitcoin as node
        send = node.sendtoaddress
    fee_sats, rate = node.estimatefee(address, amount_sats)
    if fee_sats > max_onchain_fee_sats():
        raise NotSent(
            f"the network fee is {fee_sats} sats now, above the limit of "
            f"{max_onchain_fee_sats()} (SPACER_MAX_FEE_SATS)"
        )
    _start(handle, "manage_bitcoin", params, fee_sats=fee_sats)
    txid = send(address, amount_sats, rate, handle)
    registry.settle(params["recipient_token"], txid)
    audit.record(
        "manage_bitcoin_executed",
        {"handle": handle, "amount_sats": amount_sats, "fee_sats": fee_sats, "txid": txid},
    )
    return {"status": "sent", "amount_sats": amount_sats}


def _execute_manage_lightning(handle, params):
    """manage_lightning (doc 05 §4.6): pay the registry-resolved bolt11
    over our LND node."""
    import lnd
    bolt11, amount_sats = params["recipient_address"], params["amount_sats"]
    payment_hash = _check_invoice(lnd, bolt11, amount_sats)
    _start(handle, "manage_lightning", params, payment_hash=payment_hash)
    try:
        fee_msat = _pay_invoice(lnd, bolt11, amount_sats)
    except NotSent:
        registry.settle(params["recipient_token"], None)
        raise
    registry.settle(params["recipient_token"], payment_hash)
    audit.record(
        "manage_lightning_executed",
        {"handle": handle, "amount_sats": amount_sats, "ln_routing_fee_msat": fee_msat},
    )
    return {"status": "sent", "amount_sats": amount_sats}


def _mint_gap():
    """Sleep one randomized mint-boundary gap (doc 07 §6 T1)."""
    time.sleep(timing.mint_gap_s())


def _keep_trying(step):
    """Run a step that does no harm when it is repeated, up to six times,
    each time after a longer pause (all pauses together take about 40
    seconds in test mode). For the steps after the sats have left: a
    hiccup of the network or the mint must not lose them."""
    for tries in range(5):
        try:
            return step()
        except Exception:
            time.sleep(timing.mint_gap_s() * 2 ** tries)
    return step()


def _execute_fund_ecash(handle, params):
    """fund_ecash (doc 07 §3): request a mint quote, pay its bolt11 via
    our LND, issue the proofs, serialize a DLEQ handoff token for the
    AI, with a gap between the mint-facing steps.

    If the mint is paid but never issues the proofs, the audit log has
    the quote id, and `cashu invoice <amount> --id <quote id>` on the
    arbiter's wallet still claims them."""
    import ecash
    import lnd

    amount_sats = params["amount_sats"]
    bolt11, quote_id = _parse_mint_quote(ecash.mint_quote(amount_sats))
    payment_hash = _check_invoice(lnd, bolt11, amount_sats)
    _mint_gap()

    _start(handle, "fund_ecash", params, mint_quote=quote_id, payment_hash=payment_hash)
    ecash.record_funded(handle, amount_sats)
    try:
        fee_msat = _pay_invoice(lnd, bolt11, amount_sats)
    except NotSent:
        ecash.record_defunded(handle, amount_sats)
        raise
    _mint_gap()

    _keep_trying(lambda: ecash.mint(amount_sats, quote_id))
    token = _keep_trying(lambda: _parse_token(ecash.send(amount_sats)))
    # Fee accounting (doc 07 §10.4: funded != received). The LN routing
    # fee is operator cost, audit-logged, not deducted from the float.
    audit.record(
        "ecash_fund_executed",
        {"handle": handle, "amount_sats": amount_sats, "ln_routing_fee_msat": fee_msat},
    )
    return {"status": "funded", "amount_sats": amount_sats, "token": token}


def _execute_defund_ecash(handle, params):
    """defund_ecash (doc 07 §3): swap-claim the petitioner's token at
    the pinned mint, then melt the proofs to a fresh invoice from our
    own LND so the value returns to the operator's wallet.

    The swap-claim is the step that cannot be taken back: from then on
    the petitioner's token is spent. So what can stop the melt is
    checked before it: the mint pin (doc 07 §2, offline via `cashu
    decode`), the size, and whether our channels can receive that much.
    If the melt fails anyway, the value is in the arbiter's own eCash
    wallet, and the ledger does not count it as returned.

    Whether the sats came back is a question for our own node only. A
    mint that merely says so would shrink the outstanding float, and the
    petitioner could be funded again and again under one allowance."""
    import ecash
    import lnd

    token = params["token"]
    claimed_sats = _decode_and_pin(ecash, token)
    invoice_sats = claimed_sats - _melt_fee_reserve(claimed_sats)
    if invoice_sats <= 0:
        raise NotSent(f"{claimed_sats} sats do not even cover the mint's fee")
    inbound_sats = int(lnd.channelbalance()["remote_balance"]["sat"])
    if inbound_sats < invoice_sats:
        raise NotSent(
            f"our channels can receive {inbound_sats} sats, not {invoice_sats}"
        )

    _start(handle, "defund_ecash", params, claimed_sats=claimed_sats)
    ecash.receive(token)
    payment_hashes = []
    wallet_says = ""

    def arrived_sats():
        ours = [lnd.lookupinvoice(h) for h in payment_hashes]
        return sum(int(i["amt_paid_sat"]) for i in ours if i.get("state") == "SETTLED")

    def melt():
        """One try to be paid by the mint; returns the sats that arrived.

        At a mint that charges for every coin, the wallet at times plans
        a few sats too little, and the mint refuses. It would refuse the
        same amount again, so each try asks for one sat less. A try too
        many does no harm: it moves our own eCash to our own node. But a
        mint that claims to have paid gets no second chance."""
        nonlocal wallet_says
        if not arrived_sats() and "Invoice p" not in wallet_says:  # paid, pending
            _mint_gap()
            bolt11, payment_hash = lnd.addinvoice(max(1, invoice_sats - len(payment_hashes)))
            payment_hashes.append(payment_hash)
            try:
                wallet_says = ecash.pay(bolt11)
            except ecash.EcashError as e:
                wallet_says = str(e)
        if not arrived_sats():
            raise lnd.LndError(f"the melt has not paid us: {wallet_says.strip()[-100:]}")
        return arrived_sats()

    credited_sats = _keep_trying(melt)  # a payment can also still be on its way

    # Ledger: the gross claimed value left the float (doc 07 §8).
    ecash.record_defunded(handle, claimed_sats)
    audit.record(
        "ecash_defund_executed",
        {
            "handle": handle,
            "claimed_sats": claimed_sats,
            "credited_sats": credited_sats,
            "payment_hashes": payment_hashes,
        },
    )
    return {"status": "defunded", "amount_sats": claimed_sats}


def _decode_and_pin(ecash, token):
    """Decode the token offline, enforce the operator-pinned mint (doc
    07 §2), and return its total proof value in sats. Refuses a
    foreign-mint or zero-value token before any network contact."""
    pinned = _norm_mint_url(ecash._mint_url())  # raises if unset (doc 07 §2)
    try:
        decoded = json.loads(ecash.decode(token))
    except ValueError:
        raise NotSent("could not decode the token")
    mint_urls, total = _token_mint_and_value(decoded)
    if not mint_urls or any(_norm_mint_url(u) != pinned for u in mint_urls):
        raise NotSent("the token is not from the pinned mint")
    unit = decoded.get("u") or decoded.get("unit") or "sat"
    if unit != "sat":
        raise NotSent(f"the token is in {unit}, not in sats")
    if total <= 0:
        raise NotSent("the token has no value")
    return total


def _token_mint_and_value(decoded):
    """Return (set of mint URLs, total sats) from a `cashu decode` dict,
    handling both serialization shapes:

    - V4 cashuB (the current default): compact keys - top-level "m" is
      the mint URL, "u" the unit, "t" a list of {"i": keyset, "p":
      [{"a": amount, "s","c","d"(dleq)}]}.
    - V3 cashuA (legacy --legacy output): "token" is a list of {"mint":
      <url>, "proofs": [{"amount": n}]}.

    A single mint per token in practice; the set keeps the pin check
    honest if a multi-entry token ever spans mints."""
    # V4 cashuB.
    if isinstance(decoded.get("t"), list):
        mint = decoded.get("m")
        mints = {mint} if mint else set()
        total = sum(
            int(p.get("a", 0))
            for e in decoded["t"]
            for p in (e.get("p") or [])
        )
        return mints, total
    # V3 cashuA.
    entries = decoded.get("token") or []
    mints = {e.get("mint") for e in entries if e.get("mint")}
    total = sum(
        int(p.get("amount", 0))
        for e in entries
        for p in (e.get("proofs") or [])
    )
    return mints, total


_HANDLERS = {
    "manage_bitcoin": _execute_manage_bitcoin,
    "manage_lightning": _execute_manage_lightning,
    "fund_ecash": _execute_fund_ecash,
    "defund_ecash": _execute_defund_ecash,
}


# === drainers =======================================================

_FAILED = {"status": "failed"}  # nothing was paid
_UNKNOWN = {"status": "unknown"}  # something may have been paid

# How long an action waits for a node that is not ready, counted from
# its first try after the arbiter started. After a power cut a node on a
# small computer needs minutes; a node that is gone for an hour needs
# the operator, and the petitioner an answer.
_GIVE_UP_S = 3600.0
_waiting_since = {}  # handle -> time of its first try


def execute_due_actions(now=None):
    """Run every action whose action-delay window has elapsed, one after
    the other. Returns how many came to an end. now is for the exit
    loop's forced-drain; production passes None."""
    # Only one action runs at a time, and never two passes at once. So an
    # action that is marked as started at this point was cut off.
    for handle, op in timing.started_actions():
        audit.record("action_interrupted", {"handle": handle, "op": op})
        timing.finish_action(handle, _UNKNOWN)

    finished = 0
    for handle, op, params in timing.due_actions(now=now):
        if _stop.is_set():
            break  # an orderly stop: the rest waits for the next start
        result = _run_action(handle, op, params)
        if result is not None:
            timing.finish_action(handle, result)
            _waiting_since.pop(handle, None)
            finished += 1
    return finished


def _run_action(handle, op, params):
    """Run one action. Returns the petitioner-facing outcome, or None if
    the action was postponed."""
    try:
        if op not in _HANDLERS:
            raise NotSent("unknown op")
        _ask_gates_again(op, params)
        problem = _node_problem(op)
        if problem is None:
            return _HANDLERS[op](handle, params)
        first_try = _waiting_since.setdefault(handle, time.time())
        if time.time() - first_try > _GIVE_UP_S:
            raise NotSent(f"the node did not get ready in time: {problem}")
        timing.postpone_action(handle)
        audit.record("action_postponed", {"handle": handle, "op": op, "reason": problem})
        return None
    except NotSent as e:
        event, outcome = "action_not_sent", _FAILED
        reason = str(e)
    except Exception as e:
        if any(h == handle for h, _ in timing.started_actions()):
            event, outcome = "action_outcome_unknown", _UNKNOWN
        else:
            event, outcome = "action_not_sent", _FAILED
        reason = f"{type(e).__name__}: {e}"
    audit.record(event, {"handle": handle, "op": op, "reason": reason[:300]})
    return outcome


def spread_overdue_actions():
    """Give every overdue action a fresh delay. Runs once at boot:
    everything that became due while the arbiter was off would otherwise
    run at once, and the petitioner can see when we come back."""
    for handle, _, _ in timing.due_actions():
        timing.postpone_action(handle)


def deliver_due_results(now=None):
    """Move every result whose result-delay window has elapsed into the
    result registry, where the petitioner's poll picks it up (doc 05
    §4.8). Returns the count delivered. now is for the exit loop's
    forced-drain; production passes None."""
    delivered = 0
    for handle, result, kind in timing.due_results(now=now):
        try:
            results.deposit(handle, result, kind=kind)
            delivered += 1
        except results.DepositError as e:
            # Another outcome is there already. It is never overwritten.
            audit.record(
                "executor_deposit_failed",
                {"handle": handle, "error": str(e)[:200]},
            )
        timing.drop_result(handle)
    return delivered


# === read-snapshot refresh sweep ====================================

# One-way latch: set after the first NotImplementedError from the
# snapshot sweep (production epochs are blocked on sp-77lxs.3, doc 15
# §4.4). Without it the drainer would re-raise - and audit-log - the
# same NotImplementedError every tick; with it the operator gets one
# loud snapshot_refresh_unavailable record and a quiet drainer, and
# the gateway keeps refusing reads uniformly (no row is ever written).
_snapshots_unavailable = False


def refresh_read_snapshots(now=None):
    """Run one read-snapshot refresh sweep (snapshots.refresh_due,
    doc 15 §4) on the drainer's clock. Returns the count of ops swept,
    0 once the production gate has latched. now= is for tests; the
    drainer passes None."""
    global _snapshots_unavailable
    if _snapshots_unavailable:
        return 0
    try:
        return snapshots.refresh_due(now=now)
    except NotImplementedError as e:
        _snapshots_unavailable = True
        audit.record("snapshot_refresh_unavailable", {"error": str(e)[:200]})
        return 0


# === background threads =============================================

# How often each thread wakes to check for due rows. Short enough that
# test-mode 5-15s windows drain promptly; in production the ~12h
# windows make the exact tick irrelevant. Override via
# SPACER_DRAIN_TICK_S.
_DEFAULT_TICK_S = 1.0
# After an error that no job expected, e.g. a full disk.
_ERROR_PAUSE_S = 30.0

_threads = []
_stop = threading.Event()


def _tick_s():
    try:
        return float(os.environ.get("SPACER_DRAIN_TICK_S", _DEFAULT_TICK_S))
    except (TypeError, ValueError):
        return _DEFAULT_TICK_S


def _every_tick(job):
    """Run job every tick until _stop is set. Whatever goes wrong is
    reported, and the thread goes on: without it no action would run and
    no result would arrive until somebody restarts the arbiter."""
    while not _stop.is_set():
        pause = _tick_s()
        try:
            job()
        except Exception as e:
            pause = _ERROR_PAUSE_S
            try:
                audit.record(
                    "executor_tick_error",
                    {"job": job.__name__, "error": f"{type(e).__name__}: {e}"[:300]},
                )
            except Exception as audit_error:
                audit.complain(f"{audit_error} (while reporting on {job.__name__}: {e})")
        _stop.wait(pause)


def start_background_drainer():
    """Start the threads (idempotent). Called from arbiter.main after
    state is configured."""
    if _threads:
        return
    spread_overdue_actions()
    _stop.clear()
    for job in (execute_due_actions, deliver_due_results, refresh_read_snapshots):
        t = threading.Thread(target=_every_tick, args=(job,), daemon=True, name=job.__name__)
        t.start()
        _threads.append(t)
    audit.record("executor_drainer_start", {})


def stop_background_drainer():
    """Stop the threads. A payment that is running is allowed to finish,
    which can take a few minutes; no other one is started."""
    _stop.set()
    while _threads:
        _threads.pop().join()


if __name__ == "__main__":
    # Smoke test: every op, and every way it can go wrong, through the
    # timing tables and the result registry, against fake node programs
    # (same fake-subprocess pattern as ecash.py / lnd.py). In this
    # test's invoices the number after "lntbs" is plain sats. The same
    # failures in a real arbiter process: test-harness/scripts/
    # fault_loop.py.
    import shutil
    import tempfile
    from pathlib import Path

    import ecash
    import state

    work = Path(tempfile.mkdtemp(prefix="arbiter-executor-smoke-"))
    fakes = {
        # cashu: outputs mirror the formats of the tested version.
        # `decode` shows the pinned mint, unless the token contains
        # "foreign", and sats, unless it contains "dollars".
        "cashu": """#!/bin/sh
while [ $# -gt 0 ]; do case "$1" in --*) shift;; *) break;; esac; done
cmd="$1"; shift
case "$cmd" in
  invoice)
    case "$*" in
      *--id*) [ -e "$FAKES/mint_down" ] && { echo "Mint Error" >&2; exit 1; }
              printf 'Balance: %s sat\\nTokens minted.\\n' "$1";;
      *) printf 'Balance: 0 sat\\nRequesting invoice for %s sat:\\n\\nInvoice: lntbs%sn1pexamplefundinvoice\\n\\nYou can use this command to check the invoice: cashu invoice %s --id QUOTEID123\\n' "$1" "$1" "$1";;
    esac;;
  send) printf 'cashuBfakedleqhandofftokenvectorAAABBBCCCDDD\\n';;
  receive) echo receive >> "$FAKES/moved"; printf 'Received tokens.\\nBalance: 5000 sat\\n';;
  pay) sats=$(echo "$1" | sed 's/lntbs\\([0-9]*\\)n1.*/\\1/')
       [ "$sats" = 4850 ] && { echo "Error paying invoice: not enough inputs provided for melt."; exit; }
       [ -e "$FAKES/mint_lies" ] || touch "$FAKES/paid$sats"
       echo pay >> "$FAKES/melts"
       [ -e "$FAKES/no_answer" ] && { echo "timeout" >&2; exit 1; }
       printf 'Paying Lightning invoice ... Invoice paid. (Preimage: deadbeef01).\\n';;
  decode)
    case "$*" in *foreign*) mint=https://evil.example.test;; *) mint=https://mint.example.test;; esac
    case "$*" in *dollars*) unit=usd;; *) unit=sat;; esac
    printf '{"t": [{"i": "00ks", "p": [{"a": 4096}, {"a": 904}]}], "m": "%s", "u": "%s"}\\n' "$mint" "$unit";;
esac
""",
        "lncli": """#!/bin/sh
while [ $# -gt 0 ]; do case "$1" in --*) shift;; *) break;; esac; done
[ -e "$FAKES/node_down" ] && { echo "connection refused" >&2; exit 1; }
case "$1" in
  getinfo) printf '{"synced_to_chain":true,"num_active_channels":1,"chains":[{"chain":"bitcoin","network":"signet"}]}';;
  channelbalance) printf '{"local_balance":{"sat":"50000"},"remote_balance":{"sat":"%s"}}' "$(cat "$FAKES/inbound")";;
  decodepayreq) sats=$(echo "$2" | sed 's/.*lntbs\\([0-9]*\\)n1.*/\\1/')
    case "$2" in *stale*) born=1;; *) born=4000000000;; esac
    printf '{"num_msat":"%s000","timestamp":"%s","expiry":"60","payment_hash":"feed"}' "$sats" "$born";;
  payinvoice) echo "$*" >> "$FAKES/moved"
    case "$*" in
      *noroute*) printf '{"status":"FAILED","failure_reason":"FAILURE_REASON_NO_ROUTE"}'; exit 1;;
      *hangup*) echo "Unavailable" >&2; exit 1;;
    esac
    printf '{"status":"SUCCEEDED","payment_preimage":"ab","fee_msat":"1100"}';;
  addinvoice) sats=${2#--amt=}
    printf '{"r_hash":"%s","payment_request":"lntbs%sn1pexampledefundinvoice","add_index":"9"}' "$sats" "$sats";;
  lookupinvoice) [ -e "$FAKES/paid$2" ] && state=SETTLED || state=OPEN
    printf '{"state":"%s","amt_paid_sat":"%s"}' "$state" "$2";;
  estimatefee) printf '{"fee_sat":"%s","sat_per_vbyte":"2"}' "$(cat "$FAKES/fee")";;
  sendcoins) echo "$*" >> "$FAKES/moved"
    printf '{"txid":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}';;
esac
""",
        "bitcoin-cli": """#!/bin/sh
shift
case "$*" in
  getblockchaininfo) printf '{"chain":"signet","initialblockdownload":false}';;
  getbalance*) printf '0.00050000';;
  estimatesmartfee*) printf '{"feerate":0.00002000,"blocks":6}';;
  walletcreatefundedpsbt*) printf '{"psbt":"x","fee":0.00000300,"changepos":0}';;
  *sendtoaddress*) echo "$*" >> "$FAKES/moved"
    printf 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';;
esac
""",
    }
    for name, text in fakes.items():
        (work / name).write_text(text)
        (work / name).chmod(0o755)
    (work / "fee").write_text("282")
    (work / "inbound").write_text("30000")
    os.environ.update({
        "FAKES": str(work),
        "SPACER_TIMING_MODE": "test",
        "SPACER_SCALE_MODE": "test",
        "SPACER_MODE": "ecash",
        "SPACER_STANDING_APPROVALS_PATH": str(work / "approvals.yaml"),
        "SPACER_ECASH_ALLOWANCE_PATH": str(work / "allowance.yaml"),
        "CASHU_BIN": str(work / "cashu"),
        "CASHU_MINT_URL": "https://mint.example.test",
        "CASHU_DIR": str(work / "wallet"),
        "LNCLI_BIN": str(work / "lncli"),
        "LNCLI_TIMEOUT_S": "5",
        "BITCOIN_CLI_BIN": str(work / "bitcoin-cli"),
        "BITCOIN_DATADIR": str(work),
    })
    for name in ("SPACER_NETWORK", "SPACER_MAX_FEE_SATS", "SPACER_MAX_LN_FEE_PCT",
                 "SPACER_MELT_RESERVE_PCT"):
        os.environ.pop(name, None)
    timing._TEST_MINT_GAP_MIN_S = timing._TEST_MINT_GAP_MAX_S = 0.01
    audit.configure(work / "audit.log")
    state.configure(work / "state.db")
    state.migrate()
    registry.configure(work / "destinations.yaml")
    registry.detect_format = lambda real: "bech32"  # any string is an address here

    far = time.time() + 10_000.0  # force-drain cutoff (exit-loop pattern)
    count = 0

    def approve(*ops):
        (work / "approvals.yaml").write_text(standing_approvals.render_yaml(
            [{"op": op, "destination": "any", "max_amount_sats": "any"} for op in ops]
        ))

    def submit(op, params, real=None):
        """What the gateway does once its gates have passed. Returns the
        handle, and the one-time token if there is a destination."""
        global count
        count += 1
        handle, token = f"handle_{count}", None
        if real is not None:
            _, token = registry.add(real)
            params = {**params, "recipient_address": real, "recipient_token": token}
        timing.enqueue_action(handle, op, params)
        return handle, token

    def outcome(handle):
        """Drain, and poll the way the petitioner does."""
        execute_due_actions(now=far)
        deliver_due_results(now=far)
        return results.poll(handle)[1]

    def run(op, params, real=None):
        handle, token = submit(op, params, real)
        return outcome(handle), token

    def moved():
        """How many times money moved so far."""
        log = work / "moved"
        return len(log.read_text().splitlines()) if log.exists() else 0

    def last(event):
        """The payload of the latest audit record of this name."""
        found = [
            r["payload"] for r in map(json.loads, (work / "audit.log").read_text().splitlines())
            if r["event"] == event
        ]
        return found[-1] if found else None

    def fails(op, params, real=None, reason="", moves=0):
        """It must end in "failed", for this reason, after this many
        attempts to pay. Returns the one-time token."""
        before = moved()
        payload, token = run(op, params, real)
        assert payload == {"status": "failed"}, payload
        assert moved() == before + moves, (op, reason)
        assert reason in last("action_not_sent")["reason"], last("action_not_sent")
        return token

    def unknown(op, params, real=None, reason=""):
        """The same for one attempt to pay whose outcome nobody knows."""
        before = moved()
        payload, token = run(op, params, real)
        assert payload == {"status": "unknown"}, payload
        assert moved() == before + 1, (op, reason)
        assert reason in last("action_outcome_unknown")["reason"], last("action_outcome_unknown")
        return token

    try:
        # --- parsers ------------------------------------------------
        assert _parse_mint_quote(
            "Balance: 0 sat\nInvoice: lntbs50n1pabc\n...: cashu invoice 5 --id ABC_123\n"
        ) == ("lntbs50n1pabc", "ABC_123")
        assert _parse_token("Token:\ncashuBdeadbeefdeadbeefdeadbeef0123\n").startswith("cashuB")
        assert (_melt_fee_reserve(5000), _melt_fee_reserve(10)) == (150, 10)
        assert (max_lightning_fee_sats(500), max_lightning_fee_sats(5000)) == (10, 50)
        # Both decode shapes: V4 (compact m/t/p/a) and V3.
        assert _token_mint_and_value(
            {"t": [{"p": [{"a": 3}, {"a": 2}]}], "m": "https://mint.x", "u": "sat"}
        ) == ({"https://mint.x"}, 5)
        assert _token_mint_and_value(
            {"token": [{"mint": "https://mint.y", "proofs": [{"amount": 7}]}]}
        ) == ({"https://mint.y"}, 7)

        # --- on-chain, from bitcoind and from LND -------------------
        approve("manage_bitcoin", "manage_lightning", "fund_ecash", "defund_ecash")
        for mode, txid in (("onchain", "b" * 64), ("lightning", "a" * 64)):
            os.environ["SPACER_MODE"] = mode
            payload, token = run("manage_bitcoin", {"amount_sats": 2000}, "tb1qexample")
            assert payload == {"status": "sent", "amount_sats": 2000}, payload
            assert registry.lookup(token)[0] == "used"
            assert last("registry_settle")["consumed_by"] == txid
        assert "fee_rate=2.000 comment=handle_1" in (work / "moved").read_text()
        assert "--sat_per_vbyte=2 --label=handle_2" in (work / "moved").read_text()

        # --- Lightning ----------------------------------------------
        payload, token = run("manage_lightning", {"amount_sats": 1000}, "lntbs1000n1pinvoice")
        assert payload == {"status": "sent", "amount_sats": 1000}, payload
        assert last("registry_settle")["consumed_by"] == "feed"
        assert "--fee_limit=10 " in (work / "moved").read_text()

        # --- eCash: there and back ----------------------------------
        os.environ["SPACER_MODE"] = "ecash"
        (work / "allowance.yaml").write_text("ecash_allowance_sats: 6000\n")
        payload, _ = run("fund_ecash", {"amount_sats": 5000})
        assert payload["token"].startswith("cashuB") and payload["status"] == "funded", payload
        assert ecash.outstanding_sats() == 5000
        assert last("action_started")["mint_quote"] == "QUOTEID123"
        payload, _ = run("defund_ecash", {"token": "cashuBgoodtoken"})
        assert payload == {"status": "defunded", "amount_sats": 5000}, payload
        assert ecash.outstanding_sats() == 0
        done = last("ecash_defund_executed")
        assert done["credited_sats"] == 4849 and done["payment_hashes"] == ["4850", "4849"], done

        # --- nothing may move: the answer changed since the gateway --
        run_twice, token = submit("manage_bitcoin", {"amount_sats": 500}, "tb1qonce")
        timing.enqueue_action("handle_again", "manage_bitcoin", timing.pending_action(run_twice)[2])
        before = moved()
        outcomes = {outcome(run_twice)["status"], results.poll("handle_again")[1]["status"]}
        assert outcomes == {"sent", "failed"}, outcomes  # their delays decide which is first
        assert moved() == before + 1 and "used" in last("action_not_sent")["reason"]

        fails("manage_lightning", {"amount_sats": 1000}, "lntbs5000n1p", reason="5000000 msat")
        fails("manage_lightning", {"amount_sats": 1000}, "lntbs1000n1pstale", reason="expired")
        fails("defund_ecash", {"token": "cashuBforeign"}, reason="pinned mint")
        fails("defund_ecash", {"token": "cashuBdollars"}, reason="usd")
        fails("fund_ecash", {"amount_sats": 7000}, reason="allowance")
        fails("frobnicate_op", {"x": 1}, reason="unknown op")
        (work / "inbound").write_text("100")
        fails("defund_ecash", {"token": "cashuBgood"}, reason="can receive 100 sats")
        (work / "fee").write_text("3001")
        token = fails("manage_bitcoin", {"amount_sats": 500}, "tb1q", reason="SPACER_MAX_FEE_SATS")
        assert registry.lookup(token)[0] == "ok"
        os.environ["SPACER_MAX_FEE_SATS"] = "3001"
        assert run("manage_bitcoin", {"amount_sats": 500}, "tb1q")[0]["status"] == "sent"
        os.environ["SPACER_MODE"] = "lightning"
        fails("fund_ecash", {"amount_sats": 1000}, reason="switched off")
        os.environ["SPACER_MODE"] = "ecash"
        approve("fund_ecash", "defund_ecash", "manage_lightning")
        fails("manage_bitcoin", {"amount_sats": 500}, "tb1q", reason="standing approval")

        # --- the node says that it paid nothing: all is as before ----
        token = fails("manage_lightning", {"amount_sats": 1000}, "lntbs1000n1pnoroute",
                      reason="NO_ROUTE", moves=1)
        assert registry.lookup(token)[0] == "ok", "a payment that never was must not burn it"

        # --- nobody knows: the destination and the sats stay spent ---
        token = unknown("manage_lightning", {"amount_sats": 1000}, "lntbs1000n1phangup",
                        reason="Unavailable")
        assert registry.lookup(token)[0] == "used"
        (work / "mint_down").touch()
        unknown("fund_ecash", {"amount_sats": 5000}, reason="Mint Error")
        assert ecash.outstanding_sats() == 5000
        fails("fund_ecash", {"amount_sats": 5000}, reason="allowance")

        # --- a defund: our node decides whether it was paid ----------
        (work / "inbound").write_text("30000")
        (work / "paid4849").unlink()
        (work / "melts").unlink()
        (work / "mint_lies").touch()
        unknown("defund_ecash", {"token": "cashuBgood"}, reason="has not paid us")
        assert ecash.outstanding_sats() == 5000
        assert (work / "melts").read_text() == "pay\n", "it must not get more of our coins"
        (work / "mint_lies").unlink()
        (work / "no_answer").touch()  # paid, but the wallet does not know
        assert run("defund_ecash", {"token": "cashuBgood"})[0]["status"] == "defunded"
        assert ecash.outstanding_sats() == 0

        # --- a node that is not ready: wait, then give up ------------
        (work / "node_down").touch()
        handle, token = submit("manage_lightning", {"amount_sats": 1000}, "lntbs1000n1p")
        assert outcome(handle) is None
        assert "refused" in last("action_postponed")["reason"]
        assert timing.pending_action(handle)[0] > time.time()
        _waiting_since[handle] -= _GIVE_UP_S
        execute_due_actions(now=far)
        assert "in time" in last("action_not_sent")["reason"]
        assert registry.lookup(token)[0] == "ok"
        (work / "node_down").unlink()

        # --- after a power cut ---------------------------------------
        cut, token = submit("manage_lightning", {"amount_sats": 1000}, "lntbs1000n1p")
        _start(cut, "manage_lightning", timing.pending_action(cut)[2])
        overdue, _ = submit("manage_lightning", {"amount_sats": 1000}, "lntbs1000n1p")
        with state.connect() as conn:
            conn.execute("UPDATE pending_actions SET ready_at = 1")
        before = moved()
        spread_overdue_actions()
        assert timing.due_actions() == [], "overdue actions must get a fresh delay"
        assert outcome(cut) == {"status": "unknown"}
        assert last("action_interrupted") == {"handle": cut, "op": "manage_lightning"}
        assert results.poll(overdue)[1]["status"] == "sent" and moved() == before + 1
        assert registry.lookup(token)[0] == "used"
        # The same for a result that was delivered, but not dropped.
        timing.enqueue_result(overdue, {"status": "sent"})
        assert deliver_due_results(now=far) == 0 and timing.due_results(now=far) == []

        # --- an orderly stop starts nothing new ----------------------
        handle, _ = submit("manage_lightning", {"amount_sats": 1000}, "lntbs1000n1p")
        _stop.set()
        assert execute_due_actions(now=far) == 0
        _stop.clear()
        assert execute_due_actions(now=far) == 1

        # --- the threads survive an error, and stop when asked -------
        os.environ["SPACER_DRAIN_TICK_S"] = "0.01"
        timing_due = timing.due_results
        timing.due_results = None  # calling it raises
        start_background_drainer()
        start_background_drainer()  # idempotent
        while not last("executor_tick_error"):
            time.sleep(0.01)
        assert last("executor_tick_error")["job"] == "deliver_due_results"
        assert len(_threads) == 3 and all(t.is_alive() for t in _threads)
        stop_background_drainer()
        assert not _threads
        timing.due_results = timing_due

        # --- read-snapshot sweep (doc 15) ---------------------------
        # Onchain mode refreshes query_balance from the fake bitcoin-cli
        # (0.00050000 BTC -> 50_000 sats, T0 no-cloak, grid-aligned).
        os.environ["SPACER_MODE"] = "onchain"
        snapshots.seed_for_test("query_balance", 1000, time.time(), time.time() - 1.0)
        assert refresh_read_snapshots() == 1
        served, age = snapshots.serve("query_balance")
        assert served == 50_000 and age < 5.0, (served, age)
        # Production gate latches once: with test mode off the sweep
        # audit-logs a single time and is quiet from then on.
        snapshots.seed_for_test("query_balance", 50_000, time.time(), time.time() - 1.0)
        del os.environ["SPACER_TIMING_MODE"]
        assert refresh_read_snapshots() == 0 and _snapshots_unavailable is True
        assert refresh_read_snapshots() == 0
        assert (work / "audit.log").read_text().count("snapshot_refresh_unavailable") == 1

        print(f"OK: executor pays once, or not at all (fakes) at {work}")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    sys.exit(0)
