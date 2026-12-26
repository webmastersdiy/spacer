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
money moves, this module asks everything again: the mode, the ladder,
the standing approval, the allowance, the amount that the invoice really
asks for, the fee, and the node itself (reachable, synced, on the
configured network). Then:

  1. timing.start_action()  - on disk: this payment has begun, and its
                              one-time destination is used up
  2. registry.consume()     - the same, where the operator sees it
  3. audit "action_started" - with what is needed to look the payment up
  4. the node pays
  5. timing.finish_action() - on disk: the outcome

There are three ways to fail, and the operator can tell them apart:

- NotSent: nothing was paid. Audited as action_not_sent, with the
  reason. Before step 4 any error means this, from then on only a clear
  no from the node. The destination and the allowance are free again.
- Any other error in step 4: nobody knows. A node can pay and its
  answer can still get lost. Audited as action_outcome_unknown; the
  operator has to look at the node, where on-chain sends carry the
  handle as their label. The destination stays used and the allowance
  stays spent, so nothing here can pay a second time.
- The arbiter itself stopped half-way (a power cut). The next pass finds
  an action that was started and never finished, audits
  action_interrupted, and treats it like the case before.

The petitioner is told "failed" in the first case and "unknown" in the
other two, never why. "failed" for a payment that may have gone out
would invite it to ask for the same payment again.

Nothing that goes wrong after step 4 changes what the node has done. So
a full disk or a typo in destinations.yaml does not turn a payment that
was made into one that nobody knows about: its outcome stays in memory
until it is on disk.

An action whose node, or mint, is not ready is not failed: it gets a
fresh delay and is tried again, for up to an hour.

Returned eCash. A defund is over for the petitioner as soon as the mint
has exchanged its token for coins of our own. How their value gets from
the mint to our node is nobody's request: _empty_ecash_wallet() below.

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
import base64
import json
import math
import os
import re
import sys
import threading
import time

import audit
import denominations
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


def _parse_balance(stdout):
    """Return the sats that the wallet can spend, from the last line of
    ecash.tidy()."""
    found = re.findall(r"^Balance: (\d+) sat\b", stdout, re.MULTILINE)
    if not found:
        raise EcashParseError("could not parse the wallet's balance")
    return int(found[-1])


def _parse_token(stdout):
    """Return the serialized cashu token from `cashu send` output. The
    longest match wins, defensive against surrounding words."""
    matches = _TOKEN_RE.findall(stdout)
    if not matches:
        raise EcashParseError("could not parse cashu token from send output")
    return max(matches, key=len)


def _norm_mint_url(url):
    """A mint URL the way the wallet compares it: the host in small
    letters, no slash at the end. The rest counts as it is spelled, blanks
    and a scheme in capitals included. If an address passed here that the
    wallet takes for a second mint, the wallet would count its secrets
    from 0 again there, and the mint would refuse them as used."""
    scheme, _, rest = (url or "").partition("://")
    host, slash, path = rest.partition("/")
    return f"{scheme}://{host.lower()}{slash}{path}".rstrip("/")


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


def _melt_fee_reserve(held_sats):
    """What stays in the arbiter's eCash wallet when the rest goes to our
    node. The mint must make a payment to reach us and holds back a
    reserve for its fee, commonly 1 or 2 %. This is a generous guess;
    what the mint does not use goes along the next time."""
    percent = float(os.environ.get("SPACER_MELT_RESERVE_PCT", 3))
    return max(10, math.ceil(held_sats * percent / 100))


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
    if "amount_sats" in params and not denominations.is_allowed(params["amount_sats"]):
        raise NotSent("the amount is not on the ladder any more")
    destination = params.get("recipient_token", "mint")
    if not standing_approvals.matches(op, destination, params.get("amount_sats")):
        raise NotSent("no standing approval covers this any more")
    if op == "fund_ecash":
        import ecash
        if ecash.outstanding_sats() + params["amount_sats"] > ecash.allowance_sats():
            raise NotSent("the eCash allowance does not cover this any more")


def _node_problem(op):
    """Why our node or the mint cannot do this right now, or None if
    they can. A defund needs only the mint."""
    try:
        problem = None
        if op != "defund_ecash":
            if _on_lnd():
                import lnd
                problem = lnd.not_ready(channels=op != "manage_bitcoin")
            else:
                import bitcoin
                problem = bitcoin.not_ready()
        if problem is None and op in ("fund_ecash", "defund_ecash"):
            import ecash
            if not ecash.mint_answers():
                problem = "the mint does not answer"
        return problem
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


# True from the moment on in which the running action may have paid.
_paying = False


def _start(handle, op, params, **look_up):
    """The last step before money moves (steps 1 to 3 in the module
    docstring). look_up is what the operator needs to find the payment
    if this process never gets to report on it. Whatever goes wrong in
    here, nothing is paid."""
    global _paying
    destination = params.get("recipient_token")
    if not timing.start_action(handle, destination):
        raise NotSent("its one-time destination was used before")
    if destination is not None and not registry.consume(
        destination, params["recipient_address"], handle
    ):
        raise NotSent("its one-time destination is used, changed or gone")
    if op == "fund_ecash":
        import ecash
        ecash.record_funded(handle, params["amount_sats"])
    if "amount_sats" in params:
        look_up["amount_sats"] = params["amount_sats"]
    audit.record("action_started", {"handle": handle, "op": op, **look_up})
    _paying = True


def _give_back(handle, op, destination):
    """Nothing was paid: undo what _start() did, as far as it got.
    (timing.finish_action() does the rest.)"""
    if destination is not None:
        registry.settle(destination, handle, None)
    if op == "fund_ecash":
        import ecash
        ecash.record_not_funded(handle)
        ecash.drop_wallet(ecash.fund_wallet(handle))


def _afterwards(write, *args):
    """Write something down about a payment that is over. That can fail,
    but it cannot change what happened. So complain, and go on."""
    try:
        write(*args)
    except Exception as e:
        audit.complain(f"{type(e).__name__}: {e} (could not write down {args})")


# === op handlers ====================================================
#
# Each handler takes (handle, params), calls _start() right before the
# first step that cannot be taken back, and returns the petitioner-
# facing result payload. Raising is allowed; the module docstring says
# what it means.

def _pay_invoice(lnd, bolt11, amount_sats):
    """Pay a checked invoice. Returns the routing fee in msat."""
    try:
        pay = lnd.payinvoice(bolt11, max_lightning_fee_sats(amount_sats))
    except lnd.Refused as e:
        raise NotSent(str(e))
    if pay.get("status") == "FAILED":
        raise NotSent(f"LND gave up: {pay.get('failure_reason')}")
    if pay.get("status") != "SUCCEEDED":
        raise lnd.LndError(f"payment status {pay.get('status')!r}")
    return int(pay.get("fee_msat") or 0)


def _execute_manage_bitcoin(handle, params):
    """manage_bitcoin (doc 05 §4.6): an on-chain payment to the
    registry-resolved address. The node runs coin selection, change
    derivation and signing. The txid stays operator-side: it would link
    the petitioner's request to a public chain entry."""
    address, amount_sats = params["recipient_address"], params["amount_sats"]
    on_lnd = _on_lnd()
    if on_lnd:
        import lnd as node
        fee_sats, rate = node.estimatefee(address, amount_sats)
        look_up = {}  # LND will show the handle as the payment's label
    else:
        import bitcoin as node
        fee_sats, txid, transaction = node.prepare(address, amount_sats)
        look_up = {"txid": txid}
    if fee_sats > max_onchain_fee_sats():
        raise NotSent(
            f"the network fee is {fee_sats} sats now, above the limit of "
            f"{max_onchain_fee_sats()} (SPACER_MAX_FEE_SATS)"
        )
    _start(handle, "manage_bitcoin", params, expected_fee_sats=fee_sats, **look_up)
    try:
        if on_lnd:
            txid = node.sendcoins(address, amount_sats, rate, handle)
        else:
            node.broadcast(transaction)
    except node.Refused as e:
        raise NotSent(str(e))
    _afterwards(
        audit.record, "manage_bitcoin_executed",
        {"handle": handle, "amount_sats": amount_sats, "txid": txid},
    )
    _afterwards(registry.settle, params["recipient_token"], handle, txid)
    # LND chooses its coins when it sends. Only then its fee is sure.
    _afterwards(_record_fee, handle, (lambda: node.paidfee(txid)) if on_lnd else (lambda: fee_sats))
    return {"status": "sent", "amount_sats": amount_sats}


def _record_fee(handle, fee_sats):
    audit.record("onchain_fee_paid", {"handle": handle, "fee_sats": fee_sats()})


def _execute_manage_lightning(handle, params):
    """manage_lightning (doc 05 §4.6): pay the registry-resolved bolt11
    over our LND node."""
    import lnd
    bolt11, amount_sats = params["recipient_address"], params["amount_sats"]
    payment_hash = _check_invoice(lnd, bolt11, amount_sats)
    _start(handle, "manage_lightning", params, payment_hash=payment_hash)
    fee_msat = _pay_invoice(lnd, bolt11, amount_sats)
    _afterwards(
        audit.record, "manage_lightning_executed",
        {"handle": handle, "amount_sats": amount_sats, "ln_routing_fee_msat": fee_msat},
    )
    _afterwards(registry.settle, params["recipient_token"], handle, payment_hash)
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

    All of it happens in a wallet of its own (ecash.py says why). If the
    mint is paid and this never gets as far as the token, that wallet
    still gets the coins: ops/recover_ecash.py."""
    import ecash
    import lnd

    amount_sats = params["amount_sats"]
    bolt11, quote_id = _parse_mint_quote(ecash.mint_quote(handle, amount_sats))
    payment_hash = _check_invoice(lnd, bolt11, amount_sats)
    _mint_gap()

    _start(handle, "fund_ecash", params, mint_quote=quote_id, payment_hash=payment_hash)
    fee_msat = _pay_invoice(lnd, bolt11, amount_sats)
    if fee_msat:  # it left our node, too (doc 07 §8)
        _afterwards(ecash.record_funded, handle, math.ceil(fee_msat / 1000))
    _mint_gap()

    wallet = _keep_trying(lambda: ecash.mint(handle, amount_sats, quote_id))
    token = _keep_trying(lambda: _parse_token(ecash.send(wallet, amount_sats)))
    _afterwards(
        audit.record, "ecash_fund_executed",
        {"handle": handle, "amount_sats": amount_sats, "ln_routing_fee_msat": fee_msat},
    )
    return {"status": "funded", "amount_sats": amount_sats, "token": token}


def _execute_defund_ecash(handle, params):
    """defund_ecash (doc 07 §3): exchange the petitioner's token at the
    pinned mint for coins of our own. Then it is spent, and the request
    is over. A token from another mint is refused offline."""
    import ecash
    claimed_sats, token = _check_token(ecash, params["token"])
    if claimed_sats <= _melt_fee_reserve(claimed_sats):
        raise NotSent(f"{claimed_sats} sats are not worth the mint's fees")
    _start(handle, "defund_ecash", params, claimed_sats=claimed_sats)
    try:
        ecash.receive(token)
    except ecash.Refused as e:
        raise NotSent(str(e))
    _look_later()
    _afterwards(
        audit.record, "ecash_defund_executed",
        {"handle": handle, "claimed_sats": claimed_sats},
    )
    return {"status": "defunded", "amount_sats": claimed_sats}


def _check_token(ecash, token):
    """Take the petitioner's token apart, offline, and check every coin
    in it (doc 07 §2). Returns what it is worth in sats, and a new token
    with the same coins and nothing else. Only that one gets as far as
    our wallet.

    The petitioner chooses every byte of the old one. There are many ways
    to make the wallet or the mint stumble over such a token half-way,
    and each would leave us not knowing whether it was taken: an
    "unknown" that the operator has to look into, as often as the
    petitioner likes."""
    pinned = ecash._mint_url()  # raises if unset (doc 07 §2)
    try:
        decoded = json.loads(ecash.decode(token))
    except ValueError:
        raise NotSent("could not decode the token")
    unit = decoded.get("u") or decoded.get("unit") or "sat"
    if unit != "sat":
        raise NotSent(f"the token is in {unit}, not in sats")
    coins = _coins(decoded)
    # A program takes no more than 128 KB in one argument on Linux.
    if not 0 < len(coins) <= 300:
        raise NotSent(f"the token has {len(coins)} coins")
    for mint, coin in coins:
        if _norm_mint_url(mint) != _norm_mint_url(pinned):
            raise NotSent("the token is not from the pinned mint")
        if not _is_plain(**coin):
            raise NotSent("the token has a coin that is not a plain one")
    coins = [coin for _, coin in coins]
    clean = {"token": [{"mint": pinned, "proofs": coins}], "unit": "sat"}
    clean = base64.urlsafe_b64encode(json.dumps(clean).encode("ascii")).decode("ascii")
    return sum(coin["amount"] for coin in coins), "cashuA" + clean


def _coins(decoded):
    """(mint URL, coin) for every coin in the output of `cashu decode`. It
    has two shapes: a cashuB token names one mint and shortens the names
    of the fields, a cashuA token can have several mints."""
    if isinstance(decoded.get("t"), list):
        return [
            (decoded.get("m"), {"id": e.get("i"), "amount": p.get("a"), "secret": p.get("s"), "C": p.get("c")})
            for e in decoded["t"] for p in e.get("p") or []
        ]
    return [
        (e.get("mint"), {name: p.get(name) for name in ("id", "amount", "secret", "C")})
        for e in decoded.get("token") or [] for p in e.get("proofs") or []
    ]


def _is_plain(id, amount, secret, C):
    """Whether a coin has the form that wallets give to theirs: the key
    set that signed it, a power of two, a random secret without spending
    conditions, and as the signature a point on secp256k1, the curve
    y² = x³ + 7."""
    if not (
        re.fullmatch("[0-9a-f]{16}|[0-9a-f]{66}", str(id))
        and type(amount) is int and amount > 0 and amount & (amount - 1) == 0
        and re.fullmatch("[0-9a-f]{64}", str(secret))
        and re.fullmatch("0[23][0-9a-f]{64}", str(C))
    ):
        return False
    x, p = int(C[2:], 16), 2 ** 256 - 2 ** 32 - 977
    return x < p and pow(x ** 3 + 7, (p - 1) // 2, p) == 1


_HANDLERS = {
    "manage_bitcoin": _execute_manage_bitcoin,
    "manage_lightning": _execute_manage_lightning,
    "fund_ecash": _execute_fund_ecash,
    "defund_ecash": _execute_defund_ecash,
}


# === the arbiter's own eCash wallet =================================

# When to look into it next (time.monotonic()), or None: not before the
# next token was claimed. _looks counts the looks that did not help.
# There is nothing to look for when the wallet is empty and the mint has
# paid every invoice that it was given.
_look_at = None
_looks = 0

# Less than this waits in the wallet until more comes. Each payment costs
# a fee, and it shows the mint one more invoice of our node.
_SMALLEST_MELT_SATS = 500


def _look_later(looks=0):
    """Look into the arbiter's eCash wallet after a pause. It is short at
    first and doubles with every look that did not help, without end: a
    mint can be down for days."""
    global _look_at, _looks
    _looks = looks
    _look_at = time.monotonic() + timing.mint_gap_s() * 2 ** looks


def _empty_ecash_wallet():
    """One look into the arbiter's eCash wallet: let the mint pay to our
    own node what the petitioner has returned, as far as our channels
    have room for it.

    No request waits for this. If a defund did, its outcome would tell
    the petitioner how much our channels can receive, and it could ask
    that with worthless tokens as often as it likes.

    Each look makes one payment at most, and asks for a little less
    after one that did not work. At a mint that charges for every coin,
    the wallet at times plans a sat or two too little, and the mint would
    refuse the same amount again; a large payment may find no route.
    A payment too many does no harm: it moves our own coins to our own
    node, and coins that the mint is still busy with it does not take."""
    global _look_at
    import ecash
    import lnd

    looks = _looks
    _look_later(looks + 1)
    try:
        problem = lnd.not_ready(channels=True)
        if problem:
            raise lnd.LndError(problem)
        _count_arrivals(ecash, lnd)
        held_sats = _parse_balance(ecash.tidy())
        spare_sats = held_sats - _melt_fee_reserve(held_sats)
        if spare_sats < _SMALLEST_MELT_SATS:
            if not ecash.expected():
                _look_at = None
            return
        most = min(spare_sats, lnd.receivable_sats())
        sats = most - (0, 1, 2, most // 2, most * 3 // 4)[looks % 5]
        if sats <= 0:
            raise lnd.LndError("our channels have no room for it")
        _mint_gap()
        bolt11, payment_hash = lnd.addinvoice(sats)
        ecash.expect(payment_hash)
        audit.record(
            "ecash_melt_started",
            {"held_sats": held_sats, "amount_sats": sats, "payment_hash": payment_hash},
        )
        try:
            wallet_says = ecash.pay(bolt11)
        except ecash.EcashError as e:
            wallet_says = str(e)
        _count_arrivals(ecash, lnd)
        if payment_hash in ecash.expected():
            raise lnd.LndError(f"the mint has not paid us: {wallet_says.strip()[-100:]}")
        if sats < spare_sats - 2:
            _look_later()  # for the rest
        elif not ecash.expected():
            _look_at = None
    except Exception as e:
        audit.record(
            "ecash_melt_failed", {"reason": f"{type(e).__name__}: {e}"[:300]}
        )


def _count_arrivals(ecash, lnd):
    """Count what the mint has paid to our node. A payment can arrive long
    after the wallet stopped waiting for it.

    Only our own node can say that sats came back. A mint that merely
    says so would shrink the outstanding float, and the petitioner could
    be funded again and again under one allowance."""
    for payment_hash in ecash.expected():
        try:
            invoice = lnd.lookupinvoice(payment_hash)
        except lnd.LndError:
            continue  # the next look asks again
        if invoice.get("state") == "SETTLED":
            ecash.record_arrived(payment_hash, int(invoice["amt_paid_sat"]))
        elif invoice.get("state") == "CANCELED":  # it has expired
            ecash.forget(payment_hash)


# === drainers =======================================================

_FAILED = {"status": "failed"}  # nothing was paid
_UNKNOWN = {"status": "unknown"}  # something may have been paid

# handle -> outcome, for those that are not on disk yet.
_outcomes = {}


def _finish(handle, outcome):
    """Queue an outcome for its delivery. If that fails, the next pass
    finds it in _outcomes and tries again."""
    _outcomes[handle] = outcome
    timing.finish_action(handle, outcome, nothing_paid=outcome == _FAILED)
    del _outcomes[handle]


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
    # action that is marked as started at this point was cut off, unless
    # its outcome is known and just could not be stored.
    for handle, op in timing.started_actions():
        if handle not in _outcomes:
            audit.record("action_interrupted", {"handle": handle, "op": op})
        _finish(handle, _outcomes.get(handle, _UNKNOWN))

    finished = 0
    for handle, op, params in timing.due_actions(now=now):
        if _stop.is_set():
            break  # an orderly stop: the rest waits for the next start
        outcome = _run_action(handle, op, params)
        if outcome is not None:
            _finish(handle, outcome)
            _waiting_since.pop(handle, None)
            finished += 1
    if _look_at is not None and time.monotonic() >= _look_at and not _stop.is_set():
        _empty_ecash_wallet()
    return finished


def _run_action(handle, op, params):
    """Run one action. Returns the petitioner-facing outcome, or None if
    the action was postponed."""
    global _paying
    _paying = False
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
    except Exception as e:
        nothing_paid = isinstance(e, NotSent) or not _paying
        reason = str(e) if isinstance(e, NotSent) else f"{type(e).__name__}: {e}"
    if nothing_paid:
        _afterwards(_give_back, handle, op, params.get("recipient_token"))
    _afterwards(
        audit.record, "action_not_sent" if nothing_paid else "action_outcome_unknown",
        {"handle": handle, "op": op, "reason": reason[:300]},
    )
    return _FAILED if nothing_paid else _UNKNOWN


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
    if _mode() == "ecash":
        # The last run may have left something in the wallet. Not at
        # once: the mint would see every start.
        _look_later(5)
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
        # cashu: outputs mirror the formats of the tested version. Every
        # token is worth 5000 sats, and "held" is what the arbiter's own
        # wallet holds. `decode` shows the pinned mint, unless the token
        # contains "foreign", and sats, unless it contains "dollars". It
        # writes what the mint will do with the token into a secret. The
        # mint refuses to pay the first amount that is asked for.
        "cashu": """#!/bin/sh
while [ $# -gt 0 ]; do case "$1" in --*) shift;; *) break;; esac; done
cmd="$1"; shift
echo "$(basename "$CASHU_DIR") $cmd $*" >> "$FAKES/wallets"
mkdir -p "$CASHU_DIR"
held=$(cat "$FAKES/held")
case "$cmd" in
  info) [ -e "$FAKES/mint_down" ] || echo "        - Supported NUTS: NUT-4";;
  invoice)
    case "$*" in
      *--id*) [ -e "$FAKES/no_coins" ] && { echo "Mint Error" >&2; exit 1; }
              printf 'Balance: %s sat\\nTokens minted.\\n' "$1";;
      *) printf 'Balance: 0 sat\\nRequesting invoice for %s sat:\\n\\nInvoice: lntbs%sn1pexamplefundinvoice\\n\\nYou can use this command to check the invoice: cashu invoice %s --id QUOTEID123\\n' "$1" "$1" "$1";;
    esac;;
  send) printf 'cashuBfakedleqhandofftokenvectorAAABBBCCCDDD\\n';;
  burn) printf 'Balance: %s sat\\n' "$held";;
  receive)
    if [ "$1" != --all ]; then
      echo receive >> "$FAKES/moved"
      case "$(echo "${1#cashuA}" | tr _- /+ | base64 -d)" in
        *'"secret": "dead'*) echo "Mint Error: proofs already spent (Code: 11001)" >&2; exit 1;;
        *'"secret": "0ff'*) echo "timeout" >&2; exit 1;;
      esac
      held=$((held + 5000)); echo $held > "$FAKES/held"
    fi
    printf 'Received tokens.\\nBalance: %s sat\\n' "$held";;
  pay) invoice=${1#lntbs}; sats=${invoice%%n1*}
       echo "$sats" >> "$FAKES/melts"
       [ "$(wc -l < "$FAKES/melts")" -eq 1 ] && { echo "Error paying invoice: not enough inputs provided for melt."; exit; }
       echo $((held - sats)) > "$FAKES/held"
       [ -e "$FAKES/mint_lies" ] || touch "$FAKES/paid-${invoice#*n1p}"
       [ -e "$FAKES/no_answer" ] && { echo "timeout" >&2; exit 1; }
       printf 'Paying Lightning invoice ... Invoice paid. (Preimage: deadbeef01).\\n';;
  decode)
    case "$*" in *foreign*) mint=https://evil.example.test;; *) mint=https://mint.example.test;; esac
    case "$*" in *dollars*) unit=usd;; *) unit=sat;; esac
    case "$*" in *spent*) kind=dead;; *silence*) kind=0ff0;; *) kind=c0de;; esac
    coins=$(for n in 4096 512 256 128 8; do printf ', {"a": %s, "s": "%s%060d", "c": "%s", "d": {"e": "00"}}' $n $kind $n "$POINT"; done)
    printf '{"t": [{"i": "0121af46bbae3d89", "p": [%s]}], "m": "%s", "u": "%s"}\\n' "${coins#, }" "$mint" "$unit";;
esac
""",
        "lncli": """#!/bin/sh
while [ $# -gt 0 ]; do case "$1" in --*) shift;; *) break;; esac; done
[ -e "$FAKES/node_down" ] && { echo "connection refused" >&2; exit 1; }
case "$1" in
  getinfo) printf '{"synced_to_chain":true,"num_active_channels":1,"chains":[{"chain":"bitcoin","network":"signet"}]}';;
  listchannels) printf '{"channels":[{"remote_balance":"%s","remote_constraints":{"chan_reserve_sat":"1000"}}]}' "$(cat "$FAKES/inbound")";;
  decodepayreq) sats=$(echo "$2" | sed 's/.*lntbs\\([0-9]*\\)n1.*/\\1/')
    case "$2" in *stale*) born=1;; *) born=4000000000;; esac
    printf '{"num_msat":"%s000","timestamp":"%s","expiry":"60","payment_hash":"feed"}' "$sats" "$born";;
  payinvoice) echo "$*" >> "$FAKES/moved"
    [ -e "$FAKES/no_route" ] && { printf '{"status":"FAILED","failure_reason":"FAILURE_REASON_NO_ROUTE"}'; exit 1; }
    case "$*" in
      *ourown*) echo "self-payments not allowed" >&2; exit 1;;
      *hangup*) echo "Unavailable" >&2; exit 1;;
    esac
    printf '{"status":"SUCCEEDED","payment_preimage":"ab","fee_msat":"1100"}';;
  addinvoice) n=$(ls "$FAKES" | grep -c '^invoice-'); touch "$FAKES/invoice-$n"
    printf '{"r_hash":"hash%s","payment_request":"lntbs%sn1p%s"}' "$n" "${2#--amt=}" "$n"; echo "${2#--amt=}" > "$FAKES/invoice-$n";;
  lookupinvoice) n=${2#hash}; state=OPEN
    [ -e "$FAKES/expired" ] && state=CANCELED
    [ -e "$FAKES/paid-$n" ] && state=SETTLED
    printf '{"state":"%s","amt_paid_sat":"%s"}' "$state" "$(cat "$FAKES/invoice-$n")";;
  estimatefee) printf '{"fee_sat":"%s","sat_per_vbyte":"2"}' "$(cat "$FAKES/fee")";;
  sendcoins) echo "$*" >> "$FAKES/moved"
    case "$*" in *poor*) echo "insufficient funds available to construct transaction" >&2; exit 1;; esac
    case "$*" in *typo*) echo "{" >> "$FAKES/destinations.yaml";; esac
    printf '{"txid":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}';;
  listchaintxns) printf '{"transactions":[{"tx_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","total_fees":"430"}]}';;
esac
""",
        "bitcoin-cli": """#!/bin/sh
shift
case "$*" in
  getblockchaininfo) printf '{"chain":"signet","blocks":1,"headers":1,"time":%s,"initialblockdownload":false}' "$(date +%s)";;
  getnetworkinfo) printf '{"connections":8}';;
  getbalance*) printf '0.00050000';;
  estimatesmartfee*) printf '{"feerate":0.00002000,"blocks":6}';;
  *' send '*) case "$*" in *locked*) echo "error code: -13" >&2; exit 13;; esac
    printf '{"complete":true,"txid":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","hex":"signed_%s"}' \\
        "$(echo "$*" | sed 's/.*"\\(tb1[a-z]*\\)".*/\\1/')";;
  testmempoolaccept*) printf '[{"allowed":true,"fees":{"base":0.%08d}}]' "$(cat "$FAKES/fee")";;
  sendrawtransaction*) echo "$*" >> "$FAKES/moved"
    case "$*" in
      *gone*) echo "error code: -25" >&2; exit 25;;
      *hangup*) echo "error: timeout" >&2; exit 1;;
    esac;;
esac
""",
    }
    for name, text in fakes.items():
        (work / name).write_text(text)
        (work / name).chmod(0o755)
    (work / "fee").write_text("282")
    (work / "inbound").write_text("30000")
    (work / "held").write_text("0")
    os.environ.update({
        "FAKES": str(work),
        # Where every key pair of the curve starts.
        "POINT": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "SPACER_TIMING_MODE": "test",
        "SPACER_SCALE_MODE": "test",
        "SPACER_MODE": "ecash",
        "SPACER_DENOMINATIONS": "500,1000,2000,5000,7000",
        "SPACER_STANDING_APPROVALS_PATH": str(work / "approvals.yaml"),
        "SPACER_ECASH_ALLOWANCE_PATH": str(work / "allowance.yaml"),
        "CASHU_BIN": str(work / "cashu"),
        "CASHU_MINT_URL": "https://mint.example.test",
        "CASHU_DIR": str(work / "wallet"),
        "LNCLI_BIN": str(work / "lncli"),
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

    def submit(op, params, real=None, token=None):
        """What the gateway does once its gates have passed. Returns the
        handle, and the one-time token if there is a destination."""
        global count
        count += 1
        handle = f"handle_{count}"
        if real is not None:
            token = token or registry.add(real)[1]
            params = {**params, "recipient_address": real, "recipient_token": token}
        timing.enqueue_action(handle, op, params)
        return handle, token

    def outcome(handle):
        """Drain, and poll the way the petitioner does."""
        execute_due_actions(now=far)
        deliver_due_results(now=far)
        return results.poll(handle)[1]

    def run(op, params, real=None, token=None):
        handle, token = submit(op, params, real, token)
        return outcome(handle), token

    def lines(name):
        """What a fake has written down."""
        return (work / name).read_text().splitlines() if (work / name).exists() else []

    def last(event):
        """The payload of the latest audit record of this name."""
        found = [r["payload"] for r in map(json.loads, lines("audit.log")) if r["event"] == event]
        return found[-1] if found else None

    def fails(op, params, real=None, token=None, reason="", moves=0):
        """It must end in "failed", for this reason, after this many
        attempts to pay. Returns the one-time token."""
        before = len(lines("moved"))
        payload, token = run(op, params, real, token)
        assert payload == {"status": "failed"}, payload
        assert len(lines("moved")) == before + moves, (op, reason)
        assert reason in last("action_not_sent")["reason"], last("action_not_sent")
        return token

    def unknown(op, params, real=None, reason="", moves=1):
        """The same for a payment whose outcome nobody knows."""
        before = len(lines("moved"))
        payload, token = run(op, params, real)
        assert payload == {"status": "unknown"}, payload
        assert len(lines("moved")) == before + moves, (op, reason)
        assert reason in last("action_outcome_unknown")["reason"], last("action_outcome_unknown")
        return token

    really_look_later = _look_later

    def _look_later(looks=0):
        """The same, but not before this test says so."""
        global _look_at
        really_look_later(looks)
        _look_at += 3600.0

    def look():
        """Let the arbiter look into its eCash wallet now."""
        global _look_at
        assert _look_at is not None, "it does not want to look again"
        _look_at = 0.0
        execute_due_actions(now=0)

    try:
        # --- parsers ------------------------------------------------
        assert _parse_mint_quote(
            "Balance: 0 sat\nInvoice: lntbs50n1pabc\n...: cashu invoice 5 --id ABC_123\n"
        ) == ("lntbs50n1pabc", "ABC_123")
        assert _parse_token("Token:\ncashuBdeadbeefdeadbeefdeadbeef0123\n").startswith("cashuB")
        assert _parse_balance("Balance: 1 sat\nReceived 4 sat\nBalance: 4997 sat\n") == 4997
        assert (_melt_fee_reserve(5000), _melt_fee_reserve(10)) == (150, 10)
        assert (max_lightning_fee_sats(500), max_lightning_fee_sats(5000)) == (10, 50)

        # A token: both shapes come out as one, with plain coins only.
        class Wallet:
            _mint_url = staticmethod(lambda: "https://mint.x")
            decode = staticmethod(json.dumps)

        def checked(**changes):
            mint, unit, n = (changes.pop(k, default) for k, default in (("mint", "https://mint.x/"), ("unit", "sat"), ("n", 2)))
            coin = {"id": "0121af46bbae3d89", "amount": 4, "secret": "ab" * 32, "C": os.environ["POINT"], **changes}
            short = {"a": coin["amount"], "s": coin["secret"], "c": coin["C"], "d": {"e": "00"}, "w": "x"}
            old = {"token": [{"mint": mint, "proofs": [{**coin, "dleq": {}, "witness": "x"}]}] * n, "unit": unit}
            both = [
                _check_token(Wallet, decoded)
                for decoded in (old, {"t": [{"i": coin["id"], "p": [short] * n}], "m": mint, "u": unit})
            ]
            assert both[0] == both[1], both
            sats, token = both[0]
            assert json.loads(base64.urlsafe_b64decode(token.removeprefix("cashuA"))) == {
                "token": [{"mint": "https://mint.x", "proofs": [coin] * n}], "unit": "sat"}
            return sats

        assert checked() == 8 and checked(n=300, amount=1, id="01" * 33) == 300
        for wrong in (
            {"n": 0}, {"n": 301}, {"mint": "https://mint.y"}, {"mint": None}, {"unit": "usd"},
            {"id": "00"}, {"id": "9mlfd5vCzgGl"}, {"id": None}, {"amount": 3}, {"amount": 0}, {"amount": -4},
            {"amount": 4.0}, {"amount": True}, {"amount": "4"}, {"secret": "x"}, {"secret": "ab" * 32 + "\n"},
            {"secret": '["P2PK", {"nonce": "ab", "data": "02ab", "tags": []}]'}, {"C": "zz"}, {"C": ""},
            {"C": "04" + "ab" * 32}, {"C": "02" + "0" * 63 + "5"}, {"C": "02" + "f" * 64}, {"C": None},
        ):
            try:
                checked(**wrong)
                raise AssertionError(f"must be refused: {wrong}")
            except NotSent:
                pass

        for url, same in (
            ("https://mint.example.test", True), ("https://Mint.Example.test/", True),
            ("https://mint.example.test/usd", False), ("http://mint.example.test", False), (None, False),
            ("HTTPS://mint.example.test", False), ("https://mint.example.test ", False),
            ("https://mint.example.test:443", False),
        ):
            assert (_norm_mint_url(url) == _norm_mint_url("https://mint.example.test")) is same, url
        assert _norm_mint_url("https://m.x/Bitcoin/") != _norm_mint_url("https://m.x/bitcoin")

        # --- on-chain, from bitcoind and from LND -------------------
        approve("manage_bitcoin", "manage_lightning", "fund_ecash", "defund_ecash")
        for mode, txid, fee in (("onchain", "b" * 64, 282), ("lightning", "a" * 64, 430)):
            os.environ["SPACER_MODE"] = mode
            payload, token = run("manage_bitcoin", {"amount_sats": 2000}, "tb1qexample")
            assert payload == {"status": "sent", "amount_sats": 2000}, payload
            assert registry.lookup(token)[0] == "used"
            assert last("registry_settle")["consumed_by"] == txid
            assert last("onchain_fee_paid")["fee_sats"] == fee
            # How to find it if its outcome gets lost: see ops/README.md.
            assert last("action_started").get("txid", "b" * 64) == "b" * 64
        assert "sendrawtransaction signed_tb1qexample" in lines("moved")
        assert "--sat_per_vbyte=3 --label=handle_2" in "".join(lines("moved"))

        # --- Lightning ----------------------------------------------
        payload, token = run("manage_lightning", {"amount_sats": 1000}, "lntbs1000n1pinvoice")
        assert payload == {"status": "sent", "amount_sats": 1000}, payload
        assert last("registry_settle")["consumed_by"] == "feed"
        assert "--fee_limit=10 " in "".join(lines("moved"))

        # --- eCash: there and back ----------------------------------
        os.environ["SPACER_MODE"] = "ecash"
        (work / "allowance.yaml").write_text("ecash_allowance_sats: 7000\n")
        # Before the sats leave, the ledger counts them and the log knows
        # how to look for them. A power cut then loses neither.
        import lnd
        payinvoice, known = lnd.payinvoice, []

        def pay_and_look(*args):
            known.append((ecash.outstanding_sats(), last("action_started").get("mint_quote")))
            return payinvoice(*args)

        lnd.payinvoice = pay_and_look
        payload, _ = run("fund_ecash", {"amount_sats": 5000})
        lnd.payinvoice = payinvoice
        assert known == [(5000, "QUOTEID123")], known
        assert payload["token"].startswith("cashuB") and payload["status"] == "funded", payload
        assert last("action_started")["mint_quote"] == "QUOTEID123"
        assert ecash.outstanding_sats() == 5002, "the routing fee left our node, too"
        assert {line.split()[0] for line in lines("wallets")} == {"own", f"fund-handle_{count}"}
        # The petitioner's part ends with the claim. The sats come back
        # later, here at the second try.
        payload, _ = run("defund_ecash", {"token": "cashuBgoodtoken"})
        assert payload == {"status": "defunded", "amount_sats": 5000}, payload
        assert ecash.outstanding_sats() == 5002 and not lines("melts")
        look()
        assert "not enough inputs" in last("ecash_melt_failed")["reason"]
        assert ecash.outstanding_sats() == 5002
        look()
        assert lines("melts") == ["4850", "4849"]
        assert ecash.outstanding_sats() == 153, "fees, and what is still in the wallet"
        # The mint can still pay the first invoice. So the arbiter goes on
        # looking until it expires, but not for the 151 sats that are left.
        for _ in range(2):
            assert ecash.expected() == ["hash0"] and _look_at is not None
            look()
        (work / "expired").touch()
        look()
        (work / "expired").unlink()
        assert ecash.expected() == [] and len(lines("melts")) == 2 and _look_at is None

        # --- nothing may move: the answer changed since the gateway --
        run_twice, token = submit("manage_bitcoin", {"amount_sats": 500}, "tb1qonce")
        timing.enqueue_action("handle_again", "manage_bitcoin", timing.pending_action(run_twice)[2])
        before = len(lines("moved"))
        outcomes = {outcome(run_twice)["status"], results.poll("handle_again")[1]["status"]}
        assert outcomes == {"sent", "failed"}, outcomes  # their delays decide which is first
        assert len(lines("moved")) == before + 1 and "used" in last("action_not_sent")["reason"]

        # Also with an old copy of destinations.yaml that does not know it.
        with registry._writing():
            registry._set(token, used=False, consumed_by=None)
        fails("manage_bitcoin", {"amount_sats": 500}, "tb1qonce", token, reason="used before")
        assert registry.lookup(token)[0] == "ok", "it leaves what the operator wrote"

        fails("manage_lightning", {"amount_sats": 1000}, "lntbs5000n1p", reason="5000000 msat")
        fails("manage_lightning", {"amount_sats": 1000}, "lntbs1000n1pstale", reason="expired")
        fails("defund_ecash", {"token": "cashuBforeign"}, reason="pinned mint")
        fails("defund_ecash", {"token": "cashuBdollars"}, reason="usd")
        fails("fund_ecash", {"amount_sats": 7000}, reason="allowance")
        fails("fund_ecash", {"amount_sats": 5001}, reason="ladder")
        fails("frobnicate_op", {"x": 1}, reason="unknown op")
        (work / "fee").write_text("2001")
        token = fails("manage_bitcoin", {"amount_sats": 500}, "tb1q", reason="SPACER_MAX_FEE_SATS")
        assert registry.lookup(token)[0] == "ok"
        os.environ["SPACER_MAX_FEE_SATS"] = "3002"
        assert run("manage_bitcoin", {"amount_sats": 500}, "tb1q")[0]["status"] == "sent"
        os.environ["SPACER_MODE"] = "lightning"
        fails("fund_ecash", {"amount_sats": 1000}, reason="switched off")
        os.environ["SPACER_MODE"] = "ecash"
        approve("fund_ecash", "defund_ecash", "manage_lightning")
        fails("manage_bitcoin", {"amount_sats": 500}, "tb1q", reason="standing approval")
        approve("manage_bitcoin", "manage_lightning", "fund_ecash", "defund_ecash")

        # --- no record, no payment -----------------------------------
        record, out = audit.record, ecash.outstanding_sats()

        def no_room(event, payload=None, sync=True):
            if event == "action_started":
                raise OSError("No space left on device")
            record(event, payload, sync)

        audit.record = no_room
        token = fails("manage_bitcoin", {"amount_sats": 500}, "tb1q", reason="No space left")
        fails("fund_ecash", {"amount_sats": 1000}, reason="No space left")
        audit.record = record
        assert registry.lookup(token)[0] == "ok" and ecash.outstanding_sats() == out
        # The mark "used" does not get to the disk: the file, or its name.
        fsync = os.fsync
        for good in (0, 1):
            left = [good]

            def full(fd):
                if "_persist" in (sys._getframe(1).f_code.co_name, sys._getframe(2).f_code.co_name):
                    left[0] -= 1
                    if left[0] == -1:
                        raise OSError("No space left on device")
                fsync(fd)

            os.fsync = full
            fails("manage_bitcoin", {"amount_sats": 500}, "tb1q", token, reason="No space left")
            os.fsync = fsync
            assert left[0] < 0 and registry.lookup(token)[0] == "ok", (good, left)

        # --- the node or the mint says no: all is as before ----------
        (work / "no_route").touch()
        token = fails("manage_lightning", {"amount_sats": 1000}, "lntbs1000n1p", reason="NO_ROUTE", moves=1)
        assert registry.lookup(token)[0] == "ok"
        fails("fund_ecash", {"amount_sats": 1000}, reason="NO_ROUTE", moves=1)
        assert ecash.outstanding_sats() == out, "a funding that never was must not use up the allowance"
        assert not ecash.wallet_dir(f"fund-handle_{count}").exists(), "nor the disk"
        (work / "no_route").unlink()
        for op, sats, real, reason in (
            ("manage_lightning", 1000, "lntbs1000n1pourown", "self-payments"),
            ("manage_bitcoin", 500, "tb1qpoor", "insufficient funds"),
        ):
            token = fails(op, {"amount_sats": sats}, real, reason=reason, moves=1)
            assert registry.lookup(token)[0] == "ok", "a payment that never was must not burn it"
            fails(op, {"amount_sats": sats}, real, token, reason=reason, moves=1)
        os.environ["SPACER_MODE"] = "onchain"
        fails("manage_bitcoin", {"amount_sats": 500}, "tb1qlocked", reason="-13")
        token = fails("manage_bitcoin", {"amount_sats": 500}, "tb1qgone", reason="-25", moves=1)
        assert registry.lookup(token)[0] == "ok"
        (work / "fee").write_text("900001")
        fails("manage_bitcoin", {"amount_sats": 500}, "tb1q", reason="SPACER_MAX_FEE_SATS")
        (work / "fee").write_text("282")
        os.environ["SPACER_MODE"] = "ecash"
        fails("defund_ecash", {"token": "cashuBspent"}, reason="already spent", moves=1)
        assert _look_at is None

        # --- nobody knows: the destination and the sats stay spent ---
        token = unknown("manage_lightning", {"amount_sats": 1000}, "lntbs1000n1phangup",
                        reason="Unavailable")
        assert registry.lookup(token)[0] == "used"
        os.environ["SPACER_MODE"] = "onchain"
        import bitcoin
        bitcoin._PAUSES_S = (0, 0, 0)
        token = unknown("manage_bitcoin", {"amount_sats": 500}, "tb1qhangup", reason="timeout", moves=3)
        assert registry.lookup(token)[0] == "used" and last("action_started")["txid"] == "b" * 64
        os.environ["SPACER_MODE"] = "ecash"
        unknown("defund_ecash", {"token": "cashuBsilence"}, reason="timeout")
        spent = ecash.outstanding_sats()
        (work / "no_coins").touch()
        unknown("fund_ecash", {"amount_sats": 5000}, reason="Mint Error")
        assert ecash.outstanding_sats() == spent + 5002
        assert ecash.wallet_dir(f"fund-handle_{count}").exists(), "its coins can still be fetched"
        fails("fund_ecash", {"amount_sats": 5000}, reason="allowance")
        (work / "no_coins").unlink()

        # --- a payment that was made stays one, whatever fails later --
        payload, token = run("manage_bitcoin", {"amount_sats": 500}, "tb1qtypo")
        assert payload["status"] == "sent", payload
        assert last("manage_bitcoin_executed")["txid"] == "a" * 64
        text = (work / "destinations.yaml").read_text()
        (work / "destinations.yaml").write_text(text.removesuffix("{\n"))
        handle, _ = submit("manage_bitcoin", {"amount_sats": 500}, "tb1q")
        finish_action, timing.finish_action = timing.finish_action, None  # calling it raises
        try:
            execute_due_actions(now=far)
            raise AssertionError("must raise")
        except TypeError:
            timing.finish_action = finish_action
        before = len(lines("moved"))
        assert outcome(handle)["status"] == "sent" and len(lines("moved")) == before
        assert last("action_interrupted") is None and not _outcomes

        # --- our own node decides whether the sats came back ---------
        held, out = int((work / "held").read_text()), ecash.outstanding_sats()
        (work / "mint_lies").touch()
        assert run("defund_ecash", {"token": "cashuBgood"})[0]["status"] == "defunded"
        look()
        assert "has not paid us" in last("ecash_melt_failed")["reason"], last("ecash_melt_failed")
        assert ecash.outstanding_sats() == out
        # They arrive after all, when the wallet has long been empty.
        lied = last("ecash_melt_started")
        (work / "mint_lies").unlink()
        for _ in range(4):
            look()
        assert int((work / "held").read_text()) < 520
        out = ecash.outstanding_sats()
        (work / f"paid-{lied['payment_hash'][4:]}").touch()
        while _look_at is not None:
            look()
        assert ecash.outstanding_sats() == out - lied["amount_sats"], (ecash.outstanding_sats(), out, lied)
        # Paid, but the wallet does not know.
        (work / "no_answer").touch()
        assert run("defund_ecash", {"token": "cashuBgood"})[0]["status"] == "defunded"
        look()
        assert _look_at is None
        assert last("ecash_melt_started")["payment_hash"] not in ecash.expected()
        (work / "no_answer").unlink()
        # Our channels have room for less, and the petitioner does not
        # notice. The rest follows when they have more.
        (work / "inbound").write_text("3000")
        assert run("defund_ecash", {"token": "cashuBgood"})[0]["status"] == "defunded"
        look()
        assert last("ecash_melt_started")["amount_sats"] == 2000
        (work / "inbound").write_text("900")
        look()
        assert "no room" in last("ecash_melt_failed")["reason"]
        (work / "inbound").write_text("30000")
        look()
        assert last("ecash_melt_started")["amount_sats"] > 2800
        while _look_at is not None:
            look()

        really_look_later(10)
        assert 5 < _look_at - time.monotonic() < 11 and _looks == 10
        _look_at = None

        # --- a node or a mint that is not ready: wait, then give up ---
        (work / "node_down").touch()
        handle, token = submit("manage_lightning", {"amount_sats": 1000}, "lntbs1000n1p")
        assert outcome(handle) is None
        assert "refused" in last("action_postponed")["reason"]
        assert timing.pending_action(handle)[0] > time.time()
        _waiting_since[handle] -= _GIVE_UP_S
        execute_due_actions(now=far)
        assert "in time" in last("action_not_sent")["reason"]
        assert registry.lookup(token)[0] == "ok"
        payload, _ = run("defund_ecash", {"token": "cashuBgood"})
        assert payload["status"] == "defunded", "a defund does not need our node"
        look()
        assert "refused" in last("ecash_melt_failed")["reason"]
        (work / "node_down").unlink()
        (work / "mint_down").touch()
        for op, params in (("fund_ecash", {"amount_sats": 1000}), ("defund_ecash", {"token": "cashuB"})):
            handle, _ = submit(op, params)
            assert outcome(handle) is None
            assert "mint" in last("action_postponed")["reason"]
            timing.finish_action(handle, {})
        (work / "mint_down").unlink()

        # --- after a power cut ---------------------------------------
        cut, token = submit("manage_lightning", {"amount_sats": 1000}, "lntbs1000n1p")
        _start(cut, "manage_lightning", timing.pending_action(cut)[2])
        overdue, _ = submit("manage_lightning", {"amount_sats": 1000}, "lntbs1000n1p")
        with state.connect() as conn:
            conn.execute("UPDATE pending_actions SET ready_at = 1")
        before = len(lines("moved"))
        spread_overdue_actions()
        assert timing.due_actions() == [], "overdue actions must get a fresh delay"
        assert outcome(cut) == {"status": "unknown"}
        assert last("action_interrupted") == {"handle": cut, "op": "manage_lightning"}
        assert results.poll(overdue)[1]["status"] == "sent" and len(lines("moved")) == before + 1
        assert registry.lookup(token)[0] == "used"
        # The same for a result that was delivered, but not dropped.
        with state.connect() as conn:
            timing._insert_result(conn, overdue, {"status": "sent"}, "result")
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
        _look_at = None
        start_background_drainer()
        start_background_drainer()  # idempotent
        assert _look_at is not None, "the last run may have left something in the wallet"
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
