"""
LND client access: subprocess wrapper for the deployment's LND
instance via lncli.

Per design-docs/origin/05--2026-05-05-0948-architecture-overview.md §4.3.

Wrapper choice: this module shells out to lncli directly via
subprocess (argv list, no shell). It deliberately does NOT depend
on the test-harness/scripts/lncliA convenience wrapper. That shell
wrapper is testbed-specific (Voltage-hosted Node A on Mutinynet)
and prepends connection flags before exec'ing lncli; the production
arbiter must control the binary path, TLS cert path, macaroon path,
RPC server, and network explicitly so a non-AI reviewer can audit
exactly what executes (§2.1). A reviewer can read this module and
the lncli man page in one sitting; with the shell wrapper they
would need to read the wrapper too and convince themselves the
two layers compose without surprises.

lncli speaks gRPC to lnd under the hood, so "wrapped access over
lncli plus gRPC/REST" reduces here to lncli; the gRPC channel is
already what lncli uses. A future bead can swap to a direct gRPC
client if the binary footprint becomes a constraint, but the
auditability tradeoff currently favors the CLI: lncli's flag
surface is documented and stable, and the argv list this module
constructs is something a reviewer can reproduce by hand.

Hide-secrets discipline (§4.3 + Hide secrets glossary entry):
HTLC-level secrets (preimages, full route, per-hop fee detail) and
channel-state internals stay inside lnd and surface here only as
JSON fields. The privacy gateway is responsible for redacting and
banding those before they cross the AI-facing boundary (§4.1).
This module returns the raw JSON dicts for arbiter-internal use.

Default --private channels (Mitigation map §6, "default --private
channels"): openchannel here passes --private by default. AI-facing
this hides the channel from the petitioner's listchannels view;
world-facing it suppresses the gossip entry so the LN graph does
not learn the new edge. A caller can override to a public channel
by passing private=False, but the default biases toward less
leakage.

The arbiter <-> LND link is on the trusted side of the privacy
boundary, so this module applies no additional anti-cadence or
anti-timing mitigation between itself and lnd. Petitioner-facing
mitigations (action delay, result delay, the privacy gateway's
latency normalization) cover that link in aggregate.

Stdlib only.
"""
import json
import math
import os
import subprocess
from pathlib import Path

import network

# Deployment defaults match §9 (repository layout): next to src/,
# wherever the arbiter is installed. All env-overridable so the test
# harness or a redeployment can point at an alternative install layout
# without editing source.
_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BIN = _ROOT / "bin" / "lncli"
DEFAULT_TLS_CERT = _ROOT / "lnd" / "tls.cert"
DEFAULT_MACAROON = _ROOT / "lnd" / "arbiter.macaroon"
DEFAULT_RPCSERVER = "localhost:10009"

# Hard cap on lncli wall time. lncli is local IPC against a
# long-running lnd; routine RPCs return in milliseconds, but
# payinvoice can take seconds while routes are explored and HTLCs
# settle through the network. 60s covers payinvoice; tighter caps
# (e.g., for read-only RPCs) come from the caller via env override.
# A stall longer than this means lnd is wedged, the network is
# unreachable, or the binary is mis-pointed; in any of those cases
# the caller treats the timeout as a refusal and audit-logs the
# cause. Override via LNCLI_TIMEOUT_S.
DEFAULT_TIMEOUT_S = 60.0

# Fees are chosen so that a transaction confirms in about an hour.
FEE_TARGET_BLOCKS = 6

# What LND says when it refuses a payment before anything has left. The
# first one also stands for the reserve that it keeps for its channels,
# the second means that our macaroon is not for this call.
_REFUSED = (
    "insufficient funds",
    "permission denied",
    "fee preference too low",
    "self-payments not allowed",
    "invoice expired",
)


class LndError(Exception):
    """Raised on any lncli failure: non-zero exit, timeout, binary
    missing, JSON parse failure, or unexpected output shape. The
    dispatch layer catches this at the arbiter-internals boundary,
    audit-logs the cause, and returns the uniform refusal to the
    petitioner. The exception message stays inside the arbiter; it
    never crosses the privacy gateway. stdout is what lncli printed
    before it failed."""

    def __init__(self, message, stdout=""):
        super().__init__(message)
        self.stdout = stdout


class Refused(LndError):
    """LND said no before anything left. So nothing was paid."""


def _bin_path():
    """Resolve the lncli binary. Env override LNCLI_BIN takes
    precedence, else DEFAULT_BIN."""
    return Path(os.environ.get("LNCLI_BIN", DEFAULT_BIN))


def _tls_cert():
    """Resolve the lnd TLS cert path. Env override LNCLI_TLSCERT
    takes precedence, else DEFAULT_TLS_CERT."""
    return Path(os.environ.get("LNCLI_TLSCERT", DEFAULT_TLS_CERT))


def _macaroon():
    """Resolve the path of our macaroon, LND's key for the calls below
    and no others (ops/README.md). Env override LNCLI_MACAROON
    takes precedence, else DEFAULT_MACAROON."""
    return Path(os.environ.get("LNCLI_MACAROON", DEFAULT_MACAROON))


def _rpcserver():
    """Resolve the lnd gRPC endpoint. Env override LNCLI_RPCSERVER
    takes precedence, else DEFAULT_RPCSERVER."""
    return os.environ.get("LNCLI_RPCSERVER", DEFAULT_RPCSERVER)


def _timeout_s():
    """Resolve the per-call wall-time cap. Env override
    LNCLI_TIMEOUT_S takes precedence."""
    return float(os.environ.get("LNCLI_TIMEOUT_S", DEFAULT_TIMEOUT_S))


def _run(*args):
    """Invoke lncli with connection flags prepended; return stdout
    as a string. Raises LndError on any failure.

    Argv-list form (no shell): each argument is passed as a separate
    process argv entry, so AI-reachable string fields (after the
    privacy gateway has resolved them through the recipient address
    registry) flow through without shell-metacharacter expansion.
    Every argv element is stringified explicitly so a numeric amount
    or boolean flag becomes the same exact bytes lncli would receive
    on the command line.

    The four connection flags (--rpcserver, --tlscertpath,
    --macaroonpath, --network) are always prepended in the same
    order. The smoke-test fake script and any human reviewer can
    read this single _run helper and know the entire connection
    surface.
    """
    cmd = [
        str(_bin_path()),
        f"--rpcserver={_rpcserver()}",
        f"--tlscertpath={_tls_cert()}",
        f"--macaroonpath={_macaroon()}",
        f"--network={network.current().name}",
    ] + [str(a) for a in args]
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            encoding="utf-8",
            errors="replace",
            timeout=_timeout_s(),
            check=False,
            # Ctrl-C in the arbiter's terminal goes to the arbiter only.
            # It then waits for this program (executor.py).
            start_new_session=True,
        )
    except subprocess.TimeoutExpired:
        raise LndError(f"lncli timed out after {_timeout_s()}s")
    except FileNotFoundError:
        raise LndError(f"lncli not found at {cmd[0]}")
    if result.returncode != 0:
        # lncli's stderr can mention amounts, pubkeys, payment
        # hashes, or route fragments. We retain it inside the
        # exception so the dispatch layer can audit-log the cause;
        # the petitioner only ever sees the uniform refusal so the
        # string never crosses the privacy gateway. Truncate at
        # 200 chars to discourage any caller from surfacing it
        # verbatim.
        raise LndError(
            f"lncli exited {result.returncode}: "
            f"{result.stderr.strip()[:200]}",
            result.stdout,
        )
    return result.stdout


def _run_json(*args):
    """Invoke lncli and parse stdout as JSON. lncli emits JSON for
    its standard RPC outputs; this is the normal path."""
    out = _run(*args)
    try:
        return json.loads(out)
    except ValueError:
        raise LndError("lncli output was not valid JSON")


def _run_payment(*args):
    """The same for a call that moves money. Raises Refused if LND said
    no at once."""
    try:
        return _run_json(*args)
    except LndError as e:
        if any(text in str(e) for text in _REFUSED):
            raise Refused(str(e), e.stdout) from None
        raise


# Read-only RPCs. These return precise values; the gateway bands
# and aggregates them on the way out (§4.1).

def getinfo():
    """Return lnd node status as a dict: identity_pubkey, alias,
    block_height, synced_to_chain, synced_to_graph,
    num_active_channels, and the rest of lnd's standard fields. The
    gateway redacts and bands fields before sending to the
    petitioner; this function returns the raw dict for
    arbiter-internal use (e.g., the timing layer's pre-flight check
    that the node is synced before a queued action becomes due)."""
    return _run_json("getinfo")


def walletbalance():
    """Return lnd's on-chain wallet balance dict: total_balance,
    confirmed_balance, unconfirmed_balance, and per-account
    breakdowns. lncli emits the satoshi values as decimal strings
    of integers ('100000'); we return them unchanged so the
    gateway's banding sees integer-precision input and the arbiter
    never round-trips through float."""
    return _run_json("walletbalance")


def capacity_sats():
    """The size of all our open channels together. It changes only when a
    channel opens or closes. The sum of both sides' balances does not do
    for that: sats in a payment that is on its way are in neither."""
    return sum(int(c["capacity"]) for c in _run_json("listchannels")["channels"])


def receivable_sats():
    """The most that our active channels could receive right now. The
    peer must keep a reserve in each of them, about 1 %."""
    channels = _run_json("listchannels", "--active_only")["channels"]
    return sum(
        max(0, int(c["remote_balance"]) - int(c["remote_constraints"]["chan_reserve_sat"]))
        for c in channels
    )


def not_ready(channels):
    """Why no payment may start right now, or None if one may. Raises
    LndError if the node does not answer at all. channels says whether
    the payment needs a Lightning channel: after a restart it takes LND
    a while to reach its peers again."""
    info = getinfo()
    ours = network.current()
    networks = [c.get("network") for c in info.get("chains") or []]
    if not networks or any(n not in ours.node_names for n in networks):
        return f"the node is on {networks}, not {ours.name}"
    if not info.get("synced_to_chain"):
        return "the node is still catching up with the chain"
    if channels and not info.get("num_active_channels"):
        return "no channel is active"
    return None


def estimatefee(address, amount_sat):
    """What sending amount_sat to address would cost right now: (fee in
    sats, fee rate in sat/vB). Nothing is sent. Raises LndError if the
    wallet cannot pay the amount plus the fee.

    LND cuts the decimals off the rate that it shows, and sendcoins()
    takes whole numbers only. What was cut off can be the difference
    between relayed and not, so the rate here is one higher."""
    out = _run_json(
        "estimatefee",
        f"--conf_target={FEE_TARGET_BLOCKS}",
        json.dumps({address: int(amount_sat)}),
    )
    shown = int(out["sat_per_vbyte"])
    return math.ceil(int(out["fee_sat"]) * (shown + 1) / max(1, shown)), shown + 1


def paidfee(txid):
    """The fee in sats that an on-chain payment of our own really cost.
    LND chooses the coins anew when it sends, so that can differ from
    what estimatefee() said."""
    for tx in _run_json("listchaintxns")["transactions"]:
        if tx["tx_hash"] == txid:
            return int(tx["total_fees"])
    raise LndError(f"LND does not know the transaction {txid}")


def decodepayreq(payment_request):
    """Read a BOLT-11 invoice without paying it. The caller needs
    num_msat (what it really asks for), timestamp and expiry (both in
    seconds) and payment_hash (what to look for after a crash)."""
    return _run_json("decodepayreq", f"--pay_req={payment_request}")


def lookupinvoice(payment_hash):
    """What this node knows about an invoice of its own. state is
    SETTLED once the sats are here, and amt_paid_sat says how many."""
    return _run_json("lookupinvoice", payment_hash)


# State-changing RPCs. These are gated by the recipient address
# registry upstream in the gateway: the gateway resolves the
# petitioner's recipient_token to a real destination before dispatch
# reaches this module, so the destination arg is always
# operator-approved by construction (§4.7).
#
# Refused means that nothing was sent. Any other LndError does not
# prove that: the answer can get lost after the payment. The caller
# must not pay again.

def sendcoins(address, amount_sat, sat_per_vbyte, label):
    """Send amount_sat satoshis on-chain to address. Returns the
    txid (64-char lowercase hex) extracted from lncli's JSON
    response.

    lnd performs the entire on-chain transaction lifecycle
    internally: coin selection from the wallet's UTXOs,
    change-address derivation, signing, and broadcast. The only
    return value is a single txid.

    Per §4.3 and the Hide secrets glossary entry, this matches the
    arbiter's discipline at the lnd boundary: the change address,
    the selected UTXO set, and the signed tx body never reach this
    module's caller, so they cannot leak through the privacy
    gateway.

    Caller responsibility:
    - address is the **real** Bitcoin address, already resolved
      from the petitioner's token by the recipient address registry
      (sp-77lxs.13; §4.7 - the registry IS the destination gate).
      The AI never reaches this function directly: an inbound
      state-changing call goes through the gateway's recipient-
      token resolution against the registry and the timing layer's
      action-delay queue before the executor calls into here.
    - amount_sat is an integer number of satoshis. Pass an int (or
      a string of digits); never a Python float. lncli's --amt
      takes integer satoshis, so float values would either be
      rejected or silently truncated.
    - sat_per_vbyte is the rate estimatefee() returned, after the
      caller checked its fee.
    - label stays in our own wallet. `lncli listchaintxns` shows it, so
      a send whose answer got lost can be found again.
    """
    out = _run_payment(
        "sendcoins",
        f"--addr={address}",
        f"--amt={amount_sat}",
        f"--sat_per_vbyte={sat_per_vbyte}",
        f"--label={label}",
    )
    txid = (out.get("txid") or "").strip()
    if len(txid) != 64 or any(c not in "0123456789abcdef" for c in txid):
        raise LndError(f"unexpected sendcoins output: {out!r}")
    return txid


def payinvoice(payment_request, fee_limit_sat):
    """Pay a BOLT-11 invoice, for at most fee_limit_sat in routing
    fees. Returns the lncli payinvoice JSON dict (status,
    payment_preimage, payment_hash, value_msat, fee_msat,
    failure_reason, htlcs, ...).

    status SUCCEEDED means paid. FAILED means that LND gave up and
    nothing was paid; lncli then exits non-zero, but still prints the
    dict. Anything else means that nobody knows yet.

    --timeout stops the search for a route after half of our own
    waiting time, so that LND can report a failure before we stop
    listening.

    -f (force) suppresses lncli's interactive y/N confirmation
    prompt. Without it lncli would block on stdin for a
    confirmation; the arbiter has no operator at the lncli stdin
    (the operator-facing channel is the directly-attached console,
    not lncli), so we always pass -f.

    --json is REQUIRED: lncli payinvoice's DEFAULT output is a
    human-readable status table, not JSON (verified against
    lnd 0.20.0-beta at sp-uy29gy - the assumed-JSON wrapper failed
    here on the first live payment). --json prints the final payment
    as a single JSON object; without --inflight_updates it emits only
    that final object, so _run_json parses it directly. The result's
    `status` is SUCCEEDED on success and `fee_msat` carries the routing
    fee (operator cost, doc 07 §10.4).

    Caller responsibility:
    - payment_request is the BOLT-11 invoice string the petitioner
      supplied. Per §4.7's recipient address registry, BOLT-11
      invoices that are too long to retype reliably enter via a
      registry pseudonym; the gateway resolves the token to the
      real invoice before this function is called.
    """
    try:
        return _run_payment(
            "payinvoice", "-f", "--json",
            f"--fee_limit={int(fee_limit_sat)}",
            f"--timeout={max(1, int(_timeout_s() / 2))}s",
            f"--pay_req={payment_request}",
        )
    except LndError as e:
        try:
            return json.loads(e.stdout)
        except ValueError:
            raise e


def addinvoice(amount_sat):
    """Create a BOLT-11 invoice on this node for amount_sat satoshis.
    Returns (payment_request, payment_hash): the `lntbs...`/`lnbc...`
    bolt11, and what lookupinvoice() needs.

    This is the defund melt target (doc 07 §3): the eCash executor
    swap-claims a token at the pinned mint, then melts the proofs to
    pay a *fresh* invoice from our own LND node, so the value lands
    back in the operator's Lightning wallet. The mint pays this
    invoice; receiving it requires inbound channel liquidity, which a
    prior fund leg creates by pushing local balance outward over the
    same channel (doc 07 §3 double-spend / liquidity notes).

    Caller responsibility:
    - amount_sat is an integer number of satoshis. lncli's --amt takes
      integer sats, so pass an int (or a string of digits), never a
      float.

    No memo: it would be part of the invoice, and the mint would read
    it. --private puts a hint into the invoice that lets the mint find
    our unannounced channels (openchannel's default); without it the
    mint finds no route to us."""
    out = _run_json("addinvoice", f"--amt={int(amount_sat)}", "--private")
    payment_request = (out.get("payment_request") or "").strip()
    payment_hash = (out.get("r_hash") or "").strip()
    # A bolt11 is never empty; signet/mainnet invoices both start with
    # the human-readable "ln" prefix. Shape-check defensively, mirroring
    # sendcoins' txid validation, so a malformed lncli response fails
    # loudly at the boundary rather than melting against a junk target.
    if not payment_request.startswith("ln") or not payment_hash:
        raise LndError(f"unexpected addinvoice output: {out!r}")
    return payment_request, payment_hash


def openchannel(node_pubkey, local_amount_sat, private=True):
    """Open a Lightning channel to node_pubkey, funding
    local_amount_sat satoshis from this node's on-chain wallet.
    Returns the lncli openchannel JSON dict (funding_txid,
    output_index).

    private defaults to True per Mitigation map §6 ("default
    --private channels"). This passes lncli's --private flag,
    which sets the channel's announce_channel=False at funding
    time. AI-facing this hides the channel from the petitioner's
    listchannels view; world-facing it suppresses the gossip entry
    so the LN graph does not learn the new edge. A caller can
    override to a public channel by passing private=False, but the
    default biases toward less leakage and a reviewer reading this
    module sees that bias in one place.

    Caller responsibility:
    - node_pubkey is the **real** counterparty pubkey, already
      resolved from any petitioner-facing token by the registry /
      gateway. lncli requires the peer to already be connected
      (`lncli connect`); peer connection is not handled here and
      is part of operator-side setup before the channel-open call
      reaches the arbiter.
    - local_amount_sat is an integer number of satoshis.
    """
    args = [
        "openchannel",
        f"--node_key={node_pubkey}",
        f"--local_amt={local_amount_sat}",
    ]
    if private:
        args.append("--private")
    return _run_json(*args)


if __name__ == "__main__":
    # Smoke test: a fake lncli script lets us exercise argv
    # construction, JSON parsing, --private default behavior, and
    # error paths without a live lnd. The fake is invoked through
    # the same subprocess.run / argv path as the real binary, so we
    # cover the full stack except lnd itself. Live lnd coverage
    # lands in the end-to-end validation (sp-77lxs.15).
    import shutil
    import sys
    import tempfile

    work = Path(tempfile.mkdtemp(prefix="arbiter-lnd-smoke-"))
    fake = work / "lncli"
    argv_log = work / "argv.log"
    # The fake echoes its full argv (including connection flags) to
    # a side file so the test can assert exact arg propagation,
    # then dispatches a canned reply per the first non-flag arg.
    # The connection-flag-stripping loop mirrors what _run prepends:
    # all four flags are dropped before the dispatch case picks the
    # RPC name.
    fake.write_text(
        f"""#!/bin/sh
# Fake lncli for arbiter/src/lnd.py smoke test.
echo "$@" >> {argv_log}
while [ $# -gt 0 ]; do
  case "$1" in
    --rpcserver=*|--tlscertpath=*|--macaroonpath=*|--network=*) shift;;
    *) break;;
  esac
done
case "$1" in
  getinfo)
    printf '{{"identity_pubkey":"02abc","alias":"node-A","synced_to_chain":true,"block_height":42,"num_active_channels":0,"chains":[{{"chain":"bitcoin","network":"signet"}}]}}'
    ;;
  walletbalance)
    printf '{{"total_balance":"100000","confirmed_balance":"100000","unconfirmed_balance":"0"}}'
    ;;
  listchannels)
    printf '{{"channels":[{{"capacity":"60000","remote_balance":"30000","remote_constraints":{{"chan_reserve_sat":"1000"}}}}'
    [ "$2" = --active_only ] || printf ',{{"capacity":"20000"}}'
    printf ',{{"capacity":"3000","remote_balance":"200","remote_constraints":{{"chan_reserve_sat":"1000"}}}}]}}'
    ;;
  sendcoins)
    case "$*" in
      *poor*) echo "[lncli] rpc error: code = Unknown desc = insufficient funds available to construct transaction" >&2; exit 1;;
      *lost*) echo "[lncli] rpc error: code = Unavailable" >&2; exit 1;;
      *notallowed*) echo "[lncli] rpc error: code = Unknown desc = permission denied" >&2; exit 1;;
    esac
    printf '{{"txid":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}'
    ;;
  listchaintxns)
    printf '{{"transactions":[{{"tx_hash":"ff","total_fees":"1"}},'
    printf '{{"tx_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","total_fees":"430"}}]}}'
    ;;
  estimatefee)
    printf '{{"fee_sat":"283","feerate_sat_per_byte":"2","sat_per_vbyte":"2"}}'
    ;;
  decodepayreq)
    printf '{{"num_msat":"1000000","timestamp":"1700000000","expiry":"3600","payment_hash":"ab"}}'
    ;;
  payinvoice)
    case "$*" in
      *noroute*)
        printf '{{"status":"FAILED","failure_reason":"FAILURE_REASON_NO_ROUTE"}}'
        echo "[lncli] FAILED" >&2
        exit 1
        ;;
      *hangup*)
        echo "[lncli] rpc error: code = Unavailable" >&2
        exit 1
        ;;
      *ourown*)
        echo "[lncli] rpc error: code = Unknown desc = self-payments not allowed" >&2
        exit 1
        ;;
    esac
    printf '{{"status":"SUCCEEDED","payment_preimage":"deadbeef","fee_msat":"1000"}}'
    ;;
  lookupinvoice)
    printf '{{"state":"SETTLED","amt_paid_sat":"5000"}}'
    ;;
  addinvoice)
    printf '{{"r_hash":"6e1d","payment_request":"lntbs50u1pexampleinvoice","add_index":"7"}}'
    ;;
  openchannel)
    printf '{{"funding_txid":"abc","output_index":0}}'
    ;;
  failboom)
    echo "node not synced" >&2
    exit 1
    ;;
  notjson)
    printf '<<<not json>>>'
    ;;
  slow)
    sleep 5
    ;;
  *)
    echo "unknown rpc: $1" >&2
    exit 64
    ;;
esac
"""
    )
    fake.chmod(0o755)
    os.environ["LNCLI_BIN"] = str(fake)
    os.environ["LNCLI_TLSCERT"] = str(work / "tls.cert")
    os.environ["LNCLI_MACAROON"] = str(work / "admin.macaroon")
    os.environ["LNCLI_RPCSERVER"] = "fake:10009"

    try:
        # Read-only round-trips.
        info = getinfo()
        assert info["identity_pubkey"] == "02abc", info
        assert info["synced_to_chain"] is True, info

        wbal = walletbalance()
        assert wbal["confirmed_balance"] == "100000", wbal

        assert capacity_sats() == 83000, "also of a channel whose peer is away"
        assert receivable_sats() == 29000, "without the reserves"

        # Ready only on the configured network, and for Lightning only
        # with a channel.
        assert not_ready(channels=False) is None
        assert "channel" in not_ready(channels=True)
        os.environ["SPACER_NETWORK"] = "mainnet"
        assert "signet" in not_ready(channels=False)
        del os.environ["SPACER_NETWORK"]

        # The fee, and then a send at exactly that rate. LND showed 2,
        # which can be anything below 3.
        good_addr = "tb1qexampleaddressexampleaddressexample0"
        good_amt = 50000
        assert estimatefee(good_addr, good_amt) == (425, 3)
        txid = sendcoins(good_addr, good_amt, 3, "handle1")
        assert txid == "0123456789abcdef" * 4, txid
        assert "--sat_per_vbyte=3 --label=handle1" in argv_log.read_text()
        assert paidfee(txid) == 430

        # A refusal is not the same as an answer that got lost.
        for call, expected in (
            (lambda: sendcoins("poor", good_amt, 3, "h"), Refused),
            (lambda: sendcoins("lost", good_amt, 3, "h"), LndError),
            (lambda: sendcoins("notallowed", good_amt, 3, "h"), Refused),
            (lambda: payinvoice("lntb1pourown", 10), Refused),
            (lambda: payinvoice("lntb1phangup", 10), LndError),
        ):
            try:
                call()
                raise AssertionError("must raise")
            except LndError as e:
                assert type(e) is expected, e

        # Pay invoice surfaces the JSON dict; status is preserved, also
        # when lncli exits non-zero because the payment failed.
        assert decodepayreq("lntb1pexampleinvoice")["num_msat"] == "1000000"
        pay = payinvoice("lntb1pexampleinvoice", 10)
        assert pay["status"] == "SUCCEEDED", pay
        assert pay["payment_preimage"] == "deadbeef", pay
        assert "--fee_limit=10 --timeout=30s" in argv_log.read_text()
        assert payinvoice("lntb1pnoroute", 10)["status"] == "FAILED"

        # An invoice of our own, and whether it was paid. The mint reads
        # the invoice: it must not carry a note.
        invoice = addinvoice(5000)
        assert invoice == ("lntbs50u1pexampleinvoice", "6e1d"), invoice
        assert lookupinvoice("6e1d")["state"] == "SETTLED"
        argv = argv_log.read_text()
        assert "addinvoice --amt=5000 --private" in argv, argv
        assert "memo" not in argv, argv

        # Open channel: --private must be passed by default.
        chan = openchannel("02deadbeef", 100000)
        assert chan["funding_txid"] == "abc", chan
        argv = argv_log.read_text()
        last_open = [
            ln for ln in argv.splitlines() if "openchannel" in ln
        ][-1]
        assert "--private" in last_open, last_open

        # Open channel with private=False omits --private. Verifies
        # the override path; the default-private behavior above is
        # what the mitigation map relies on.
        chan_pub = openchannel("02deadbeef", 100000, private=False)
        assert chan_pub["funding_txid"] == "abc", chan_pub
        last_open_pub = [
            ln for ln in argv_log.read_text().splitlines()
            if "openchannel" in ln
        ][-1]
        assert "--private" not in last_open_pub, last_open_pub

        # Non-zero exit becomes LndError. The stderr fragment is
        # captured for audit but truncated to discourage echoing.
        raised = False
        try:
            _run("failboom")
        except LndError as e:
            raised = "exited 1" in str(e)
        assert raised, "non-zero exit must raise"

        # Malformed JSON becomes LndError.
        raised = False
        try:
            _run_json("notjson")
        except LndError:
            raised = True
        assert raised, "bad JSON must raise"

        # sendcoins shape-checks the returned txid; build a second
        # fake that returns a bogus txid so we exercise the shape
        # check rather than the happy path.
        fake2 = work / "lncli-bogus"
        fake2.write_text(
            "#!/bin/sh\n"
            "while [ $# -gt 0 ]; do\n"
            "  case \"$1\" in\n"
            "    --rpcserver=*|--tlscertpath=*|--macaroonpath=*|--network=*) shift;;\n"
            "    *) break;;\n"
            "  esac\n"
            "done\n"
            "case \"$1\" in\n"
            "  sendcoins) printf '{\"txid\":\"not_a_real_txid\"}';;\n"
            "  *) exit 64;;\n"
            "esac\n"
        )
        fake2.chmod(0o755)
        os.environ["LNCLI_BIN"] = str(fake2)
        raised = False
        try:
            sendcoins(good_addr, good_amt, 2, "handle1")
        except LndError as e:
            raised = "unexpected sendcoins output" in str(e)
        assert raised, "malformed txid output must raise"
        os.environ["LNCLI_BIN"] = str(fake)

        # Timeout: the fake sleeps 5s; the cap is 1s.
        os.environ["LNCLI_TIMEOUT_S"] = "1"
        raised = False
        try:
            _run("slow")
        except LndError as e:
            raised = "timed out" in str(e)
        assert raised, "timeout must raise"

        # Missing binary: a clean error rather than an OSError leak.
        os.environ["LNCLI_BIN"] = "/nonexistent/path/lncli"
        raised = False
        try:
            _run("getinfo")
        except LndError as e:
            raised = "not found" in str(e)
        assert raised, "missing binary must raise"
        os.environ["LNCLI_BIN"] = str(fake)

        # Argv assertion: connection flags are present and downstream
        # args propagate without shell expansion.
        argv = argv_log.read_text()
        assert "--rpcserver=fake:10009" in argv, argv
        assert "--tlscertpath=" in argv, argv
        assert "--macaroonpath=" in argv, argv
        assert "--network=signet" in argv, argv
        assert "getinfo" in argv, argv
        assert f"--addr={good_addr}" in argv, argv
        assert f"--amt={good_amt}" in argv, argv

        print(f"OK: lncli wrapper round-trips at {work}")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    sys.exit(0)
