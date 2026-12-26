"""
Bitcoin client access: subprocess wrapper for the locally self-hosted
bitcoind under arbiter/bitcoin/.

Per design-docs/origin/05--2026-05-05-0948-architecture-overview.md §4.2.

Wrapper choice: this module shells out to the bitcoin-cli binary
directly via subprocess (argv list, no shell). It deliberately does
NOT depend on the test-harness/scripts/btccli convenience wrapper.
That shell wrapper is for human use at the arbiter console; it
prepends -datadir and execs bitcoin-cli, but it adds a layer of
shell-quoting and PATH resolution between the audited Python code
and the binary call. The production arbiter must control the binary
path, datadir, and argv list explicitly so a non-AI reviewer can
audit exactly what executes (§2.1). A reviewer can read this module
and the bitcoin-cli man page in one sitting; with the shell wrapper
they would need to read the wrapper too and convince themselves the
two layers compose without surprises.

Hide-secrets discipline (§4.2 + Hide secrets glossary entry): coin
selection and signing happen inside bitcoind itself. The send path
here is sendtoaddress, which runs build / sign / broadcast as one
RPC and returns only the resulting txid. Descriptors, change
addresses, the selected UTXO set, and any PSBT bitcoind constructs
during signing never reach this module's caller, so they cannot
leak through the privacy gateway downstream.

Read-only return values (chain info, balance) DO surface here as
plain dicts and Decimals; the privacy gateway is responsible for
banding and aggregating those before they cross the AI-facing
boundary (§4.1: filtering lives in the gateway, not here).

The arbiter <-> bitcoind link is on the trusted side of the privacy
boundary, so this module applies no additional anti-cadence or
anti-timing mitigation between itself and bitcoind. Petitioner-
facing mitigations (action delay, result delay, the privacy
gateway's latency normalization) cover that link in aggregate.

Stdlib only.
"""
import json
import os
import subprocess
from decimal import ROUND_CEILING, Decimal
from pathlib import Path

import network

# Deployment defaults match §9 (repository layout): next to src/,
# wherever the arbiter is installed. Both are env-overridable so the
# test harness can point at an alternative install layout without
# editing source.
_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BIN = _ROOT / "bin" / "bitcoin-cli"
DEFAULT_DATADIR = _ROOT / "bitcoin"

# Hard cap on bitcoin-cli wall time. The binary is local IPC against
# a long-running bitcoind; routine RPCs return in milliseconds. A
# stall longer than this means bitcoind is wedged, in initial block
# download, or the binary is mis-pointed; in any of those cases the
# caller (gateway dispatch) treats the timeout as a refusal and
# audit-logs the cause. Override via BITCOIN_CLI_TIMEOUT_S for slow
# IBD scenarios.
DEFAULT_TIMEOUT_S = 30.0

# Fees are chosen so that a transaction confirms in about an hour.
FEE_TARGET_BLOCKS = 6
# In sat/vB. The node's estimates go lower, but its wallet refuses to
# send for less (-mintxfee).
LOWEST_FEE_RATE = Decimal(1)

_SATS_PER_BTC = 100_000_000

# bitcoin-cli's exit codes for a send that the wallet refused: not
# enough money or no usable fee (6), wallet locked (13).
_REFUSED = (6, 13)


class BitcoinError(Exception):
    """Raised on any bitcoin-cli failure: non-zero exit, timeout,
    binary missing, JSON parse failure, or unexpected output shape.
    The dispatch layer catches this at the arbiter-internals
    boundary, audit-logs the cause, and returns the uniform refusal
    to the petitioner. The exception message stays inside the
    arbiter; it never crosses the privacy gateway. exit_code is
    bitcoin-cli's, if it ran."""

    def __init__(self, message, exit_code=None):
        super().__init__(message)
        self.exit_code = exit_code


class Refused(BitcoinError):
    """The wallet said no before it made a transaction. So nothing was
    sent."""


def _bin_path():
    """Resolve the bitcoin-cli binary. Env override BITCOIN_CLI_BIN
    takes precedence, else DEFAULT_BIN."""
    return Path(os.environ.get("BITCOIN_CLI_BIN", DEFAULT_BIN))


def _datadir():
    """Resolve the bitcoind datadir. Env override BITCOIN_DATADIR
    takes precedence, else DEFAULT_DATADIR."""
    return Path(os.environ.get("BITCOIN_DATADIR", DEFAULT_DATADIR))


def _timeout_s():
    """Resolve the per-call wall-time cap. Env override
    BITCOIN_CLI_TIMEOUT_S takes precedence."""
    return float(os.environ.get("BITCOIN_CLI_TIMEOUT_S", DEFAULT_TIMEOUT_S))


def _run(*args):
    """Invoke bitcoin-cli with -datadir prepended; return stdout as
    a string. Raises BitcoinError on any failure.

    Argv-list form (no shell): each argument is passed as a separate
    process argv entry, so AI-reachable string fields (after the
    privacy gateway has resolved them through the recipient address
    registry) flow through without shell-metacharacter expansion.
    Every argv element is stringified explicitly so a numeric amount
    or boolean flag becomes the same exact bytes bitcoin-cli would
    receive on the command line.
    """
    cmd = [str(_bin_path()), f"-datadir={_datadir()}"] + [str(a) for a in args]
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
        raise BitcoinError(f"bitcoin-cli timed out after {_timeout_s()}s")
    except FileNotFoundError:
        raise BitcoinError(f"bitcoin-cli not found at {cmd[0]}")
    if result.returncode != 0:
        # bitcoin-cli's stderr can mention amounts, txids, or
        # descriptor fragments. We retain it inside the exception
        # so the dispatch layer can audit-log the cause; the
        # petitioner only ever sees the uniform refusal so the
        # string never crosses the privacy gateway. Truncate at
        # 200 chars to discourage any caller from surfacing it
        # verbatim.
        raise BitcoinError(
            f"bitcoin-cli exited {result.returncode}: "
            f"{result.stderr.strip()[:200]}",
            result.returncode,
        )
    return result.stdout


def _run_json(*args):
    """Invoke bitcoin-cli and parse stdout as JSON. Most non-trivial
    RPCs return JSON objects; this is the standard path. Amounts stay
    exact: Decimal, never float."""
    out = _run(*args)
    try:
        return json.loads(out, parse_float=Decimal)
    except ValueError:
        raise BitcoinError("bitcoin-cli output was not valid JSON")


# Read-only RPCs. These return precise values; the gateway bands and
# aggregates them on the way out.

def getblockchaininfo():
    """Return bitcoind chain status as a dict: chain (network name),
    blocks (best block height), initialblockdownload, and the rest
    of bitcoind's standard fields. The gateway redacts and bands
    fields before sending to the petitioner; this function returns
    the raw dict for arbiter-internal use."""
    return _run_json("getblockchaininfo")


def getbalance():
    """Return the wallet's spendable balance as a Decimal in BTC. The
    change of our own unconfirmed payments counts, unconfirmed payments
    from others do not. Without the change, every payment would make the
    balance drop by the size of the coin that it used, until the next
    block - and the petitioner would see that.

    bitcoin-cli's getbalance prints a JSON-encoded number ("0.001").
    We parse via Decimal rather than float to preserve satoshi
    precision; 1 sat = 1e-8 BTC, which is at the edge of float64
    representable values, and float -> str round-trip can shift the
    value by a sat in adversarial cases.

    The gateway bands this value before exposing it to the
    petitioner; this function returns the precise balance for
    arbiter-internal use (e.g., the timing layer's pre-flight
    check that the wallet can fund a pending action before it
    becomes due).
    """
    out = _run("getbalance").strip()
    try:
        return Decimal(out)
    except Exception:
        raise BitcoinError(f"could not parse getbalance output: {out!r}")


def not_ready():
    """Why no payment may start right now, or None if one may. Raises
    BitcoinError if the node does not answer at all."""
    info = getblockchaininfo()
    if info.get("chain") not in network.current().node_names:
        return f"the node is on {info.get('chain')!r}, not {network.current().name}"
    if info.get("initialblockdownload"):
        return "the node is still downloading blocks"
    if _feerate() is None:
        return "the node has no fee estimate yet"
    return None


def _feerate():
    """The node's fee estimate in BTC per 1000 vB. None for some blocks
    after it was off for days."""
    return _run_json("estimatesmartfee", FEE_TARGET_BLOCKS).get("feerate")


def _btc(amount_sats):
    """12_345 sats -> "0.00012345", in integer arithmetic. bitcoin-cli
    takes BTC, and a Python float would lose satoshis."""
    sats = int(amount_sats)
    return "{}.{:08d}".format(sats // _SATS_PER_BTC, sats % _SATS_PER_BTC)


def estimatefee(address, amount_sats):
    """What sending amount_sats to address would cost right now:
    (fee in sats, fee rate in sat/vB). Nothing is sent, signed or
    reserved. Raises BitcoinError if the wallet cannot pay the amount
    plus the fee, or if the node has no fee estimate yet.

    walletcreatefundedpsbt also returns a PSBT with our coins in it;
    only its fee leaves this function."""
    feerate = _feerate()
    if feerate is None:
        raise BitcoinError("the node has no fee estimate yet")
    # BTC per 1000 vB -> sat/vB, rounded up to the three decimals that
    # bitcoin-cli accepts.
    rate = (feerate * _SATS_PER_BTC / 1000).quantize(Decimal("0.001"), ROUND_CEILING)
    rate = max(rate, LOWEST_FEE_RATE)
    draft = _run_json(
        "walletcreatefundedpsbt",
        "[]",
        json.dumps([{address: _btc(amount_sats)}]),
        0,
        json.dumps({"fee_rate": str(rate)}),
    )
    return int(draft["fee"] * _SATS_PER_BTC), rate


# State-changing RPCs. These are gated by the recipient address
# registry upstream in the gateway: the gateway resolves the
# petitioner's recipient_token to a real address before dispatch
# reaches this module, so the address arg is always operator-approved
# by construction (§4.7).

def sendtoaddress(address, amount_sats, sat_per_vbyte, comment):
    """Send amount_sats to address. Returns the txid (64-char hex).

    bitcoind performs the entire transaction lifecycle internally:
    coin selection from the wallet's UTXO set, change-address
    derivation, signing with the wallet's keys, and broadcast to
    the P2P network. The only return value is a single txid.

    Per §4.2 and the Hide secrets glossary entry, this matches the
    arbiter's discipline at the bitcoind boundary: the PSBT, the
    descriptor, the change address, and the selected UTXO set that
    bitcoind constructs during signing never reach this module's
    caller, so they cannot leak through the privacy gateway. A
    reviewer can confirm by reading bitcoin-cli's man page that
    sendtoaddress's return shape is just a txid string.

    Caller responsibility:
    - address is the **real** Bitcoin address, already resolved
      from the petitioner's token by the recipient address
      registry (sp-77lxs.13; §4.7 - the registry IS the
      destination gate). The AI never reaches this function
      directly: an inbound state-changing call goes through the
      gateway's recipient-token resolution against the registry
      and the timing layer's action-delay queue before the
      executor calls into here.
    - amount_sats is an integer number of satoshis.
    - sat_per_vbyte is the rate estimatefee() returned, after the
      caller checked its fee. Without it the wallet would pick a rate
      of its own, up to 0.1 BTC per transaction.
    - comment stays in our own wallet. `bitcoin-cli listtransactions`
      shows it, so a send whose answer got lost can be found again.

    Refused means that nothing was sent. Any other BitcoinError does
    not prove that: the answer can get lost after the broadcast. The
    caller must not send again.
    """
    try:
        txid = _run(
            "-named", "sendtoaddress",
            f"address={address}",
            f"amount={_btc(amount_sats)}",
            f"fee_rate={sat_per_vbyte}",
            f"comment={comment}",
        ).strip()
    except BitcoinError as e:
        if e.exit_code in _REFUSED:
            raise Refused(str(e), e.exit_code) from None
        raise
    # Defense-in-depth shape check: bitcoin-cli should print exactly
    # the txid (64 lowercase hex chars). Any deviation means we got
    # a different output and a downstream caller would mis-audit.
    if len(txid) != 64 or any(c not in "0123456789abcdef" for c in txid):
        raise BitcoinError(f"unexpected sendtoaddress output: {txid!r}")
    return txid


def paidfee(txid):
    """The fee in sats that a payment of our own really cost. The wallet
    chooses the coins anew when it sends, so that can differ from what
    estimatefee() said."""
    return int(-_run_json("gettransaction", txid)["fee"] * _SATS_PER_BTC)


if __name__ == "__main__":
    # Smoke test: a fake bitcoin-cli script lets us exercise argv
    # construction, JSON parsing, and error paths without a live
    # bitcoind. The fake is invoked through the same subprocess.run
    # / argv path as the real binary, so we cover the full stack
    # except bitcoind itself. Live bitcoind coverage lands in the
    # end-to-end validation (sp-77lxs.15).
    import shutil
    import sys
    import tempfile

    work = Path(tempfile.mkdtemp(prefix="arbiter-bitcoin-smoke-"))
    fake = work / "bitcoin-cli"
    argv_log = work / "argv.log"
    # The fake echoes its full argv (including -datadir=) to a side
    # file so the test can assert exact arg propagation, then
    # dispatches a canned reply per the first non-flag arg.
    fake.write_text(
        f"""#!/bin/sh
# Fake bitcoin-cli for arbiter/src/bitcoin.py smoke test.
echo "$@" >> {argv_log}
# Drop the -datadir= flag (always first per _run).
case "$1" in -datadir=*) shift;; esac
case "$1" in
  getblockchaininfo)
    printf '{{"chain":"signet","blocks":42,"initialblockdownload":false}}'
    ;;
  getbalance)
    printf '0.00100000'
    ;;
  estimatesmartfee)
    cat {work}/feerate
    ;;
  walletcreatefundedpsbt)
    printf '{{"psbt":"cHNidP8BA","fee":0.00000283,"changepos":1}}'
    ;;
  -named)
    [ -e {work}/exit_code ] && {{ echo "error message:" >&2; exit "$(cat {work}/exit_code)"; }}
    printf '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
    ;;
  gettransaction)
    printf '{{"amount":-0.00050000,"fee":-0.00000291,"txid":"%s"}}' "$2"
    ;;
  failboom)
    echo "wallet is locked" >&2
    exit 1
    ;;
  notjson)
    printf '<<<not json>>>'
    ;;
  badtxid)
    printf 'not_a_real_txid'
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
    (work / "feerate").write_text('{"feerate":0.00002001,"blocks":6}')
    os.environ["BITCOIN_CLI_BIN"] = str(fake)
    os.environ["BITCOIN_DATADIR"] = str(work)

    try:
        # Read-only round-trip.
        info = getblockchaininfo()
        assert info == {
            "chain": "signet",
            "blocks": 42,
            "initialblockdownload": False,
        }, info

        # Balance returns Decimal at full precision.
        bal = getbalance()
        assert bal == Decimal("0.00100000"), bal
        assert isinstance(bal, Decimal)

        # Amounts are exact decimal strings, never floats.
        assert _btc(12_345) == "0.00012345"
        assert _btc(250_000_001) == "2.50000001"

        # The fee, in sats, and the rate that it was computed with.
        good_addr = "tb1qexampleaddressexampleaddressexample0"
        fee_sats, rate = estimatefee(good_addr, 50_000)
        assert (fee_sats, str(rate)) == (283, "2.001"), (fee_sats, rate)

        # Send returns the txid; the argv check is at the end.
        txid = sendtoaddress(good_addr, 50_000, rate, "handle1")
        assert txid == "0123456789abcdef" * 4, txid
        assert paidfee(txid) == 291

        # A refusal is not the same as an answer that got lost.
        for code, expected in ((6, Refused), (13, Refused), (1, BitcoinError), (28, BitcoinError)):
            (work / "exit_code").write_text(str(code))
            try:
                sendtoaddress(good_addr, 50_000, rate, "handle1")
                raise AssertionError("must raise")
            except BitcoinError as e:
                assert type(e) is expected, (code, e)
        (work / "exit_code").unlink()

        # Ready only on the configured network, and with an estimate.
        assert not_ready() is None
        os.environ["SPACER_NETWORK"] = "mainnet"
        assert "signet" in not_ready()
        del os.environ["SPACER_NETWORK"]
        (work / "feerate").write_text('{"errors":["Insufficient data"],"blocks":0}')
        assert "estimate" in not_ready()

        # An estimate that the node's own wallet would refuse.
        (work / "feerate").write_text('{"feerate":0.00000170,"blocks":6}')
        assert not_ready() is None
        assert estimatefee(good_addr, 50_000)[1] == 1
        assert '{"fee_rate": "1"}' in argv_log.read_text()

        # Non-zero exit becomes BitcoinError. The stderr fragment is
        # captured for audit but truncated to discourage echoing.
        raised = False
        try:
            _run("failboom")
        except BitcoinError as e:
            raised = "exited 1" in str(e)
        assert raised, "non-zero exit must raise"

        # Malformed JSON becomes BitcoinError.
        raised = False
        try:
            _run_json("notjson")
        except BitcoinError:
            raised = True
        assert raised, "bad JSON must raise"

        # sendtoaddress shape-checks the returned txid; build a
        # second fake that returns a bogus txid so we exercise the
        # shape check rather than the happy path.
        fake2 = work / "bitcoin-cli-bogus"
        fake2.write_text(
            "#!/bin/sh\n"
            "case \"$1\" in -datadir=*) shift;; esac\n"
            "case \"$1\" in\n"
            "  -named) printf 'not_a_real_txid';;\n"
            "  *) exit 64;;\n"
            "esac\n"
        )
        fake2.chmod(0o755)
        os.environ["BITCOIN_CLI_BIN"] = str(fake2)
        raised = False
        try:
            sendtoaddress(good_addr, 50_000, rate, "handle1")
        except BitcoinError as e:
            raised = "unexpected sendtoaddress output" in str(e)
        assert raised, "malformed txid output must raise"
        os.environ["BITCOIN_CLI_BIN"] = str(fake)

        # Timeout: the fake sleeps 5s; the cap is 1s.
        os.environ["BITCOIN_CLI_TIMEOUT_S"] = "1"
        raised = False
        try:
            _run("slow")
        except BitcoinError as e:
            raised = "timed out" in str(e)
        assert raised, "timeout must raise"

        # Missing binary: a clean error rather than an OSError leak.
        os.environ["BITCOIN_CLI_BIN"] = "/nonexistent/path/bitcoin-cli"
        raised = False
        try:
            _run("getblockchaininfo")
        except BitcoinError as e:
            raised = "not found" in str(e)
        assert raised, "missing binary must raise"
        os.environ["BITCOIN_CLI_BIN"] = str(fake)

        # Argv assertion: -datadir was passed exactly once per call,
        # and downstream args (rpc name, address, amount) propagated
        # in the right order without shell expansion.
        argv = argv_log.read_text()
        assert "-datadir=" in argv, argv
        assert "getblockchaininfo" in argv, argv
        assert (
            f"-named sendtoaddress address={good_addr} amount=0.00050000 fee_rate=2.001"
            in argv
        ), argv
        assert f'[{{"{good_addr}": "0.00050000"}}] 0 {{"fee_rate": "2.001"}}' in argv, argv

        print(f"OK: bitcoin-cli wrapper round-trips at {work}")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    sys.exit(0)
