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
selection and signing happen inside bitcoind itself. A payment takes
two steps here: prepare() has bitcoind make and sign a transaction, so
that its fee and its txid are known before anything moves, and
broadcast() sends exactly that one. The signed transaction shows our
coins and our change address. It passes through the executor and
appears nowhere else.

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
import time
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
# In sat/vB. The node's estimates go lower, but its wallet makes no
# transaction for less (-mintxfee).
LOWEST_FEE_RATE = Decimal(1)

# A node whose newest block is older has missed some. LND goes by the same
# two hours. initialblockdownload is about a whole day.
_NEWEST_BLOCK_S = 2 * 3600

_SATS_PER_BTC = 100_000_000

# bitcoin-cli's exit codes for a transaction that the node does not
# take: its coins are gone (25), or it breaks a rule (26).
_REFUSED = (25, 26)
# What it says when our user may not make this call (rpcwhitelist).
_FORBIDDEN = "HTTP error 403"
_IN_A_BLOCK_ALREADY = 27
# When the answer to a payment does not come, it is sent again after
# these pauses.
_PAUSES_S = (0, 2, 10)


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
    """The node said no to a transaction. So nothing was sent."""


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
            f"{' '.join(result.stderr.split())[:200]}",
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
    # After a power cut the node is some blocks behind: it writes them to
    # the disk about once an hour. The wallet lacks the coins that came with
    # them, and the node learns from others only that there are more.
    if not _run_json("getnetworkinfo")["connections"]:
        return "the node has no connection to other nodes"
    if info.get("initialblockdownload") or info["blocks"] < info["headers"]:
        return "the node is still downloading blocks"
    if time.time() - info["time"] > _NEWEST_BLOCK_S:
        return "the node's newest block is more than two hours old"
    if _feerate() is None:
        return "the node has no fee estimate yet"
    # Raises if there is no wallet. After a restart, bitcoind loads only
    # those that were created with load_on_startup.
    getbalance()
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


def prepare(address, amount_sats):
    """Make and sign a payment without sending it. Returns (fee in sats,
    txid, transaction). Raises BitcoinError if the wallet is locked or
    cannot pay the amount plus the fee, if the node has no fee estimate,
    or if it would not pass this transaction on.

    The wallet picks its coins at random. So only this transaction is
    sure to cost this fee: it has to go out, not another one for the same
    amount.

    address is the real one, already resolved from the petitioner's token
    by the recipient address registry (§4.7). The transaction shows our
    coins and our change address. It goes to broadcast() and nowhere
    else, not even into the audit log (§4.2, GLOSSARY 'Hide secrets')."""
    feerate = _feerate()
    if feerate is None:
        raise BitcoinError("the node has no fee estimate yet")
    # BTC per 1000 vB -> sat/vB, rounded up to the three decimals that
    # bitcoin-cli accepts.
    rate = (feerate * _SATS_PER_BTC / 1000).quantize(Decimal("0.001"), ROUND_CEILING)
    made = _run_json(
        "-named", "send",
        f"outputs={json.dumps([{address: _btc(amount_sats)}])}",
        f"fee_rate={max(rate, LOWEST_FEE_RATE)}",
        'options={"add_to_wallet": false}',
    )
    if not made.get("complete"):
        raise BitcoinError("the wallet cannot sign this alone")
    verdict = _run_json("testmempoolaccept", json.dumps([made["hex"]]))[0]
    if not verdict["allowed"]:
        raise BitcoinError(f"the node would refuse it: {verdict.get('reject-reason')}")
    return int(verdict["fees"]["base"] * _SATS_PER_BTC), made["txid"], made["hex"]


# State-changing RPC. The gateway has let the payment pass, and the
# executor has checked its fee.

def broadcast(transaction):
    """Send a payment that prepare() made. When the answer does not come,
    send it again: the same transaction cannot pay twice.

    Refused means that nothing was sent. Any other BitcoinError does not
    prove that. Then `bitcoin-cli gettransaction <txid>` tells."""
    unclear = None
    for pause_s in _PAUSES_S:
        time.sleep(pause_s)
        try:
            _run("sendrawtransaction", transaction)
            return
        except BitcoinError as e:
            if e.exit_code == _IN_A_BLOCK_ALREADY:
                return
            # After an unclear answer, a refusal proves nothing.
            if unclear is None and (e.exit_code in _REFUSED or _FORBIDDEN in str(e)):
                raise Refused(str(e), e.exit_code) from None
            unclear = e
    raise unclear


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
    cat {work}/chain
    ;;
  getnetworkinfo)
    cat {work}/peers
    ;;
  getbalance)
    [ ! -e {work}/no-wallet ] || {{ echo "No wallet is loaded." >&2; exit 18; }}
    printf '0.00100000'
    ;;
  estimatesmartfee)
    cat {work}/feerate
    ;;
  -named)
    cat {work}/made
    ;;
  testmempoolaccept)
    cat {work}/verdict
    ;;
  sendrawtransaction)
    # Each line of this file is the answer to one call: exit code, text.
    read -r code says < {work}/answers
    sed 1d {work}/answers > {work}/rest && mv {work}/rest {work}/answers
    [ "$code" = 0 ] || echo "$says" >&2
    exit "$code"
    ;;
  failboom)
    echo "wallet is locked" >&2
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
    (work / "feerate").write_text('{"feerate":0.00002001,"blocks":6}')
    up_to_date = {"chain": "signet", "blocks": 42, "headers": 42, "time": int(time.time()) - 7000, "initialblockdownload": False}
    (work / "chain").write_text(json.dumps(up_to_date))
    (work / "peers").write_text('{"connections":8}')
    os.environ["BITCOIN_CLI_BIN"] = str(fake)
    os.environ["BITCOIN_DATADIR"] = str(work)

    try:
        # Read-only round-trip.
        info = getblockchaininfo()
        assert info == up_to_date, info

        # Balance returns Decimal at full precision.
        bal = getbalance()
        assert bal == Decimal("0.00100000"), bal
        assert isinstance(bal, Decimal)

        # Amounts are exact decimal strings, never floats.
        assert _btc(12_345) == "0.00012345"
        assert _btc(250_000_001) == "2.50000001"

        # A payment is made without being sent. Its fee and txid are
        # known then.
        good_addr = "tb1qexampleaddressexampleaddressexample0"
        made, verdict = {"complete": True, "txid": "ab" * 32, "hex": "02ff"}, {"allowed": True, "fees": {"base": 0}}
        (work / "made").write_text(json.dumps(made))
        (work / "verdict").write_text('[{"allowed":true,"fees":{"base":0.00000283}}]')
        assert prepare(good_addr, 50_000) == (283, "ab" * 32, "02ff")
        for file, text, reason in (
            ("made", {**made, "complete": False}, "sign"),
            ("verdict", [{"allowed": False, "reject-reason": "min relay fee not met"}], "min relay"),
        ):
            before = (work / file).read_text()
            (work / file).write_text(json.dumps(text))
            try:
                prepare(good_addr, 50_000)
                raise AssertionError("must raise")
            except BitcoinError as e:
                assert reason in str(e), e
            (work / file).write_text(before)

        # The same transaction goes out until there is an answer. A
        # refusal counts only if it is the first one.
        _PAUSES_S = (0, 0, 0)
        for answers, expected, calls in (
            ("0", None, 1),
            ("28 warming up\n1 no connection\n0", None, 3),
            ("1 timeout\n27 in a block", None, 2),
            ("25 coins are gone", Refused, 1),
            ("26 a rule", Refused, 1),
            ("1 error: server returned HTTP error 403", Refused, 1),
            ("1 timeout\n25 gone\n26 a rule", BitcoinError, 3),
            ("1 timeout\n1 timeout\n1 timeout", BitcoinError, 3),
        ):
            (work / "answers").write_text(answers + "\n")
            argv_log.write_text("")
            try:
                broadcast("02ff")
                outcome = None
            except BitcoinError as e:
                outcome = type(e)
            sent = argv_log.read_text().splitlines()
            assert outcome is expected and len(sent) == calls, (answers, outcome, sent)
            assert all(line.endswith(" sendrawtransaction 02ff") for line in sent), sent

        # Ready only with all blocks, on the configured network, with a
        # wallet and with an estimate.
        assert not_ready() is None
        for change, reason in (
            ({"initialblockdownload": True}, "downloading"),
            ({"headers": 43}, "downloading"),
            ({"time": up_to_date["time"] - 300}, "two hours old"),
        ):
            (work / "chain").write_text(json.dumps({**up_to_date, **change}))
            assert reason in not_ready(), (change, not_ready())
        (work / "chain").write_text(json.dumps(up_to_date))
        (work / "peers").write_text('{"connections":0}')
        assert "no connection" in not_ready()
        (work / "peers").write_text('{"connections":1}')
        (work / "no-wallet").touch()
        try:
            not_ready()
            raise AssertionError("must raise")
        except BitcoinError as e:
            assert "No wallet" in str(e), e
        (work / "no-wallet").unlink()
        os.environ["SPACER_NETWORK"] = "mainnet"
        assert "signet" in not_ready()
        del os.environ["SPACER_NETWORK"]
        (work / "feerate").write_text('{"errors":["Insufficient data"],"blocks":0}')
        assert "estimate" in not_ready()

        # An estimate that the node's own wallet would refuse.
        (work / "feerate").write_text('{"feerate":0.00000170,"blocks":6}')
        assert not_ready() is None
        prepare(good_addr, 50_000)
        assert " fee_rate=1 " in argv_log.read_text()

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

        # Argv assertion: -datadir comes first, and address, amount and
        # fee rate propagate without shell expansion.
        (work / "feerate").write_text('{"feerate":0.00002001,"blocks":6}')
        argv_log.write_text("")
        prepare(good_addr, 50_000)
        assert (
            f'-datadir={work} -named send outputs=[{{"{good_addr}": "0.00050000"}}] '
            'fee_rate=2.001 options={"add_to_wallet": false}\n'
        ) in argv_log.read_text(), argv_log.read_text()

        print(f"OK: bitcoin-cli wrapper round-trips at {work}")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    sys.exit(0)
