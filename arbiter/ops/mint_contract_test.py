#!/usr/bin/env python3
"""
Build-time mint contract test: pins the cashu (nutshell) CLI surface
the arbiter's eCash rail depends on (design doc 10 §3; implementation
companion §2).

The silent failure that motivates this gate is DLEQ verification at
receive. The wallet must reject a proof whose NUT-12 DLEQ is present
but wrong (doc 07 §2). A regression that silently disables
verification produces no error anywhere: the counterfeit proof is
simply accepted. So it fails THE BUILD here, loudly.

Whether a melt was really paid is not part of the contract: the
arbiter asks its own Lightning node (executor._count_arrivals), because
`cashu pay` exits 0 for a payment that is only pending.

What runs:

1. Version pin: `cashu info` must report exactly the version pinned
   in config/cashu-pin.yaml, so an unreviewed CLI upgrade cannot land
   green; a bump is forced through a reviewed pin change, which
   re-runs this test against the new CLI. `info` prints wallet-local
   state and does not need the mint, so the gate needs none.
2. Live CLI contract, against an ephemeral local nutshell mint
   (FakeWallet backend, loopback only, all state under a temp dir):
     - round trip: 10,000 sat to the petitioner and 5,000 back, by the
       executor's own functions and by petcli's own receive and send.
       Only our Lightning node is a stand-in;
     - a mint that is down is noticed, and a spent token is refused in
       a way that the arbiter understands: only then it may tell the
       petitioner that nothing was claimed;
     - recover_ecash.py gets the coins of a funding back, in whatever
       step a power cut stopped it, and those of a defund;
     - DLEQ: `cashu send -d` must embed DLEQ on every proof (the
       wallet SKIPS verification for proofs without DLEQ, NUT-12
       optionality, so a token that silently lost its DLEQ fields
       would make this whole check vacuous); a copy with every DLEQ
       challenge scalar bit-flipped must be REJECTED at receive with
       a DLEQ-naming error and no balance credit, and the intact
       original must then be accepted, proving the rejection was the
       DLEQ check and not general breakage.

The ephemeral mint is TEST SCAFFOLDING, not part of the contract:
the wallet CLI under test talks to it over loopback HTTP exactly as
it talks to the real pinned mint. Nothing here contacts any external
host - CASHU_MINT_URL is always overridden to the ephemeral mint,
and the version gate runs against a dead loopback URL.

Environment:

- CASHU_BIN: the pinned CLI to test. Default: the arbiter's deployed
  binary, via ecash.py's own resolution, so the gate tests what the
  arbiter would actually run.
- Missing CLI: nothing can be tested. The script says SKIP and exits
  with 77, so that nobody takes it for a pass. An eCash deployment
  build sets MINT_CONTRACT_REQUIRE_CLI=1 to make absence a failure.
- MINT_CONTRACT_PYTHON: interpreter of a python env that can also run
  a mint (needed for the ephemeral mint and token surgery). The
  arbiter's own env cannot: ops/cashu-requirements.txt installs what
  the wallet needs and no more. Default: derived from the CLI entry
  script's shebang - a pip console script carries its venv's absolute
  interpreter there - and the script re-execs itself under it.

Wired into the arbiter build as a gate in
test-harness/scripts/exit_loop_runner.py (the suite every change
must keep green). Standalone:

    python3 arbiter/ops/mint_contract_test.py            # full gate
    python3 arbiter/ops/mint_contract_test.py --smoke    # hermetic self-test

This file itself is stdlib-only; the nutshell python env supplies
the cashu and bolt11 packages used by the mint scaffolding and the
token corruption. On failure the temp workdir is kept and its path
printed, mirroring the exit-loop convention of leaving failure
artifacts for a non-AI reviewer.
"""
import base64
import contextlib
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
ARBITER_SRC = REPO_ROOT / "arbiter" / "src"
PIN_PATH = REPO_ROOT / "arbiter" / "config" / "cashu-pin.yaml"
_PIN_KEY = "cashu_pin_version"
_REEXEC_MARKER = "MINT_CONTRACT_REEXECED"
# Exit code of a run that could not test anything.
SKIPPED = 77

sys.path.insert(0, str(ARBITER_SRC))
import audit  # noqa: E402
import ecash  # noqa: E402
import executor  # noqa: E402
import lnd  # noqa: E402
import recover_ecash  # noqa: E402
import state  # noqa: E402
import timing  # noqa: E402


class ContractFailure(Exception):
    """A step that leaves the contract unverifiable (mint would not
    boot, corruption helper cannot run, CLI output unparseable).
    Distinct from a failed check: a check failing means the contract
    is BROKEN; this means it could not be tested - both fail the
    build, with different messages."""


# Test-only key material for a loopback FakeWallet mint; nothing real
# is derived from it.
_MINT_KEY = "spacer-mint-contract-test-fixed-key"

# The ephemeral mint launcher. Two things stand in the way of starting
# a mint, and neither matters for the contract (loopback, one wallet);
# the wallet CLI under test is untouched:
# - The mint requests the "fixed-window-elastic-expiry" rate-limit
#   strategy, which recent `limits` releases removed.
# - It imports the library of a Lightning provider (breez_sdk_spark)
#   whose required version is gone from the package index.
_MINT_LAUNCHER = """\
import sys
import types

try:
    import breez_sdk_spark
except ImportError:
    class Absent(types.ModuleType):
        def __getattr__(self, name):
            return type(name, (), {})
    sys.modules["breez_sdk_spark"] = Absent("breez_sdk_spark")

from limits.strategies import STRATEGIES

STRATEGIES.setdefault(
    "fixed-window-elastic-expiry", STRATEGIES["fixed-window"]
)

import uvicorn
from cashu.mint.app import app

uvicorn.run(
    app, host="127.0.0.1", port=int(sys.argv[1]), log_level="warning"
)
"""


class Checks:
    """PASS/FAIL line accounting, same shape as the exit-loop
    runner's output so the gate reads uniformly in suite logs."""

    def __init__(self):
        self.total = 0
        self.failed = []

    def check(self, name, ok, detail=""):
        self.total += 1
        print(("PASS  " if ok else "FAIL  ") + name)
        if not ok:
            self.failed.append((name, detail))
            if detail:
                print("      -> " + detail)
        return ok

    def summary(self, label):
        print()
        print("--- %s summary ---" % label)
        print("passed: %d/%d" % (self.total - len(self.failed), self.total))
        if self.failed:
            print("failed: %d" % len(self.failed))
            for name, detail in self.failed:
                print("  - %s: %s" % (name, detail))
        return 0 if not self.failed else 1


def _tail(text, lines=6):
    """Last few lines of a captured stream, flattened for a one-line
    failure detail."""
    parts = [ln for ln in (text or "").strip().splitlines() if ln.strip()]
    return " | ".join(parts[-lines:])


def read_pin(path):
    """Return the pinned version string from config/cashu-pin.yaml,
    or None when absent/unparseable. Same hand-parse idiom as
    ecash.allowance_sats: hash comments stripped, first matching
    key wins, stdlib only."""
    if not path.exists():
        return None
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    for raw in text.splitlines():
        idx = raw.find("#")
        if idx >= 0:
            raw = raw[:idx]
        if ":" not in raw:
            continue
        key, _, value = raw.partition(":")
        if key.strip() != _PIN_KEY:
            continue
        value = value.strip().strip("'").strip('"')
        return value or None
    return None


def resolve_cli():
    """The CLI under test: ecash.py's own resolution (CASHU_BIN env
    override, else the deployed default), None when the binary is
    absent. Reusing ecash._bin_path keeps this gate pointed at
    exactly what the arbiter would exec."""
    path = ecash._bin_path()
    return path if path.exists() else None


def cli_version(cashu_bin, workdir):
    """Version string from `cashu info`, run offline: fresh temp
    CASHU_DIR and a dead loopback --host. info prints wallet-local
    state and does not mind that the mint is not there. Raises
    ContractFailure when the CLI fails or prints no Version line."""
    wallet_dir = workdir / "version-gate-wallet"
    wallet_dir.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(workdir),
        "CASHU_DIR": str(wallet_dir),
    }
    cmd = [str(cashu_bin), "--host=http://127.0.0.1:9", "info"]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=30, env=env,
        )
    except subprocess.TimeoutExpired:
        raise ContractFailure(
            "`cashu info` timed out; the version gate expects it to "
            "run offline"
        )
    except OSError as e:
        raise ContractFailure("could not exec %s: %s" % (cashu_bin, e))
    if proc.returncode != 0:
        raise ContractFailure(
            "`cashu info` exited %d: %s"
            % (proc.returncode, _tail(proc.stderr))
        )
    m = re.search(r"^Version:\s*(\S+)", proc.stdout, re.MULTILINE)
    if not m:
        raise ContractFailure(
            "no 'Version:' line in `cashu info` output: %s"
            % _tail(proc.stdout)
        )
    return m.group(1)


def _cashu_importable():
    try:
        import cashu  # noqa: F401
        return True
    except Exception:
        return False


def _nutshell_python(cashu_bin):
    """Interpreter of the python env nutshell is installed in:
    MINT_CONTRACT_PYTHON override, else the CLI entry script's
    shebang (a pip console script's first line is its venv's
    absolute interpreter; an env-style shebang resolves via PATH).
    None when underivable - e.g. a non-script binary."""
    override = os.environ.get("MINT_CONTRACT_PYTHON")
    if override:
        p = Path(override)
        return p if p.exists() else None
    try:
        with open(cashu_bin, "rb") as fh:
            first = fh.readline(256).decode("utf-8", "replace").strip()
    except OSError:
        return None
    if not first.startswith("#!"):
        return None
    tokens = first[2:].split()
    if not tokens:
        return None
    if tokens[0].endswith("/env") and len(tokens) > 1:
        found = shutil.which(tokens[1])
        p = Path(found) if found else None
    else:
        p = Path(tokens[0])
    # Only a python counts: a wrapper script with some other
    # interpreter line (or a native binary) must fall through to the
    # loud "env unavailable" failure instead of re-exec'ing this
    # python file under, say, /bin/sh.
    if p is None or not p.name.startswith("python"):
        return None
    return p if p.exists() else None


class EphemeralMint:
    """One ephemeral nutshell mint on loopback: FakeWallet backend,
    all state under the test workdir (including HOME, so the default
    data dir cannot escape it). FAKEWALLET_BRR auto-marks mint quotes
    paid, so the fund leg needs no LN payer; the *_STATE knobs make
    melt payments settle immediately. Runs under the nutshell env's
    interpreter (this script re-execs into it before constructing
    one)."""

    def __init__(self, workdir, port):
        self.workdir = Path(workdir)
        self.port = port
        self.log_path = self.workdir / "mint.log"
        self.proc = None
        self._log = None

    def start(self, timeout_s=60):
        launcher = self.workdir / "mint_launcher.py"
        launcher.write_text(_MINT_LAUNCHER, encoding="utf-8")
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.workdir),
            "MINT_LISTEN_HOST": "127.0.0.1",
            "MINT_PRIVATE_KEY": _MINT_KEY,
            "MINT_DATABASE": str(self.workdir / "mint-db"),
            "CASHU_DIR": str(self.workdir / "mint-cashu-dir"),
            "MINT_BACKEND_BOLT11_SAT": "FakeWallet",
            "FAKEWALLET_BRR": "TRUE",
            "FAKEWALLET_DELAY_INCOMING_PAYMENT": "0",
            "FAKEWALLET_DELAY_OUTGOING_PAYMENT": "0",
            "FAKEWALLET_PAY_INVOICE_STATE": "SETTLED",
            "FAKEWALLET_PAYMENT_STATE": "SETTLED",
        }
        self._log = open(self.log_path, "ab")
        self.proc = subprocess.Popen(
            [sys.executable, str(launcher), str(self.port)],
            stdout=self._log,
            stderr=subprocess.STDOUT,
            env=env,
        )
        deadline = time.time() + timeout_s
        url = "http://127.0.0.1:%d/v1/info" % self.port
        while time.time() < deadline:
            if self.proc.poll() is not None:
                rc = self.proc.returncode
                self.stop()
                raise ContractFailure(
                    "ephemeral mint exited rc=%d before ready; "
                    "log: %s" % (rc, _tail(self._log_text(), 8))
                )
            try:
                with urllib.request.urlopen(url, timeout=2):
                    return
            except OSError:
                time.sleep(0.25)
        self.stop()
        raise ContractFailure(
            "ephemeral mint not ready within %ds; log: %s"
            % (timeout_s, _tail(self._log_text(), 8))
        )

    def _log_text(self):
        try:
            return self.log_path.read_text(
                encoding="utf-8", errors="replace"
            )
        except OSError:
            return ""

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                try:
                    self.proc.wait(5)
                except subprocess.TimeoutExpired:
                    pass
        if self._log is not None:
            self._log.close()
            self._log = None


def _free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _make_bolt11(amount_sat, label):
    """A syntactically valid, freshly signed bolt11 for the melt
    legs, built with the nutshell env's own bolt11 package under a
    throwaway key. The FakeWallet backend "pays" any well-formed
    invoice; nothing routes anywhere. Generated per run rather than
    shipped as a fixture so invoice-expiry decode paths never age
    into the test."""
    import secrets

    from bolt11 import (
        Bolt11, MilliSatoshi, Tag, TagChar, Tags, encode,
    )

    tags = Tags([
        Tag(TagChar.payment_hash, secrets.token_hex(32)),
        Tag(TagChar.payment_secret, secrets.token_hex(32)),
        Tag(TagChar.description, "spacer-mint-contract-" + label),
        Tag(TagChar.expire_time, 86400),
    ])
    invoice = Bolt11(
        currency="bc",
        amount_msat=MilliSatoshi(int(amount_sat) * 1000),
        date=int(time.time()),
        tags=tags,
    )
    return encode(invoice, secrets.token_hex(32))


def _corrupt_dleq(token):
    """Return (corrupted_token, proof_count): a copy of the
    serialized token with every proof's DLEQ challenge scalar
    bit-flipped, via the pinned nutshell's own V4 codec. Refuses to
    produce a vacuous corruption: every proof must carry DLEQ before
    AND after re-serialization, because the wallet skips verification
    for proofs without DLEQ (NUT-12 optionality) and nutshell's
    serializer drops DLEQ unless asked to keep it - a stripped token
    would be accepted and read as a false pass."""
    from cashu.core.base import TokenV4

    try:
        tok = TokenV4.deserialize(token)
    except Exception as e:
        raise ContractFailure(
            "send output is not a V4 (cashuB) token this corruption "
            "helper understands - update the helper alongside the "
            "pin: %s" % e
        )
    proofs = [p for t in tok.t for p in t.p]
    missing = [p for p in proofs if p.d is None]
    if missing:
        raise ContractFailure(
            "`cashu send -d` produced %d/%d proofs WITHOUT DLEQ; "
            "the -d contract is broken (doc 07 §2)"
            % (len(missing), len(proofs))
        )
    for p in proofs:
        p.d.e = bytes([p.d.e[0] ^ 0x01]) + p.d.e[1:]
    corrupted = tok.serialize(include_dleq=True)
    back = [
        p for t in TokenV4.deserialize(corrupted).t for p in t.p
    ]
    if any(p.d is None for p in back):
        raise ContractFailure(
            "corrupted token lost its DLEQ fields on re-serialization"
        )
    return corrupted, len(proofs)


def _petcli(cashu_bin, mint_url, workdir, *args):
    """One of petcli's wallet commands, on a wallet of the petitioner's
    own. Returns what the wallet printed."""
    env = dict(
        os.environ, PETCLI_CASHU_BIN=str(cashu_bin), MINT_URL=mint_url,
        CASHU_DIR=str(workdir / "petitioner"),
    )
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "petitioner/src/petcli.py"),
         "advanced", "ecash", *args],
        capture_output=True, text=True, timeout=60, env=env,
    )
    said = json.loads(proc.stdout)
    if said.get("exit_code") != 0:
        raise ContractFailure("petcli %s: %s" % (args[0], said))
    return said["stdout"]


def check_round_trip(checks, cashu_bin, mint_url, workdir):
    """The mint here pays nobody, so our node's stand-in calls an invoice
    settled when that many sats have left the arbiter's eCash wallet."""
    import bolt11

    invoices = {}

    def wallet_sats():
        return executor._parse_balance(ecash._run("balance"))

    def decodepayreq(invoice):
        asked = bolt11.decode(invoice)
        return {"num_msat": asked.amount_msat, "timestamp": asked.date,
                "expiry": asked.expiry, "payment_hash": asked.payment_hash}

    def addinvoice(sats):
        payment_hash = str(len(invoices))
        invoices[payment_hash] = sats, wallet_sats()
        return _make_bolt11(sats, "defund"), payment_hash

    def lookupinvoice(payment_hash):
        sats, before = invoices[payment_hash]
        settled = before - wallet_sats() >= sats
        return {"state": "SETTLED" if settled else "OPEN", "amt_paid_sat": sats}

    lnd.decodepayreq, lnd.addinvoice, lnd.lookupinvoice = decodepayreq, addinvoice, lookupinvoice
    lnd.payinvoice = lambda invoice, max_fee: {"status": "SUCCEEDED", "fee_msat": "2500"}
    lnd.not_ready = lambda channels: None
    lnd.receivable_sats = lambda: 1000000
    os.environ["SPACER_TIMING_MODE"] = "test"
    timing._TEST_MINT_GAP_MIN_S = timing._TEST_MINT_GAP_MAX_S = 0.01
    audit.configure(workdir / "audit.log")
    state.configure(workdir / "state.db")
    state.migrate()

    params = {"amount_sats": 10000}
    timing.enqueue_action("out", "fund_ecash", params)
    funded = executor._execute_fund_ecash("out", params)
    _petcli(cashu_bin, mint_url, workdir, "receive", "--token", funded["token"])
    sent = _petcli(cashu_bin, mint_url, workdir, "send", "--amount-sats", "5000")
    params = {"token": executor._parse_token(sent)}
    timing.enqueue_action("back", "defund_ecash", params)
    returned = executor._execute_defund_ecash("back", params)
    for _ in range(5):
        if executor._look_at is not None:
            executor._empty_ecash_wallet()
    # 3 sats for the way there; of the 5,000 a reserve of 150 stays.
    out = ecash.outstanding_sats()
    checks.check(
        "round trip: 10,000 sat to the petitioner, 5,000 back "
        "(%d invoices)" % len(invoices),
        returned == {"status": "defunded", "amount_sats": 5000}
        and executor._look_at is None and 5153 <= out <= 5155,
        "%s, outstanding %d" % (returned, out),
    )
    try:
        ecash.receive(params["token"])
        why = "it was claimed twice"
    except ecash.EcashError as e:
        why = "" if isinstance(e, ecash.Refused) else str(e)
    checks.check("a spent token is refused, and clearly so", not why, why)


def check_forged_tokens(checks, token):
    """Whatever a petitioner does to a token, it is refused, and clearly
    so, or it is worth what it says. Never "nobody knows"."""
    coins = [coin for _, coin in executor._coins(json.loads(ecash.decode(token)))]
    other = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"

    def change(name, **fields):
        forged = [dict(coins[0], **fields)] + coins[1:]
        forged = {"token": [{"mint": ecash._mint_url(), "proofs": forged}], "unit": "sat"}
        forged = "cashuA" + base64.urlsafe_b64encode(json.dumps(forged).encode()).decode()
        try:
            says = ecash.receive(executor._check_token(ecash, forged)[1])
        except (ecash.Refused, executor.NotSent):
            return
        except ecash.EcashError as e:
            says = str(e)
        unclear.append("%s: %s" % (name, says[-150:]))

    unclear = []
    for name, fields in (
        ("a made-up secret", {"secret": "ab" * 32}),
        ("another signature", {"C": other}),
        ("a signature that is no point", {"C": "02" + "0" * 63 + "5"}),
        ("a coin twice", coins[1]),
        ("an amount that the mint has no key for", {"amount": 2 ** 64}),
        ("more sats than there are", {"amount": 2 ** 63}),
        ("an amount that is no power of two", {"amount": 3}),
        ("a key set of nobody", {"id": "00" + "ab" * 7}),
        ("a new key set of nobody", {"id": "01" + "ab" * 7}),
        ("a new key set of nobody, in full", {"id": "01" + "ab" * 32}),
        ("a spending condition", {"secret": json.dumps(["P2PK", {"nonce": "ab", "data": other, "tags": []}])}),
    ):
        change(name, **fields)
    checks.check("forged tokens are refused, and clearly so", not unclear, "; ".join(unclear))


def check_recovery(checks):
    """A wallet directory that is put back to an older state is just like
    one whose program was killed before the mint's answer arrived."""

    def forget(wallet, step, numbers=True):
        """Do this step, but let the wallet forget that it did, and maybe
        also that it used up numbers for it."""
        before = ecash.wallet_dir(wallet + "-before")
        shutil.copytree(ecash.wallet_dir(wallet), before)
        step()
        used = ecash._numbers_used(wallet)
        shutil.rmtree(ecash.wallet_dir(wallet))
        before.rename(ecash.wallet_dir(wallet))
        if not numbers:
            database = ecash.wallet_dir(wallet) / "wallet" / "wallet.sqlite3"
            with contextlib.closing(sqlite3.connect(database)) as conn, conn:
                conn.execute("UPDATE keysets SET counter = ? WHERE active", (used,))

    def wallet_sats():
        return executor._parse_balance(ecash._run("balance"))

    def fund(handle):
        _, quote = executor._parse_mint_quote(ecash.mint_quote(handle, 1000))
        audit.record("action_started", {
            "handle": handle, "op": "fund_ecash", "amount_sats": 1000,
            "mint_quote": quote, "payment_hash": "feed",
        })
        return lambda: ecash.mint(handle, 1000, quote)

    def nothing_done(handle):
        fund(handle)

    def issued_unheard(handle):
        forget(ecash.fund_wallet(handle), fund(handle))

    def issued(handle):
        fund(handle)()

    def token_made(handle):
        ecash.send(fund(handle)(), 1000)

    for cut in (nothing_done, issued_unheard, issued, token_made):
        cut(cut.__name__)
        before = wallet_sats()
        found = recover_ecash.recover(cut.__name__)
        gained = wallet_sats() - before
        checks.check(
            "recovery: a funding that was cut off (%s)" % cut.__name__,
            found == 1000 and 990 <= gained <= 1000,
            "found %d, gained %d" % (found, gained),
        )
    tokens = [
        executor._parse_token(ecash.send(fund(handle)(), 1000)) for handle in ("spent", "lost", "later")
    ]
    ecash.receive(tokens[0])
    # Every refused token uses up numbers, and the wallet, left to itself,
    # looks no further than 50 empty ones.
    used = ecash._numbers_used("own")
    for _ in range(50):
        if ecash._numbers_used("own") < used + 120:
            try:
                ecash.receive(tokens[0])
            except ecash.Refused:
                pass
    checks.check("a refused token uses up secret numbers", ecash._numbers_used("own") >= used + 120)
    before = wallet_sats()
    # The wallet writes them down before it asks the mint for a swap.
    forget("own", lambda: ecash.receive(tokens[1]), numbers=False)
    lost = before + 1000 - wallet_sats()
    found = recover_ecash.recover_own()
    checks.check(
        "recovery: a defund whose answer got lost, after many refused tokens",
        lost == 1000 and 980 <= found == wallet_sats() - before,
        "lost %d, found %d" % (lost, found),
    )
    before = wallet_sats()
    checks.check(
        "recovery: with nothing missing it changes nothing",
        recover_ecash.recover_own() == 0 and wallet_sats() == before,
    )
    try:
        ecash.receive(tokens[2])
        why = ""
    except ecash.EcashError as e:
        why = str(e)
    checks.check("recovery: the wallet goes on working", not why and wallet_sats() >= before + 990, why)


def run_live_contract(checks, cashu_bin, workdir):
    """Drive the real pinned CLI against the ephemeral mint THROUGH the
    arbiter's own ecash.py wrapper. Wallet env is set process-wide
    because ecash._run snapshots os.environ per call; everything points
    into the temp workdir and the mint URL is always the loopback
    mint."""
    port = _free_port()
    mint_url = "http://127.0.0.1:%d" % port
    os.environ["CASHU_BIN"] = str(cashu_bin)
    os.environ["CASHU_MINT_URL"] = mint_url
    os.environ["CASHU_DIR"] = str(workdir / "wallet")
    os.environ.setdefault("CASHU_TIMEOUT_S", "60")

    mint = EphemeralMint(workdir, port)
    down = ecash.mint_answers()
    mint.start()
    try:
        checks.check(
            "a mint that is down is noticed, and one that is up, too",
            not down and ecash.mint_answers(),
        )
        check_round_trip(checks, cashu_bin, mint_url, workdir)

        # DLEQ: a DLEQ-bearing handoff token and its corrupted twin.
        _, quote_id = executor._parse_mint_quote(ecash.mint_quote("dleq", 1500))
        token = executor._parse_token(ecash.send(ecash.mint("dleq", 1500, quote_id), 1500))
        claimed, _ = executor._check_token(ecash, token)
        checks.check(
            "decode: mint pin + value parse (executor._check_token)",
            claimed == 1500,
            "claimed %r, sent 1500" % claimed,
        )
        check_forged_tokens(checks, token)
        corrupted, proof_count = _corrupt_dleq(token)
        checks.check(
            "DLEQ: send -d embeds DLEQ on every proof (%d)"
            % proof_count,
            proof_count > 0,
        )
        try:
            accepted, why = ecash.receive(corrupted), ""
        except ecash.EcashError as e:
            accepted, why = None, str(e)
        checks.check(
            "DLEQ: corrupted-DLEQ token REJECTED at receive",
            accepted is None,
            "receive accepted the counterfeit: %s" % _tail(accepted),
        )
        checks.check(
            "DLEQ: rejection names DLEQ (not some other failure)",
            "dleq" in why.lower(),
            why,
        )
        try:
            ecash.receive(token)
            intact_ok, intact_note = True, ""
        except ecash.EcashError as e:
            intact_ok, intact_note = False, str(e)
        checks.check(
            "DLEQ: intact token accepted (rejection was "
            "DLEQ-specific, wallet still functional)",
            intact_ok, intact_note,
        )
        check_recovery(checks)
        # By now the wallet has stored what the mint says about itself.
        mint.stop()
        checks.check("a mint that dies later is noticed", not ecash.mint_answers())
    finally:
        mint.stop()


def run_smoke(checks, workdir):
    """Hermetic self-test of the gate's own plumbing: pin parsing,
    version extraction against a fake CLI, mismatch detection, and
    CLI resolution. No nutshell, no mint, no network."""
    pin_file = workdir / "pin.yaml"
    pin_file.write_text(
        "# comment\ncashu_pin_version: 1.2.3  # trailing\n",
        encoding="utf-8",
    )
    checks.check(
        "smoke: pin file parses (comments stripped)",
        read_pin(pin_file) == "1.2.3",
        repr(read_pin(pin_file)),
    )
    checks.check(
        "smoke: missing pin file reads as None",
        read_pin(workdir / "nope.yaml") is None,
    )
    pin_file.write_text("cashu_pin_version:\n", encoding="utf-8")
    checks.check(
        "smoke: empty pin value reads as None",
        read_pin(pin_file) is None,
    )
    pin_file.write_text("unrelated_key: 9\n", encoding="utf-8")
    checks.check(
        "smoke: unrelated keys read as None",
        read_pin(pin_file) is None,
    )

    fake = workdir / "cashu"
    fake.write_text(
        "#!/bin/sh\n"
        "# fake cashu for the mint-contract smoke test: canned info\n"
        "echo 'Generated a new mnemonic. To view it, run"
        " \"cashu info --mnemonic\".'\n"
        "echo 'Version: 9.9.9'\n"
        "echo 'Wallet: wallet'\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    ver = cli_version(fake, workdir)
    checks.check(
        "smoke: version parsed from `cashu info` amid preamble noise",
        ver == "9.9.9",
        repr(ver),
    )
    checks.check(
        "smoke: version-gate comparison detects drift",
        ver != "0.18.1",
    )

    failing = workdir / "cashu-broken"
    failing.write_text(
        "#!/bin/sh\necho 'boom' >&2\nexit 3\n", encoding="utf-8"
    )
    failing.chmod(0o755)
    try:
        cli_version(failing, workdir)
        raised = False
    except ContractFailure:
        raised = True
    checks.check(
        "smoke: failing CLI surfaces as ContractFailure",
        raised,
    )

    prior = os.environ.get("CASHU_BIN")
    os.environ["CASHU_BIN"] = str(workdir / "does-not-exist")
    missing_is_none = resolve_cli() is None
    if prior is None:
        os.environ.pop("CASHU_BIN", None)
    else:
        os.environ["CASHU_BIN"] = prior
    checks.check(
        "smoke: absent CLI resolves to None (skip path)",
        missing_is_none,
    )


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    smoke = argv == ["--smoke"]
    if argv and not smoke:
        print("unknown arguments: %s" % argv, file=sys.stderr)
        return 2

    # Land in the nutshell python env before any checks print, so
    # the live layer can import cashu/bolt11 and host the ephemeral
    # mint. Guarded against loops; smoke mode never re-execs.
    if not smoke and not _cashu_importable():
        cli = resolve_cli()
        if cli is not None and os.environ.get(_REEXEC_MARKER) != "1":
            py = _nutshell_python(cli)
            if py is not None:
                env = dict(os.environ)
                env[_REEXEC_MARKER] = "1"
                os.execve(
                    str(py),
                    [str(py), str(Path(__file__).resolve())] + argv,
                    env,
                )

    checks = Checks()
    label = "mint-contract smoke" if smoke else "mint-contract"
    workdir = Path(tempfile.mkdtemp(prefix="mint-contract-"))
    try:
        if smoke:
            run_smoke(checks, workdir)
            return checks.summary(label)

        cli = resolve_cli()
        if cli is None:
            if os.environ.get("MINT_CONTRACT_REQUIRE_CLI") == "1":
                checks.check(
                    "pinned cashu CLI installed "
                    "(MINT_CONTRACT_REQUIRE_CLI=1)",
                    False,
                    "no CLI at CASHU_BIN or the deployed default; an "
                    "eCash build must install the pinned nutshell",
                )
            else:
                print("SKIP  no cashu CLI at CASHU_BIN or the deployed default")
                return SKIPPED
            return checks.summary(label)

        pin = read_pin(PIN_PATH)
        if not checks.check(
            "version pin present in config/cashu-pin.yaml",
            pin is not None,
            str(PIN_PATH),
        ):
            return checks.summary(label)
        try:
            installed = cli_version(cli, workdir)
        except ContractFailure as e:
            checks.check(
                "`cashu info` reports a parseable version",
                False, str(e),
            )
            return checks.summary(label)
        if not checks.check(
            "installed CLI version matches the pin (%s)" % pin,
            installed == pin,
            "installed %s, pinned %s; a CLI upgrade must be a "
            "reviewed pin bump (impl companion §2)" % (installed, pin),
        ):
            # A drifted CLI already fails the build; the live layer
            # against the wrong version would only stack confusing
            # secondary failures on top.
            return checks.summary(label)

        if not _cashu_importable():
            checks.check(
                "nutshell python env available for the ephemeral mint",
                False,
                "cashu CLI exists but `import cashu` fails under %s "
                "and no interpreter was derivable from the CLI "
                "shebang; set MINT_CONTRACT_PYTHON" % sys.executable,
            )
            return checks.summary(label)

        try:
            run_live_contract(checks, cli, workdir)
        except Exception as e:
            checks.check(
                "live mint contract run completed",
                False,
                "%s: %s" % (type(e).__name__, e),
            )
        return checks.summary(label)
    finally:
        if checks.failed:
            print("failure artifacts kept at %s" % workdir)
        else:
            shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
