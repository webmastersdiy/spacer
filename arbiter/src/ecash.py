"""
eCash extension access: subprocess wrapper for the nutshell `cashu`
CLI wallet, plus the allowance policy that bounds the AI's float.

Per design-docs/origin/07--2026-06-12-0916-ecash-extension.md §2, §3,
§8, §9.

THIS MODULE IS LAZILY IMPORTED. The gateway pulls it in via
gateway._ecash() only on an ecash-mode (SPACER_MODE=ecash) dispatch,
mirroring how lnd.py is pulled in only inside the executor's
advanced-mode handlers and the snapshot refresh sweep. An onchain or
lightning deployment never loads it and carries no nutshell
dependency at runtime (doc 07 §9). The exit-loop runner asserts this
with a no-ecash-import gate, the eCash analogue of the no-lnd-import
gate.

Wrapper choice: shells out to the nutshell `cashu` CLI via
subprocess (argv list, no shell), mirroring bitcoin.py / lnd.py. The
arbiter controls the binary path, the mint URL, and the wallet data
dir explicitly so a non-AI reviewer can audit exactly what executes
(doc 05 §2.1). nutshell sits in bin/-style upstream territory like
lncli does (doc 07 §2).

Several wallets, each a directory of its own below CASHU_DIR:

- own: returned tokens are claimed into it, and from there the sats go
  to our own node.
- fund-<handle>: makes one token and nothing else. A wallet derives the
  coins it asks for from a counter, and moves the counter on only after
  the mint has answered. When that answer gets lost, the wallet asks for
  the same coins ever after, and the mint refuses them: in a shared
  wallet every later funding would be paid for nothing. And after a lost
  answer to a melt it still counts the coins that it has spent, and
  could hand them out. (Seen with 0.21.0.)
- <one of these>-copy: made by restore(), for a moment.

A wallet is chosen by its directory, never by `--wallet NAME`: `receive`
of 0.18.1 ignored the name (seen live at sp-uwa0v0).

The mint URL is operator-pinned and NEVER AI-suppliable (doc 07 §2):
there is no default mint, and a missing CASHU_MINT_URL raises rather
than falling back to some public mint - choosing the counterparty
that custodies the float is an operator decision, full stop. A
defund token minted elsewhere is refused when the executor's
swap-claim runs against the pinned mint (the wallet only talks to
the configured mint; the mint-pin check is executor-time because
only the wallet can decode the token's embedded mint URL).

nutshell CLI surface: `invoice <amt> --no-check` (request a mint
quote: prints the bolt11 to pay and a quote id) / `invoice <amt> --id
<quote>` (issue once the quote is paid), `pay <bolt11>` (melt), `send
-d <amt>` (serialize a DLEQ handoff token), `receive <token>`, `burn
--force` and `receive --all` (clean up), `restore` (get back what the
mint has issued), `decode <token>` (JSON), `info`. All calls except
`decode` return raw human-oriented stdout; the executor parses it. The
options
and the texts change between versions, so config/cashu-pin.yaml names
the one that is tested, and ops/mint_contract_test.py tests it. An old
one fails in the handover: 0.18.1 cannot claim a token that a newer
wallet made, once the mint uses the longer keyset ids of 2026.

Timing discipline at the mint boundary: the mint is an EXTERNAL
third party, outside the trusted boundary that bitcoind and LND sit
inside - the no-internal-mitigations rule does NOT apply to it (doc
07 §1). The randomized intra-execution gaps between mint-facing
steps (doc 07 §6 T1) are picked by timing.mint_gap_s(); the
timing-layer executor sleeps them between the quote -> pay -> issue
steps when it lands. This module stays a thin wrapper and does not
sleep on its own.

Hide-secrets discipline: proof secrets, blinding factors, and the
wallet's keyset state stay inside the nutshell wallet's own storage
(CASHU_DIR). This module's callers see only command stdout; the
privacy gateway filters anything that would cross the AI-facing
boundary (doc 05 §4.1).

Stdlib only.
"""
import contextlib
import os
import re
import shutil
import sqlite3
import subprocess
import time
from pathlib import Path

import audit
import state

# Deployment defaults mirror bitcoin.py / lnd.py: next to src/, and
# env-overridable so the test harness can point elsewhere. The wallet
# data dir is the gitignored arbiter/ecash/ runtime subtree (doc 07
# §3, mirroring lnd/).
_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BIN = _ROOT / "bin" / "cashu"
DEFAULT_WALLET_DIR = _ROOT / "ecash"

# Hard cap on cashu wall time. Mint calls are HTTPS round-trips to an
# external host (unlike the local-IPC daemons), and a melt waits on an
# LN payment the mint makes; 60s covers the slow path. A stall longer
# than this means the mint is unreachable or wedged; the caller treats
# the timeout as a refusal and audit-logs the cause. Override via
# CASHU_TIMEOUT_S.
DEFAULT_TIMEOUT_S = 60.0


class EcashError(Exception):
    """Raised on any cashu CLI failure: non-zero exit, timeout, binary
    missing, or missing mint configuration. The dispatch layer catches
    this at the arbiter-internals boundary, audit-logs the cause, and
    returns the uniform refusal to the petitioner. The exception
    message stays inside the arbiter; it never crosses the privacy
    gateway."""


class Refused(EcashError):
    """The mint answered, and it said no, or our wallet did not even ask.
    So nothing happened there."""


# Error codes 1xxxx are about the coins (NUT-00: spent, made up, pending).
# A mint that fails on its way through a request says something else. Then
# there are the two answers of a mint, or of the server in front of it,
# that gets too many requests; and what the wallet says, before it asks
# for a swap, about coins from a key set that the mint does not have.
_REFUSED = re.compile(
    r"Mint Error: .*\(Code: 1\d{4}\)"
    r"|Mint Error: Rate limit exceeded|429 Too Many Requests"
    r"|no keyset with ID|short keyset id"
)
# These coins were issued before (10002 in older mints), or this quote.
_ISSUED = re.compile(r"\(Code: (10002|11003|20002)\)")


def _bin_path():
    """Resolve the cashu binary. Env override CASHU_BIN takes
    precedence, else DEFAULT_BIN."""
    return Path(os.environ.get("CASHU_BIN", DEFAULT_BIN))


def _mint_url():
    """Resolve the operator-pinned mint URL from CASHU_MINT_URL.

    No default, deliberately: the mint custodies the float's backing
    funds (doc 07 §4), so which mint to trust is an operator decision
    made at deployment time. Raising here (rather than defaulting to
    some well-known public mint) is the fail-safe: an unconfigured
    deployment cannot run eCash ops at all."""
    url = os.environ.get("CASHU_MINT_URL", "").strip()
    if not url:
        raise EcashError(
            "CASHU_MINT_URL is not set; the mint is operator-pinned "
            "arbiter config (doc 07 §2) and has no default"
        )
    return url


def wallet_dir(wallet):
    """The directory of a wallet (see the module docstring). Env override
    CASHU_DIR takes precedence, else DEFAULT_WALLET_DIR (the gitignored
    arbiter/ecash/ runtime subtree)."""
    return Path(os.environ.get("CASHU_DIR", DEFAULT_WALLET_DIR)) / wallet


def fund_wallet(handle):
    """The name of the wallet that belongs to a funding."""
    return f"fund-{handle}"


def drop_wallet(wallet):
    """Delete a wallet that has no coins. Each takes a megabyte, and a
    petitioner whose fundings all fail could fill the disk with them."""
    shutil.rmtree(wallet_dir(wallet), ignore_errors=True)


def _timeout_s():
    """Resolve the per-call wall-time cap. Env override
    CASHU_TIMEOUT_S takes precedence."""
    return float(os.environ.get("CASHU_TIMEOUT_S", DEFAULT_TIMEOUT_S))


def _run(*args, wallet="own", typed=None, timeout_s=None):
    """Invoke the cashu CLI with connection flags prepended; return
    stdout as a string. Raises EcashError on any failure. typed is what
    the program gets to read on stdin.

    Argv-list form (no shell): each argument is a separate process
    argv entry, so petitioner-supplied strings (the defund token)
    flow through without shell-metacharacter expansion. Every argv
    element is stringified explicitly.

    Two flags are always prepended: --host for the pinned mint URL, and
    --yes, because nobody sits at the wallet's stdin to answer a
    question (the operator's channel is the console, not this
    subprocess). The wallet is chosen by the CASHU_DIR environment
    variable nutshell reads (see the module docstring), set explicitly
    on the subprocess so an inherited value cannot silently redirect
    it. A reviewer can read this single _run helper and know the entire
    connection surface, exactly as with lnd.py's _run.
    """
    cmd = [
        str(_bin_path()),
        f"--host={_mint_url()}",
        "--yes",
    ] + [str(a) for a in args]
    env = dict(os.environ)
    env["CASHU_DIR"] = str(wallet_dir(wallet))
    timeout_s = timeout_s or _timeout_s()
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            input=typed or "",
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
            # Ctrl-C in the arbiter's terminal goes to the arbiter only.
            # It then waits for this program (executor.py).
            start_new_session=True,
            env=env,
        )
    except subprocess.TimeoutExpired:
        raise EcashError(f"cashu timed out after {timeout_s}s")
    except FileNotFoundError:
        raise EcashError(f"cashu not found at {cmd[0]}")
    if result.returncode != 0:
        # cashu's stderr can mention amounts, the mint URL, quote ids,
        # or token fragments. Retained inside the exception so the
        # dispatch layer can audit-log the cause; the petitioner only
        # ever sees the uniform refusal. Truncated to discourage any
        # caller from surfacing it verbatim; the reason is at the end,
        # after the wallet's log lines.
        raise EcashError(
            f"cashu exited {result.returncode}: "
            f"{result.stderr.strip()[-200:]}"
        )
    return result.stdout


# Wallet operations. All return raw stdout text (see module docstring
# on deferred parsing). The executor orchestrates these into the fund
# and defund flows of doc 07 §3, sleeping timing.mint_gap_s() between
# the mint-facing steps (doc 07 §6 T1).

def mint_quote(handle, amount_sat):
    """Request a mint quote for amount_sat WITHOUT blocking on
    payment: step one of the fund flow (doc 07 §3). The output
    carries the bolt11 invoice the arbiter pays via lnd.payinvoice()
    and the quote id that mint() completes against. Both work in the
    funding's own wallet."""
    return _run("invoice", int(amount_sat), "--no-check", wallet=fund_wallet(handle))


def mint(handle, amount_sat, quote_id):
    """Complete issuance against a paid mint quote: the last step of
    the fund flow. Submits blinded outputs and receives proofs. If the
    mint has done that before, its answer got lost: then the proofs come
    another way. Returns the name of the wallet that has them."""
    wallet = fund_wallet(handle)
    try:
        _run("invoice", int(amount_sat), "--id", quote_id, wallet=wallet)
        return wallet
    except EcashError as e:
        if not _ISSUED.search(str(e)):
            raise
    return restore(wallet)


def restore(wallet, timeout_s=None):
    """Fetch again everything that the mint has ever issued to a wallet
    and that is not spent. nutshell can do that only from the seed words
    and in a new wallet: returns the name of that copy. The wallet itself
    stays as it is, so this can be cut off at any point and repeated.

    All coins must leave the copy together. It does not know which
    numbers (_numbers_used) are taken, so the mint would refuse whatever
    it asks for."""
    words = re.search(r"Mnemonic:\s*- (.+)", _run("info", "--mnemonic", wallet=wallet))
    if not words:
        raise EcashError("could not read the seed words of the wallet")
    copy = f"{wallet}-copy"
    drop_wallet(copy)  # of a try that was cut off
    # By itself, nutshell gives up after 50 numbers without a coin. So
    # that it goes through all of them, it may meet as many empty batches
    # as there are, and one more.
    _run("restore", "--batch", 100, "--to", _numbers_used(wallet) // 100 + 2,
         wallet=copy, typed=words.group(1) + "\n", timeout_s=timeout_s)
    return copy


def _numbers_used(wallet):
    """How many secret numbers a wallet has used up. Each coin that it
    ever asked for took the next one, also when the mint refused: with a
    few worthless tokens the petitioner can use up hundreds. No command
    shows this, but the wallet's database does."""
    database = wallet_dir(wallet).absolute() / "wallet" / "wallet.sqlite3"
    try:
        with contextlib.closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)) as conn:
            return conn.execute("SELECT MAX(counter) FROM keysets").fetchone()[0] or 0
    except sqlite3.Error as e:
        raise EcashError(f"cannot read {database}: {e}")


def send(wallet, amount_sat):
    """Serialize amount_sat of proofs from the wallet into a V4
    cashuB token string (printed on stdout): the fund flow's handoff
    artifact, deposited in the result registry for the petitioner.

    -d embeds DLEQ proofs (NUT-12) in the token so the petitioner's
    wallet can verify it offline (doc 07 §2: DLEQ mandatory in both
    wallets). Without it a malicious mint's per-client signing could tag
    the handoff token undetectably."""
    return _run("send", "-d", int(amount_sat), wallet=wallet)


def receive(token):
    """Swap-claim a serialized token into the arbiter's own wallet: the
    defund flow. Raises Refused if the mint does not take it, because
    it is spent or made up. Any other error can mean that the mint took
    it and we did not hear so."""
    try:
        return _run("receive", token)
    except EcashError as e:
        if _REFUSED.search(str(e)):
            raise Refused(str(e)) from None
        raise


def pay(bolt11):
    """Melt proofs of the arbiter's own wallet to pay a bolt11 invoice,
    one of our own node."""
    return _run("pay", bolt11)


def tidy(wallet="own"):
    """Forget the coins of a wallet that the mint calls spent, and take
    back those that an interrupted payment left reserved. The output ends
    with what can be spent now."""
    _run("burn", "--force", wallet=wallet)
    return _run("receive", "--all", wallet=wallet)


def decode(token):
    """Decode a serialized cashuB token to nutshell's JSON form
    (printed on stdout): amounts per proof, the embedded mint URL, and
    DLEQ proofs. JSON, unlike the other wrapper calls' human text, so
    the executor parses it directly.

    The executor uses this at the START of a defund, before the
    swap-claim, to enforce the operator-pinned mint (doc 07 §2): a
    token whose embedded mint URL is not CASHU_MINT_URL is refused
    locally, without contacting any mint - decode is offline. This is
    the executor-time enforcement point the design names: only the
    wallet can decode a token's embedded mint URL, and decode does it
    without spending or swapping anything."""
    return _run("decode", token)


def info():
    """Return what the wallet and the mint say about themselves. An
    unreachable mint is not an error here; its lines are just missing.
    Without --reload the wallet would repeat what the mint said once."""
    return _run("info", "--mint", "--reload")


def mint_answers(said=None):
    """True if the mint can be reached right now. said is the output of
    info(), if the caller has it already."""
    return "Supported NUTS" in (said or info())


# === Allowance and outstanding-float ledger =========================
#
# Doc 07 §8: the float replaces per-action control with a
# pre-committed loss bound, so the bound must be hard.
#
# ecash_allowance_sats is operator config, console-edited like the
# registry and standing approvals (one YAML file per concern, per
# arbiter/config/README.md). The gateway's fund_ecash gate refuses
# when outstanding + requested > allowance, BEFORE standing approvals
# are consulted: a HITL approval cannot exceed the allowance, so an
# operator's tired "approve" cannot widen the blast radius.
#
# A missing or unreadable config reads as allowance 0, which refuses
# every fund: the float cannot exist until the operator explicitly
# writes its bound. The optional rate cap (ecash_funding_rate,
# doc 07 §8) is deferred until the executor lands - the outstanding
# cap is the hard bound; the rate cap refines it over time and needs
# real funding traffic to tune against.

DEFAULT_ALLOWANCE_PATH = _ROOT / "config" / "ecash.yaml"

_ALLOWANCE_KEY = "ecash_allowance_sats"


def _allowance_path():
    raw = os.environ.get("SPACER_ECASH_ALLOWANCE_PATH")
    return Path(raw) if raw else DEFAULT_ALLOWANCE_PATH


def allowance_sats():
    """Return the operator-set allowance in sats, or 0 when unset.

    The config is one `ecash_allowance_sats: <int>` line in
    config/ecash.yaml (comments allowed). Anything unreadable or
    unparseable, or a second such line, reads as 0 - fail toward
    refusing funds - and is audit-logged for operator triage, mirroring
    standing_approvals' read/parse error handling."""
    path = _allowance_path()
    if not path.exists():
        return 0
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, ValueError) as e:
        audit.record("ecash_allowance_read_error", {"reason": str(e)})
        return 0
    lines = [line.split("#", 1)[0].partition(":") for line in text.splitlines()]
    values = [value.strip() for key, _, value in lines if key.strip() == _ALLOWANCE_KEY]
    if not values:
        return 0
    if len(values) > 1 or not re.fullmatch(r"[0-9]+", values[0]):
        audit.record(
            "ecash_allowance_parse_error",
            {"reason": f"{_ALLOWANCE_KEY} must be there once, with a plain number"},
        )
        return 0
    return int(values[0])


# Outstanding-float ledger. Append-only rows, written by the
# timing-layer executor. Outstanding is what left our node for the mint
# minus what arrived from there (doc 07 §8). Whatever became of the
# rest - the petitioner has it, the arbiter's own wallet has it, fees
# took it, the mint kept it - it is gone until our own node has it.
#
# A fund row is written right BEFORE the mint is paid. If the mint
# never delivers, or the power goes out, the sats stay counted, because
# they are gone. Only when our node reports that it paid nothing does
# a defund row with the same handle take the fund row back.
#
# ecash_expected holds the payment hashes of our own invoices that the
# mint was asked to pay. A payment can arrive much later than the
# wallet waits for it, and also after a power cut.
_SCHEMA = """
CREATE TABLE IF NOT EXISTS ecash_ledger (
    id          INTEGER PRIMARY KEY,
    direction   TEXT NOT NULL CHECK (direction IN ('fund', 'defund')),
    amount_sats INTEGER NOT NULL,
    handle      TEXT NOT NULL,
    recorded_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS ecash_expected (
    payment_hash TEXT PRIMARY KEY
);
"""
state.register_schema(_SCHEMA)


def outstanding_sats():
    """Return the outstanding float: what left minus what arrived, and
    never below 0 at any point on the way.

    The floor matters for the gate: tokens can come from third parties
    and be defunded through us. Such a surplus must not count as credit
    for later funding, or it would widen the headroom past the
    allowance."""
    with state.connect() as conn:
        return _outstanding(conn)


def _outstanding(conn):
    total = 0
    for direction, amount in conn.execute(
        "SELECT direction, amount_sats FROM ecash_ledger ORDER BY id"
    ):
        total = max(0, total + (amount if direction == "fund" else -amount))
    return total


def record_funded(handle, amount_sats):
    """Count sats that leave for the mint. Executor-side: called right
    before the mint's invoice is paid, and for the routing fee after it.
    Audit-logs amount and outstanding before/after per doc 07 §8."""
    return _record("fund", handle, amount_sats)


def record_not_funded(handle):
    """Take back what record_funded() counted for this request, if it
    did: the mint was not paid."""
    with state.connect() as conn:
        counted, = conn.execute(
            "SELECT SUM(CASE direction WHEN 'fund' THEN amount_sats ELSE -amount_sats END) "
            "FROM ecash_ledger WHERE handle = ?",
            (handle,),
        ).fetchone()
    if counted:
        _record("defund", handle, counted)


def expect(payment_hash):
    """Write down that the mint will be asked to pay this invoice."""
    with state.connect() as conn:
        conn.execute("INSERT INTO ecash_expected VALUES (?)", (payment_hash,))


def expected():
    """The payment hashes of all invoices that may still be paid."""
    with state.connect() as conn:
        return [h for (h,) in conn.execute("SELECT payment_hash FROM ecash_expected")]


def record_arrived(payment_hash, amount_sats):
    """Count sats that our own node has received for an expected
    invoice."""
    return _record("defund", payment_hash, amount_sats)


def forget(payment_hash):
    """This invoice cannot be paid any more."""
    with state.connect() as conn:
        conn.execute("DELETE FROM ecash_expected WHERE payment_hash = ?", (payment_hash,))


def _record(direction, handle, amount_sats):
    amount = int(amount_sats)
    if amount <= 0:
        raise ValueError(f"amount_sats must be positive, got {amount}")
    with state.connect() as conn:
        before = _outstanding(conn)
        conn.execute(
            "INSERT INTO ecash_ledger "
            "(direction, amount_sats, handle, recorded_at) "
            "VALUES (?, ?, ?, ?)",
            (direction, amount, handle, time.time()),
        )
        # In one step, or a power cut could count it twice.
        conn.execute("DELETE FROM ecash_expected WHERE payment_hash = ?", (handle,))
        after = _outstanding(conn)
    audit.record(
        f"ecash_ledger_{direction}",
        {
            "handle": handle,
            "amount_sats": amount,
            "outstanding_before_sats": before,
            "outstanding_after_sats": after,
        },
    )
    return after


# This module is imported lazily, on the first ecash-mode dispatch -
# which is AFTER the boot path (arbiter.main) has already run
# state.migrate(). Re-running migrate here applies the just-registered
# ecash_ledger fragment to the live database; the call is idempotent
# (CREATE TABLE IF NOT EXISTS) and cheap, and it keeps the lazy-import
# discipline without requiring boot to know about this module. The
# state.path() guard skips the case where this module is imported
# before the host process has configured state at all (the smoke test
# below, library-style imports): there the host's own configure() +
# migrate() applies the fragment, like every other subsystem.
if state.path() is not None:
    state.migrate()


if __name__ == "__main__":
    # Smoke test: a fake cashu script exercises argv construction,
    # env pinning, and error paths without a live mint (the live mint
    # is sp-2hwco4.4); the allowance + ledger sections round-trip
    # against temp files. Same pattern as lnd.py's smoke test.
    import shutil
    import sys
    import tempfile

    work = Path(tempfile.mkdtemp(prefix="arbiter-ecash-smoke-"))
    fake = work / "cashu"
    argv_log = work / "argv.log"
    # The fake echoes its full argv and the CASHU_DIR it saw to a side
    # file so the test can assert exact arg/env propagation, then
    # dispatches a canned reply per the first non-flag arg.
    fake.write_text(
        f"""#!/bin/sh
# Fake cashu for arbiter/src/ecash.py smoke test.
echo "CASHU_DIR=$CASHU_DIR $@" >> {argv_log}
while [ $# -gt 0 ]; do
  case "$1" in
    --host=*|--yes) shift;;
    *) break;;
  esac
done
case "$1" in
  burn)
    printf 'Balance: 95 sat\\n'
    ;;
  restore)
    read words
    mkdir -p "$CASHU_DIR"; echo "$words" > "$CASHU_DIR/words"
    ;;
  invoice)
    case "$*" in
      *q_issued*)
        mkdir -p "$CASHU_DIR"
        echo "Exception: Mint Error: outputs already signed (Code: 11003)" >&2
        exit 1
        ;;
    esac
    printf 'Invoice: lnbc10n1pfakeinvoice\\nQuote id: q_fake01\\n'
    ;;
  send)
    printf 'cashuBfakesmokevector\\n'
    ;;
  receive)
    case "$2" in
      *spent*) echo "Exception: Mint Error: proofs already spent (Code: 11001)" >&2; exit 1;;
      *broken*) echo "Exception: Mint Error: database is locked (Code: 0)" >&2; exit 1;;
    esac
    printf 'Received 1000 sat\\nBalance: 2500 sat\\n'
    ;;
  pay)
    printf 'Paying Lightning invoice ... Invoice paid.\\n'
    ;;
  info)
    printf 'Version: nutshell/fake\\nMint URL: https://mint.example.test\\n        - Supported NUTS: NUT-4\\n'
    case "$2" in --mnemonic) printf 'Mnemonic:\\n - legal winner yellow\\n';; esac
    ;;
  decode)
    printf '{{"token": [{{"mint": "https://mint.example.test", "proofs": [{{"amount": 300}}, {{"amount": 200}}]}}], "unit": "sat"}}\\n'
    ;;
  failboom)
    echo "mint unreachable" >&2
    exit 1
    ;;
  slow)
    sleep 5
    ;;
  *)
    echo "unknown command: $1" >&2
    exit 64
    ;;
esac
"""
    )
    fake.chmod(0o755)
    os.environ["CASHU_BIN"] = str(fake)
    os.environ["CASHU_MINT_URL"] = "https://mint.example.test"
    os.environ["CASHU_DIR"] = str(work / "wallet")

    tmp_audit = work / "audit.log"
    tmp_state = work / "state.db"
    audit.configure(tmp_audit)
    state.configure(tmp_state)
    state.migrate()

    try:
        # Wallet round-trips: raw stdout comes back verbatim.
        out = mint_quote("h1", 1000)
        assert "lnbc10n1pfakeinvoice" in out, out
        assert mint("h1", 1000, "q_fake01") == "fund-h1"
        assert send("fund-h1", 500).strip() == "cashuBfakesmokevector"
        assert "Received" in receive("cashuBfakesmokevector")
        assert "Invoice paid" in pay("lnbc10n1pfakeinvoice")
        assert "2500 sat" in tidy()
        assert "nutshell" in info() and mint_answers()
        assert not mint_answers("Version: nutshell/fake")
        # A lost answer: a copy, made from the wallet's seed words, looks
        # for its coins under every number that the wallet has used.
        def numbers(wallet, *used):
            where = wallet_dir(wallet) / "wallet"
            where.mkdir(parents=True, exist_ok=True)
            with contextlib.closing(sqlite3.connect(where / "wallet.sqlite3")) as conn, conn:
                conn.execute("CREATE TABLE keysets (id TEXT, counter INTEGER)")
                conn.executemany("INSERT INTO keysets VALUES ('00', ?)", [(n,) for n in used])

        numbers("fund-h2")
        numbers("own", 12, 950, 0)
        (wallet_dir("fund-h2-copy") / "left").mkdir(parents=True)  # by a try that was cut off
        assert mint("h2", 1000, "q_issued") == "fund-h2-copy" and restore("own") == "own-copy"
        for copy in ("fund-h2-copy", "own-copy"):
            assert [f.name for f in wallet_dir(copy).iterdir()] == ["words"], copy
            assert (wallet_dir(copy) / "words").read_text() == "legal winner yellow\n"
        try:
            restore("fund-h1")
            raise AssertionError("must raise")
        except EcashError as e:
            assert "cannot read" in str(e), e

        # Only a clear no means that the mint has not taken the token.
        for token, kind in (("cashuBspent", Refused), ("cashuBbroken", EcashError)):
            try:
                receive(token)
                raise AssertionError("must raise")
            except EcashError as e:
                assert type(e) is kind, e

        # decode emits JSON (unlike the human-text wallet calls); the
        # executor parses the embedded mint URL for the mint-pin check
        # and the proof amounts.
        import json as _json_dec
        parsed = _json_dec.loads(decode("cashuBfakesmokevector"))
        assert parsed["token"][0]["mint"] == "https://mint.example.test", parsed
        assert sum(p["amount"] for p in parsed["token"][0]["proofs"]) == 500, parsed

        # Argv assertion: connection flags prepended in order, args
        # stringified and propagated without shell expansion, and the
        # right wallet: a funding has its own.
        argv = argv_log.read_text().splitlines()
        assert "--wallet" not in " ".join(argv), argv
        root, flags = f"CASHU_DIR={work / 'wallet'}", "--host=https://mint.example.test --yes"
        for command in ("invoice 1000 --no-check", "invoice 1000 --id q_fake01", "send -d 500"):
            assert f"{root}/fund-h1 {flags} {command}" in argv, argv
        for command in ("receive cashuBfakesmokevector", "pay lnbc10n1pfakeinvoice",
                        "burn --force", "receive --all"):
            assert f"{root}/own {flags} {command}" in argv, argv
        assert f"{root}/fund-h2-copy {flags} restore --batch 100 --to 2" in argv, argv
        assert f"{root}/own-copy {flags} restore --batch 100 --to 11" in argv, argv

        # Missing mint URL must raise before any subprocess runs: the
        # mint is operator-pinned with no default.
        prior = os.environ.pop("CASHU_MINT_URL")
        raised = False
        try:
            info()
        except EcashError as e:
            raised = "CASHU_MINT_URL" in str(e)
        assert raised, "missing mint URL must raise"
        os.environ["CASHU_MINT_URL"] = prior

        # Non-zero exit becomes EcashError with truncated stderr.
        raised = False
        try:
            _run("failboom")
        except EcashError as e:
            raised = "exited 1" in str(e)
        assert raised, "non-zero exit must raise"

        # Timeout: the fake sleeps 5s; the cap is 1s.
        os.environ["CASHU_TIMEOUT_S"] = "1"
        raised = False
        try:
            _run("slow")
        except EcashError as e:
            raised = "timed out" in str(e)
        assert raised, "timeout must raise"

        # Missing binary: a clean error rather than an OSError leak.
        os.environ["CASHU_BIN"] = "/nonexistent/path/cashu"
        raised = False
        try:
            info()
        except EcashError as e:
            raised = "not found" in str(e)
        assert raised, "missing binary must raise"
        os.environ["CASHU_BIN"] = str(fake)

        # Allowance: missing file reads as 0 (fail toward refusing).
        allowance_yaml = work / "ecash.yaml"
        os.environ["SPACER_ECASH_ALLOWANCE_PATH"] = str(allowance_yaml)
        assert allowance_sats() == 0, "missing config must read as 0"

        # Well-formed config round-trips, comments stripped.
        allowance_yaml.write_text(
            "# petty-cash bound, doc 07 §8\necash_allowance_sats: 50000\n"
        )
        assert allowance_sats() == 50000

        # Anything but one plain number reads as 0 and audit-logs. A
        # second line may have been meant to lower the first.
        for text in ("lots", "-5", "50,000", "", "50000\necash_allowance_sats: 1000"):
            allowance_yaml.write_text(f"ecash_allowance_sats: {text}\n")
            assert allowance_sats() == 0, text
        allowance_yaml.write_text("unrelated_key: 9\n")
        assert allowance_sats() == 0

        # Ledger: empty table = outstanding 0; fund/defund rows move
        # it; the floor clamps a defund surplus to 0.
        assert outstanding_sats() == 0
        assert record_funded("h_fund_1", 30000) == 30000
        assert record_funded("h_fund_2", 5000) == 35000
        for _ in range(2):
            record_not_funded("h_fund_2")
            record_not_funded("h_never_counted")
            assert outstanding_sats() == 30000
        for payment_hash in ("aa", "bb", "cc"):
            expect(payment_hash)
        assert record_arrived("aa", 5000) == 25000
        assert expected() == ["bb", "cc"], "it must not be counted twice"
        forget("bb")
        assert outstanding_sats() == 25000
        assert record_arrived("cc", 40000) == 0 and expected() == [], (
            "defund surplus must clamp outstanding at 0"
        )
        assert record_funded("h_fund_3", 1000) == 1000, (
            "defund surplus must not count as credit for the next fund"
        )
        raised = False
        try:
            record_funded("h_bad", 0)
        except ValueError:
            raised = True
        assert raised, "non-positive amount must raise"

        # Audit log carries the ledger trail with before/after.
        import json as _json
        events = [
            _json.loads(line)
            for line in tmp_audit.read_text().splitlines()
            if line.strip()
        ]
        names = [e["event"] for e in events]
        assert names.count("ecash_ledger_fund") == 3, names
        assert names.count("ecash_ledger_defund") == 3, names
        assert "ecash_allowance_parse_error" in names, names
        first_fund = next(
            e for e in events if e["event"] == "ecash_ledger_fund"
        )
        assert first_fund["payload"]["outstanding_before_sats"] == 0
        assert first_fund["payload"]["outstanding_after_sats"] == 30000

        print(f"OK: ecash wrapper + allowance ledger round-trips at {work}")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    sys.exit(0)
