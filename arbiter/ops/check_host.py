#!/usr/bin/env python3
"""
Is this computer ready to run the arbiter? Start it with
arbiter/bin/check, before the first start and after every change of the
settings.

It asks and reads; it changes nothing and pays nothing. Every line
starts with

  ok    fine
  look  not wrong, but the operator should know
  FIX   repair this first

Exit status 1 if there is anything to repair. Stdlib only.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import arbiter
import audit
import denominations
import ecash
import executor
import gateway
import network
import registry
import snapshots
import standing_approvals
import state

OK, LOOK, FIX = "ok", "look", "FIX"

UNITS = Path("/etc/systemd/system")
ACCOUNTS = Path("/etc/passwd")

# The modules report trouble with a config file to the audit log. Here
# it is collected and shown instead: this check leaves no trace.
_reported = []


def _collect(event, payload=None, sync=True):
    _reported.append(f"{event} {payload or ''}")


def _output(*cmd):
    """What a system command prints, or None where there is no such
    command (or it fails)."""
    try:
        return subprocess.run(
            cmd, capture_output=True, text=True, timeout=20, check=True
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


def check_settings():
    s = arbiter.check_settings()
    yield OK, f"{s['network']}, mode {s['mode']}"
    yield OK, (
        f"fees: at most {s['max_onchain_fee_sats']} sats for an on-chain payment, "
        f"{s['max_lightning_fee_sats_per_10000']} sats per 10,000 over Lightning"
    )


def check_clock():
    synced = _output("timedatectl", "show", "-p", "NTPSynchronized", "--value")
    if synced is None:
        yield LOOK, f"cannot tell whether the clock is right: it says {time.ctime()}"
    elif synced != "yes":
        yield FIX, "the clock is not set from the network yet (timedatectl)"
    else:
        yield OK, "the clock is set from the network"
        if _output("systemctl", "is-enabled", "systemd-time-wait-sync") != "enabled":
            yield LOOK, (
                "after a power cut the arbiter may start before the clock is right: "
                "sudo systemctl enable systemd-time-wait-sync"
            )


def check_units():
    """Whether systemd, where there is one, starts the arbiter and the
    snapshots, and from units that belong to this version."""
    if _output("systemctl", "--version") is None:
        return
    for name in ("spacer-arbiter.service", "spacer-arbiter-snapshot.timer"):
        if _output("systemctl", "is-enabled", name) != "enabled":
            yield LOOK, f"{name} does not start with this computer: see ops/README.md"
    for unit in sorted((ROOT / "ops").glob("spacer-arbiter*")):
        installed = UNITS / unit.name
        try:
            current = not installed.exists() or installed.read_bytes() == unit.read_bytes()
        except PermissionError:
            current = False
        if not current:
            yield FIX, (
                f"{installed} is not from this version, or only root can read it: "
                f"sudo install -m 644 {unit} {UNITS}/ && sudo systemctl daemon-reload"
            )


def check_power():
    throttled = _output("vcgencmd", "get_throttled")
    if throttled is None:
        return  # not a Raspberry Pi
    if throttled.endswith("=0x0"):
        yield OK, "the power supply is strong enough"
    else:
        yield LOOK, f"low voltage or heat since the last start ({throttled}): data can get lost"


def check_files():
    if ROOT.stat().st_mode & 0o077:
        yield FIX, f"other accounts can look into {ROOT}: chmod 700 {ROOT}"
    else:
        yield OK, f"{ROOT} is closed to other accounts"
    others = [
        fields[0] for fields in (
            line.split(":") for line in ACCOUNTS.read_text(encoding="utf-8", errors="replace").splitlines()
        )
        if len(fields) == 7 and fields[2].isdigit() and 1000 <= int(fields[2]) < 60000
        and int(fields[2]) != os.getuid() and not fields[6].strip().endswith(("nologin", "false"))
    ]
    if others:
        yield LOOK, (
            f"these accounts can log in here and reach the gateway's port: {', '.join(others)}. "
            "The petitioner must not have one"
        )


def check_disk():
    state.configure()
    where = Path(state._path).parent
    free = shutil.disk_usage(where).free / 1e9
    yield (OK if free > 2 else FIX), f"{free:.0f} GB free for the state and the audit log"
    if (_output("findmnt", "-no", "SOURCE", "-T", str(where)) or "").startswith("/dev/mmcblk"):
        yield LOOK, "the state is on an SD card; an SSD is faster and lives longer"
    # Every request waits for the disk. If that takes longer than a
    # latency step, the petitioner can see it.
    slowest = 0.0
    with tempfile.TemporaryFile(dir=where) as f:
        for _ in range(50):
            started = time.monotonic()
            f.write(b"x" * 500)
            f.flush()
            os.fsync(f.fileno())
            slowest = max(slowest, time.monotonic() - started)
    step = float(os.environ.get("ARBITER_LATENCY_S", gateway.DEFAULT_LATENCY_TARGET_S))
    level, advice = OK, ""
    if slowest * 4 > step:  # a request writes up to three times
        level, advice = LOOK, f"; set ARBITER_LATENCY_S to {max(0.5, round(slowest * 8, 1))}"
    yield level, f"the slowest of 50 writes took {slowest * 1000:.0f} ms, replies leave every {step} s{advice}"


def check_node():
    mode = os.environ.get("SPACER_MODE", "onchain")
    problem = executor._node_problem("manage_bitcoin")
    if problem:
        yield FIX, f"the node cannot pay: {problem}"
        return
    yield OK, f"the node is on {network.current().name} and up to date"
    if mode != "onchain":
        import lnd
        if lnd._macaroon().name == "admin.macaroon":
            yield LOOK, "the arbiter has LND's admin key and needs only a small one: see ops/README.md"
        problem = executor._node_problem("manage_lightning")
        yield (LOOK, f"no Lightning payment yet: {problem}") if problem else (OK, "it has an active channel")
    sats = snapshots._read_backend("query_balance")
    yield LOOK, f"its wallet holds {sats:,} sats. Whatever is in it is at risk"
    if network.current().name == "mainnet":
        yield LOOK, "mainnet: every payment is real money"


def check_mint():
    if os.environ.get("SPACER_MODE") != "ecash":
        return
    said = ecash.info()
    pinned = (ROOT / "config" / "cashu-pin.yaml").read_text(encoding="utf-8").rsplit("cashu_pin_version:", 1)[1].strip()
    if f"Version: {pinned}\n" in said:
        yield OK, f"cashu is version {pinned}, as tested"
    else:
        yield FIX, f"cashu is not version {pinned}: its messages may read differently"
    if "Supported NUTS" in said:
        yield OK, f"the mint {ecash._mint_url()} answers"
    else:
        yield FIX, f"the mint does not answer: {said.strip().splitlines()[-1]}"
    # ppk: sats per thousand coins. The wallet plans a payment with too few
    # sats for them. At 300 a second try helps, at 600 none does.
    ppk = max(map(int, re.findall(r"unit: sat +active: True +fee \(ppk\): (\d+)", said)), default=0)
    if ppk > 300:
        yield FIX, (
            f"the mint takes {ppk} sats for 1000 coins. Above 300 the wallet cannot pay out "
            "what the AI returns: use another mint"
        )
    sats = ecash.allowance_sats()
    yield (OK if sats else LOOK), f"the AI may hold up to {sats:,} sats of eCash"


def check_config():
    amounts = sorted(denominations.allowed())
    yield (OK if amounts else FIX), f"amounts the AI may name: {', '.join(map(str, amounts)) or 'none'}"
    registry.configure()
    now = time.time()
    usable = [e for e in registry.list_entries() if not e[6] and e[5] > now]
    yield (OK if usable else LOOK), f"{len(usable)} destinations are registered and unused"
    rules = standing_approvals._load_rules()
    for rule in rules:
        yield OK, (
            f"approved without asking: {rule['op']} to {rule['destination']}, "
            f"up to {rule.get('max_amount_sats', 'any')} sats"
        )
    if not rules:
        yield LOOK, "nothing is approved in advance: every payment will be refused"
    for problem in _reported:
        yield FIX, problem


def check_history():
    """What the audit log knows about money that somebody should look
    for. Only the log is read: the database belongs to the arbiter."""
    path = Path(os.environ.get("AUDIT_LOG_PATH", audit.DEFAULT_PATH))
    if not path.exists():
        return
    unknown, ledger, stuck = [], None, None
    with open(path, encoding="utf-8", errors="replace") as log:
        for line in log:
            try:
                record = json.loads(line)
                event, payload = record["event"], record["payload"]
            except (ValueError, KeyError, TypeError):
                continue  # half a line, from a power cut
            if event in ("action_outcome_unknown", "action_interrupted"):
                unknown.append((record["ts"], payload["op"], payload["handle"]))
            elif event == "ecash_recovered":
                unknown = [u for u in unknown if payload["wallet"] not in (u[2], "own")
                           or (payload["wallet"] == "own" and u[1] != "defund_ecash")]
            elif event in ("ecash_ledger_fund", "ecash_ledger_defund"):
                ledger, stuck = payload["outstanding_after_sats"], None
            elif event == "ecash_melt_failed":
                stuck = f"{record['ts']}: {payload['reason']}"
    for when, op, handle in unknown[-5:]:
        yield LOOK, f'{when} {op} {handle} ended as "unknown": see ops/README.md'
    if len(unknown) > 5:
        yield LOOK, f"{len(unknown) - 5} more before these"
    if ledger is not None:
        yield OK, f"{ledger:,} sats went to the mint and have not come back; they count against the allowance"
    if stuck:
        yield LOOK, f"eCash waits in the arbiter's own wallet, last try {stuck}"


def main():
    audit.record = _collect
    worst = OK
    for check in (
        check_settings, check_clock, check_units, check_power, check_files, check_disk,
        check_node, check_mint, check_config, check_history,
    ):
        try:
            for level, text in check():
                print(f"{level:5} {audit.visible(text)}")
                worst = FIX if FIX in (level, worst) else worst
        except Exception as e:
            print(f"{FIX:5} {check.__name__[6:]}: {audit.visible(str(e))}")
            worst = FIX
    return 1 if worst == FIX else 0


if __name__ == "__main__":
    sys.exit(main())
