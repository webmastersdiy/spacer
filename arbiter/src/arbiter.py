"""
Arbiter entry point.

Wires the audit log and local state into the privacy gateway and
starts the network listener. There is no other way to launch the
arbiter from inside this codebase; this is the single audit-loggable
boot path. Operator-side commands (registry add, the console) reach
the same files directly, not through the gateway.

It starts only when it can do its work: settings that make no sense, a
second arbiter on the same state or a clock that is behind end the
start with one line on stderr and exit status 1.

SIGTERM, SIGINT and SIGHUP (a closed terminal) stop it in order: no new
request, a payment that is running may finish, then exit. Anything
harder (SIGKILL, a power cut) is also safe, but a payment that was
running is then reported as "unknown" (executor.py).

Per design-docs/origin/05--2026-05-05-0948-architecture-overview.md §2.1, §3, §4.1.
"""
import os
import signal
import sqlite3
import sys
import threading

import audit
import executor
import gateway
import network
import registry
import state
# Subsystems with their own SQLite tables are imported here so their
# state.register_schema() calls run at import time, before
# state.migrate() applies the union. A subsystem that is not imported
# at boot does not get its tables created. Adding a new subsystem is
# a one-line edit here plus its own module.
#
# The recipient address registry (§4.7) is backed by a YAML file at
# arbiter/config/destinations.yaml, not the SQLite state.db, so it
# does not appear in this list. It is wired up via registry.configure()
# in main() instead.
#
# executor (the timing-layer drainer, doc 05 §4.6) is imported above; it
# owns no tables (it drains timing's), and it imports ecash.py / lnd.py
# lazily inside its handlers, so importing it here does not pull in the
# nutshell or lncli dependency (doc 07 §9).
import results  # noqa: F401  (registers results, result_poll_floor)
import snapshots  # noqa: F401  (registers read_snapshots, doc 15)
import timing  # noqa: F401  (registers pending_actions, pending_results)

_MODES = ("onchain", "lightning", "full", "ecash")

# The settings that are numbers, each with the smallest and the largest
# value that makes sense. A slip of the finger must not pay 30 times the
# amount in fees.
_NUMBERS = {
    "SPACER_MAX_FEE_SATS": (0, 1_000_000),
    "SPACER_MAX_LN_FEE_PCT": (0, 10),
    "SPACER_MELT_RESERVE_PCT": (0, 50),
    "SPACER_DRAIN_TICK_S": (0.01, 60),
    "BITCOIN_CLI_TIMEOUT_S": (1, 3600),
    "LNCLI_TIMEOUT_S": (1, 3600),
    "CASHU_TIMEOUT_S": (1, 3600),
    "ARBITER_LATENCY_S": (0, 60),
    "ARBITER_PORT": (1, 65535),
}

# The network of the first start.
state.register_schema("CREATE TABLE IF NOT EXISTS network (name TEXT NOT NULL);")


def check_settings():
    """Return the settings that decide about money. Raise ValueError
    for one that would only show at the first request or, worse, at the
    first payment."""
    for name in ("SPACER_TIMING_MODE", "SPACER_SCALE_MODE"):
        if os.environ.get(name) != "test":
            raise ValueError(
                f"{name} is not set to test. The production mode does not "
                "exist yet, and without test mode every request is refused"
            )
    mode = os.environ.get("SPACER_MODE", "onchain")
    if mode not in _MODES:
        raise ValueError(f"SPACER_MODE={mode}: use one of {', '.join(_MODES)}")
    for name, (least, most) in _NUMBERS.items():
        text = os.environ.get(name, str(least))
        try:
            fits = least <= float(text) <= most
        except ValueError:
            fits = False
        if not fits:
            raise ValueError(f"{name}={text}: use a number from {least} to {most}")
    return {"network": network.current().name, "mode": mode, **executor.fee_settings()}


def _check_network(name):
    """What is in the state directory belongs to one network: payments
    that wait, eCash that is out, the balance shown last. On another one
    it would be wrong, and on mainnet that costs money."""
    with state.connect() as conn:
        first = conn.execute("SELECT name FROM network").fetchone()
        if first is None:
            conn.execute("INSERT INTO network (name) VALUES (?)", (name,))
    if first is not None and first[0] != name:
        raise ValueError(
            f"SPACER_NETWORK={name}, but {state.path()} belongs to {first[0]}. "
            "Every network needs an arbiter directory of its own"
        )


def _say(message):
    """One line for the operator, or for systemd's journal. With the
    terminal closed nobody reads it, and that must not stop us."""
    try:
        print(f"arbiter: {message}", file=sys.stderr, flush=True)
    except OSError:
        pass


def _start(host, port, latency_target):
    settings = check_settings()
    state.configure()
    state.claim()
    audit.configure()
    audit.check_clock()
    state.migrate()
    _check_network(settings["network"])
    registry.configure()
    server = gateway.make_server(host, port, latency_target)
    audit.record("arbiter_start", settings)
    _say(
        f"{settings['network']}, mode {settings['mode']}, "
        f"listening on port {server.server_address[1]}"
    )
    return server


def main(host=None, port=None, latency_target=None):
    """Boot the arbiter and serve until a signal arrives. Returns the
    exit status."""
    # The files hold addresses, results and eCash. Whatever this process
    # or a program it starts creates is for this user only.
    os.umask(0o077)
    try:
        server = _start(host, port, latency_target)
    except (OSError, ValueError, sqlite3.Error) as e:
        _say(f"not started: {e}")
        return 1

    def stop(signum, frame):
        # shutdown() waits until serve_forever() has ended, and that runs
        # in this very thread.
        threading.Thread(target=server.shutdown, daemon=True).start()

    for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        if signal.getsignal(s) != signal.SIG_IGN:  # nohup ignores SIGHUP
            signal.signal(s, stop)

    # The timing-layer drainer (executor.py) runs in background threads,
    # draining due actions against the backends and due results into the
    # result registry (doc 05 §4.6, §4.8), entirely off the
    # single-threaded request path. It starts only now: a start that
    # fails (the port is taken) must not have paid anything.
    executor.start_background_drainer()
    try:
        server.serve_forever()
    finally:
        server.server_close()
        _say("stopping. If a payment is running, it may finish first")
        executor.stop_background_drainer()
        audit.record("gateway_stop", {})
    return 0


if __name__ == "__main__":
    sys.exit(main())
