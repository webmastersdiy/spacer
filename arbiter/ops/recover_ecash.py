#!/usr/bin/env python3
"""
Get eCash back that got lost on its way, with the arbiter stopped:

  bin/recover-ecash <handle>   a funding whose outcome is unknown: the
                               mint was paid, the petitioner has no token
  bin/recover-ecash own        a defund whose outcome is unknown: the
                               token is spent, and we have no coins for it

`bin/check` lists both. What was found ends up in the arbiter's own eCash
wallet, and from there on your node, after the next start of the arbiter.
Running this twice does no harm. Stdlib only.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import audit
import ecash
import executor
import state


def _started(handle):
    """What the audit log says about the start of this funding."""
    for line in audit.path().read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue  # torn by a power cut
        if record["event"] == "action_started" and record["payload"]["handle"] == handle:
            if record["payload"]["op"] == "fund_ecash":
                return record["payload"]
    raise ValueError(f"the audit log has no funding with the handle {handle}")


def _held(wallet):
    return executor._parse_balance(ecash.tidy(wallet))


def recover(handle):
    """Move the coins of a funding into the arbiter's own wallet. Returns
    how many sats that were. In whatever step the funding was cut off,
    the coins are in its wallet, or the mint has them for that wallet."""
    started = _started(handle)
    wallet = ecash.fund_wallet(handle)
    try:
        ecash.mint(handle, started["amount_sats"], started["mint_quote"])
        mint_says = ""
    except ecash.EcashError as e:
        mint_says = str(e)
    sats = _held(wallet)
    if not sats:
        raise ValueError(
            f"nothing to get back. {mint_says[-150:]}\n"
            f"Was the mint paid? lncli trackpayment --json {started['payment_hash']}"
        )
    ecash.receive(executor._parse_token(ecash.send(handle, sats)))
    return sats


def recover_own():
    """Give the arbiter's own wallet everything again that the mint has
    ever issued to it and that is not spent."""
    before = _held("own")
    ecash.restore("own")
    return _held("own") - before


def main(argv):
    if len(argv) != 1 or argv[0].startswith("-"):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    try:
        state.configure()
        state.claim()
        audit.configure()
        audit.check_clock()  # or the next start would take a wrong clock for a right one
        sats = recover_own() if argv[0] == "own" else recover(argv[0])
        audit.record("ecash_recovered", {"wallet": argv[0], "amount_sats": sats})
    except (OSError, ValueError, ecash.EcashError, executor.EcashParseError) as e:
        print(f"recover-ecash: {e}", file=sys.stderr)
        return 1
    print(f"{sats} sats are back. Now start the arbiter")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
