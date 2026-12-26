#!/usr/bin/env python3
"""
Get eCash back that got lost on its way, with the arbiter stopped:

  bin/recover-ecash <handle>   a funding whose outcome is unknown: the
                               mint was paid, the petitioner has no token
  bin/recover-ecash own        a defund whose outcome is unknown: the
                               token is spent, and we have no coins for it

`bin/check` lists both. What was found ends up in the arbiter's own eCash
wallet, and from there on your node, after the next start of the arbiter.
It can be stopped at any point and started again. Stdlib only.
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


def _claim(wallet, sats):
    """Move all coins of a wallet into the arbiter's own one."""
    ecash.receive(executor._parse_token(ecash.send(wallet, sats)))


def recover(handle):
    """Move the coins of a funding into the arbiter's own wallet. Returns
    how many sats that were. In whatever step the funding was cut off,
    the coins are in its wallet, or the mint has them for that wallet."""
    started = _started(handle)
    wallet, mint_says = ecash.fund_wallet(handle), ""
    try:
        wallet = ecash.mint(handle, started["amount_sats"], started["mint_quote"])
    except ecash.EcashError as e:
        mint_says = str(e)
    sats = _held(wallet)
    if not sats:
        raise ValueError(
            f"nothing to get back. {mint_says[-150:]}\n"
            f"Was the mint paid? lncli trackpayment --json {started['payment_hash']}"
        )
    _claim(wallet, sats)
    return sats


def recover_own():
    """Give the arbiter's own wallet the coins that the mint has issued
    to it and that it does not know of. Returns how many sats that were,
    after the mint's fee. Usually it has none of them left by the time
    somebody runs this; what it has goes through the mint once more."""
    before = _held("own")
    copy = ecash.restore("own", timeout_s=3600)  # 100,000 numbers take a minute or two
    sats = _held(copy)
    if sats > before:
        _claim(copy, sats)
    ecash.drop_wallet(copy)
    return max(0, _held("own") - before)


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
        print("recover-ecash:", "\n".join(map(audit.visible, str(e).splitlines())), file=sys.stderr)
        return 1
    print(f"{sats} sats are back" if sats else "The wallet misses nothing", end=". Now start the arbiter\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
