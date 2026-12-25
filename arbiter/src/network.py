"""
Which Bitcoin network this arbiter works on: SPACER_NETWORK.

The default is signet, which is test money. Real bitcoin needs the word
"mainnet", typed by the operator. A typo stops the arbiter at boot; it
never picks a network by itself. This one setting decides everything
that differs between networks:
- which destinations the registry accepts (registry.py),
- which network lncli is told to use (lnd.py),
- which network the node itself must report before a payment may start
  (bitcoin.not_ready, lnd.not_ready).

Stdlib only.
"""
import os
from collections import namedtuple

# hrp: prefix of bech32 addresses. base58_versions: first byte of the
# older address types. bolt11: the network's code in an invoice, after
# "ln". node_names: what bitcoind (getblockchaininfo "chain") and LND
# (getinfo "network") call this network.
Network = namedtuple("Network", "name hrp base58_versions bolt11 node_names")

_NETWORKS = {
    "mainnet": Network("mainnet", "bc", (0x00, 0x05), "bc", ("main", "mainnet")),
    "signet": Network("signet", "tb", (0x6F, 0xC4), "tbs", ("signet",)),
    "regtest": Network("regtest", "bcrt", (0x6F, 0xC4), "bcrt", ("regtest",)),
}


def current():
    """The network this process works on. Raises ValueError for a name
    that is not in the table above."""
    chosen = os.environ.get("SPACER_NETWORK", "signet").strip().lower()
    if chosen not in _NETWORKS:
        raise ValueError(
            f"SPACER_NETWORK is {chosen!r}; it must be one of: "
            + ", ".join(sorted(_NETWORKS))
        )
    return _NETWORKS[chosen]


if __name__ == "__main__":
    # Smoke test: test money unless "mainnet" is spelled out, and no
    # guessing on a typo.
    import sys

    os.environ.pop("SPACER_NETWORK", None)
    assert current().name == "signet"
    os.environ["SPACER_NETWORK"] = " Mainnet "
    assert current().name == "mainnet" and current().hrp == "bc"
    for typo in ("", "main", "mainet", "bitcoin", "testnet"):
        os.environ["SPACER_NETWORK"] = typo
        try:
            current()
        except ValueError:
            continue
        raise AssertionError(f"{typo!r} must not select a network")
    print("OK: network setting")
    sys.exit(0)
