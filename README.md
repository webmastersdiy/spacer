# Spacer

Spacer lets an AI client drive a Bitcoin node without learning more
about the operator's wallet, balances, or identifiers than the task
requires. It is two processes joined by a protocol, and the protocol
is the trust boundary:

- the **petitioner** - client-side, runs in the AI's own environment,
  holds no secrets; exposes one CLI (`petcli`) the AI drives.
- the **arbiter** - server-side, out of the AI's reach; bundles the
  privacy gateway, the bitcoind/LND/mint client access, local state,
  the append-only audit log, and the timing layer.

The value model in one line: **BTC and Lightning are internal fund
management only; all external value movement is eCash** - a
mint-backed bearer float the AI spends directly, hard-capped by an
operator allowance. (The foundational-posture doc, doc 12, states why.)

## The boundary at a glance

One live `query_balance` round-trip, split across the gateway boundary:
the left pane is everything the sandboxed AI sees; the right pane is the
operator-only truth.

![Balance query - two views across the gateway boundary](demo/01-privacy-gateway-balance-query.png)

More walkthroughs - the three deployment modes and the timing/amount
mitigations, every value a real capture - in [demo/](demo/README.md).

## The rail ladder

`SPACER_MODE` selects the op surface. The rails are cumulative - each
mode adds one rail to the previous one - so there are exactly three
choices:

1. **`onchain`** (default) - bitcoind only.
2. **`lightning`** - onchain + Lightning (adds LND).
3. **`ecash`** - onchain + Lightning + eCash (adds the Cashu mint).

| `SPACER_MODE` | Rails enabled | Role of the added rail |
|---|---|---|
| `onchain` (default) | bitcoind | internal management |
| `lightning` | bitcoind + LND | internal management |
| `ecash` | bitcoind + LND + Cashu mint | the sole external-value rail |

**One network at a time.** `SPACER_NETWORK` names it, and the default is
`signet`. The registry refuses addresses of any other network, and the
arbiter pays nothing unless its node is on the named one. `mainnet` has
to be typed out. It is there for tests with small amounts of real
bitcoin; so far spacer has run on signet / Mutinynet / a test mint only.

## Repository map

```
arbiter/          server side. src/ config/ bin/ ops/ are tracked;
                  state/ bitcoin/ lnd/ ecash/ data/ are gitignored
                  runtime (the doc 06 snapshot-audit split)
petitioner/       client side: petcli, the protocol shim
test-harness/     testbed wrappers, the exit loop (every command, every
                  answer), the fault loop (what breaks in the middle)
exit-loop/        preserved end-to-end artifacts, one dir per variant
design-docs/      origin/ (design) · findings/ (empirical residue)
                  · implementation/ (build mechanics)
archive/          world-facing privacy notes and other retired docs
GLOSSARY.md       project vocabulary; naming disputes resolve here
```

## Reading order (for a human reviewer)

1. `GLOSSARY.md` - the project axes (AI-facing vs world-facing,
   arbiter vs petitioner) and the mitigation vocabulary.
2. Doc 05 - architecture overview: components, data flow, modes.
3. Doc 12 - the foundational privacy posture (G1 endpoint privacy,
   G2 amount-scale privacy, the eCash exception).
4. Docs 01 / 03 - the per-call leak maps (LND / bitcoind).
5. Docs 07 / 08 - the eCash extension and its live-mint validation.
6. Docs 09 / 10 / 11 / 13 / 14 - timing windows, mint monitoring,
   fee accounting, the operator TUI, LN availability probing.

The per-doc index with one-line summaries and the authority map is
`design-docs/origin/README.md`.

## Status

Design-first, with the skeleton landed and exercised: privacy gateway,
recipient registry (YAML), standing approvals, eCash allowance, timing
layer (test mode), and the write executor are wired; the exit loop and
the fault loop are green, and a live eCash fund/defund round-trip ran
against `cashu.mutinynet.com`. Next: a Raspberry Pi (doc 16).

Production timing windows and scale-cloak production mode are
deliberately `NotImplementedError`-gated until the dynamic-window design
(doc 09) lands - the safe failure mode is "does not run." So for now the
delays are seconds, not hours, and hide nothing from somebody who
watches the chain. Approving a parked request by hand is not built yet
either.

To install an arbiter: [`arbiter/ops/README.md`](arbiter/ops/README.md).
