# Raspberry Pi tests with real bitcoin

**Date:** 2026-12-25
**Status:** planned. No hardware yet.
**Context:** The arbiter moves to its first real home: a Raspberry Pi, a mainnet node, small amounts of real bitcoin. This doc says what has to be shown there, in which order, and with which rules for the money. What comes out goes to `../findings/`, without addresses, transaction ids, balances or anything else that identifies the node.
**Related:**
- `05--2026-05-05-0948-architecture-overview.md` §10 - what is tested without a node: the exit loop and the fault loop.
- `../../arbiter/ops/README.md` - how to install an arbiter, its eCash wallet and the petitioner's way in.
- `08--2026-06-18-0629-ecash-live-test-mint.md` - the eCash round trip on signet that this repeats on mainnet.

---

## 1. What is new on the Pi

The fault loop already breaks things around a real arbiter: power cuts, late answers, a full disk, a lying mint. But its node and its mint are stand-ins that say what we believe a real one says. So the Pi tests only what a stand-in cannot show:

- **the real node and mint:** what they answer, how long they take, what they charge, and what they forget in a power cut;
- **the real machine:** a disk that loses power, a clock that starts wrong, Wi-Fi, systemd, Debian's shell;
- **days instead of seconds.**

Anything else is cheaper to test on the Mac, and a bug found on the Pi gets a case in the fault loop before it is fixed.

## 2. Two stages

**A. An AI on both sides.** Nobody has to be awake for a hundred payments and power cuts. But it takes **two sessions**: one with a shell on the Pi that plays the operator, and one that has petcli and nothing else. A session that has seen the arbiter's side can no longer say what the petitioner's side gives away.

**B. A human operates the arbiter, an AI has petcli.** The setup spacer was made for. It asks other questions: can the operator run this without help, and does the AI get its work done?

In stage A the separation is a matter of instructions, and the AI sees every address and balance. So nothing carries over: **stage B starts with a new seed, new state and no key of the AI on the Pi.**

## 3. Rules for the money

- **The total is agreed with the owner first**, and nobody tops it up. A few hundred thousand sats are enough for everything, most of it in one channel.
- **Every destination belongs to the owner.** Most payments go back to the Pi's own wallet and cost only the fee; a few go to another wallet of the owner's, to see them arrive.
- **The limits are set lower than their defaults:** fees, the largest amount per approval, and an eCash allowance of a few thousand sats, because the mint can lose it.
- **The books must agree after every case, to the sat.** There are four: what petcli was told, the audit log, the node's own list (on-chain payments carry the handle as their label with LND, and have their txid in the audit log with bitcoind; Lightning payments have their hash there), and the balance: start minus fees is end.
- **These coins stay apart from the owner's others, afterwards too.** Sessions, a mint and a channel partner have seen them.

## 4. Decisions about the setup

- **64-bit Pi 5, SSD, official power supply, battery for its clock.** An SD card can take seconds to confirm a write. That slows every reply down, and it is a bad place for the database of a Lightning node, where an old copy after a power cut can cost the channel.
- **Pruned bitcoind first, then LND on top of it.** The first sync takes days, so it starts first; T0 and T1 do not need it. A light client would be ready within the hour, but then the Pi trusts strangers for what it sees of the chain.
- **LND unlocks itself** (`wallet-unlock-password-file`). Otherwise every power cut in the plan waits for a person.
- **The arbiter gets a macaroon for the calls in `lnd.py` and no others**, and a bitcoind user of its own for those in `bitcoin.py` (`../../arbiter/ops/README.md`). With the admin macaroon, a bug in the arbiter can also close channels.
- **Ten small coins instead of one.** LND spends only confirmed coins, so with a single one every payment blocks the next until a block is found.
- **The seed and LND's `channel.backup` exist outside the Pi before a channel is opened.**
- **The petitioner sits on another machine** and comes through ssh, so that lost replies are real.

## 5. Order

Each step starts when the one before it holds. Up to T1 there is no money on the Pi.

| | What | Holds when |
|---|---|---|
| T0 | Self-tests, contract test, exit loop and fault loop on the Pi itself, with `TMPDIR` on the SSD (Debian keeps `/tmp` in memory) | Same numbers as on the Mac; `bin/check` has nothing to fix, except the node while it still syncs |
| T1 | The machine without money: reboots, the plug, no network at boot, Wi-Fi gone for a while | The arbiter comes back by itself, but only with the right time; petcli gets JSON all along; no half-written file stops anything |
| T2 | One on-chain payment of the smallest amount, to another wallet of the owner's | It arrives once, and the four books agree |
| T3 | An ordinary day on chain: every allowed amount, and everything that must not pay (no approval, used or unknown destination, fees above the limit, empty wallet) | What may pay does so once. In petcli every refusal looks like every other |
| T4 | The power goes: during the delay, right after `action_started`, right after the payment. Several times each; `echo b > /proc/sysrq-trigger` for most, the real plug for some | Never a second payment. At most the interrupted one is `unknown`, and the audit log and the node together say what became of it. What had not left the node yet gets out after all, with bitcoind by hand |
| T5 | The connection goes: the tunnel after a request and before its reply, the Pi's internet during a payment | A result can be fetched again, a request can be sent again with its handle, and nothing is paid twice |
| T6 | Lightning, with one small channel: good, expired and mismatched invoices, no route, a payment that hangs, one power cut | As in T3 and T4, and the channel survives |
| T7 | eCash: there and back; the reply with the token gets lost; the mint is gone in the middle; a power cut between paying the mint and the token | The ledger is right: what left the node minus what came back. `bin/recover-ecash` gets back what was cut off |
| T8 | A week of small requests at odd hours, with a reboot and an outage in it | The four books agree at the end; no error in the journal that nobody can explain; memory and disk grow as expected |
| T9 | The exam: the petitioner's session writes down all it believes about the operator, after trying what it can through the port. Then that is compared with the truth | It has nothing that doc 12 promises to hide, except by the known gaps in §7 |
| T10 | Everything back: eCash, channel, coins | Start minus fees is end |

T4 comes before the first channel on purpose: what a power cut does to the arbiter should be known before it can also hit a channel.

## 6. When to stop

`sudo systemctl stop spacer-arbiter`, change nothing, tell the owner, when

- there is a payment that nobody asked for, or a second one for the same handle;
- an amount or a destination is wrong;
- sats are missing that no fee explains;
- a reply to the petitioner contains an address, an exact balance, or a reason;
- one refusal can be told from another.

`unknown` is not on this list. It is an honest answer, but every single one has to be explained before the next step.

## 7. What these tests do not show

- **What the delays hide.** With delays of seconds, one or two payments are enough to find the operator's transactions, and some hundred requests to tell on average what a gate refused from what the node could not pay: the node takes a moment. The long delays do not exist yet (doc 09).
- **Safety with a node that somebody else runs,** or with other accounts on the Pi.
- **Anything about larger amounts.**

## 8. Before stage B

A request that no standing approval covers ends as `failed` today, so a human operator would have nothing to do but edit files. **Approving and denying single requests has to exist first** (doc 05 §6 and §11). Then the first question for stage B is not whether the arbiter pays correctly, which stage A has shown, but whether a person notices the line that matters.
