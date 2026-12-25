# arbiter/ops/

Installing, starting, snapshotting and auditing a deployed arbiter.

| File | Role |
|------|------|
| `deploy.sh` | Install or update: copies the code into the arbiter's own directory. |
| `check_host.py` | `bin/check`: is this computer ready? Settings, clock, disk, node, mint, limits. |
| `spacer-arbiter.service` | systemd unit for the arbiter. |
| `snapshot.sh` | The per-minute [git snapshot](../../design-docs/origin/06--2026-05-24-0623-arb-auditability.md). |
| `spacer-arbiter-snapshot.*`, `snapshot.launchd.plist` | What runs it: systemd (Linux) or launchd (macOS). |
| `audit/` | The snapshot history in plain English. See `audit/README.md`. |
| `mint_contract_test.py` | Build-time cashu CLI contract gate. See below. |

## Install

```sh
arbiter/ops/deploy.sh ~/arbiter      # from a clone of this repository
cd ~/arbiter
cp config/arbiter.env.example config/arbiter.env    # then edit it
bin/check
bin/arbiter                          # Ctrl-C stops it
```

The arbiter runs from a directory of its own, never from a clone:
`config/` holds real addresses and limits, the snapshots commit all of
it, and a clone of a public repository is one `git push` away from
publishing them. `deploy.sh` and `snapshot.sh` refuse a repository that
has a remote. Run `deploy.sh` again to update, with the arbiter stopped.

Which files `config/` can hold: `../config/README.md`. Without any, every
payment is refused.

### Start it with the computer (systemd)

```sh
sudo cp ~/arbiter/ops/spacer-arbiter* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable systemd-time-wait-sync
sudo systemctl enable --now spacer-arbiter-snapshot.timer spacer-arbiter
journalctl -u spacer-arbiter         # why it did not start
```

`systemd-time-wait-sync` is off by default. A Raspberry Pi wakes up with
an old time, and every delay is measured with the clock. The arbiter also
refuses to start while the clock is behind its own audit log.

### Snapshots on macOS, or anywhere with cron

```sh
cp ~/arbiter/ops/snapshot.launchd.plist ~/Library/LaunchAgents/spacer.arbiter.snapshot.plist
launchctl load ~/Library/LaunchAgents/spacer.arbiter.snapshot.plist
```

```cron
* * * * * /home/operator/arbiter/ops/snapshot.sh
```

`audit/arb-status` says after a minute whether the snapshots run.

## Build-time mint contract test

Design doc 10 §3 requires that a cashu CLI output drift or a DLEQ
verification regression fail the **build**, not the M1/M2 monitoring
signals silently at runtime. `mint_contract_test.py` is that gate:
it pins the CLI version to `../config/cashu-pin.yaml`, asserts the
arbiter's melt-settlement parser against a settled AND a pending
melt driven through the real CLI (the pending-exit-0 trap), and
asserts a corrupted-DLEQ proof is rejected at receive. Mechanics,
layers, and environment knobs are in the script's docstring.

It runs on every exit-loop suite invocation
(`test-harness/scripts/exit_loop_runner.py`). Checkouts without the
pinned CLI installed run the parser-fixture layer and skip the live
layer; an eCash deployment build sets `MINT_CONTRACT_REQUIRE_CLI=1`
so a missing CLI is itself a failure. Bumping the nutshell version
is therefore always a reviewed change: install the new CLI, update
the pin, and let this test re-verify the parse contract before
anything lands.
