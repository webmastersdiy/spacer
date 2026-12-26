# arbiter/ops/

Installing, starting, snapshotting and auditing a deployed arbiter.

| File | Role |
|------|------|
| `deploy.sh` | Install or update: copies the code into the arbiter's own directory. |
| `check_host.py` | `bin/check`: is this computer ready? Settings, clock, disk, node, mint, limits, and payments that somebody should look up. |
| `recover_ecash.py` | `bin/recover-ecash`: gets eCash back after an outcome was `unknown`. See below. |
| `spacer-arbiter.service` | systemd unit for the arbiter. |
| `snapshot.sh` | The per-minute [git snapshot](../../design-docs/origin/06--2026-05-24-0623-arb-auditability.md). |
| `spacer-arbiter-snapshot.*`, `snapshot.launchd.plist` | What runs it: systemd (Linux) or launchd (macOS). |
| `audit/` | The snapshot history in plain English. See `audit/README.md`. |
| `cashu-requirements.txt` | The eCash wallet, exact versions. See below. |
| `mint_contract_test.py` | Is another version of that wallet safe to use? See below. |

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

Every network needs a directory of its own: tokens that were paid on
signet, and eCash that is out there, mean nothing on mainnet.

Which files `config/` can hold: `../config/README.md`. Without any, every
payment is refused.

### The node's key

With LND's `admin.macaroon`, a bug in the arbiter could also close
channels. Give it a key for the calls that it makes and no others:

```sh
mkdir -p ~/arbiter/lnd
lncli bakemacaroon --save_to ~/arbiter/lnd/arbiter.macaroon \
    uri:/lnrpc.Lightning/{GetInfo,WalletBalance,ListChannels,EstimateFee} \
    uri:/lnrpc.Lightning/{SendCoins,GetTransactions,DecodePayReq,LookupInvoice} \
    uri:/lnrpc.Lightning/AddInvoice uri:/routerrpc.Router/SendPaymentV2
```

For bitcoind the same is a user of its own. `rpcauth.py arbiter` (in the
download, below `share/`) makes its password and the first of these lines
for the node's `bitcoin.conf`:

```
rpcauth=arbiter:<salt>$<hash>
rpcwhitelist=arbiter:getblockchaininfo,getnetworkinfo,getbalance,estimatesmartfee,send,testmempoolaccept,sendrawtransaction
# Without this, nobody else may do anything any more, you and LND included.
rpcwhitelistdefault=0
```

And this is `~/arbiter/bitcoin/bitcoin.conf`, mode 600, the arbiter's way
in (on signet with `signet=1` in front):

```
rpcuser=arbiter
rpcpassword=<password>
rpcwallet=<wallet>
```

- Create the wallet with `load_on_startup=true`, or no payment is made
  after a reboot until somebody loads it. One with a passphrase is locked
  then, and payments fail until it is unlocked.
- Leave `privatebroadcast` off. With it, the wallet does not know about a
  payment until the network sends it back, and could spend the same coins
  a second time. To hide your address, run the node behind Tor.

### Start it with the computer (systemd)

```sh
sudo install -m 644 ~/arbiter/ops/spacer-arbiter* /etc/systemd/system/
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

## When an outcome is `unknown`

The arbiter was cut off, or no answer came from the node or the mint. It
never tries again by itself, and neither should you before you know what
happened. `bin/check` lists these actions, and `action_started` in the
audit log has the details.

| Action | Where to look | And then |
|---|---|---|
| `manage_bitcoin` | With bitcoind: `bitcoin-cli gettransaction <txid>`, the txid is in `action_started`. With LND: `lncli listchaintxns`, the handle is the payment's label | If it is not there, not after the next block either, nothing was paid. Register the destination again |
| `manage_lightning` | `lncli trackpayment --json <payment_hash>` | `IN_FLIGHT` can take days: wait. `FAILED`, or no such payment: register the invoice again |
| `fund_ecash` | Stop the arbiter, `bin/recover-ecash <handle>` | It fetches the coins, or says how to look up whether the mint was paid. If it was not, raise the allowance by that amount: the ledger goes on counting it |
| `defund_ecash` | Stop the arbiter, `bin/recover-ecash own` | It fetches what the mint has issued. If the wallet misses nothing, the token still belongs to the petitioner |

**After a power cut, bitcoind keeps a payment to itself** that had not
reached another node yet, `unknown` or `sent`. It tries again only after 12
to 36 hours. If there is no confirmation after an hour, send it once more:
`bitcoin-cli sendrawtransaction <hex>`, with the `hex` from
`gettransaction`. It is the same payment and cannot be paid twice. LND does
this by itself.

**Never put an old copy of `state/` or `config/` back.** It does not know
which destinations have been paid since, or how much eCash is out. To undo
an edit in `config/`, edit it again; to go back to older code, deploy it.

## The petitioner's way in

The arbiter listens on 127.0.0.1 only. A petitioner on another machine
comes through ssh, with an account that reaches this one port and nothing
else:

```sh
sudo useradd --create-home --shell /usr/sbin/nologin petitioner
# then its public key in ~petitioner/.ssh/authorized_keys
```

`/etc/ssh/sshd_config.d/petitioner.conf`, and `sudo systemctl reload ssh`:

```
Match User petitioner
    AllowTcpForwarding local
    PermitOpen 127.0.0.1:8420
    AllowStreamLocalForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
    ForceCommand /usr/bin/false
```

On the petitioner's machine, and best in an account that is not the AI's,
because whoever runs this knows where the arbiter is:

```sh
ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 \
    -L 8420:127.0.0.1:8420 petitioner@<arbiter>
```

## The eCash wallet

Mode `ecash` needs the `cashu` program, in the one version that is tested:

```sh
python3 -m venv ~/cashu              # Debian: apt install python3-venv
~/cashu/bin/pip install --no-deps --require-hashes --only-binary :all: \
    -r ~/arbiter/ops/cashu-requirements.txt
```

Then set `CASHU_BIN=/home/<account>/cashu/bin/cashu` and `CASHU_MINT_URL`
in `config/arbiter.env`; `bin/check` compares the version. The petitioner
needs the same program for a wallet of its own (`PETCLI_CASHU_BIN`,
`MINT_URL`).

What the petitioner returns goes to your node a little later, except for up
to 3 %: the mint could need that much for its Lightning fee. That stays in
the arbiter's own wallet and goes along the next time, and so does anything
below 500 sats. To fetch the last of it, stop the arbiter and pay an
invoice of your own:

```sh
CASHU_DIR=~/arbiter/ecash/own ~/cashu/bin/cashu --host=<mint> pay <invoice>
```

`ecash/fund-<handle>` is the wallet of one funding. As long as it exists,
`bin/recover-ecash <handle>` can also take back a token that the petitioner
has lost, unless somebody has claimed it. The seed is in there and nowhere
else: delete it only when the petitioner has spent or returned that eCash,
and never `ecash/own`.

### Moving to another version

The arbiter reads what this program prints for people, and relies on it
to reject counterfeit eCash. Both can change without a word, so such a
change must fail the build (design doc 10 §3). `mint_contract_test.py`
sends eCash there and back with the version in `../config/cashu-pin.yaml`,
against a mint on this computer. It runs with every exit loop, and is
skipped where `cashu` is not installed. The mint needs more packages than
the wallet, and their versions are not fixed. So the test has an
environment of its own, and runs on the arbiter's computer only as long as
there is no money on it:

```sh
python3 -m venv ~/cashu-test
~/cashu-test/bin/pip install --no-deps --require-hashes --only-binary :all: \
    -r arbiter/ops/cashu-requirements.txt
~/cashu-test/bin/pip install slowapi redis grpcio-tools googleapis-common-protos zstandard
CASHU_BIN=~/cashu-test/bin/cashu python3 arbiter/ops/mint_contract_test.py
```
