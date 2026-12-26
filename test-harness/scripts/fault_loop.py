#!/usr/bin/env python3
"""
Fault loop: what happens to the money, and to the answers, on a bad day.

exit_loop_runner.py proves every petcli command on a good day. This
runner proves the bad ones: the power goes out in the middle of a
payment, a node answers too late, the same request arrives twice, a
connection stalls half-way, a config file has a typo.

Every case starts a REAL arbiter process in its own throwaway
directory. Its bitcoin-cli / lncli / cashu are stand-ins written by
this file: each one appends a line to payments.log the moment it "pays"
- before it answers, the way a real node may have paid although nobody
heard the answer. A case breaks something, waits, and reads the lines:
who was paid, how many sats, and how often.
Nothing here can reach a real node, mint or wallet: the arbiter process
gets a clean environment, and HOME points into the throwaway directory.

Runs unchanged on macOS and on a Raspberry Pi (stdlib only), so the
same cases can be repeated on the real storage. Many cases run at the
same time; the whole loop takes about two minutes, most of it the
5-15 s test-mode delays.

  fault_loop.py              run every case
  fault_loop.py NAME ...     run only these
  fault_loop.py --list       print the case names
  fault_loop.py --repo DIR   test another checkout (e.g. an older one)
  fault_loop.py --keep       keep the throwaway directories
"""
import argparse
import fcntl
import http.client
import itertools
import json
import os
import re
import resource
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

# BIP-173's test addresses: valid checksums, owned by nobody.
ADDRESS_A = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
ADDRESS_B = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7"

# The stand-in node programs. All three share one file: the name it is
# called by decides what it plays. Its behaviour is read from
# <dir>/node.json on every call, so a case can change it while the
# arbiter runs.
_FAKE = r'''#!{python}
import base64, json, os, sys, time
from pathlib import Path
here = Path({here!r})
me = Path(sys.argv[0]).name
args = sys.argv[1:]
with open(here / "calls.log", "a") as f:
    f.write(json.dumps([me] + args) + "\n")
conf = json.loads((here / "node.json").read_text())
words = [a for a in args if not a.startswith("-")]
if conf.get("down"):
    sys.stderr.write("error: could not connect to the server\n"); sys.exit(1)

def refuse():
    if conf.get("refuses"):
        sys.stderr.write(conf["refuses"][1] + "\n"); sys.exit(conf["refuses"][0])

def pay(what, sats, to, **more):
    refuse()
    line = json.dumps({{"what": what, "sats": sats, "to": to, **more}}) + "\n"
    log = here / "payments.log"
    # The same transaction again is the same payment.
    if "txid" not in more or not log.exists() or line not in log.read_text():
        with open(log, "a") as f:
            f.write(line)
            f.flush(); os.fsync(f.fileno())
    time.sleep(conf.get("answer_delay_s", 0))
    if conf.get("fail_after_paying"):
        sys.stderr.write("rpc error: code = Unavailable desc = transport is closing\n"); sys.exit(1)

def opt(name, default=None):
    for i, a in enumerate(args):
        if a.startswith(name + "="): return a.split("=", 1)[1]
        if a == name and i + 1 < len(args): return args[i + 1]
    return default

def invoice_msat(bolt11):
    hrp = bolt11[:bolt11.rfind("1")]
    if not hrp.startswith("lntbs"):
        sys.exit("[lncli] invoice not for current active network 'signet'")
    per_unit = {{"m": 10 ** 8, "u": 10 ** 5, "n": 10 ** 2}}
    return int(hrp[5:-1]) * per_unit[hrp[-1]]

def btc(sats):
    return "%d.%08d" % divmod(sats, 10 ** 8)

if me == "bitcoin-cli":
    if words[0] == "getblockchaininfo":
        # A node after a power cut: it does not call this initialblockdownload.
        print(json.dumps({{"chain": conf.get("chain", "signet"), "blocks": 100, "time": int(time.time()),
                          "headers": 107 if conf.get("syncing") else 100, "initialblockdownload": False}}))
    elif words[0] == "getnetworkinfo":
        print('{{"connections": 8}}')
    elif words[0] == "getbalance":
        print(btc(conf.get("wallet_sats", 50000)))
    elif words[0] == "estimatesmartfee":
        print('{{"feerate": 0.00002000, "blocks": 6}}')
    elif words[0] == "send":
        if conf.get("wallet_locked"):
            sys.stderr.write("error code: -13\n"); sys.exit(13)
        (to, amount), = json.loads(opt("outputs"))[0].items()
        txid = os.urandom(32).hex()
        made = {{"to": to, "sats": round(float(amount) * 10 ** 8), "txid": txid}}
        print(json.dumps({{"complete": True, "txid": txid, "hex": json.dumps(made).encode().hex()}}))
    elif words[0] == "testmempoolaccept":
        print('[{{"allowed": true, "fees": {{"base": ' + btc(conf.get("fee_sat", 200)) + '}}}}]')
    elif words[0] == "sendrawtransaction":
        made = json.loads(bytes.fromhex(words[1]))
        pay("onchain", made["sats"], made["to"], txid=made["txid"]); print(made["txid"])
    else:
        sys.exit("fake bitcoin-cli: unknown " + words[0])
elif me == "lncli":
    if words[0] == "getinfo":
        chain = conf.get("chain", "signet")
        print(json.dumps({{"synced_to_chain": not conf.get("syncing", False), "num_active_channels": 1,
                          "chains": [{{"chain": "bitcoin", "network": {{"main": "mainnet"}}.get(chain, chain)}}]}}))
    elif words[0] == "walletbalance":
        print(json.dumps({{"total_balance": str(conf.get("wallet_sats", 50000))}}))
    elif words[0] == "listchannels":
        print(json.dumps({{"channels": [{{"capacity": str(conf.get("channel_sats", 100000)),
                                       "remote_balance": str(conf.get("room_sats", 50000) + 1000),
                                       "remote_constraints": {{"chan_reserve_sat": "1000"}}}}]}}))
    elif words[0] == "listchaintxns":
        print(json.dumps({{"transactions": [{{"tx_hash": "cd" * 32, "total_fees": str(conf.get("fee_sat", 200))}}]}}))
    elif words[0] == "estimatefee":
        print(json.dumps({{"fee_sat": str(conf.get("fee_sat", 200)), "sat_per_vbyte": str(conf.get("sat_per_vbyte", 2))}}))
    elif words[0] == "sendcoins":
        pay("onchain", int(opt("--amt")), opt("--addr")); print(json.dumps({{"txid": "cd" * 32}}))
    elif words[0] == "decodepayreq":
        print(json.dumps({{"num_msat": str(invoice_msat(opt("--pay_req"))), "timestamp": str(int(time.time())),
                          "expiry": "3600", "payment_hash": "ef" * 32}}))
    elif words[0] == "payinvoice":
        if conf.get("no_route"):
            print('{{"status": "FAILED", "failure_reason": "FAILURE_REASON_NO_ROUTE"}}'); sys.exit(1)
        pay("lightning", invoice_msat(opt("--pay_req")) // 1000, opt("--pay_req"))
        print(json.dumps({{"status": "SUCCEEDED", "payment_hash": "ef" * 32, "fee_msat": "1000"}}))
    elif words[0] == "addinvoice":
        unique = "".join("acdefghjkl"[int(digit)] for digit in str(time.time_ns()))
        ours = "lntbs" + str(int(opt("--amt")) * 10) + "n1ptoournode" + unique
        print(json.dumps({{"payment_request": ours, "r_hash": ours.encode().hex()}}))
    elif words[0] == "lookupinvoice":
        ours = bytes.fromhex(words[1]).decode()
        try:
            paid = [p for p in map(json.loads, open(here / "payments.log")) if p["to"] == ours]
        except FileNotFoundError:
            paid = []
        print(json.dumps({{"state": "SETTLED" if paid else "OPEN", "amt_paid_sat": str(sum(p["sats"] for p in paid))}}))
    else:
        sys.exit("fake lncli: unknown " + words[0])
elif me == "cashu":
    # What the wallet in this directory holds.
    purse = here / ("held-" + Path(os.environ["CASHU_DIR"]).name)
    held = int(purse.read_text()) if purse.exists() else 0
    def change(sats):
        purse.write_text(str(held + sats)); print("Balance: %d sat" % (held + sats))
    if words[0] == "invoice" and "--id" not in args:
        print("Invoice: lntbs" + str(int(words[1]) * 10) + "n1pfakemintquote\n\ncashu invoice " + words[1] + " --id QUOTE" + str(time.time_ns()))
    elif words[0] == "invoice":
        if conf.get("mint_refuses"):
            sys.stderr.write("Mint Error: quote not paid\n"); sys.exit(1)
        time.sleep(conf.get("mint_delay_s", 0)); print("Tokens minted."); change(int(words[1]))
    elif words[0] == "send":
        change(-int(words[-1])); print("cashuBfaketokenfromthestandinmintworth_" + words[-1])
    elif words[0] in ("balance", "burn") or "--all" in args:
        change(0)
    elif words[0] == "decode":
        kind, sats = words[1].split("_")
        secret = "dead" if "spent" in kind else "c0de"
        coins = [{{"a": 1 << n, "s": "%s%060d" % (secret, n),
                   "c": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}}
                 for n in range(60) if int(sats) >> n & 1]
        print(json.dumps({{"m": "https://mint.example.test", "u": "sat", "t": [{{"i": "0121af46bbae3d89", "p": coins}}]}}))
    elif words[0] == "receive":
        if words[1].startswith("cashuB"):  # one of its own, see "send"
            sats = int(words[1].split("_")[-1])
        else:
            [given] = json.loads(base64.urlsafe_b64decode(words[1][len("cashuA"):]))["token"]
            sats = sum(p["amount"] for p in given["proofs"])
            if given["proofs"][0]["secret"].startswith("dead"):
                sys.stderr.write("Exception: Mint Error: proofs already spent (Code: 11001)\n"); sys.exit(1)
        time.sleep(conf.get("mint_delay_s", 0)); change(sats)
    elif words[0] == "info":
        print("Version: " + conf.get("cashu_version", "0.1") + "\nMints:")
        print("            - ID: 00  unit: sat  active: True   fee (ppk): %d" % conf.get("mint_ppk", 100))
        # The real one repeats what the mint said once, unless it is asked to reload.
        print("no \x1b[2Jconnection" if conf.get("mint_down") and "--reload" in args else "        - Supported NUTS: NUT-4")
    elif words[0] == "pay":
        sats = invoice_msat(words[-1]) // 1000
        if sats == 4850:  # at times a real one does that, too
            print("Error paying invoice: not enough inputs provided for melt."); sys.exit()
        if not conf.get("mint_lies"):
            pay("melt", sats, words[-1])
        change(-sats); print("Invoice paid. (Preimage: 00).")
    else:
        sys.exit("fake cashu: unknown " + words[0])
'''


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Rig:
    """One throwaway arbiter with its stand-in node, files and port."""

    def __init__(self, mode="onchain", **env):
        self.dir = Path(tempfile.mkdtemp(prefix="spacer-fault-"))
        for sub in ("bin", "config", "state", "home"):
            (self.dir / sub).mkdir()
        for name in ("bitcoin-cli", "lncli", "cashu"):
            fake = self.dir / "bin" / name
            fake.write_text(_FAKE.format(python=sys.executable, here=str(self.dir)))
            fake.chmod(0o755)
        self.node()
        self.port = _free_port()
        cfg = self.dir / "config"
        # Start from a clean environment on purpose: no variable of the
        # caller's shell may point the arbiter at a real node or wallet.
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.dir / "home"),
            "PYTHONDONTWRITEBYTECODE": "1",
            "ARBITER_PORT": str(self.port),
            "AUDIT_LOG_PATH": str(self.dir / "state" / "audit.log"),
            "STATE_DB_PATH": str(self.dir / "state" / "state.db"),
            "DESTINATIONS_PATH": str(cfg / "destinations.yaml"),
            "SPACER_STANDING_APPROVALS_PATH": str(cfg / "standing_approvals.yaml"),
            "SPACER_ECASH_ALLOWANCE_PATH": str(cfg / "ecash.yaml"),
            "SPACER_DENOMINATIONS": "1000,2000,5000",
            "SPACER_MODE": mode,
            "SPACER_NETWORK": "signet",
            "SPACER_TIMING_MODE": "test",
            "SPACER_SCALE_MODE": "test",
            "SPACER_DRAIN_TICK_S": "0.2",
            "BITCOIN_CLI_BIN": str(self.dir / "bin" / "bitcoin-cli"),
            "BITCOIN_DATADIR": str(self.dir),
            "LNCLI_BIN": str(self.dir / "bin" / "lncli"),
            "CASHU_BIN": str(self.dir / "bin" / "cashu"),
            "CASHU_MINT_URL": "https://mint.example.test",
            "CASHU_DIR": str(self.dir / "home" / "cashu"),
            "PETCLI_TEST_TIMING": "1",
        }
        self.env.update({k: str(v) for k, v in env.items()})
        self.approve("any")
        self.proc = None

    # --- the operator's side -------------------------------------------

    def node(self, **conf):
        """Set how the stand-in node behaves from now on."""
        tmp = self.dir / "node.tmp"
        tmp.write_text(json.dumps(conf))
        tmp.replace(self.dir / "node.json")

    def approve(self, destination, text=None):
        """Write standing approvals for every write op."""
        rules = text or "approvals:\n" + "".join(
            f"  - op: {op}\n    destination: {destination}\n    max_amount_sats: 5000\n"
            for op in ("manage_bitcoin", "manage_lightning", "fund_ecash")
        ) + f"  - op: defund_ecash\n    destination: {destination}\n"
        (self.dir / "config" / "standing_approvals.yaml").write_text(rules)

    def allowance(self, sats):
        (self.dir / "config" / "ecash.yaml").write_text(f"ecash_allowance_sats: {sats}\n")

    def register(self, real):
        """arbiter/bin/registry add: returns the one-time token."""
        out = subprocess.run(
            [sys.executable, str(REPO / "arbiter/src/registry_cli.py"), "add", real],
            env=self.env, capture_output=True, text=True, timeout=30,
        )
        assert out.returncode == 0, out.stderr or out.stdout
        return dict(part.split("=", 1) for part in out.stdout.split())["token"]

    def shell(self, script, *args):
        """Run one of the operator's scripts, with dash where there is one."""
        sh = "/bin/dash" if os.path.exists("/bin/dash") else "/bin/sh"
        return subprocess.run(
            [sh, str(script), *map(str, args)], env=self.env, capture_output=True, text=True, timeout=60,
        )

    def recover(self, wallet):
        """arbiter/bin/recover-ecash."""
        return subprocess.run(
            [sys.executable, str(REPO / "arbiter/ops/recover_ecash.py"), wallet],
            env=self.env, capture_output=True, text=True, timeout=60,
        )

    def git(self, root, *args):
        return subprocess.run(
            ["git", "-C", str(root), *args], env=self.env, capture_output=True, text=True, timeout=60,
        ).stdout

    def launch(self, biggest_file=None):
        """Start an arbiter process. biggest_file is how many bytes a
        file of its can grow to: a full disk for the one that hits it."""
        def limit():
            # A shell starts background jobs with Ctrl-C ignored, and the
            # arbiter would respect that.
            for s in (signal.SIGINT, signal.SIGHUP):
                signal.signal(s, signal.SIG_DFL)
            if biggest_file is not None:
                resource.setrlimit(resource.RLIMIT_FSIZE, (biggest_file, biggest_file))
        with open(self.dir / "arbiter.out", "ab") as log:
            return subprocess.Popen(
                [sys.executable, str(REPO / "arbiter/src/arbiter.py")],
                env=self.env, stdout=log, stderr=log, start_new_session=True, preexec_fn=limit,
            )

    def start(self, **kw):
        self.proc = self.launch(**kw)
        self.until(self._listening, 20, "the arbiter to listen")

    def _listening(self):
        with socket.socket() as s:
            s.settimeout(1)
            return s.connect_ex(("127.0.0.1", self.port)) == 0

    def stop(self):
        """An orderly stop."""
        os.kill(self.proc.pid, signal.SIGTERM)
        assert self.proc.wait(timeout=30) == 0, (self.dir / "arbiter.out").read_text()

    def power_cut(self):
        """Kill the arbiter and everything it started, without warning."""
        if self.proc and self.proc.poll() is None:
            os.killpg(self.proc.pid, signal.SIGKILL)
            self.proc.wait()
        # The node programs run in sessions of their own. Their path has
        # this rig's throwaway directory in it.
        subprocess.run(["pkill", "-KILL", "-f", str(self.dir / "bin")])

    # --- the petitioner's side -----------------------------------------

    def ask(self, timeout=20, **request):
        """Send one request the way petcli does; return the JSON reply."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            conn.request("POST", "/", json.dumps(request), {"Content-Type": "application/json"})
            return json.loads(conn.getresponse().read())
        finally:
            conn.close()

    def petcli(self, *args, port=None):
        """The petitioner's own program. Returns what it says."""
        out = subprocess.run(
            [sys.executable, str(REPO / "petitioner/src/petcli.py"), *map(str, args),
             "--port", str(port or self.port), "--timeout-s", "10"],
            env=self.env, capture_output=True, text=True, timeout=30,
        )
        assert out.returncode == 0 and not out.stderr, out.stderr.strip()[-300:]
        return json.loads(out.stdout)

    def tunnel(self, losses):
        """A way to the arbiter on which the first answers get lost.
        Returns its port."""
        listener = socket.create_server(("127.0.0.1", 0))

        def copy(source, target):
            try:
                while data := source.recv(65536):
                    target.sendall(data)
            except OSError:
                pass

        def carry():
            for n in itertools.count():
                petcli = listener.accept()[0]
                with petcli, socket.create_connection(("127.0.0.1", self.port)) as arbiter:
                    threading.Thread(target=copy, args=(petcli, arbiter), daemon=True).start()
                    answer = b"".join(iter(lambda: arbiter.recv(65536), b""))
                    if n >= losses:
                        petcli.sendall(answer)

        threading.Thread(target=carry, daemon=True).start()
        return listener.getsockname()[1]

    def send_bitcoin(self, token, sats=1000):
        reply = self.ask(op="manage_bitcoin", recipient_token=token, amount_sats=sats)
        assert reply.get("status") == "received", reply
        return reply["handle"]

    def outcome(self, handle, seconds=45):
        """Wait until the arbiter has put an outcome in the result
        registry (seen in the audit log), then poll once for it."""
        self.until(
            lambda: any(e["event"] == "result_deposit" and e["payload"].get("handle") == handle
                        for e in self.events()),
            seconds, f"an outcome for {handle}",
        )
        reply = self.ask(op="poll", handle=handle)
        assert reply.get("status") == "result", reply
        return reply["result"]

    # --- what really happened ------------------------------------------

    def _lines(self, path):
        try:
            text = path.read_text()
        except FileNotFoundError:
            return []
        found = []
        for line in text.splitlines():
            try:
                found.append(json.loads(line))
            except ValueError:
                pass  # half a line, from a power cut or a full disk
        return found

    def payments(self, to=None):
        paid = self._lines(self.dir / "payments.log")
        return [p for p in paid if to is None or p["to"] == to]

    def calls(self, program, word):
        return [c for c in self._lines(self.dir / "calls.log") if c[0] == program and word in c]

    def events(self, name=None):
        found = self._lines(self.dir / "state" / "audit.log")
        return [e for e in found if name is None or e["event"] == name]

    def until(self, test, seconds, what):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if test():
                return
            time.sleep(0.1)
        raise AssertionError(f"waited {seconds}s for {what}")

    def close(self, keep):
        self.power_cut()
        if keep:
            print(f"      kept: {self.dir}")
        else:
            shutil.rmtree(self.dir, ignore_errors=True)


# === the cases ========================================================
#
# One function per case. It gets a function that builds a Rig (all of
# them are cleaned up afterwards) and raises if the arbiter misbehaves.
# The first line of the docstring is what must hold.

CASES = {}


def case(fn):
    CASES[fn.__name__.replace("_", "-")] = fn
    return fn


@case
def good_day_with_bitcoind(rig):
    """An approved payment is made once, to that address, with that amount."""
    r = rig()
    token = r.register(ADDRESS_A)
    r.start()
    assert r.outcome(r.send_bitcoin(token, 2000)) == {"status": "sent", "amount_sats": 2000}
    (paid,) = r.payments()
    assert (paid["what"], paid["sats"], paid["to"]) == ("onchain", 2000, ADDRESS_A), paid
    # A power cut would have left this in the log, to look for.
    assert r.events("action_started")[0]["payload"]["txid"] == paid["txid"]


@case
def good_day_with_lnd(rig):
    """The same through LND: one on-chain payment, one Lightning payment."""
    r = rig(mode="lightning")
    address, invoice = r.register(ADDRESS_B), _invoice("lntbs10u")  # 1,000 sats
    invoice_token = r.register(invoice)
    r.start()
    onchain = r.send_bitcoin(address, 5000)
    lightning = r.ask(op="manage_lightning", recipient_token=invoice_token, amount_msats=1_000_000)
    assert r.outcome(onchain) == {"status": "sent", "amount_sats": 5000}
    assert r.outcome(lightning["handle"]) == {"status": "sent", "amount_sats": 1000}
    paid = sorted((p["what"], p["sats"], p["to"]) for p in r.payments())
    assert paid == [("lightning", 1000, invoice), ("onchain", 5000, ADDRESS_B)], paid


@case
def good_day_with_ecash(rig):
    """eCash comes and goes back; the allowance is free again when our node has the sats."""
    r = rig(mode="ecash")
    r.allowance(5000)
    r.start()
    funded = r.outcome(r.ask(op="fund_ecash", amount_sats=5000)["handle"])
    assert (funded["status"], funded["amount_sats"]) == ("funded", 5000), funded
    assert r.outcome(r.ask(op="fund_ecash", amount_sats=1000)["handle"])["status"] == "failed"
    back = r.outcome(r.ask(op="defund_ecash", token=funded["token"])["handle"])
    assert back == {"status": "defunded", "amount_sats": 5000}, back
    r.until(lambda: r.events("ecash_ledger_defund"), 30, "the sats to come back")
    assert r.outcome(r.ask(op="fund_ecash", amount_sats=1000)["handle"])["status"] == "funded"
    paid = [(p["what"], p["sats"]) for p in r.payments()]
    assert paid == [("lightning", 5000), ("melt", 4849), ("lightning", 1000)], paid


@case
def same_token_twice(rig):
    """A one-time destination pays once, however often it is submitted."""
    r = rig()
    token = r.register(ADDRESS_A)
    r.start()
    handles = [r.send_bitcoin(t) for t in (token, token, token.lower())]
    outcomes = [r.outcome(h)["status"] for h in handles]
    assert len(r.payments()) == 1, f"paid {len(r.payments())} times"
    assert outcomes.count("sent") == 1, outcomes


@case
def power_cut_during_the_delay(rig):
    """A request waiting out its delay survives a power cut and is paid once."""
    r = rig()
    token = r.register(ADDRESS_A)
    r.start()
    handle = r.send_bitcoin(token)
    r.power_cut()
    assert not r.payments()
    r.start()
    assert r.outcome(handle)["status"] == "sent"
    assert len(r.payments()) == 1, r.payments()


@case
def power_cut_during_a_payment(rig):
    """A payment cut off half-way is never repeated, and somebody hears about it."""
    r = rig()
    token = r.register(ADDRESS_A)
    r.node(answer_delay_s=30)
    r.start()
    handle = r.send_bitcoin(token)
    r.until(lambda: r.payments(), 30, "the payment to start")
    r.power_cut()
    r.node()
    r.start()
    # The petitioner is not told that it failed ...
    assert r.outcome(handle)["status"] == "unknown"
    # ... the operator is told to look ...
    assert r.events("action_interrupted"), "no audit event for the interrupted payment"
    # ... and the destination cannot be used for a second payment.
    r.outcome(r.send_bitcoin(token))
    assert len(r.payments()) == 1, f"paid {len(r.payments())} times"


@case
def power_cut_with_a_second_payment_waiting(rig):
    """After a power cut nothing is paid at once, and the next payment in line is not lost."""
    r = rig()
    first, second = r.register(ADDRESS_A), r.register(ADDRESS_B)
    r.start()
    handles = [r.send_bitcoin(first), r.send_bitcoin(second)]
    r.power_cut()
    time.sleep(16)  # both are overdue by now
    r.node(answer_delay_s=30)
    r.start()
    time.sleep(4)
    assert not r.payments(), "the petitioner can see when the arbiter came back"
    r.until(lambda: r.payments(), 30, "a payment to start")
    r.power_cut()
    r.node()
    r.start()
    for handle in handles:
        r.outcome(handle)
    assert len(r.payments(ADDRESS_A)) == 1, r.payments()
    assert len(r.payments(ADDRESS_B)) == 1, r.payments()


@case
def node_answers_too_late(rig):
    """A payment with no answer in time counts as made: no second try."""
    r = rig(mode="lightning", LNCLI_TIMEOUT_S=2)
    token = r.register(ADDRESS_A)
    r.node(answer_delay_s=6)
    r.start()
    assert r.outcome(r.send_bitcoin(token))["status"] == "unknown"
    r.node()
    assert r.outcome(r.send_bitcoin(token))["status"] == "failed"
    assert len(r.payments()) == 1, f"paid {len(r.payments())} times"
    assert r.events("action_outcome_unknown"), "the operator is not told to check"


@case
def lost_answer_from_bitcoind(rig):
    """The same transaction goes out again until bitcoind answers. It pays once."""
    r = rig()
    token = r.register(ADDRESS_A)
    r.node(fail_after_paying=True)
    r.start()
    handle = r.send_bitcoin(token)
    r.until(lambda: r.payments(), 30, "the payment")
    r.node()
    assert r.outcome(handle)["status"] == "sent"
    assert len(r.payments()) == 1, r.payments()
    assert len(r.calls("bitcoin-cli", "sendrawtransaction")) == 2


@case
def withdrawn_while_waiting(rig):
    """Taking the approval away during the delay stops the payment."""
    r = rig()
    token = r.register(ADDRESS_A)
    r.start()
    handle = r.send_bitcoin(token)
    r.approve(None, text="approvals: []\n")
    assert r.outcome(handle)["status"] == "failed"
    assert not r.payments(), r.payments()


@case
def allowance_with_two_requests_in_flight(rig):
    """The eCash allowance holds for requests that have not run yet."""
    r = rig(mode="ecash")
    r.allowance(5000)
    r.start()
    handles = [r.ask(op="fund_ecash", amount_sats=5000)["handle"] for _ in range(3)]
    outcomes = [r.outcome(h)["status"] for h in handles]
    assert outcomes.count("funded") == 1, outcomes
    assert len(r.payments()) == 1, f"paid for {len(r.payments())} times 5000 sats"


@case
def allowance_after_a_lost_funding(rig):
    """Sats paid to the mint stay counted when the token never came back."""
    r = rig(mode="ecash")
    r.allowance(5000)
    r.node(mint_refuses=True)
    r.start()
    lost = r.ask(op="fund_ecash", amount_sats=5000)["handle"]
    assert r.outcome(lost, 120)["status"] == "unknown"
    assert len(r.payments()) == 1
    r.node()
    assert r.outcome(r.ask(op="fund_ecash", amount_sats=5000)["handle"])["status"] == "failed"
    assert len(r.payments()) == 1, "funded past the allowance"


@case
def power_cut_during_a_funding(rig):
    """The operator gets the coins of a cut-off funding back, and then the allowance is free."""
    r = rig(mode="ecash")
    r.allowance(2000)
    r.node(mint_delay_s=30)
    r.start()
    lost = r.ask(op="fund_ecash", amount_sats=2000)["handle"]
    r.until(lambda: any("--id" in c for c in r.calls("cashu", "invoice")), 30, "the mint to be asked")
    r.power_cut()
    r.node()
    r.start()
    assert r.outcome(lost)["status"] == "unknown"
    refused = r.recover(lost)
    assert refused.returncode == 1 and "another arbiter is running" in refused.stderr, refused
    r.stop()
    found = r.recover(lost)
    assert found.returncode == 0 and "2000 sats are back" in found.stdout, found
    assert r.recover(lost + "x").returncode == 1
    r.start()
    r.until(lambda: r.events("ecash_ledger_defund"), 90, "the sats to come back")
    assert r.outcome(r.ask(op="fund_ecash", amount_sats=1000)["handle"])["status"] == "funded"


@case
def token_that_the_mint_refuses(rig):
    """A worthless token ends as failed, whatever our channels could receive."""
    r = rig(mode="ecash")
    r.start()
    for sats in (5000, 50_000_000):
        assert r.outcome(r.ask(op="defund_ecash", token=f"cashuBspent_{sats}")["handle"]) == {"status": "failed"}


@case
def channels_without_room(rig):
    """The petitioner does not notice how much our channels can receive."""
    r = rig(mode="ecash")
    r.node(room_sats=0)
    r.start()
    back = r.outcome(r.ask(op="defund_ecash", token="cashuBgood_2000")["handle"])
    assert back == {"status": "defunded", "amount_sats": 2000}, back
    r.until(lambda: r.events("ecash_melt_failed"), 20, "the first look")
    assert not r.payments()
    r.node(room_sats=500)
    r.until(lambda: r.payments(), 60, "a part of it")
    r.node()
    r.until(lambda: len(r.payments()) >= 2, 90, "the rest")
    assert sum(p["sats"] for p in r.payments()) > 1900, r.payments()


@case
def mint_claims_to_have_paid(rig):
    """Only sats that reached our own node count as returned eCash."""
    r = rig(mode="ecash")
    r.allowance(5000)
    r.start()
    token = r.outcome(r.ask(op="fund_ecash", amount_sats=5000)["handle"])["token"]
    r.node(mint_lies=True)
    assert r.outcome(r.ask(op="defund_ecash", token=token)["handle"])["status"] == "defunded"
    r.until(lambda: len(r.events("ecash_melt_failed")) >= 2, 60, "the operator to hear about it")
    assert r.outcome(r.ask(op="fund_ecash", amount_sats=5000)["handle"])["status"] == "failed"
    assert len(r.payments()) == 1, r.payments()


@case
def no_route(rig):
    """When LND reports that it paid nothing, the destination can be used again."""
    r = rig(mode="lightning")
    token = r.register(_invoice("lntbs10u"))
    r.node(no_route=True)
    r.start()
    pay = dict(op="manage_lightning", recipient_token=token, amount_msats=1_000_000)
    assert r.outcome(r.ask(**pay)["handle"])["status"] == "failed"
    r.node()
    assert r.outcome(r.ask(**pay)["handle"])["status"] == "sent"
    assert len(r.payments()) == 1, r.payments()


def _refused_by_the_node(rig, mode, exit_code, text):
    r = rig(mode=mode)
    token = r.register(ADDRESS_A)
    r.node(refuses=[exit_code, text])
    r.start()
    assert r.outcome(r.send_bitcoin(token))["status"] == "failed"
    assert text in r.events("action_not_sent")[0]["payload"]["reason"]
    r.node()
    assert r.outcome(r.send_bitcoin(token))["status"] == "sent"
    assert len(r.payments()) == 1, r.payments()


@case
def bitcoind_says_no(rig):
    """After a clear no from bitcoind the destination can be used again."""
    _refused_by_the_node(rig, "onchain", 25, "bad-txns-inputs-missingorspent")


@case
def bitcoind_wallet_is_locked(rig):
    """A locked wallet makes no payment, and the destination can be used again."""
    r = rig()
    token = r.register(ADDRESS_A)
    r.node(wallet_locked=True)
    r.start()
    assert r.outcome(r.send_bitcoin(token))["status"] == "failed"
    assert not r.events("action_started")
    r.node()
    assert r.outcome(r.send_bitcoin(token))["status"] == "sent"


@case
def lnd_says_no(rig):
    """After a clear no from LND the destination can be used again."""
    _refused_by_the_node(rig, "lightning", 1, "insufficient funds available to construct transaction")


@case
def invoice_larger_than_declared(rig):
    """A Lightning payment of another amount than the one approved is not made."""
    r = rig(mode="lightning")
    token = r.register(_invoice("lntbs5m"))  # 500,000 sats
    r.start()
    reply = r.ask(op="manage_lightning", recipient_token=token, amount_msats=1_000_000)
    assert r.outcome(reply["handle"])["status"] == "failed"
    assert not r.payments(), r.payments()


@case
def fees_are_capped(rig):
    """Every payment command carries a fee limit."""
    r = rig(mode="ecash")
    r.allowance(5000)
    token = r.register(ADDRESS_A)
    invoice = r.register(_invoice("lntbs10u"))  # 1,000 sats
    r.start()
    handles = [
        r.send_bitcoin(token),
        r.ask(op="manage_lightning", recipient_token=invoice, amount_msats=1_000_000)["handle"],
        r.ask(op="fund_ecash", amount_sats=5000)["handle"],
    ]
    for handle in handles:
        assert r.outcome(handle)["status"] in ("sent", "funded")
    for call in r.calls("lncli", "payinvoice"):
        assert any(a.startswith("--fee_limit") for a in call), call
    for call in r.calls("lncli", "sendcoins"):
        assert any(a.startswith("--sat_per_vbyte") for a in call), call
    assert r.calls("lncli", "payinvoice") and r.calls("lncli", "sendcoins")


@case
def fee_spike(rig):
    """When the network is too expensive, an on-chain payment is not made."""
    r = rig(mode="lightning")
    token = r.register(ADDRESS_A)
    r.node(fee_sat=90_000, sat_per_vbyte=600)
    r.start()
    assert r.outcome(r.send_bitcoin(token))["status"] == "failed"
    assert not r.payments(), r.payments()


@case
def node_on_another_network(rig):
    """A node on another network than the configured one is never paid from."""
    r = rig()
    token = r.register(ADDRESS_A)
    r.start()
    r.send_bitcoin(token)
    r.node(chain="main")
    r.until(lambda: r.events("action_postponed"), 30, "the payment to be put off")
    assert "main" in r.events("action_postponed")[0]["payload"]["reason"]
    assert not r.payments(), r.payments()


@case
def node_down_when_due(rig):
    """A payment waits while the node is down or some blocks behind, then is paid once."""
    handles = {}
    for r in rig(), rig(mode="lightning"):
        token = r.register(ADDRESS_A)
        r.start()
        handles[r] = r.send_bitcoin(token)
        r.node(down=True)
    for reason, then in ("exited", {"syncing": True}), ("still", {}):
        for r in handles:
            waits = lambda: [e for e in r.events("action_postponed") if reason in e["payload"]["reason"]]
            r.until(waits, 40, f"the payment to wait ({reason})")
            assert not r.payments(), r.payments()
            r.node(**then)
    for r, handle in handles.items():
        assert r.outcome(handle, 60)["status"] == "sent"
        assert len(r.payments()) == 1, r.payments()


@case
def node_down_at_start(rig):
    """A node that is slow to come up does not fill the audit log."""
    r = rig()
    r.node(down=True)
    r.start()
    time.sleep(15)
    failures = len(r.events("snapshot_refresh_failed"))
    assert failures <= 6, f"{failures} audit lines in 15 s"
    r.node()
    r.until(lambda: r.events("snapshot_refresh"), 60, "the first balance reading")


@case
def too_many_at_once(rig):
    """A petitioner cannot fill the line: at most 20 approved actions wait."""
    r = rig(mode="ecash", ARBITER_LATENCY_S="0.02")
    r.start()
    handles = [r.ask(op="defund_ecash", token=f"cashuBspent_{n}")["handle"] for n in range(5000, 5030)]
    assert len(set(handles)) == 30
    refused = r.events("decision_refuse_busy")
    assert 5 <= len(refused) <= 10, len(refused)


@case
def second_arbiter(rig):
    """A second arbiter started by mistake gives up and touches nothing."""
    r = rig()
    token = r.register(ADDRESS_A)
    r.node(answer_delay_s=5)
    r.start()
    handle = r.send_bitcoin(token)
    r.until(lambda: r.payments(), 30, "the payment to start")
    r.env["ARBITER_PORT"] = str(_free_port())  # the port must not be what stops it
    second = r.launch()
    try:
        assert second.wait(timeout=20) != 0, "the second one must report an error"
    finally:
        if second.poll() is None:
            os.killpg(second.pid, signal.SIGKILL)
    assert r.outcome(handle)["status"] == "sent"
    assert len(r.payments()) == 1, r.payments()
    said = (r.dir / "arbiter.out").read_text()
    assert "another arbiter is running" in said and "Traceback" not in said, said


@case
def full_disk(rig):
    """With no room for the audit log nothing is paid; later all goes on."""
    r = rig()
    token = r.register(ADDRESS_A)
    r.start()
    handle = r.send_bitcoin(token)
    r.power_cut()
    log = r.dir / "state" / "audit.log"
    limit = 2 ** 20
    filler = json.dumps({"event": "filler", "payload": {"x": "y" * 900}}) + "\n"
    with open(log, "a") as f:
        f.write(filler * ((limit - log.stat().st_size) // len(filler) - 1))
    r.start(biggest_file=limit)
    r.until(lambda: "audit log:" in (r.dir / "arbiter.out").read_text(), 60, "the disk to fill up")
    time.sleep(16)
    recorded = [e for e in r.events("action_started") if e["payload"]["handle"] == handle]
    assert len(r.payments()) <= len(recorded), "paid without a record"
    assert r.ask(op="query_balance") == {"status": "refused"}
    r.power_cut()
    r.start()
    assert r.outcome(handle)["status"] in ("sent", "unknown")
    assert len(r.payments()) <= 1, r.payments()


@case
def lost_answer(rig):
    """A result whose reply got lost on the way can be fetched again."""
    r = rig()
    token = r.register(ADDRESS_A)
    r.start()
    handle = r.send_bitcoin(token)
    r.until(lambda: r.events("result_deposit"), 45, "the outcome")
    body = json.dumps({"op": "poll", "handle": handle}).encode()
    with socket.create_connection(("127.0.0.1", r.port)) as s:
        s.sendall(b"POST / HTTP/1.0\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
        time.sleep(0.05)  # hang up before the reply is due
    time.sleep(12)  # the test-mode pause between two polls
    assert r.ask(op="poll", handle=handle).get("status") == "result"


@case
def lost_acknowledgment(rig):
    """A request that is sent again, because nobody answered, counts once."""
    r = rig(mode="ecash")
    r.allowance(5000)
    r.start()
    handles = []
    for write in (
        ["submit", "manage-bitcoin", "--to-token", r.register(ADDRESS_A), "--amount-sats", "1000"],
        # No one-time token protects this one.
        ["advanced", "ecash", "fund", "--amount-sats", "2000"],
    ):
        port = r.tunnel(losses=2)
        lost = r.petcli(*write, port=port)
        assert lost["_petcli_transport_error"], lost
        again = [*write, "--handle", lost["_petcli_handle"]]
        assert "_petcli_transport_error" in r.petcli(*again, port=port)
        found = r.petcli(*again, port=port)
        assert (found["status"], found["handle"]) == ("received", lost["_petcli_handle"]), found
        handles.append(found["handle"])
    assert [r.outcome(h)["status"] for h in handles] == ["sent", "funded"]
    # The same after the outcome.
    assert r.petcli(*again)["status"] == "received"
    assert len(r.events("request_repeated")) == 5 and len(r.events("action_enqueued")) == 2
    assert sorted(p["sats"] for p in r.payments()) == [1000, 2000], r.payments()


@case
def stalled_connection(rig):
    """A connection that stops half-way does not stop the arbiter."""
    r = rig()
    r.start()
    with socket.create_connection(("127.0.0.1", r.port)) as s:
        s.sendall(b"POST / HTTP/1.0\r\nContent-Length: 100\r\n\r\n{")
        started = time.monotonic()
        reply = r.ask(timeout=25, op="poll", handle="nothing")
        assert reply == {"status": "not_yet"}, reply
        assert time.monotonic() - started < 20


@case
def dripping_connection(rig):
    """Sending one byte now and then does not hold the arbiter either."""
    r = rig()
    r.start()
    stop = threading.Event()

    def drip():
        with socket.create_connection(("127.0.0.1", r.port)) as s:
            while not stop.wait(0.5):
                try:
                    s.sendall(b"P")
                except OSError:
                    return

    t = threading.Thread(target=drip, daemon=True)
    t.start()
    time.sleep(0.5)
    try:
        assert r.ask(timeout=25, op="poll", handle="nothing") == {"status": "not_yet"}
    finally:
        stop.set()


@case
def typo_in_the_approvals(rig):
    """A typo in the approvals refuses quietly, like any other refusal."""
    r = rig()
    token = r.register(ADDRESS_A)
    r.approve(None, text="approvals:\n  - op: manage_bitcoin\n    destination: any\n    max_amount_sats: 50,000\n")
    r.start()
    assert r.outcome(r.send_bitcoin(token))["status"] == "failed"
    assert not r.payments()
    # As late as a payment that fails: if it came sooner, "not allowed"
    # and "not enough money" would be two different answers.
    assert 10 <= r.events("decision_defer_rejection")[0]["payload"]["hold_s"] <= 30


@case
def typo_in_the_destinations(rig):
    """A typo in the destinations refuses quietly, like any other refusal."""
    r = rig()
    token = r.register(ADDRESS_A)
    r.start()
    with open(r.dir / "config" / "destinations.yaml", "a") as f:
        f.write("this is not a destination\n")
    assert r.outcome(r.send_bitcoin(token))["status"] == "failed"
    assert not r.payments()


@case
def strange_requests(rig):
    """No request can make the arbiter hang up instead of answering."""
    r = rig()
    r.start()
    strange = [
        {"op": "poll", "handle": "\ud800"},
        {"op": "poll", "handle": "x" * 60000},
        {"op": "manage_bitcoin", "recipient_token": "\ud800", "amount_sats": 1000},
        {"op": "manage_bitcoin", "recipient_token": ["a"], "amount_sats": 1000},
        {"op": "manage_bitcoin", "recipient_token": "ABCDE4", "amount_sats": 10 ** 40},
        {"op": "manage_bitcoin", "recipient_token": "ABCDE4", "amount_sats": True},
        {"op": "\ud800"},
        {"op": ""},
        {"op": "query_channels", "x": [[[[[[]]]]]]},
    ]
    for request in strange:
        reply = r.ask(**request)
        assert reply.get("status") in ("received", "refused", "not_yet"), (request, reply)
    for raw in (b"\x00\xff\r\n\r\n", b"GET / HTTP/1.1\r\n\r\n", b"POST / HTTP/1.0\r\nContent-Length: x\r\n\r\n",
                b"POST / HTTP/1.0\r\nContent-Length: 200\r\n\r\n" + b"[" * 200):
        with socket.create_connection(("127.0.0.1", r.port), timeout=20) as s:
            s.sendall(raw)
            s.shutdown(socket.SHUT_WR)
            answer = b""
            while chunk := s.recv(4096):
                answer += chunk
        assert answer.endswith(b'{"status":"refused"}'), (raw[:40], answer)


@case
def nothing_about_the_host(rig):
    """A reply names neither the software nor the time on the arbiter's clock."""
    r = rig()
    r.start()
    conn = http.client.HTTPConnection("127.0.0.1", r.port, timeout=20)
    conn.request("POST", "/", json.dumps({"op": "poll", "handle": "h"}))
    headers = {k.lower() for k, _ in conn.getresponse().getheaders()}
    conn.close()
    assert headers == {"content-type", "content-length"}, headers


@case
def two_balances_of_different_size(rig):
    """The scale one balance is shown at says nothing about the other."""
    r = rig(mode="lightning")
    r.node(wallet_sats=50_000, channel_sats=500_000)
    r.start()
    r.until(lambda: len(r.events("snapshot_refresh")) >= 8, 60, "eight balance readings")
    shown = {}
    for e in r.events("snapshot_refresh"):
        shown.setdefault(e["payload"]["op"], set()).add(e["payload"]["served_sats"])
    assert all(len(v) == 1 for v in shown.values()), f"the same balance was shown as {shown}"


def _stopped_during_a_payment(rig, stop, mode="onchain"):
    r = rig(mode=mode)
    token = r.register(ADDRESS_A)
    r.node(answer_delay_s=4)
    r.start()
    handle = r.send_bitcoin(token)
    r.until(lambda: r.payments(), 30, "the payment to start")
    stop(r.proc.pid)
    assert r.proc.wait(timeout=30) == 0, (r.dir / "arbiter.out").read_text()
    assert r.events("gateway_stop"), "no gateway_stop in the audit log"
    tries = r.calls("bitcoin-cli", "sendrawtransaction") + r.calls("lncli", "sendcoins")
    assert len(tries) == 1, "the first try was cut off"
    r.node()
    r.start()
    assert r.outcome(handle)["status"] == "sent"
    assert len(r.payments()) == 1


@case
def stop_during_a_payment(rig):
    """An orderly stop lets a running payment finish and records it."""
    _stopped_during_a_payment(rig, lambda pid: os.kill(pid, signal.SIGTERM))


@case
def ctrl_c_during_a_payment(rig):
    """Ctrl-C stops the arbiter in order and does not reach the node program."""
    _stopped_during_a_payment(rig, lambda pid: os.killpg(pid, signal.SIGINT))


@case
def ctrl_c_during_a_payment_with_lnd(rig):
    """The same with LND."""
    _stopped_during_a_payment(rig, lambda pid: os.killpg(pid, signal.SIGINT), mode="lightning")


@case
def ctrl_c_while_the_mint_is_asked(rig):
    """The same with the eCash wallet, which would lose what it was about to get."""
    r = rig(mode="ecash")
    r.node(mint_delay_s=4)
    r.start()
    handle = r.ask(op="defund_ecash", token="cashuBgood_2000")["handle"]
    r.until(lambda: r.calls("cashu", "receive"), 30, "the claim to start")
    os.killpg(r.proc.pid, signal.SIGINT)
    assert r.proc.wait(timeout=30) == 0, (r.dir / "arbiter.out").read_text()
    r.node()
    r.start()
    assert r.outcome(handle) == {"status": "defunded", "amount_sats": 2000}


@case
def terminal_closed_during_a_payment(rig):
    """A closed terminal (a lost ssh session) stops the arbiter in order, too."""
    _stopped_during_a_payment(rig, lambda pid: os.killpg(pid, signal.SIGHUP))


def _does_not_start(r, reason):
    r.proc = r.launch()
    assert r.proc.wait(timeout=20) == 1
    said = (r.dir / "arbiter.out").read_text().splitlines()[-1:]
    assert said and said[0].startswith("arbiter: not started: ") and reason in said[0], said
    assert "Traceback" not in (r.dir / "arbiter.out").read_text()


@case
def settings_that_make_no_sense(rig):
    """A wrong setting stops the start with one line that names it."""
    r = rig()
    for name, value in (
        ("SPACER_NETWORK", "mainet"), ("SPACER_MODE", "eCash"), ("SPACER_TIMING_MODE", ""),
        ("SPACER_MAX_FEE_SATS", "3,000"), ("ARBITER_HOST", "0.0.0.0"), ("ARBITER_LATENCY_S", "0"),
        ("SPACER_MAX_LN_FEE_PCT", "3000"), ("SPACER_MELT_RESERVE_PCT", "nan"), ("ARBITER_PORT", "70000"),
        ("CASHU_TIMEOUT_S", "inf"),
    ):
        before = r.env.get(name)
        r.env[name] = value
        _does_not_start(r, name)
        r.env.pop(name) if before is None else r.env.update({name: before})
    r.start()


@case
def another_network_in_the_same_directory(rig):
    """What waits on one network is never paid on another."""
    r = rig()
    token = r.register(ADDRESS_A)
    r.start()
    r.send_bitcoin(token)
    r.power_cut()
    r.env["SPACER_NETWORK"] = "mainnet"
    r.node(chain="main")
    _does_not_start(r, "belongs to signet")
    assert not r.payments(), r.payments()


@case
def clock_that_is_behind(rig):
    """With a clock behind its own audit log nothing starts and nothing is registered."""
    r = rig()
    r.start()
    r.power_cut()
    log = r.dir / "state" / "audit.log"
    tomorrow = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 86400))
    with open(log, "a") as f:
        f.write(json.dumps({"ts": tomorrow, "event": "x", "payload": {}}) + "\n")
    try:
        r.register(ADDRESS_A)
        raise SystemError("it was registered")
    except AssertionError as e:
        assert "the clock says" in str(e), e
    assert "the clock says" in r.recover("own").stderr
    _does_not_start(r, "the clock says")
    log.rename(log.with_name("audit-wrong-clock.log"))
    r.start()


@case
def port_taken_by_something_else(rig):
    """An arbiter that cannot listen does not pay either."""
    r = rig()
    token = r.register(ADDRESS_A)
    r.start()
    handle = r.send_bitcoin(token)
    r.power_cut()
    with socket.socket() as other:
        other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        other.bind(("127.0.0.1", r.port))
        other.listen()
        time.sleep(6)  # by now the action is due
        before = r.events()
        _does_not_start(r, "in use")
        assert r.events() == before, r.events()[len(before):]
    assert not r.payments(), "paid although it did not start"
    r.start()
    assert r.outcome(handle)["status"] == "sent"
    assert len(r.payments()) == 1


@case
def private_files(rig):
    """Files with addresses and tokens are readable by their owner only."""
    r = rig()
    token = r.register(ADDRESS_A)
    os.chmod(r.dir / "state", 0o755)
    r.start()
    r.send_bitcoin(token)
    open_files = [
        str(p.relative_to(r.dir)) for p in (r.dir / "state").iterdir() if p.stat().st_mode & 0o077
    ]
    assert not open_files, f"readable by others: {open_files}"


def _deployed(r):
    """arbiter/ops/deploy.sh into this rig. Debian's sh is dash."""
    root = r.dir / "arbiter"
    done = r.shell(REPO / "arbiter/ops/deploy.sh", root)
    assert done.returncode == 0, done.stderr
    return root


@case
def host_check(rig):
    """arbiter/bin/check passes on a good setup and names what is wrong."""
    r = rig()
    r.register(ADDRESS_A)
    r.allowance(5000)
    root = _deployed(r)
    r.node(cashu_version=(REPO / "arbiter/config/cashu-pin.yaml").read_text().split()[-1])
    units, accounts = r.dir / "units", r.dir / "passwd"
    units.mkdir()
    r.env["PATH"] = f"{r.dir}/bin:{r.env['PATH']}"

    def computer(accounts_text, **says):
        """What the programs of a Raspberry Pi say, and who can log in."""
        accounts.write_text(accounts_text)
        for name, text in says.items():
            (r.dir / "bin" / name).write_text(f"#!/bin/sh\necho '{text}'\n")
            (r.dir / "bin" / name).chmod(0o755)

    def check(mode):
        return subprocess.run(
            [sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); import check_host as c\n"
             "c.UNITS, c.ACCOUNTS = c.Path(sys.argv[2]), c.Path(sys.argv[3]); sys.exit(c.main())",
             str(root / "ops"), str(units), str(accounts)],
            env={**r.env, "SPACER_MODE": mode}, capture_output=True, text=True, timeout=60,
        )
    nobody = "root:x:0:0::/root:/bin/bash\nlnd:x:1200:1200::/home/lnd:/usr/sbin/nologin\n"
    computer(nobody, timedatectl="yes", systemctl="enabled", vcgencmd="throttled=0x0", findmnt="/dev/sda2")
    # Installed with the command from the README, under any umask.
    readme = (REPO / "arbiter/ops/README.md").read_text()
    [install] = re.findall(r"^sudo (install .*) /etc/systemd/system/$", readme, re.M)
    done = r.shell("-c", f"umask 077; {install.replace('~/arbiter', str(root))} {units}")
    assert done.returncode == 0 and len(list(units.iterdir())) == 3, done
    assert {unit.stat().st_mode & 0o777 for unit in units.iterdir()} == {0o644}
    for mode in ("onchain", "ecash"):
        good = check(mode)
        assert good.returncode == 0, good.stdout + good.stderr
        assert "50,000 sats" in good.stdout and "1 destinations" in good.stdout, good.stdout
        assert "clock is set" in good.stdout and "power supply is strong" in good.stdout, good.stdout
        for word in ("SD card", "systemd", "accounts can log in", "not from this version", "does not start"):
            assert word not in good.stdout, good.stdout
    assert "mint.example.test answers" in good.stdout, good.stdout
    with open(r.dir / "state/audit.log", "a") as f:
        for event, payload in (
            ("action_outcome_unknown", {"op": "fund_ecash", "handle": "FUNDING"}),
            ("action_interrupted", {"op": "manage_bitcoin", "handle": "SENDING"}),
            ("ecash_recovered", {"wallet": "FUNDING", "amount_sats": 1000}),
            ("ecash_ledger_fund", {"outstanding_after_sats": 1003}),
            ("ecash_melt_failed", {"reason": "the mint is \x1b[2Jdown"}),
        ):
            f.write(json.dumps({"ts": "2026-12-25T12:00:00Z", "event": event, "payload": payload}) + "\n")
    before = len(r.events())
    r.approve(None, text="approvals:\n  - op: manage_bitcoin\n    destination: any\n")
    r.node(chain="main", mint_down=True)
    os.chmod(root, 0o755)
    computer(nobody + "petitioner:x:1001:1001::/home/petitioner:/bin/bash\n", timedatectl="no",
             systemctl="disabled", vcgencmd="throttled=0x50005", findmnt="/dev/mmcblk0p2")
    with open(units / "spacer-arbiter.service", "a") as f:
        f.write("# of last month\n")
    r.env.update(ARBITER_LATENCY_S="0.000001", LNCLI_MACAROON="/srv/lnd/admin.macaroon")
    bad = check("ecash")
    for said in ("log in here and reach the gateway's port: petitioner. ", "low voltage", "on an SD card",
                 "spacer-arbiter.service does not start", "set ARBITER_LATENCY_S to 0.5"):
        assert said in bad.stdout, (said, bad.stdout)
    for said in ('manage_bitcoin SENDING ended as "unknown"', "1,003 sats went to the mint", "last try 2026-12-25"):
        assert said in bad.stdout, bad.stdout
    assert "FUNDING" not in bad.stdout, bad.stdout
    # The mint's words do nothing to the operator's screen.
    assert bad.stdout.count("\\x1b[2J") == 2 and "\x1b" not in bad.stdout, bad.stdout
    # The node's key is looked at when the node itself is fine.
    r.node()
    assert "admin key" in check("lightning").stdout and "admin key" not in good.stdout
    r.node(mint_ppk=600)
    assert "takes 600 sats for 1000 coins" in check("ecash").stdout and "1000 coins" not in good.stdout
    assert bad.returncode == 1 and bad.stdout.count("\nFIX") == 7, bad.stdout + bad.stderr
    for problem in ("not signet", "max_amount_sats", "chmod 700", "not version", "mint does not answer",
                    "clock is not set", "spacer-arbiter.service is not from this version"):
        assert problem in bad.stdout, (problem, bad.stdout)
    assert len(r.events()) == before, "the check wrote to the audit log"


@case
def settings_file(rig):
    """The launchers read config/arbiter.env, so that the registry and the
    arbiter always agree on the network."""
    r = rig()
    root = _deployed(r)
    (r.dir / "bin/python3").symlink_to(sys.executable)
    r.env["PATH"] = f"{r.dir}/bin:/usr/bin:/bin"
    settings = (root / "config/arbiter.env.example").read_text()
    (root / "config/arbiter.env").write_text(settings.replace("=signet", "=mainnet"))
    # Somebody who asks for signet gets no mainnet, and no silence.
    for command in ("arbiter", "check", "registry", "recover-ecash", "tui"):
        mixed = r.shell(root / "bin" / command, "own")
        assert mixed.returncode == 1 and "SPACER_NETWORK is 'signet' here and 'mainnet' in" in mixed.stderr, mixed
    del r.env["SPACER_NETWORK"]
    # Run as another account (sudo), they would write files that the
    # arbiter cannot read. /usr belongs to root.
    foreign = subprocess.run(
        ["/bin/sh", "-c", f". {root}/ops/settings.sh"], env={**r.env, "here": "/usr/bin"}, capture_output=True, text=True,
    )
    assert foreign.returncode == 1 and "owner of /usr" in foreign.stderr, foreign
    # A test vector of BIP 173, nobody's address.
    ours, theirs = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", ADDRESS_A
    assert r.shell(root / "bin/registry", "add", ours).returncode == 0
    refused = r.shell(root / "bin/registry", "add", theirs)
    assert refused.returncode == 1 and "refused" in refused.stderr, refused
    # What the check makes a program write (cashu: the seed of a new wallet)
    # nobody else can read.
    with open(root / "config/arbiter.env", "a") as f:
        f.write(f": > {r.dir}/written\n")
    said = r.shell(root / "bin/check").stdout
    assert "ok    mainnet, mode onchain" in said, said
    assert (r.dir / "written").stat().st_mode & 0o077 == 0
    unit = (root / "ops/spacer-arbiter.service").read_text()
    assert f"ExecStart={root}/bin/arbiter" in unit and "User=arbiter" not in unit, unit


def _audit(r, root, name, *args):
    """One of the operator's audit scripts: what it says."""
    done = r.shell(root / "ops/audit" / name, *args)
    assert done.returncode == 0 and not done.stderr, (name, done.stdout, done.stderr)
    return done.stdout


@case
def operator_scripts(rig):
    """Deploying, snapshots and the audit scripts work with Debian's shell."""
    r = rig()
    # The operator's own git settings do not get in the way.
    hook = r.dir / "home/hooks/pre-commit"
    hook.parent.mkdir()
    hook.write_text("#!/bin/sh\nexit 1\n")
    hook.chmod(0o755)
    (r.dir / "home/.gitconfig").write_text(
        f"[user]\nname = Somebody\n[commit]\ngpgsign = true\n[core]\nhooksPath = {hook.parent}\n"
    )
    root = _deployed(r)

    def audit(name, *args):
        return _audit(r, root, name, *args)

    said = audit("arb-status")
    assert " RUNNING (" in said and "NONE" in said, said
    mark = root / "state/snapshot-ran"
    os.utime(mark, (time.time() - 600,) * 2)
    assert "NOT RUNNING" in audit("arb-status")
    # An edit, and the snapshot of it, also after a power cut.
    (root / "config/ecash.yaml").write_text("ecash_allowance_sats: 7\n")
    for name in ("index.lock", "HEAD.lock", r.git(root, "symbolic-ref", "HEAD").strip() + ".lock"):
        lock = root / ".git" / name
        lock.write_text("")
        os.utime(lock, (time.time() - 3600,) * 2)
    r.env["GIT_TRACE2_EVENT"] = str(r.dir / "git-trace")
    assert r.shell(root / "ops/snapshot.sh").returncode == 0
    del r.env["GIT_TRACE2_EVENT"]
    assert time.time() - mark.stat().st_mtime < 60
    # git has waited until the new files are on the disk ...
    waits = [e for e in r._lines(r.dir / "git-trace") if e.get("category") == "fsync"]
    assert sum(int(e["count"]) for e in waits) >= 4, waits
    # ... nobody else can read them, and they do not say who the operator is.
    assert not [p for p in (root / ".git/objects").rglob("*") if p.is_file() and p.stat().st_mode & 0o077]
    assert r.git(root, "log", "-1", "--format=%an %ae %cn %ce").split() == ["snapshot", "snapshot@localhost"] * 2
    minute = time.strftime("%Y-%m-%d %H:%M")
    for said in (audit("arb-today"), audit("arb-since", time.strftime("%Y-%m-%d")), audit("arb-config-only")):
        assert "config/ecash.yaml" in said, said
    assert "+ecash_allowance_sats: 7" in audit("arb-show", minute)
    assert "src/" in audit("arb-deploys-only")
    assert "Since " + time.strftime("%Y-%m-%d ", time.localtime(time.time() - 172800)) in audit("arb-since", "2 days ago")
    # Deploying the same again changes nothing, the operator's files least.
    before = r.git(root, "rev-parse", "HEAD")
    _deployed(r)
    assert (root / "config/ecash.yaml").read_text() == "ecash_allowance_sats: 7\n"
    assert r.git(root, "rev-parse", "HEAD") == before, r.git(root, "show", "--stat", "HEAD")
    # An update shows its code, too, and not only the examples in config/,
    # which it commits last.
    for file in ("src/lnd.py", "config/ecash.yaml.example"):
        (root / file).write_text("# of last month\n")
    _deployed(r)
    [when] = {line[:16] for line in r.git(root, "log", "-2", "--format=%ci").splitlines()} or [minute]
    said = audit("arb-show", when)
    assert "-# of last month" in said and "src/lnd.py" in said and "config/ecash.yaml.example" in said, said[:500]
    before = r.git(root, "rev-parse", "HEAD")
    # Neither credentials nor the state are for the history.
    for name in ("state/x", "ecash/own/wallet", "lnd/admin.macaroon", "config/admin.macaroon", "config/tls.cert"):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text("x")
    assert r.shell(root / "ops/snapshot.sh").returncode == 0
    assert r.git(root, "rev-parse", "HEAD") == before, r.git(root, "show", "--stat", "HEAD")
    # Nothing is snapshotted into a clone that could be pushed.
    r.git(root, "remote", "add", "origin", "https://example.test/spacer.git")
    (root / "config/ecash.yaml").write_text("ecash_allowance_sats: 8\n")
    refused = r.shell(root / "ops/snapshot.sh")
    assert refused.returncode == 1 and "without a remote" in refused.stderr, refused
    refused = r.shell(REPO / "arbiter/ops/deploy.sh", root)
    assert refused.returncode == 1 and refused.stderr.startswith("deploy: "), refused


@case
def anomalies(rig):
    """arb-anomalies shows what does not fit, and an update alone is not that."""
    r = rig()
    root = _deployed(r)

    def snapshot(**files):
        for name, text in files.items():
            (root / name.replace("__", "/")).write_text(text)
        assert r.shell(root / "ops/snapshot.sh").returncode == 0

    def flags():
        r.env["ARB_NIGHT_START"], r.env["ARB_NIGHT_END"] = night
        return [line for line in _audit(r, root, "arb-anomalies").splitlines() if line.startswith("  FLAG  ")]

    now = time.localtime()
    night = str(now.tm_hour + 1), "24"  # not now
    # An update records the operator's last edit first, on its own.
    snapshot(src__VERSION="last month's\n")
    (root / "config/ecash.yaml").write_text("ecash_allowance_sats: 7\n")
    _deployed(r)
    assert flags() == [], flags()
    shown = [set(c.split()) for c in r.git(root, "log", "-2", "--name-only", "--format=%x00").split("\0") if c.strip()]
    assert shown == [{"src/VERSION"}, {"config/ecash.yaml"}], shown

    snapshot(bin__tui="something else\n")
    snapshot(src__VERSION="this one\n", config__ecash_yaml="x")
    (root / "config/ecash_yaml").unlink()
    found = "".join(flags())
    assert "1 bin/ swap" in found and "1 commit mixing" in found and "unusual" not in found, found
    night = str(now.tm_hour), str(now.tm_hour + 1)
    assert "at unusual hours" in "".join(flags()) or time.localtime().tm_hour != now.tm_hour
    # A commit made while the clock was behind does not hide the others.
    edits = _audit(r, root, "arb-today").count("config edit")
    r.env["GIT_COMMITTER_DATE"] = f"{int(time.time()) - 30 * 86400} +0000"
    snapshot(config__a="x")
    del r.env["GIT_COMMITTER_DATE"]
    assert _audit(r, root, "arb-today").count("config edit") == edits
    assert _audit(r, root, "arb-since", time.strftime("%Y-%m-%d")).count("config edit") == edits
    assert "1 bin/ swap" in "".join(flags())


@case
def deploy_does_no_damage(rig):
    """deploy.sh refuses a directory with something else in it, and one whose arbiter runs."""
    r = rig()
    home = r.dir / "home"
    (home / "src").mkdir()
    (home / "src/thesis.txt").write_text("three years of work\n")
    before = sorted(home.rglob("*"))
    refused = r.shell(REPO / "arbiter/ops/deploy.sh", home)
    assert refused.returncode == 1 and "something else" in refused.stderr, refused
    assert sorted(home.rglob("*")) == before

    root = _deployed(r)
    (root / "src/VERSION").write_text("last month's\n")
    with open(root / "state/state.db.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        refused = r.shell(REPO / "arbiter/ops/deploy.sh", root)
    assert refused.returncode == 1 and "stop the arbiter first" in refused.stderr, refused
    assert (root / "src/VERSION").read_text() == "last month's\n"
    # After a power cut in the middle of it, it can be run again.
    for part in ("ops", "src"):
        (root / part).rename(root / f"{part}.new")
        _deployed(r)
        assert (root / part).is_dir() and not (root / f"{part}.new").exists()
    (root / "src/VERSION").write_text("last month's\n")

    # A damaged history does not stand in the way of an update, and
    # arb-status says what to do about it.
    for part in (root / ".git/objects").glob("??/*"):
        part.chmod(0o600)
        part.write_bytes(b"")
    done = r.shell(REPO / "arbiter/ops/deploy.sh", root)
    assert done.returncode == 0 and "not recorded" in done.stderr, done
    assert (root / "src/VERSION").read_text() != "last month's\n"
    told = r.shell(root / "ops/audit/arb-status")
    assert told.returncode == 1 and "DAMAGED" in told.stdout, told
    [advice] = [line for line in told.stdout.splitlines() if "git init" in line]
    (r.dir / "advice.sh").write_text(advice)
    assert r.shell(r.dir / "advice.sh").returncode == 0
    assert "NONE" in _audit(r, root, "arb-status")


@case
def petcli_when_the_tunnel_is_up_but_the_arbiter_is_not(rig):
    """petcli reports a dead link as JSON, never as a traceback."""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(5)

        def hang_up():
            try:
                while True:
                    listener.accept()[0].close()
            except OSError:
                pass

        threading.Thread(target=hang_up, daemon=True).start()
        said = rig().petcli("query", "balance", port=listener.getsockname()[1])
    assert "_petcli_transport_error" in said, said


def _invoice(prefix):
    """A bolt11 with a valid checksum, an empty body and nobody to pay."""
    sys.path.insert(0, str(REPO / "arbiter" / "src"))
    import registry
    data = [0] * 104
    check = registry._bech32_polymod(
        registry._bech32_hrp_expand(prefix) + data + [0] * 6
    ) ^ registry._BECH32_CONST
    data += [(check >> 5 * (5 - i)) & 31 for i in range(6)]
    return prefix + "1" + "".join(registry._BECH32_ALPHABET[d] for d in data)


def _run(name, keep):
    rigs = []

    def build(*args, **kw):
        rigs.append(Rig(*args, **kw))
        return rigs[-1]

    started = time.monotonic()
    try:
        CASES[name](build)
        error = None
    except Exception as e:
        last = traceback.extract_tb(e.__traceback__)[-1]
        error = f"{type(e).__name__}: {str(e) or last.line}"[:300]
    finally:
        for r in rigs:
            r.close(keep)
    return name, error, time.monotonic() - started


def main():
    global REPO
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0].strip())
    p.add_argument("names", nargs="*", metavar="NAME")
    p.add_argument("--list", action="store_true", help="print the case names")
    p.add_argument("--repo", type=Path, help="test another checkout of the repo")
    p.add_argument("--keep", action="store_true", help="keep the throwaway directories")
    p.add_argument("--jobs", type=int, default=12, help="cases at the same time (default 12)")
    args = p.parse_args()
    if args.repo:
        REPO = args.repo.resolve()
    if args.list:
        for name, fn in CASES.items():
            print(f"{name:55} {fn.__doc__.splitlines()[0]}")
        return 0
    unknown = [n for n in args.names if n not in CASES]
    if unknown:
        p.error(f"unknown case: {', '.join(unknown)} (see --list)")
    names = args.names or list(CASES)
    failed = 0
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for name, error, took in pool.map(lambda n: _run(n, args.keep), names):
            print(f"{'FAIL' if error else 'PASS'}  {name}  ({took:.0f}s)", flush=True)
            if error:
                failed += 1
                print(f"      must hold: {CASES[name].__doc__.splitlines()[0]}")
                print(f"      but: {error}")
    print(f"\n--- fault loop: {len(names) - failed}/{len(names)} hold ---")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
