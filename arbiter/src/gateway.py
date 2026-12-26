"""
Privacy gateway: the only network-reachable component on the arbiter.

Every petitioner request hits this module first. The exposed op set
depends on the deployment mode (SPACER_MODE; see _advanced_mode /
_ecash_mode) along the rail ladder of design doc 07: Bitcoin on-chain
(primary, default) -> Lightning (advanced) -> eCash (advanced, atop
Lightning):

- onchain (default): Bitcoin on-chain is the primary surface. The read
  is query_balance (the bitcoind wallet, snapshot-served); the write is
  manage_bitcoin. The gateway runs with NO LND dependency in this mode -
  lnd.py is never imported (module NOTE below).
- advanced (SPACER_MODE=lightning|full): the Lightning extension layers
  query_channels (read) and manage_lightning (write) back on, reading the
  LND node via arbiter/src/lnd.py.
- ecash (SPACER_MODE=ecash): the eCash extension layers fund_ecash /
  defund_ecash (writes, doc 07 §3) on top of the full Lightning
  surface (ecash implies lightning: the fund/defund legs are LN
  payments). arbiter/src/ecash.py is imported only in this mode (see
  _ecash). No new read ops: the AI counts its own float locally.

The handler routes each inbound request through one of these branches
based on op:

- Known read ops: served from the per-op read snapshot (design doc 15,
  arbiter/src/snapshots.py), refreshed on the executor drainer's
  randomized event-independent clock. The request path never touches
  bitcoind / LND, so polling at any rate only observes the snapshot.
- Known write ops: resolve the recipient_token through the recipient
  address registry during pseudonymize-inbound; on any gate miss
  (denomination, registry, standing approval) DEFER the refusal (see
  below) rather than refusing synchronously. The registry IS the
  destination gate - there is no separate outbound-policy step.
- eCash write ops in ecash mode: no recipient_token (the destination
  is structurally the operator-pinned mint), so they skip the
  registry and run allowance cap (fund only) -> standing approvals ->
  dispatch (doc 07 §3, §8); a gate miss defers the same way.
- Extension ops while their extension is disabled (Lightning or eCash
  ops in onchain mode; eCash ops in lightning mode): audit-logged
  decision_refuse_mode so the operator sees an extension-gated call
  distinctly from an unknown op. A disabled WRITE defers its refusal;
  a disabled READ (query_channels in onchain mode) refuses
  synchronously - reads are snapshot-served, never enqueued.
- Unknown ops: park in the HITL queue and defer the refusal so an
  unrecognized op is petitioner-indistinguishable at submit from a
  recognized-and-gated one; the operator decides on the directly-
  attached console.

Deferred refusal (§4.7, §4.8). A refused state-changing call does NOT
return a synchronous {"status": "refused"} - that would be an instant,
free pass-vs-refuse oracle a petitioner could use to map policy
thresholds (a standing-approval amount band, the registry, the
deployment mode). Instead the gateway returns the SAME
{"status": "received", "handle": ...} a gate-passed write returns and
hands the refusal to the timing layer (_defer_rejection_and_ack); it
surfaces only on the petitioner's later poll, when a payment that failed
would, as the uniform _REJECTION_PAYLOAD. Submit thus carries no signal -
by content or by timing - of whether the call passed or was refused, or
which gate fired. Malformed input (parse / protocol error) and the not-yet-
refreshed read path still refuse synchronously: those are not
state-changing gate decisions and leak no policy the petitioner does
not already hold.

The same request again. The petitioner makes the handle of a write
itself. So when the answer gets lost, it can send the same request with
the same handle once more: the arbiter knows every handle it ever
accepted, and does nothing but acknowledge it again.

Every branch audit-logs at each decision point, and every response
leaves through _reply(): its record is on disk first, then it waits for
the next latency step, and it carries nothing but the JSON body. An
error inside the arbiter looks like a refusal (_decide). There are no
other entry points to the arbiter from the network: bitcoind, LND,
the audit log, local state, and the timing layer all sit behind this
module.

Per design-docs/origin/05--2026-05-05-0948-architecture-overview.md
§4.1, §4.7, §6.

Two mechanisms are placeholders: numeric banding and
aggregate-by-default (blocked on sp-77lxs.4, band-edge randomization),
and the HITL queue (_hitl_park). They are kept as their own named
functions so a non-AI reviewer can confirm at a glance which mechanisms
are present in structure and which are wired in behavior.
"""
import io
import ipaddress
import json
import math
import os
import re
import secrets
import sys
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

import audit
import denominations
import registry
import results
import snapshots
import standing_approvals
import state
import timing

# NOTE: arbiter/src/lnd.py is deliberately NOT imported here - or
# anywhere in the gateway, since reads went snapshot-served (doc 15):
# the only LND consumers are the executor's op handlers and the
# snapshot refresh sweep (snapshots._read_backend), both of which
# import it lazily in advanced modes only, so onchain (default) mode
# runs with no LND dependency at all (scope item 1: "gateway must NOT
# import lnd unconditionally").
# arbiter/src/ecash.py follows the same rule one rung up the ladder:
# pulled in lazily by _ecash() on ecash-mode calls only, so onchain AND
# lightning deployments run with no nutshell dependency (doc 07 §9).

# Loopback by default. The gateway binds the loopback interface because
# the petitioner reaches it through a transport (Tor hidden service,
# ssh tunnel, mTLS reverse proxy) that is configured outside this
# codebase. Binding a non-loopback interface from inside this module
# would be a bypass path past the deployment-time transport choice, so
# make_server() refuses to.
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8420

# Latency normalization step. A response leaves one step after its
# request has arrived, or two, or three: always on a whole step. Defeats
# per-response timing fingerprints (hop count, IBD state, wallet vs.
# non-wallet) per the latency-normalization mitigation. The number is
# a placeholder; the deployment sets it (ARBITER_LATENCY_S) so that one
# step is nearly always enough, see the latency_normalized records.
DEFAULT_LATENCY_TARGET_S = 0.250

# A request has this long to arrive, in total. Requests are answered one
# at a time, so a client that stalls holds up everybody else.
REQUEST_TIME_S = 10.0

# Hard cap on inbound request size. Defense-in-depth against memory
# exhaustion probes and runaway deserialization. The big one is for
# defund_ecash, whose request body carries a serialized V4 cashuB
# token (doc 07 §3 build note): a petty-cash float's token is a few
# hundred bytes to a few KiB. Every other request has about 100 bytes,
# and all of it goes into the audit log.
MAX_REQUEST_BYTES = 65536
MAX_PLAIN_REQUEST_BYTES = 512

# A single uniform body for every refusal so the response itself does
# not leak which step refused (parse failure, a read without a snapshot,
# etc. all look identical to the petitioner). The audit log
# differentiates the cause for the operator.
_REFUSED = {"status": "refused"}
_NOT_YET = {"status": "not_yet"}

# What petcli makes up for every write: 128 random bits. Whoever could
# guess one could ask for somebody else's result (§4.8 caveat). Hex,
# because "-" in front would be an option on petcli's command line.
_HANDLE = re.compile("[0-9a-f]{32}")

# So many approved actions wait at the same time, and no more. They run
# one after the other and some take minutes, so a petitioner could keep
# all others waiting for days with worthless eCash tokens.
MAX_WAITING_ACTIONS = 20


class _RequestBytes(io.RawIOBase):
    """What the client sends, for REQUEST_TIME_S. The limit is for the
    whole request, not for each read: a byte now and then must not keep
    the connection alive."""

    def __init__(self, connection):
        super().__init__()
        self._connection = connection
        self._deadline = time.monotonic() + REQUEST_TIME_S

    def readable(self):
        return True

    def readinto(self, buffer):
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("the request did not arrive in time")
        self._connection.settimeout(left)
        return self._connection.recv_into(buffer)


class _Handler(BaseHTTPRequestHandler):
    # Suppress BaseHTTPRequestHandler's stderr access log. That path
    # would mirror the request shape into a stream the audit log does
    # not control, defeating the tamper-resistance the audit log
    # provides (§4.5).
    def log_message(self, fmt, *args):
        pass

    # The base class calls this for one thing only: the request did not
    # arrive in time. The connection is closed without an answer.
    def log_error(self, fmt, *args):
        with _whole_steps(self.server):
            audit.record("decision_refuse", {"reason": "request_timeout"})

    def setup(self):
        super().setup()
        self.rfile.close()
        self.rfile = io.BufferedReader(_RequestBytes(self.connection))

    # Route every HTTP method through process_request. __getattr__
    # only fires when normal attribute lookup fails (i.e., the parent
    # class has no `do_<METHOD>` defined), so this catches every verb
    # uniformly. Defining individual do_GET / do_POST / do_PUT / ...
    # would be boilerplate, and leaving any verb undefined would let
    # BaseHTTPRequestHandler reply with its default 501 HTML page,
    # which leaks both the status code and the verb name in the
    # response body. Treat every method the same: parse, audit, route
    # through the pipeline, return the uniform response.
    def __getattr__(self, name):
        if name.startswith("do_"):
            return lambda: process_request(self)
        raise AttributeError(name)

    # send_error is called by BaseHTTPRequestHandler on protocol-level
    # parse failures (malformed request line, oversized URI, bad header,
    # etc.). The default behavior writes an HTML error page and a
    # non-200 status, which would leak both the status code and the
    # failure mode. Override to emit the same uniform refusal body the
    # request pipeline uses, so a malformed HTTP frame is petitioner-
    # visibly indistinguishable from a refused JSON request.
    def send_error(self, code, message=None, explain=None):
        _reply(self, _refuse("protocol_error", code=code), time.monotonic())


class _Server(HTTPServer):
    # The default prints a traceback to stderr. That fails when the
    # terminal is gone, and the failure would end the arbiter.
    def handle_error(self, request, client_address):
        with _whole_steps(self):
            _record_error("connection", sys.exc_info()[1])


def process_request(handler):
    """Run one petitioner request through the gateway pipeline: read,
    parse, decide, reply. Each step is a separate function so a
    reviewer can audit them in isolation."""
    raw = _read_body(handler)
    arrived = time.monotonic()
    if "Origin" in handler.headers:
        # A web page, open in any browser on this machine or on the
        # petitioner's end of the tunnel, can send requests here, too.
        # Browsers admit it in this header; petcli never sends it.
        response = _refuse("browser")
    else:
        request = _parse_request(raw)
        response = _decide(request) if request else _refuse("parse_failure")
    _reply(handler, response, arrived)


def _refuse(reason, **details):
    audit.hold()
    audit.record("decision_refuse", {"reason": reason, **details})
    return _REFUSED


def _decide(request):
    """The response to a well-formed request, also when something breaks
    on the way (a config file that cannot be read, a full disk). An
    error must not look different from an ordinary answer, or its timing
    would tell what the operator is doing."""
    op = request["op"]
    write = op not in _ONCHAIN_READ_OPS | _ADVANCED_READ_OPS | {"poll"}
    if write:
        request.setdefault("handle", secrets.token_hex(16))
    try:
        # On disk before anything is done about it. The full request, not
        # just the op (audit.py shortens eCash). Everything the petitioner
        # sends is by definition petitioner-known (the AI chose it), so
        # amount, recipient_token and poll handle are safe to surface in
        # the operator console's petitioner-known (left) column and useful
        # forensic detail in the audit log.
        audit.record("request_received", request)
        audit.hold()
        if write and timing.knows(request["handle"]):
            return _acknowledge_again(request)
        return _route(request)
    except Exception as e:
        _record_error(op, e)
    if not write:
        return _NOT_YET if op == "poll" else _REFUSED
    try:
        if timing.knows(request["handle"]):
            return _acknowledge_again(request)
        return _defer_rejection_and_ack(request)
    except Exception as e:
        _record_error(op, e)
        return _REFUSED


def _acknowledge_again(request):
    """A request with this handle was accepted before. Nothing more is
    done; what became of the first one is in the result registry. With a
    full disk, too: "refused" would invite the petitioner to ask for the
    same payment under a new handle."""
    try:
        audit.record("request_repeated", {"op": request["op"], "handle": request["handle"]})
    except OSError as e:
        audit.complain(e)
    return _received(request)


def _received(request):
    return {"status": "received", "handle": request["handle"]}


def _record_error(where, error):
    try:
        audit.record("gateway_error", {"where": where, "error": repr(error)[:300]})
    except OSError as e:
        audit.complain(f"{e} (while reporting on {where}: {error!r})")


def _route(request):
    """Send the request down the branch for its op. Returns the response."""
    op = request["op"]

    # Read-only result poll (§4.8). The poll path is the only
    # petitioner-reachable read into arbiter state and is structurally
    # different from state-changing calls:
    # - The recipient address registry (§4.7) is the destination gate
    #   for state-changing calls; a read of arbiter-internal result
    #   storage carries no destination at all.
    # - The pseudonymize-inbound step resolves recipient tokens; a poll
    #   carries a result handle, not a recipient token.
    # - The hide-secrets / band / aggregate filters apply to backend
    #   responses; the result registry's payload was already filtered
    #   at deposit time per §4.8 ("the privacy gateway writes the
    #   filtered, banded, tokenized result into the registry").
    # - The poll floor and repeated retrieval are enforced
    #   inside results.poll(); this fast-path just routes the call.
    if op == "poll":
        return _handle_poll(request)

    # Known read ops serve from the read snapshot (doc 15). No
    # recipient_token, no destination universe to resolve against, and
    # no backend call either: the gateway reads the per-op snapshot row
    # and returns the stored value verbatim. Outbound filtering still
    # applies. The exposed read set depends on the deployment mode
    # (_known_read_ops). Before the first refresh has ever completed
    # (boot gap, or production mode where the refresh sweep is blocked
    # on sp-77lxs.3) there is nothing to serve; refuse uniformly rather
    # than fall back to a live backend read - the read path touching a
    # backend even once is exactly what doc 15 removes.
    if op in _known_read_ops():
        response = _dispatch(request)
        if response is None:
            audit.record("decision_refuse_snapshot_unavailable", {"op": op})
            return _REFUSED
        response = _hide_secrets(response)
        response = _band_outbound(response)
        response = _aggregate_outbound(response)
        audit.record("decision_allow", {"op": op})
        return response

    # Known write ops are gated three ways. First the amount gate
    # (denominations, doc 12 G2) - the HOW-MUCH gate - refuses any
    # amount off the standard denomination ladder before anything else
    # runs, so a distinctive AI-chosen amount can never reach the
    # network as a correlation fingerprint; checked first (ahead of the
    # registry lookup) because a malformed amount is refusable without
    # resolving a destination, and it collapses to the uniform refusal
    # audited as decision_refuse_denomination. Then the registry (§4.7) -
    # the WHO gate - resolves the recipient_token; a non-`ok` lookup
    # collapses to the uniform "destination unavailable" refusal,
    # audit-logged as decision_refuse_registry so the operator can
    # see *which* token failed and why. Then standing approvals
    # (GLOSSARY 'Standing approvals', §6) - the WHAT gate - check
    # whether the operator has pre-approved this (op, destination,
    # amount) tuple; no match parks in HITL and refuses uniformly,
    # audit-logged as decision_defer_hitl with reason
    # no_standing_approval so the operator can distinguish the
    # default-pause from the registry miss and from an unknown op.
    # All three gates must pass for dispatch to fire. The exposed write
    # set depends on the deployment mode (_known_write_ops).
    if op in _known_write_ops():
        amount = _request_amount_sats(request)
        if not denominations.is_allowed(amount):
            audit.record(
                "decision_refuse_denomination",
                {"op": op, "requested_sats": amount},
            )
            return _defer_rejection_and_ack(request)
        resolved = _pseudonymize_inbound(request)
        if resolved is None:
            audit.record("decision_refuse_registry", {"op": op})
            return _defer_rejection_and_ack(request)
        if not standing_approvals.matches(op, resolved["recipient_token"], amount):
            audit.record(
                "decision_defer_hitl",
                {"op": op, "reason": "no_standing_approval"},
            )
            _hitl_park(request)
            return _defer_rejection_and_ack(request)
        # All gates passed. Enqueue on the timing layer and acknowledge
        # with an opaque handle; the executor (executor.py) drains the
        # due action against the real backend (bitcoind / LND) and the
        # result registry surfaces the outcome on the petitioner's poll.
        return _enqueue_write_and_ack(request, _registry_write_params(resolved, amount))

    # eCash write op in ecash mode (doc 07 §3). No recipient_token -
    # the destination is structurally the operator-pinned mint - so
    # the registry step does not apply; the pipeline is allowance cap
    # (fund only) -> standing approvals -> dispatch. Outside ecash
    # mode this set is empty and the same ops land in the extension
    # gate below.
    if op in _known_ecash_write_ops():
        return _handle_ecash_write(request)

    # Extension op while its extension is disabled: a Lightning or
    # eCash op in onchain (default) mode, or an eCash op in
    # lightning/full mode (doc 07 §9). The op is recognized but
    # deliberately disabled: it belongs to an extension the operator
    # did not enable. Refuse uniformly - the operator already decided
    # (by choosing the mode), so unlike an unknown op there is nothing
    # to HITL-park. The distinct decision_refuse_mode audit event lets
    # the operator tell an extension-gated call apart from a registry
    # miss or an unknown op; the op field disambiguates which
    # extension was asked for. In the op's home mode it is already in
    # the active known sets above and never reaches this gate.
    if op in _EXTENSION_OPS:
        audit.record(
            "decision_refuse_mode",
            {"op": op, "reason": "advanced_extension_disabled"},
        )
        # A disabled extension WRITE defers exactly like any other gate
        # refusal, so "is this extension enabled?" is not a submit-time
        # oracle: in its home mode the op passes the gates and returns
        # received+handle, so the disabled case must return that too. A
        # disabled extension READ (query_channels in onchain mode) stays a
        # synchronous refusal - reads are snapshot-served synchronously
        # (doc 15) and never enqueued, so there is no deferred-result
        # handle to hand back, and the read-path probing model is doc 15's
        # concern, not this gate's.
        if op in _ADVANCED_READ_OPS:
            return _REFUSED
        return _defer_rejection_and_ack(request)

    # Unknown op. Park in the HITL queue, then defer the refusal through
    # the result registry so an unrecognized op is petitioner-
    # indistinguishable at submit from a recognized-and-gated one (both
    # return received+handle) - the op namespace is not a submit-time
    # oracle either. The operator decides on the directly-attached console
    # (§6); until the HITL queue table lands (_hitl_park is a no-op
    # skeleton) the deferred outcome is the uniform refusal.
    audit.record("decision_defer_hitl", {"op": op})
    _hitl_park(request)
    return _defer_rejection_and_ack(request)


def _read_body(handler):
    """Read the request body, bounded by MAX_REQUEST_BYTES.

    Returns b"" for any malformed Content-Length so the parse step
    rejects uniformly without leaking which header was bad.
    """
    raw_len = handler.headers.get("Content-Length")
    if raw_len is None:
        return b""
    try:
        length = int(raw_len)
    except ValueError:
        return b""
    if length < 0 or length > MAX_REQUEST_BYTES:
        return b""
    return handler.rfile.read(length) if length else b""


def _parse_request(raw):
    """Parse the JSON body. Returns the request dict or None on any
    failure. No information from the parse error reaches the response;
    the caller turns None into a uniform refusal."""
    if not raw:
        return None
    try:
        obj = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    # Strict shape: a JSON object with a string `op` field, and nothing
    # in it but strings of printable ASCII and whole numbers (true, 1.0
    # and NaN are not). Any other shape is refused at the boundary; this
    # is the only deserialization the gateway performs on petitioner
    # input (§4.1: no untrusted deserialization beyond what the protocol
    # strictly requires).
    if not isinstance(obj, dict) or not isinstance(obj.get("op"), str):
        return None
    if any(type(value) not in (str, int) for value in obj.values()):
        return None
    strings = [*obj, *(value for value in obj.values() if type(value) is str)]
    if not all(s.isascii() and s.isprintable() for s in strings):
        return None
    # Only a poll may ask for anything. Any other handle names the
    # request that it comes with, and a directory (executor.py).
    if "handle" in obj and obj["op"] != "poll" and not (
        type(obj["handle"]) is str and _HANDLE.fullmatch(obj["handle"])
    ):
        return None
    if len(raw) > MAX_PLAIN_REQUEST_BYTES and (
        obj["op"] != "defund_ecash" or not set(obj) <= {"op", "token", "handle"}
    ):
        return None
    return obj


# Deployment mode (SPACER_MODE). onchain (default) makes Bitcoin
# on-chain the primary - and only - surface, with no LND dependency.
# The advanced Lightning extension (SPACER_MODE=lightning|full) layers
# the LN ops back on; the eCash extension (SPACER_MODE=ecash) layers
# the eCash writes on top of the full Lightning surface (doc 07 §9:
# ecash implies lightning exactly as lightning implies bitcoind).
# `full` stays frozen at its 2026-06 meaning (onchain + lightning) as
# a legacy alias of `lightning`: an extension that moves bearer value
# out of gateway control must never switch on without the operator
# typing its name, so `full` does not auto-grow to include ecash.
# Anything outside {lightning, full, ecash} reads as onchain so a typo
# or an empty value fails safe toward the no-extension default rather
# than silently enabling an extension.
_ADVANCED_MODES = frozenset({"lightning", "full", "ecash"})
_ECASH_MODES = frozenset({"ecash"})


def _mode():
    """Return the normalized SPACER_MODE value. Read per-request (not
    cached at import) so the exit-loop runner can exercise every mode
    in one process by setting SPACER_MODE around each variant,
    mirroring how scale.py / timing.py read their own mode env vars."""
    return os.environ.get("SPACER_MODE", "onchain").strip().lower()


def _advanced_mode():
    """True iff the deployment runs the advanced Lightning extension.
    ecash mode counts: the eCash extension cannot exist without LND
    (fund/defund are LN legs), so SPACER_MODE=ecash enables the full
    Lightning surface as well (doc 07 §9)."""
    return _mode() in _ADVANCED_MODES


def _ecash_mode():
    """True iff the deployment runs the eCash extension
    (SPACER_MODE=ecash). Implies _advanced_mode()."""
    return _mode() in _ECASH_MODES


def _ecash():
    """Lazily import the eCash extension module (arbiter/src/ecash.py),
    the same lazy-import rule lnd.py follows one rung down the ladder
    (module NOTE at top): an onchain or lightning deployment never
    imports it and carries no nutshell dependency at runtime (doc 07
    §9). First import also registers and applies the ecash_ledger
    schema (see ecash.py's tail comment)."""
    import ecash
    return ecash


# Read op exposed in onchain (default) mode. query_balance serves the
# bitcoind-wallet snapshot (doc 15; the refresh sweep reads the wallet,
# never this request path); it has no recipient_token and is not
# state-changing. Outbound filters (hide-secrets / band / aggregate)
# still apply.
_ONCHAIN_READ_OPS = frozenset({"query_balance"})

# Write op exposed in onchain (default) mode. manage_bitcoin resolves its
# recipient_token through the recipient address registry (§4.7), the
# same WHO-gate every write passes. New onchain write ops added here
# MUST also be handled in _dispatch and require a recipient_token.
_ONCHAIN_WRITE_OPS = frozenset({"manage_bitcoin"})

# Ops the advanced Lightning extension layers back on. query_channels
# (read) and manage_lightning (write) require the LND module and node; in
# onchain mode they are gated (refused uniformly, decision_refuse_mode).
_ADVANCED_READ_OPS = frozenset({"query_channels"})
_ADVANCED_WRITE_OPS = frozenset({"manage_lightning"})

# Ops the eCash extension layers on (ecash mode only; doc 07 §9).
# These are writes WITHOUT a recipient_token - the destination is
# structurally the operator-pinned mint - so they route through their
# own branch (allowance -> standing approvals -> dispatch) rather than
# the registry-gated write branch. No new read ops: the AI counts its
# own float locally, and query_balance keeps its lightning-mode
# behavior (the LND wallet) in ecash mode.
_ECASH_WRITE_OPS = frozenset({"fund_ecash", "defund_ecash"})

# The standing-approvals destination for eCash ops (doc 07 §3: rules
# match on op + amount band; the destination is structurally fixed, so
# the operator writes `destination: mint` - or `any` - in the rule).
_ECASH_DESTINATION = "mint"

# Extension-gated ops, used by the mode gate in process_request to
# refuse a recognized-but-disabled extension call uniformly rather
# than HITL-park it like an unknown op. Mode-dependent membership:
# in onchain mode every extension op is gated; in lightning/full mode
# the eCash ops are gated (doc 07 §9); in ecash mode the full ladder
# is enabled and nothing is gated. The active known sets and this
# gate are complementary by construction.
_EXTENSION_OPS = _ADVANCED_READ_OPS | _ADVANCED_WRITE_OPS | _ECASH_WRITE_OPS


def _known_read_ops():
    """Read ops the gateway dispatches directly, for the active mode."""
    if _advanced_mode():
        return _ONCHAIN_READ_OPS | _ADVANCED_READ_OPS
    return _ONCHAIN_READ_OPS


def _known_write_ops():
    """Write ops the gateway resolves through the registry, for the
    active mode. The eCash writes are NOT here: they carry no
    recipient_token and route through _known_ecash_write_ops()."""
    if _advanced_mode():
        return _ONCHAIN_WRITE_OPS | _ADVANCED_WRITE_OPS
    return _ONCHAIN_WRITE_OPS


def _known_ecash_write_ops():
    """eCash write ops for the active mode: the full set in ecash
    mode, empty otherwise (outside ecash mode the same ops fall
    through to the extension gate and refuse uniformly)."""
    return _ECASH_WRITE_OPS if _ecash_mode() else frozenset()


def _hitl_park(request):
    """Park an inbound call whose op the gateway does not have a
    recognized handler for. The operator approves or denies at the
    directly attached arbiter console; the petitioner only learns the
    outcome later, via the result registry, after the operator decides.

    The HITL queue table is TBD. For the current skeleton this is an
    audit-log-only marker; no row is written, no async path runs, and
    the call returns refused immediately. That preserves the
    petitioner-visible behavior (uniform refusal) while leaving the
    wire-up point explicit for review.
    """
    pass


def _request_amount_sats(request):
    """Pull the request's amount in satoshis for the standing-
    approvals gate.

    manage_bitcoin carries `amount_sats` directly. manage_lightning
    carries `amount_msats`; we round UP to sats so a max_amount_sats
    bound rejects a borderline request rather than slipping through
    on a sub-sat fraction. Returns None if neither field is present
    (or carries an unusable shape); standing_approvals.matches()
    treats None as failing any rule with a bound.
    """
    sats = request.get("amount_sats")
    if isinstance(sats, int):
        return sats
    msats = request.get("amount_msats")
    if isinstance(msats, int):
        # Ceiling division: 1500 msats -> 2 sats, 1000 msats -> 1 sat.
        return -(-msats // 1000)
    return None


def _pseudonymize_inbound(request):
    """Resolve the petitioner-supplied recipient_token to a real
    destination via the recipient address registry (§4.7).

    Called only on known write ops, where a recipient_token is
    mandatory by contract. Returns the request dict rewritten to
    carry both `recipient_address` (for dispatch) and the
    `recipient_token` the way the registry writes it (a request may
    spell it in lower case, a standing approval does not). On any
    non-`ok` lookup outcome (missing field, unknown token, bad checksum,
    expired, used, anomalous, wrong type) returns None so the caller
    defers the refusal through the result registry
    (_defer_rejection_and_ack) and audit-logs decision_refuse_registry.

    Per §4.7 the petitioner learns of a refusal as late as of a payment
    that failed: the caller returns the same received-ack a gate-passed
    write returns, and the "destination unavailable" outcome surfaces
    later via the petitioner's normal poll cadence as the uniform
    _REJECTION_PAYLOAD, breaking the submission-to-response timing
    channel.
    """
    token = request.get("recipient_token")
    if not isinstance(token, str):
        return None
    status, real, _fmt = registry.lookup(token)
    if status != "ok":
        return None
    out = dict(request)
    out["recipient_address"] = real
    out["recipient_token"] = registry.normalize_token(token)
    return out


def _handle_poll(request):
    """Route a result-registry poll (§4.8) to results.poll() and return
    the binary-state response.

    Petitioner-visible response shape:
      {"status": "result", "result": <payload>}  - the deposited payload
                                                    verbatim, also when
                                                    asked again.
      {"status": "not_yet"}                       - every other case
                                                    (floor throttle,
                                                    unknown handle,
                                                    retrieved long ago,
                                                    bad input).

    The "result" / "not_yet" pair is the §4.8 binary state; there is
    no "in progress", no progress percentage, no estimated time
    remaining. The deposited payload is whatever the depositor
    placed in the registry; the registry kind ("result" /
    "rejection") is recorded for audit triage but is not part of
    the wire response (§4.8: the payload is self-describing).

    Bad input (missing or non-string handle) maps to the same
    "not_yet" wire response as a floor throttle or unknown handle.
    The audit log differentiates inside results.poll() and here.
    """
    handle = request.get("handle")
    if not isinstance(handle, str) or not handle:
        # Wire-indistinguishable from a floor throttle / unknown
        # handle; uniform "not_yet" body, latency-normalized.
        audit.record("decision_poll_bad_input", {"op": "poll"})
        return _NOT_YET
    status, payload, _kind = results.poll(handle)
    audit.record("decision_allow", {"op": "poll"})
    if status == "result":
        return {"status": "result", "result": payload}
    return _NOT_YET


def _ecash_action_params(op, request):
    """The minimal params the executor needs for an eCash write, so the
    timing queue stores only what the action requires rather than the
    whole request. fund_ecash carries amount_sats (already allowance-
    checked); defund_ecash carries the serialized token (doc 07 §3)."""
    if op == "fund_ecash":
        return {"amount_sats": _request_amount_sats(request)}
    return {"token": request.get("token")}


def _registry_write_params(resolved, amount):
    """The minimal params the executor needs for a registry-gated write
    (manage_bitcoin / manage_lightning). Both carry the registry-resolved
    real destination - a Bitcoin address for manage_bitcoin, a bolt11 for
    manage_lightning (_pseudonymize_inbound wrote it into
    recipient_address) - the AI's declared amount in sats (the most a
    bolt11 may cost), and the recipient_token so the executor can flip
    the registry entry used before it sends (one-time-use, §4.7). Only
    what the action requires reaches the timing queue, not the whole
    request."""
    return {
        "recipient_address": resolved["recipient_address"],
        "recipient_token": resolved["recipient_token"],
        "amount_sats": amount,
    }


def _enqueue_write_and_ack(request, params):
    """Hand a gate-passed write to the timing layer and acknowledge it -
    the single tail every write op shares (doc 05 §3, §4.6).

    Enqueue the action (deferred by the action-delay window), and
    acknowledge at once with the request's opaque handle. The
    executor (executor.py) drains the due action against the real
    backend (bitcoind / LND / the pinned mint), and the result registry
    surfaces the outcome on the petitioner's poll (doc 05 §4.8). A known
    write op never blocks the single-threaded request path on a backend
    call, and the not_implemented dispatch stub is gone from the write
    path entirely.

    Production timing windows are not yet computable (doc 05 §4.6,
    doc 07 §7: blocked on the dynamic-window work), so enqueue_action
    raises NotImplementedError there. The safe failure mode is "does
    not run": refuse uniformly rather than execute on an un-vetted
    window. SPACER_TIMING_MODE=test supplies windows and reaches the
    executor.

    The action_enqueued audit event records the ready_at the timing
    layer committed to, so the operator console can see the §4.6
    submit-to-execute hold as a scheduled decision (and how far out it
    landed, hold_s) rather than inferring it later from the executed
    event's timestamp. Operator-side only; the petitioner sees just
    the received-ack."""
    op, handle = request["op"], request["handle"]
    if timing.waiting_actions() >= MAX_WAITING_ACTIONS:
        audit.record("decision_refuse_busy", {"op": op, "waiting": MAX_WAITING_ACTIONS})
        return _defer_rejection_and_ack(request)
    try:
        ready_at = timing.enqueue_action(handle, op, params)
    except NotImplementedError:
        audit.record("decision_refuse_timing_unavailable", {"op": op})
        return _REFUSED
    audit.record("decision_allow", {"op": op})
    audit.record(
        "action_enqueued",
        {
            "op": op,
            "handle": handle,
            "ready_at": round(ready_at, 3),
            "hold_s": round(ready_at - time.time(), 3),
        },
    )
    return _received(request)


# Uniform deferred-rejection payload. A gate-refused state-changing call
# is deposited into the result registry under this body (kind="rejection")
# when a failed payment would be. It is the SAME shape the
# executor emits for a dispatched-but-failed action (executor.py's
# {"status": "failed"}), so a policy refusal is indistinguishable at poll
# from a genuine execution failure - and it is uniform across every gate
# (denomination, registry, standing approval, allowance, mode,
# unknown op), so the deferred outcome never leaks WHICH gate refused,
# the same non-leak the synchronous _REFUSED gives at submit. Treated
# as immutable (only ever handed to json.dumps in the timing layer).
_REJECTION_PAYLOAD = {"status": "failed"}


def _defer_rejection_and_ack(request):
    """Defer a gate refusal through the result registry and acknowledge
    it with the SAME {"status": "received", "handle": ...} shape a
    gate-passed write returns (§4.7, §4.8; GLOSSARY 'Recipient address
    registry' probing-infeasibility / refusal-behavior).

    The point: a petitioner cannot tell at submit time - by response
    content OR by response timing - whether a state-changing call passed
    its gates or was refused. Both paths return the received-ack with the
    request's handle, latency-normalized to the same step. The refusal
    surfaces only later, on the petitioner's poll, after both delays of a
    payment (timing.py), when the executor's result drainer deposits
    _REJECTION_PAYLOAD against the handle (executor.deliver_due_results).
    This closes the probing oracle the synchronous refusal used to be: an
    amount above a standing-approval band, or a token off the registry, no
    longer refuses instantly and for free - the outcome costs the same
    wait as a payment and carries no submit-to-response timing
    correlation. The caller already audit-logged
    the specific gate (decision_refuse_* / decision_defer_hitl), which
    stays operator-side; this tail records only the deferral, its
    handle, and the ready_at the timing layer committed to (so the
    console can tell a deferred-refusal handle from a real
    pending-action handle, and see when the uniform failure becomes
    deliverable - doc 13). ready_at/hold_s never cross the gateway.

    Production timing is blocked on sp-77lxs.3, so enqueue_rejection
    raises NotImplementedError there - exactly as enqueue_action does on
    the pass path (_enqueue_write_and_ack). The fallback is the SAME synchronous
    refusal the pass path falls back to, so pass and refuse stay
    wire-identical in production too: both collapse to the uniform
    {"status": "refused"} until the timing layer is wired, never a
    received-vs-refused split that would re-open the channel."""
    op, handle = request["op"], request["handle"]
    try:
        ready_at = timing.enqueue_rejection(handle, _REJECTION_PAYLOAD)
    except NotImplementedError:
        audit.record("decision_refuse_timing_unavailable", {"op": op})
        return _REFUSED
    audit.record(
        "decision_defer_rejection",
        {
            "op": op,
            "handle": handle,
            "ready_at": round(ready_at, 3),
            "hold_s": round(ready_at - time.time(), 3),
        },
    )
    return _received(request)


def _handle_ecash_write(request):
    """Run an eCash write (fund_ecash / defund_ecash) through its
    gate pipeline (doc 07 §3, §8). Only reachable in ecash mode.

    fund_ecash: allowance cap -> standing approvals -> dispatch.
    defund_ecash: standing approvals -> dispatch (no allowance check -
    defund only shrinks exposure).

    The allowance check precedes standing approvals BY DESIGN (doc 07
    §8): a HITL approval cannot exceed the allowance, so raising the
    cap is a console config edit, never an approval click - the
    operator's tired "approve" cannot widen the blast radius.

    Standing approvals match on (op, _ECASH_DESTINATION, amount): the
    destination is structurally the operator-pinned mint, so no
    recipient_token exists to resolve and the registry step does not
    apply. defund_ecash carries no amount (the token's value is not
    parseable at the gate), so only an unbounded rule (no
    max_amount_sats) matches it - which is the right shape: defund
    reduces exposure regardless of size.

    The defund token itself is NOT validated here: decoding a cashuB
    token is the wallet's job, and the mint-pin rule (doc 07 §2) is
    enforced at execution time when the executor's swap-claim runs
    against the pinned mint. The gate's job is mode, allowance, and
    approval - not token parsing.

    Once the gates pass the write is enqueued on the timing layer (an
    opaque handle is returned synchronously) and drained by the
    executor (executor.py) against the pinned mint + our LND; the
    result registry surfaces the outcome on the petitioner's poll
    (doc 07 §3; doc 05 §3, §4.6, §4.8). The mint-facing steps are
    spaced by timing.mint_gap_s() (doc 07 §6 T1)."""
    op = request.get("op")
    amount = _request_amount_sats(request)
    if op == "fund_ecash":
        # Amount gate first (doc 12 G2): the funded amount is minted and
        # paid over LN exactly, so it must be a standard ladder
        # denomination or it is a fingerprint. Checked ahead of the
        # allowance cap - a malformed amount is refused on shape before
        # any float-headroom question. defund_ecash is exempt (no
        # gate-time amount; the token's value is already ladder-funded).
        if not denominations.is_allowed(amount):
            audit.record(
                "decision_refuse_denomination",
                {"op": op, "requested_sats": amount},
            )
            return _defer_rejection_and_ack(request)
        ecash = _ecash()
        outstanding = ecash.outstanding_sats()
        allowance = ecash.allowance_sats()
        # A missing, non-integer, or non-positive amount fails the
        # allowance check: an amount the gate cannot bound is refused,
        # mirroring the standing-approvals rule that an unknown amount
        # fails any bounded rule. A missing config reads as allowance
        # 0 (ecash.allowance_sats), so the float cannot exist until
        # the operator explicitly writes its bound.
        if (
            not isinstance(amount, int)
            or amount <= 0
            or outstanding + amount > allowance
        ):
            audit.record(
                "decision_refuse_allowance",
                {
                    "op": op,
                    "requested_sats": amount,
                    "outstanding_sats": outstanding,
                    "allowance_sats": allowance,
                },
            )
            return _defer_rejection_and_ack(request)
    if not standing_approvals.matches(op, _ECASH_DESTINATION, amount):
        audit.record(
            "decision_defer_hitl",
            {"op": op, "reason": "no_standing_approval"},
        )
        _hitl_park(request)
        return _defer_rejection_and_ack(request)
    # Gates passed: hand the write to the timing layer + executor, which
    # drains it against the pinned mint + our LND (doc 07 §3; doc 05 §3,
    # §4.6, §4.8). Same enqueue-and-acknowledge tail every write shares.
    return _enqueue_write_and_ack(request, _ecash_action_params(op, request))


def _dispatch(request):
    """Serve a read op from its snapshot row and return the response,
    or None when no snapshot exists yet (the caller refuses uniformly).

    Only the read-only query ops reach here now. Every write op is
    enqueued on the timing layer and drained by executor.py
    (_enqueue_write_and_ack), so a write never calls _dispatch and the
    not_implemented fallback at the tail is reachable only by an
    unrecognized read op - a defensive default, since _known_read_ops()
    admits only query_balance / query_channels.

    Both ops serve the stored value verbatim (doc 15 §4): the refresh
    sweep (snapshots.refresh_due, driven by the executor drainer on a
    randomized event-independent clock) already ran the full
    presentation - backend read -> scale.present() -> quantize to the
    serve grid - at refresh time. Running present() here, per request,
    would let a mid-epoch tier shift move the served value at poll
    resolution, which is exactly the change-timing channel doc 15
    closes. Wire shapes are unchanged: balance_sats / capacity_sats
    carry the same integer-sat figures as before, only their freshness
    semantics changed. Which backend feeds each op (bitcoind vs the
    LND wallet for query_balance; LND channel totals, aggregated per
    §4.3, for query_channels) is the refresh sweep's concern now
    (snapshots._read_backend), mode-split exactly as dispatch used to.

    The per-request audit record is the served value plus the snapshot
    age (doc 15 §4.8): the operator sees what was told and how stale it
    was. The refresh-time real-vs-presented-vs-served pairing material
    lives in the snapshot_refresh event, once per refresh instead of
    once per read. The disclosure record is unchanged.

    Per GLOSSARY 'Read snapshot' and 'Scale cloaking'.
    """
    op = request.get("op")
    if op == "query_balance":
        snap = snapshots.serve("query_balance")
        if snap is None:
            return None
        served, age_s = snap
        audit.record(
            "balance_served",
            {"served_sats": served, "snapshot_age_s": round(age_s, 3)},
        )
        return {"status": "ok", "balance_sats": served}
    if op == "query_channels":
        # query_channels is an advanced-extension read; the onchain
        # router gates it before dispatch, so this branch only runs in
        # advanced mode (where the refresh sweep keeps a capacity row).
        snap = snapshots.serve("query_channels")
        if snap is None:
            return None
        served, age_s = snap
        audit.record(
            "capacity_served",
            {"served_sats": served, "snapshot_age_s": round(age_s, 3)},
        )
        return {"status": "ok", "capacity_sats": served}
    return {"status": "not_implemented", "op": op}


def _hide_secrets(response):
    """Strip arbiter-side secrets from outbound responses.

    Per-field filter rules land with the bitcoind/LND access work
    (sp-77lxs.10, sp-77lxs.11). The skeleton's dispatch returns no
    real data, so this is a structural no-op.
    """
    return response


def _band_outbound(response):
    """Replace numeric values on outbound with banded equivalents.

    Blocked on sp-77lxs.4 (band-edge randomization). The skeleton's
    dispatch returns no numeric values, so this is a structural no-op.
    """
    return response


def _aggregate_outbound(response):
    """Collapse outbound list-style responses to aggregates by default;
    per-item detail requires per-call audit-logged justification.

    Blocked on sp-77lxs.4. The skeleton's dispatch returns no list
    responses, so this is a structural no-op.
    """
    return response


def _reply(handler, response, arrived):
    """Send one response: the only place where anything goes back to the
    petitioner.

    Its record is on disk first (doc 13 §3: the petitioner-known column
    is projected from the disclosure records). If it cannot be written, a
    balance or a result is not sent; the petitioner can ask again. A
    refusal, a "not yet" or a handle tells nothing, so it goes out.

    Status line, type and length, and no other header: the usual Server
    and Date would name the software and tell the arbiter's clock.

    Nothing is written after the answer. A payment holds the log for as
    long as the disk takes, the next request would wait for it, and its
    answer would come late: the petitioner would see that somebody is
    being paid."""
    floor_s = handler.server.latency_target
    try:
        audit.record("disclosure", {"body": response})
        audit.flush()
        # The operator's evidence: how long the pipeline worked, and how
        # long the answer is held back. work_s varies by branch (a parse
        # refusal is sub-millisecond, a write waits for the disk) while
        # the petitioner sees whole steps. When work_s is above floor_s
        # the petitioner has seen more than one step: a small leak, and a
        # sign that floor_s should be larger here.
        work_s = time.monotonic() - arrived
        audit.record("latency_normalized", {
            "floor_s": floor_s,
            "work_s": round(work_s, 4),
            "held_s": round(_until_the_next_step(arrived, floor_s), 4),
        }, sync=False)
    except OSError as e:
        audit.complain(e)
        response = {"ok": _REFUSED, "result": _NOT_YET}.get(response["status"], response)
    body = json.dumps(response, separators=(",", ":"), sort_keys=True).encode("utf-8")
    time.sleep(_until_the_next_step(arrived, floor_s))
    try:
        handler.connection.settimeout(REQUEST_TIME_S)
        handler.send_response_only(200)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)
    except OSError:
        pass  # the petitioner has hung up
    handler.close_connection = True


def _until_the_next_step(arrived, floor_s):
    """Latency normalization: seconds until a whole number of steps of
    floor_s has passed since the request arrived."""
    work_s = time.monotonic() - arrived
    return max(1, math.ceil(work_s / floor_s)) * floor_s - work_s


@contextmanager
def _whole_steps(server):
    """The same for work without an answer: the petitioner can have
    another request waiting that would show how long it took."""
    started = time.monotonic()
    yield
    time.sleep(_until_the_next_step(started, server.latency_target))


def make_server(host=None, port=None, latency_target=None):
    """Construct (but do not start) the gateway HTTPServer. Returns the
    server. The caller starts it with serve_forever() and stops it with
    shutdown().

    Single-threaded by intent: the audit log and request pipeline
    serialize naturally on the underlying SQLite WAL and audit Lock,
    and threading would only buy throughput an arbiter that talks to
    one petitioner does not need. Single-threading also keeps the
    timing characteristics of the gateway predictable, which the
    latency-normalization mitigation depends on."""
    bind_host = host or os.environ.get("ARBITER_HOST", DEFAULT_HOST)
    if bind_host != "localhost" and not ipaddress.ip_address(bind_host).is_loopback:
        raise ValueError(f"ARBITER_HOST={bind_host}: the gateway listens on loopback only")
    bind_port = int(port if port is not None else os.environ.get("ARBITER_PORT") or DEFAULT_PORT)
    target_s = (
        latency_target
        if latency_target is not None
        else float(os.environ.get("ARBITER_LATENCY_S", DEFAULT_LATENCY_TARGET_S))
    )
    if not 0 < target_s < 60:
        raise ValueError(f"ARBITER_LATENCY_S={target_s}: give seconds, more than 0")
    server = _Server((bind_host, bind_port), _Handler)
    # Stash the latency target on the server so _reply() can
    # reach it.
    server.latency_target = target_s
    # Audit-log immediately after a successful bind: the OS socket is
    # listening at this point, even if serve_forever has not yet been
    # called. If HTTPServer construction raises (e.g., port already
    # in use) no entry is written, so the log only ever shows real
    # gateway starts.
    audit.record("gateway_start", {
        "host": server.server_address[0],
        "port": server.server_address[1],
    })
    return server


if __name__ == "__main__":
    # Smoke test: a gateway on an ephemeral port, asked over HTTP.
    import contextlib
    import http.client
    import socket
    import struct
    import tempfile
    import threading
    from pathlib import Path

    tmp = Path(tempfile.mkdtemp(prefix="arbiter-gateway-smoke-"))
    os.environ["DESTINATIONS_PATH"] = str(tmp / "destinations.yaml")
    os.environ["SPACER_STANDING_APPROVALS_PATH"] = str(tmp / "approvals.yaml")
    # Test mode: snapshots.seed_for_test (the read-path sub-test), the
    # short delays and the short poll floor all need it.
    os.environ["SPACER_TIMING_MODE"] = "test"
    for name in ("SPACER_MODE", "SPACER_DENOMINATIONS", "SPACER_DENOMINATIONS_PATH"):
        os.environ.pop(name, None)
    audit.configure(tmp / "audit.log")
    state.configure(tmp / "state.db")
    state.migrate()

    # Only loopback, and a latency step that means something.
    for wrong in ({"host": "0.0.0.0"}, {"host": "192.168.1.5"}, {"latency_target": 0}):
        try:
            make_server(port=0, **wrong)
            raise SystemExit(f"FAIL: the gateway started with {wrong}")
        except ValueError:
            pass

    STEP_S = 0.1
    server = make_server(host="127.0.0.1", port=0, latency_target=STEP_S)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    def ask(raw, **headers):
        """POST raw (a dict becomes JSON). Returns (response, seconds)."""
        if isinstance(raw, dict):
            raw = json.dumps(raw)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        started = time.monotonic()
        conn.request("POST", "/", raw, {"Content-Type": "application/json", **headers})
        reply = conn.getresponse()
        body = json.loads(reply.read())
        took = time.monotonic() - started
        assert reply.status == 200, reply.status
        # Nothing about the software or the clock.
        assert sorted(k for k, _ in reply.getheaders()) == ["Content-Length", "Content-Type"]
        assert took >= STEP_S * 0.95, f"answered after {took:.3f}s, before the step"
        conn.close()
        return body, took

    def events():
        with open(tmp / "audit.log") as f:
            return [json.loads(line) for line in f]

    def names():
        return [e["event"] for e in events()]

    def outcome(handle):
        """What executor.deliver_due_results does once the window is
        over, and then the petitioner's poll."""
        for h, result, kind in timing.due_results(now=time.time() + 60.0):
            results.deposit(h, result, kind=kind)
            timing.drop_result(h)
        return ask({"op": "poll", "handle": handle})[0]

    # Refused writes: an op nobody knows, an amount off the ladder (doc 12
    # G2), a token nobody registered. The answer is the one a write that
    # passed gets: received and a handle. Which gate refused is in the
    # audit log only, and the petitioner learns "failed" from a later
    # poll, in the envelope a real outcome uses (doc 05 §4.7, §4.8).
    for request, event in (
        ({"op": "smoke_ping"}, "decision_defer_hitl"),
        ({"op": "manage_bitcoin", "recipient_token": "ABCDE4", "amount_sats": 1234},
         "decision_refuse_denomination"),
        ({"op": "manage_bitcoin", "recipient_token": "ABCDE4", "amount_sats": 1000},
         "decision_refuse_registry"),
        ({"op": "manage_bitcoin", "amount_sats": 1000}, "decision_refuse_registry"),
        ({"op": "manage_lightning", "recipient_token": "ABCDE4", "amount_msats": 1000000},
         "decision_refuse_mode"),
    ):
        ack, _ = ask(request)
        assert ack == {"status": "received", "handle": ack["handle"]}, ack
        assert _HANDLE.fullmatch(ack["handle"]), ack
        assert event in names() and names().count("decision_defer_rejection") == 1, names()
        received = next(e["payload"] for e in events() if e["event"] == "request_received")
        assert received == {**request, "handle": ack["handle"]}, received
        assert outcome(ack["handle"]) == {"status": "result", "result": {"status": "failed"}}
        # Every request is on disk before its reply.
        seen = names()
        assert seen.index("request_received") < seen.index(event) < seen.index("disclosure")
        os.truncate(tmp / "audit.log", 0)

    # A write that passes looks the same, however the token is spelled.
    _, token = registry.add("tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7")
    (tmp / "approvals.yaml").write_text(
        f"approvals:\n  - op: manage_bitcoin\n    destination: {token}\n    max_amount_sats: 1000\n"
    )
    ours = {"op": "manage_bitcoin", "recipient_token": token.lower(), "amount_sats": 1000, "handle": "ab" * 16}
    ack, _ = ask(ours)
    assert ack == {"status": "received", "handle": "ab" * 16}, ack
    [(handle, op, params)] = timing.due_actions(now=time.time() + 60.0)
    assert (handle, params["recipient_token"]) == ("ab" * 16, token), params

    # The same request again, and whatever else comes with its handle: the
    # same answer, and nothing happens. Also when something breaks.
    def again(errors):
        for request in (ours, {**ours, "amount_sats": 1234}, {"op": "smoke_ping", "handle": handle}):
            del seen[:]
            assert ask(request)[0] == ack, request
            assert "request_repeated" in seen and seen.count("gateway_error") == errors, seen
            assert not {"action_enqueued", "decision_defer_rejection"} & set(seen), seen
        assert timing.waiting_actions() == 1 and not timing.due_results(now=time.time() + 60.0)

    seen, audit_record = [], audit.record
    audit.record = lambda event, *a, **k: (seen.append(event), audit_record(event, *a, **k))
    again(errors=0)

    def cannot_write(event, *a, **k):
        seen.append(event)
        raise OSError(28, "No space left on device")

    audit.record = cannot_write
    with contextlib.redirect_stderr(io.StringIO()) as complaints:
        again(errors=1)
    assert len(complaints.getvalue().splitlines()) == 3 * 3, complaints.getvalue()
    audit.record = audit_record

    # Nor does the disk tell them apart: each waits three times, for the
    # request, for its row and for the decision. An SD card is slow enough
    # for the petitioner to count.
    waits, os_fsync = [], os.fsync
    os.fsync = lambda fd: (waits.append("log"), os_fsync(fd))
    with state.connect() as conn:
        conn.set_trace_callback(lambda sql: waits.append("row") if sql == "COMMIT" else None)
    _, other = registry.add("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx")
    for name, wrong in (
        ("approved", {}), ("not on the ladder", {"amount_sats": 1234}),
        ("unknown", {"recipient_token": "ABCDE4"}), ("not approved", {"recipient_token": other}),
    ):
        del waits[:]
        ask({"op": "manage_bitcoin", "recipient_token": token, "amount_sats": 1000, **wrong})
        assert sorted(waits) == ["log", "log", "row"], (name, waits)
    os.fsync = os_fsync
    with state.connect() as conn:
        conn.set_trace_callback(None)
        conn.execute("DELETE FROM pending_actions WHERE handle != ?", (handle,))

    # Too many are waiting: the same again.
    MAX_WAITING_ACTIONS = 1
    ack, _ = ask({"op": "manage_bitcoin", "recipient_token": token, "amount_sats": 1000})
    MAX_WAITING_ACTIONS = 20
    assert ack == {"status": "received", "handle": ack["handle"]}, ack
    assert "decision_refuse_busy" in names() and timing.waiting_actions() == 1
    assert outcome(ack["handle"]) == {"status": "result", "result": {"status": "failed"}}

    # Something breaks at a gate: the same again.
    real_matches = standing_approvals.matches
    standing_approvals.matches = lambda *a: 1 / 0
    ack, _ = ask({"op": "manage_bitcoin", "recipient_token": token, "amount_sats": 1000})
    standing_approvals.matches = real_matches
    assert ack == {"status": "received", "handle": ack["handle"]}, ack
    assert "gateway_error" in names(), names()
    assert outcome(ack["handle"]) == {"status": "result", "result": {"status": "failed"}}

    # What is not a proper request is refused at once, always alike.
    for raw in (
        "not json", "", "[]", "{}", '{"op": 7}', '{"op": "poll", "handle": NaN}',
        '{"op": "manage_bitcoin", "amount_sats": true}',
        '{"op": "manage_bitcoin", "amount_sats": 1e3}',
        '{"op": "poll", "handle": ["a"]}', "[" * 2000,
        # The handle of a write is part of a path.
        {"op": "smoke_ping", "handle": "../" + "a" * 29}, {"op": "smoke_ping", "handle": "A" * 32},
        {"op": "smoke_ping", "handle": "a" * 33}, {"op": "smoke_ping", "handle": ""},
        {"op": "smoke_ping", "handle": 10 ** 31},
        {"op": "poll", "handle": "x" * MAX_PLAIN_REQUEST_BYTES},
        {"op": "defund_ecash", "token": "x" * MAX_REQUEST_BYTES},
        {"op": "defund_ecash", "token": "x" * 9000, "more": 1},
        {"op": "poll", "handle": "\ud800"}, {"op": "poll", "handle": "\x7f"},
        {"op": "smoke_ping", "\n": 1},
    ):
        assert ask(raw)[0] == {"status": "refused"}, raw
    assert ask({"op": "query_balance"}, Origin="http://example.com")[0] == {"status": "refused"}
    # A big defund token is a proper request, but no big log entry.
    size = (tmp / "audit.log").stat().st_size
    assert ask({"op": "defund_ecash", "token": "x" * 60000, "handle": "cd" * 16})[0]["status"] == "received"
    assert (tmp / "audit.log").stat().st_size - size < 1500

    # Read path (doc 15): before the first refresh there is nothing to
    # serve. Then the stored value goes out verbatim, with the snapshot's
    # age in the audit log. The gateway never asks a backend: none is
    # configured here.
    assert ask({"op": "query_balance"})[0] == {"status": "refused"}
    assert "decision_refuse_snapshot_unavailable" in names()
    snapshots.seed_for_test("query_balance", 14_000, time.time() - 2.0, time.time() + 100.0)
    assert ask({"op": "query_balance"})[0] == {"status": "ok", "balance_sats": 14_000}
    assert "balance_served" in names()

    # Result polls (§4.8): the result, then the floor. A handle nobody
    # knows and no handle at all look like the floor.
    results.deposit("smoke_handle", {"txid": "deadbeef"}, kind="result")
    poll = {"op": "poll", "handle": "smoke_handle"}
    assert ask(poll)[0] == {"status": "result", "result": {"txid": "deadbeef"}}
    assert ask(poll)[0] == {"status": "not_yet"}
    for other in ({"op": "poll", "handle": "never_existed"}, {"op": "poll"}):
        assert ask(other)[0] == {"status": "not_yet"}, other
    for event in ("result_poll_ok", "result_poll_throttled", "result_poll_unknown",
                  "decision_poll_bad_input"):
        assert event in names(), event

    # The audit log cannot be written: no balance and no result leaves.
    # A write is still acknowledged, it cannot be told from a refused one.
    results.deposit("second_handle", {"txid": "deadbeef"}, kind="result")
    complaints = []
    real_append, real_complain = audit._append, audit.complain
    audit.complain = complaints.append

    def full_disk(lines, sync):
        if "disclosure" in lines or "latency" in lines:
            raise OSError(28, "No space left on device")
        real_append(lines, sync)

    audit._append = full_disk
    assert ask({"op": "query_balance"})[0] == {"status": "refused"}
    assert ask({"op": "poll", "handle": "second_handle"})[0] == {"status": "not_yet"}
    assert ask({"op": "smoke_ping"})[0]["status"] == "received"

    def full_disk(lines, sync):
        raise OSError(28, "No space left on device")

    audit._append = full_disk
    assert ask({"op": "query_balance"})[0] == {"status": "refused"}
    assert ask({"op": "poll", "handle": "second_handle"})[0] == {"status": "not_yet"}
    assert len(complaints) == 7, complaints
    audit._append, audit.complain = real_append, real_complain

    # Nothing waits for the disk once the answer is out. A payment may be
    # using it, and the next request would start late.
    order = []
    audit._append = lambda lines, sync: (order.append(json.loads(lines.splitlines()[0])["event"]),
                                         real_append(lines, sync))
    end_headers = _Handler.end_headers
    _Handler.end_headers = lambda self: (order.append("the answer"), end_headers(self))
    for _ in range(3):
        ask({"op": "query_balance"})
    ask({"op": "poll", "handle": "another"})
    assert order == ["request_received", "balance_served", "latency_normalized", "the answer"] * 3 + [
        "request_received", "result_poll_unknown", "latency_normalized", "the answer"], order
    audit._append, _Handler.end_headers = real_append, end_headers

    # Work that takes longer than one step is rounded up to the next.
    real_poll = results.poll
    results.poll = lambda handle: time.sleep(STEP_S * 1.2) or real_poll(handle)
    _, took = ask(poll)
    assert took >= STEP_S * 1.95, f"{took:.3f}s, not two steps"
    results.poll = real_poll

    # The step starts when the request is there, not when somebody
    # connects: connecting early gains nothing.
    raw = json.dumps(poll).encode()
    with socket.create_connection(("127.0.0.1", port)) as s:
        time.sleep(STEP_S * 1.5)
        started = time.monotonic()
        s.sendall(b"POST / HTTP/1.0\r\nContent-Length: %d\r\n\r\n%s" % (len(raw), raw))
        assert s.recv(65536).startswith(b"HTTP/1.0 200 ")
        assert time.monotonic() - started >= STEP_S * 0.95

    # A client that stalls, or sends a byte now and then, is cut off, and
    # the next one is served.
    REQUEST_TIME_S = 0.6
    for start in (b"", b"POST / HTTP/1.0\r\nContent-Length: 50\r\n\r\n"):
        with socket.create_connection(("127.0.0.1", port)) as s:
            s.sendall(start)
            started = time.monotonic()
            while time.monotonic() - started < 5:
                try:
                    s.sendall(b"P")
                except OSError:
                    break
                time.sleep(0.1)
            assert time.monotonic() - started < 3, "a dripping client was not cut off"
        assert ask(poll)[0] == {"status": "not_yet"}

    # Whoever waits behind such a client sees whole steps, too, and not
    # how long the disk took to write down that nothing came.
    for start, breaks in ((b"POST / HTTP/1.0\r\n", False), (b"", True)):
        arrivals = []
        for disk_s in (0.0, STEP_S * 0.6):
            audit._append = lambda lines, sync: (
                time.sleep(disk_s if "request_timeout" in lines or "gateway_error" in lines else 0),
                real_append(lines, sync),
            )
            with socket.create_connection(("127.0.0.1", port)) as s:
                s.sendall(start)
                if breaks:
                    # Closing with this option on sends a reset.
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                started = time.monotonic()
                time.sleep(0.02)
                with socket.create_connection(("127.0.0.1", port)) as behind:
                    behind.sendall(b"POST / HTTP/1.0\r\nContent-Length: %d\r\n\r\n%s" % (len(raw), raw))
                    if breaks:
                        s.close()
                    assert behind.recv(65536)
                    arrivals.append(time.monotonic() - started)
        steps = (arrivals[1] - arrivals[0]) / STEP_S
        assert abs(steps - round(steps)) < 0.25, (breaks, arrivals)
    audit._append = real_append
    REQUEST_TIME_S = 10.0
    assert names().count("decision_refuse") >= 13, names()

    # HTTP that cannot be parsed gets the same refusal.
    for raw in (b"\x00\xff\r\n\r\n", b"GET / HTTP/9.9\r\n\r\n", b"X\r\n\r\n"):
        with socket.create_connection(("127.0.0.1", port)) as s:
            s.sendall(raw)
            answer = b""
            while chunk := s.recv(65536):
                answer += chunk
        assert answer.endswith(b'{"status":"refused"}'), answer

    server.shutdown()
    server.server_close()
    t.join(timeout=2)

    # Every reply was recorded, with how long it was held back.
    log = events()
    for e in log:
        if e["event"] == "latency_normalized":
            p = e["payload"]
            assert set(p) == {"floor_s", "work_s", "held_s"}, p
            steps = (p["work_s"] + p["held_s"]) / p["floor_s"]
            assert steps > 0.99 and abs(steps - round(steps)) < 0.01, p
    print(f"OK: gateway pipeline round-trips at {tmp}, port={port}")
    sys.exit(0)
