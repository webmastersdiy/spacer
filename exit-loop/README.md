# exit-loop/

What every `petcli` command answers, kept as files: one directory per
variant, written by `../test-harness/scripts/exit_loop_runner.py`. The
exit gate, its coverage and the artifact layout are §10 of
`../design-docs/origin/05--2026-05-05-0948-architecture-overview.md`; the
list of variants is the runner's manifest.

What the files do not show by themselves:

- **The runner deletes and rewrites `petcli/`** on every pass. For a check
  that leaves the tracked files alone, run it in a copy of the repository.
- **Approved and refused writes look the same here on purpose:** both are
  acknowledged with `received` and a handle. Only `arbiter-events.log`
  tells which gate decided, and each variant names the events it expects
  and the ones that must not appear.
- **A read never touches a node.** Reads are served from a snapshot
  (design doc 15), so each read variant first refreshes it, standing in
  for the randomized clock.
- **Two gates beyond the artifacts,** no-lnd-import and no-ecash-import,
  assert that `lnd.py` and `ecash.py` stay unimported outside their modes.
- **The mint contract** (`arbiter/ops/mint_contract_test.py`, design doc
  10 §3) runs as part of the pass: against an ephemeral mint on this
  machine when the pinned cashu CLI is there (`CASHU_BIN`), with recorded
  output alone otherwise.
- **What happens after the acknowledgment,** the payment itself, is tested
  by `../test-harness/scripts/fault_loop.py`, which keeps no files.
