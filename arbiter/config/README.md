# Arbiter config

The operator's files, one per concern, so that `git log -- config/<file>`
stays precise. All of them ship absent: this repository is public and
ignores them, while the private repository of a deployed arbiter
(`../ops/README.md`) tracks them, so that `arb-config-only` can answer
"who has been editing my YAML?".

Edit them at the directly-attached arbiter console, the same one used for
HITL approvals. A change takes effect on the next request; only
`arbiter.env` is read at the start.

- `arbiter.env` - network, rail, fee limits, where the node and the mint
  are. Copy `arbiter.env.example`. The commands in `../bin` read it.
- `destinations.yaml` - the recipient address registry (architecture
  overview §4.7): the WHO gate for state-changing calls. Written by
  `../bin/registry add <address>`, and by the arbiter when an address has
  been used.
- `standing_approvals.yaml` - standing approvals (§4.1, §6): the WHAT
  gate. Missing: nothing is approved. Copy
  `standing_approvals.yaml.example`.
- `ecash.yaml` - the eCash allowance (design doc 07 §8): the hard cap on
  the AI's outstanding eCash float, checked before standing approvals so
  no approval can exceed it. Missing: allowance 0. Copy
  `ecash.yaml.example`.
- `denominations.yaml` - the amounts the AI may name (design doc 12
  §4.1). Missing: the built-in 1-2-5 ladder, because quantization is a
  privacy enabler and not a limit. With a typo in it: none. Copy
  `denominations.yaml.example`.

`cashu-pin.yaml` is the exception: repo-tracked, not the operator's. It
pins the nutshell (cashu) CLI version the eCash parse contract was
verified against (design doc 10 §3); bump it only together with a rerun
of `../ops/mint_contract_test.py` against the new CLI.
