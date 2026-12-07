### NODE-JOB-0024 — A PQZ debit above the lane's cap on a token storing proofs in its log is held, never reported dead early
- old: — · status: current · owner: yes · date: 2026-11-06 · normative: node/submit-lanes.md#NODE-JOB-0024 · superseded-by: —

**Rule.** A PQZ debit whose simulation is over the lane's cap (`max_gas_per_tx`, the chain's block gas limit, or the 2^24 per-transaction limit) on a token whose `proofStore()` answers LOG is requeued with `PROOF_STORE_OVER_LANE_CAP: <reason>` and reported `dead` only at its `validUntil`; under NONE, or on a release without `proofStore()`, it is the plain refusal as before; a transport error on the probe requeues. Every PQZ debit job names `ownTag` (`bytes32` hex) in `args`; the shape before 3h is refused at intake `BAD_PAYLOAD: args.args.ownTag: missing`. **UNAUDITED.**

**Status.** BUILT (T63 `39fa296c`, `a6040f9a`; the legacy copy `f01ff0ec`; node mutants N1–N3 killed).

**Why.** Fable P2 on the proof-path spec: the issuer's switch to LOG can push a large debit over the lane's cap; the issuer may switch back (CTR-GOV-0022), so the job may still land and must not be reported dead.

**Cost if wrong.** A debit that could land after the issuer sets NONE is reported dead, and its sender re-proves or gives up.

**Source.** Spec `superpowers/specs/2026-11-06-pqz-proof-path.md` §12 (owner approved 2026-11-07); Fable review P2; contract rules CTR-PQZ-0034, CTR-PQZ-0035.
