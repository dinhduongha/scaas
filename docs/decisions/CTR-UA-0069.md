### CTR-UA-0069 — A PQ verifier's deploy probes Final and chain-own addresses; a Draft address only under the owner-confirmed flag
- old: — · status: current · owner: yes · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0069 · superseded-by: —

**Rule.** (Summary; the normative text is [accounts.md](../contracts/accounts.md#CTR-UA-0069).) Default candidates: the chain profile's own precompiles and Final EIP addresses; a Draft address only with `probe_draft_precompiles: true` in the chain's row of `chain-uids.json` and `probe_draft_precompiles_owner` in its book (else `DRAFT_PROBE_UNCONFIRMED`), and then with the fuller probe (valid, flipped and every edge-class row).
**Status.** BUILT: `78ce41390` (`DeployBase._mldsaCandidates`, `PqPrecompileProbe`, `pq_verifiers.py`); the field is absent on every chain today. UNAUDITED.
**Why.** A Draft's address may be assigned to another function later (NET-EVM-0015).
**Cost if wrong.** A Draft probe without the fuller rows could take a lax precompile.
**Source.** spec `superpowers/specs/2026-11-19-registry-verify-only-kinds.md` revision 4; the owner's rulings under [CTR-UA-0058](../contracts/accounts.md#CTR-UA-0058) (R9; plan C5).
