<a id="ARCH-POS-0039"></a>
### ARCH-POS-0039 — The verifier service is a side service beside the node, not part of layer L1
- old: — · status: current · owner: yes · date: 2026-12-05 · normative: decisions/ARCH-POS-0039.md#ARCH-POS-0039 · superseded-by: —

**Rule.** The PQZ verifier service (`scaas-pqz-verifier`, `OFFCHAIN` mode; spec
`superpowers/specs/2026-11-30-pqz-verifier-service.md`) is a separate service that runs outside the layered stack, like
the node. It is listed beside the node as a side service, not inside L1. L1 verification is the check on the chain: the
PQZ precompile (`PRECOMPILE` mode) and, for Zether, the chain's EIP-2537 precompiles. The service runs L0's verify off
the chain; the contracts (L2) check the verdicts it signs; the SDK (L4) and the node ask it for verdicts. A review or
audit lists the verifier service as its own row of layer coverage ([ARCH-POS-0022](../review.md#ARCH-POS-0022)).
**Supersedes** the placement of the verifier service inside L1 in the layer table of 2026-12-01 ([architecture
§3.1](../architecture.md#layers)) and in the pool overview's layer list of the same day. ARCH-POS-0035 (the node and the
verifier service specified separately) is unchanged.
**Status.** Current: `architecture.md` §3.1, `review.md`'s layer-coverage table, the review and audit skills, the PQZ
pool overview and its L1 spec name it so.

Change (owner 2026-12-05; owner: yes; status: current): L1 is the check on the chain, meaning the precompiles SCaaS
ships (the `PQZ` and ML-DSA precompiles) plus the standard chain precompiles SCaaS requires the chain to have. The
contracts that call them are L2: the UA registry verifiers, `SmartKeyAccount` and the tokens. The UA kinds on EIP-2537
(`schnorr-bls12381`, `bls12381-minsig`, `bls12381-multi`, `zether-bls12381`) and P-256 are L2, with their precompiles listed in L1 (the core L1 index,
`superpowers/specs/2026-12-05-core-l1.md` §4); they are not L0, because they add no math of SCaaS's own.
`architecture.md` §3.1's L1 row says so.
