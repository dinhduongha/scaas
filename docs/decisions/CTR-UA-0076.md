<a id="CTR-UA-0076"></a>
### CTR-UA-0076 — `fndsa512-multi`: a Falcon-only group kind on one aggregate proof; the core and the precompile are built first
- old: — · status: current · owner: yes · date: 2026-12-13 · normative: decisions/CTR-UA-0076.md#CTR-UA-0076 · superseded-by: —

**Rule.**
- `fndsa512-multi` is a UA group kind of Falcon-512 members: a threshold, a member list, one aggregate proof and a bitmap of the signers. It is named after the key algorithm, not after the proof system, which may change.
- The proof system is Aerie (ePrint 2026/2501), adapted to the registry's round-3 Falcon: the target is `HashToPoint(salt ‖ msg)`, as `smartcontracts/evm/src/ua/FnDsa.sol`. No FN-DSA kind is added for it.
- One design covers both degrees. `fndsa512-multi` is built first; `fndsa1024-multi` is added only when real groups hold Falcon-1024 keys.
- Build order: L0 (the core: prover and verifier) and L1 (the Nethermind precompile, its `pqz-ffi` export and its gas) now; L2 (the registry kind) later.
- The kind needs a precompile: it has no software path on an EVM chain without one.

**Ruled (owner 2026-12-13).** The exception to [ARCH-POS-0018](ARCH-POS-0018.md) (its Change of that day): on a chain without the `FNDSA_MULTI` precompile the contract refuses `fndsa512-multi` with a named error; members there use plain `fndsa512`. The mainnet bar: the owner's acceptance of the source's listed obligations ([spec](../superpowers/specs/2026-12-13-fndsa-multi-l01.md) §3) and an AI audit round ([ARCH-POS-0014](ARCH-POS-0014.md)) covering the code at its commit; no production release upstream is required. The precompile's address `0x000000000000000000000000000000005caa0f02` is fixed. The calibration run is scheduled after the L1 build. The round-3 mode and the 32-bit constant stay local patches, with no contact upstream.
**Status.** SPECIFIED for L0 and L1: [spec](../superpowers/specs/2026-12-13-fndsa-multi-l01.md), [plan](../superpowers/plans/2026-12-13-fndsa-multi-l01.md). Nothing built. UNAUDITED. The kind's own rules get their ids with L2.
**Why.** One transaction that must carry hundreds of approvals does not fit single Falcon checks under the 2^24 cap, and `msig` holds at most 16 enabled members; an aggregate pays from about 130 signers.
**Cost if wrong.** A vendored research-release proof system and a precompile every node of a chain must run; Aerie's own production criteria are not met, and its soundness argument is classical.
**Source.** Owner, 2026-12-12 (the direction, the name, the round-3 form, one design for both degrees) and 2026-12-13 (build L0 and L1 now, L2 later); research notes `research/2026-12-12-lattice-aggregation-candidates.md` and `research/pq-mpc-threshold.md` §3.
