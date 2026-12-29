### CTR-ZTH-0020 — Clients and gateway pin canonical verifier and registry
- old: RS2-20 · status: current · owner: no · date: 2026-10-07 · normative: contracts/zether.md#CTR-ZTH-0020 · superseded-by: —

Change (2026-10-19): controller proposal (owner may override) — **on-chain review W-B, Zether twin (plan Task 5g, branch `rev2-chain-pqz`): recorded, no code change; owner decision open.** The class (a creator-chosen fake verifier drains a factory-listed Zether wrapper) is this rule's accepted design: clients and the gateway pin canonical verifiers by address; the factory does not gatekeep (CTR-TOK-0015, CTR-TOK-0017); Zether runs on dev chains only (CTR-ZTH-0002). The PQZ fix does not carry over: PQZ verdicts come from one consensus precompile at a fixed address, a Zether verifier is Solidity whose codehash differs per deployment (`generatorStore` immutable), so a code-hash pin needs a verifier change, and a registrar allowlist in `OpenFactory` would reverse CTR-TOK-0015 / -0017. Options for the owner: (a) keep (this record, the default); (b) a registrar-set Zether verifier allowlist in `OpenFactory`; (c) derive `generatorStore` from the verifier's own address and pin the two verifier codehashes in `ZetherSafety`. Status: recorded.

**Why.** Clients and the gateway pin the verifier and registry addresses per chain profile.
**Cost if wrong.** A spoofed verifier address would accept forged proofs in the client's view.
**Source.** `history/specs/2026-10-03-zether-design.md:661`

Change (2026-10-19): **owner ruling — one canonical Zether verifier per curve, fixed at deployment, as PQZ pins its precompile** (on-chain review W-B, Zether half; supersedes the "clients pin, the factory does not refuse" stance for the verifier). An admin-managed verifier list was rejected: it only moves the trust from the token creator to the factory admin (a leaked admin key or a mistake admits a fake verifier again). Design (owner, same day: store the address at deployment instead of the CREATE2 / codehash pin first drafted): the Zether token implementations take their curve's verifier as an `immutable` constructor argument, `init` no longer accepts a `verifier`, so every clone uses it; `OpenFactory` records the verifiers at its deployment and refuses a Zether implementation whose verifier differs. No runtime admin, no CREATE2, no codehash pin; the trust is in whoever deploys the stack (already the case); a new verifier is a new implementation version. Check whether the UA registry's Zether kinds use the same verifiers and fix them the same way. Status: decided; build in plan Task 5g-Z (after the 5g integration, before 5h).

Change (2026-10-20): **owner rulings 2026-10-19 / 2026-10-20, final design built in plan 5g-Z1** (replaces the
2026-10-19 "store the address at deployment" text above in its details; same principle, no admin list). (1) Verifier
layout (2) of three measured (`smartcontracts/evm/runs/2026-10-19-5gz.txt`): per curve a transfer verifier
(`verifyTransfer`, `verifyTransferMulti`, the group operations), a burn verifier (`verifyBurn`) and one shared
inner-product verifier (generators and range proofs, `verifyRange` by `STATICCALL`, fixed in the other two's
constructors); same statements, proofs and verdicts; per-call code 11.2 + 7.2 KB (transfer) / 5.2 + 7.2 KB (burn) instead of
16.0 KB; verify gas within +7 k (single, burn) and lower for multi (−65 k bn254, −590 k BLS at M = 8); reason: smaller
code per call, generators computed once per curve. (2) The Zether implementations take the disclosure contract, the
transfer verifier and the burn verifier, the PQZ implementations their `UAPqzVerifier`, as constructor immutables;
`ConfidentialConfig.verifier` must be 0 for every confidential kind (`BadInit`). (3) The curve (PQZ: the proof system) is
an attribute of the release (`curve()`, `proofSystemId()`); version numbers carry no curve meaning. (4) `OpenFactory`'s
constructor fixes the canonical sets (`Canonical`: per curve transfer / burn verifier and disclosure, per PQZ proof system
the verifier; views `zetherVerifiers`, `pqzVerifier`; no setter); `registerImplementation` refuses a confidential release
whose immutables are not one set (`NotCanonicalVerifiers`). (5) Limit stated in the spec: a deliberately malicious
registrar can still register bytecode that reports canonical addresses; the registrar key is the trust root for code
(multisig / UA msig recommended; a timelock is an option, not built). (6) The UA registry's Zether kinds (`zether-bn254`,
`zether-bls12381`) verify with `ZetherSchnorr*Verifier`, fixed in the registry constructor (immutables), not with the proof
verifiers: no change needed. The generic per-kind environment, factory-deployed
code and library code-hash pins are plan 5g-Z2. Status: built, commit `690a295a` (plan Task 5g-Z1).

Change (2026-10-20): **owner rulings 2026-10-20, plan 5g-Z2** (replaces item (4) of the 5g-Z1 change above; same
principle, no admin list). The verifiers come from the release's environment instead of a factory-constructor
`Canonical` set: `Env.deps` of a `*_ZETHER` kind = transfer, burn and inner-product verifier and `ZetherDisclosure` of one
curve (positions 0–3), of a `*_PQZ` kind = the `UAPqzVerifier` (position 0); the factory deploys the implementation with
that env appended to its init code, so the verifiers are constructor immutables of the release by construction, and
`NotCanonicalVerifiers`, `zetherVerifiers`, `pqzVerifier` are removed. The Zether constructor refuses missing code, two
verifiers of different proof systems, verifiers not fixed to `deps[2]` and a Hedera env (`BadInit`; **controller
proposal, owner may override:** the Hedera refusal, for PQZ too — no confidential kind targets Hedera). A new verifier
set is a new env version plus a new release; tokens of older versions keep theirs. Limit restated: the factory proves
which env and libraries a release was deployed with, not what its code does; the registrar's key stays the trust root.
Status: built on branch `rev2-zether-z2`, commit `0f88e66f` (plan Task 5g-Z2).

Change (2026-10-20): review 5g-Z2 P2-2, controller choice (owner may override) — the Zether constructor also checks each
verifier's role: the transfer and burn verifiers are two addresses, the transfer verifier answers `ringSize()` (one word)
and the burn verifier does not (`BadInit`); a swapped or duplicated pair passed the proof-system and inner-product checks
and would have accepted shields that no transfer or unshield could move. `ringSize()` is chosen over a new role constant
because the deployed verifier contracts already have it. `ZetherLib.init` keeps `VerifierUnsupportedOnThisChain` typed
when the verifier's `curveName()` reverts (empty name). Limit restated: the factory proves which env was appended and that
the env's listed libraries had their pinned code hashes, not which libraries the code links nor what it does. Status:
built on branch `rev2-zether-z2` (review-fix commits listed in `smartcontracts/evm/runs/2026-10-20-5gz2-wip.txt`).
Change (2026-11-06, owner ruling O2; group 3f, CTR-PQZ-0028; **PQZ releases only, every Zether rule unchanged by R1**): the PQZ release's proof-verifier code stays canonical (the env's `deps[0]`, never the creator's), but **an OFFCHAIN PQZ creator names a verifier UA** (`ConfidentialConfig.pqzVerifierUA`) that can approve a false proof: W-B's drain, by a named party, disclosed with CTR-PQZ-0027's maximum loss. The release's proof verifier (`address`, may be 0) and `pqzVerifierUA` (`bytes32`) are two named values (C5, Codex #5). Status: BUILT (T44 + T45 `2cce490d`).
Change (2026-11-11, Fable review 3r3s3t P3-9; controller call under the owner's leave; status: BUILT on branch `ua-mtx-fix-contracts`, UNAUDITED): the negative probe of `ZetherLib.validateEnv` (the burn verifier must not answer `ringSize()`) fails closed: `_answers` gives the call exactly 30,000 gas after `OpenFactory._supports`'s floor (`BadInit` below it), and a failed call that used all of it reverts `BadInit`: a starved or costly answer can no longer read as "does not answer" (spec 3r §5.6 N3: every probe in the deploy path fails closed). Test: `test/zether/ZetherRevertPaths.t.sol` `test_validateEnv_negativeProbeFailsClosed` (two transfer verifiers, and a burn slot whose `ringSize()` costs more than the cap, never pass at any gas from 20,000 to 400,000).
Change (2026-11-30, the Zether anonymity design, [ZAP-0009](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0009); status: BUILT on branch `zether-pool-l2`, the pool's L2 plan Tasks 2, 7–11, 13, 14 and, for the deploy (the set as `deps[4]` of kinds 2, 3, 10, 11, refused unless its transcript and key digests are the release's pins), Task 31 (`efbcbdb77`), UNAUDITED): the release's verifier set gains the pool verifier set (`ZetherPoolVerifier` with the linked key libraries `ZetherPoolKeys*`, circuits 0–18), reached as `deps[ENV_ZETHER_POOL]` (index 4, CTR-TOK-0029's Change of 2026-12-06), its key digests checked by the token at `initialize` (`PoolKeyDigest`); the transfer verifier accepts the two pool deposit `opTag`s with relation, transcript and `proofSystemIdMulti` unchanged. Source: the Zether anonymity design's overview §2 ([spec](../superpowers/specs/2026-11-30-zether-anonymity.md)) and its L2 plan (`superpowers/plans/2026-12-05-zether-anonymity-l2.md`).
