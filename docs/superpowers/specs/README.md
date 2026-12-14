# Specs

Dated design specs. A spec records the design of one round. The rules it settles live in `docs/decisions.md` and the
component docs, and those win over a spec (AGENTS.md "Which source wins").

This page has three parts:

1. **[The layer table](#the-layer-table)**: the confidential stack, layer by layer. It covers the core (PQZ tokens and
   Zether tokens as built today, with their verifiers, contracts, signers, SDK and apps) and the two anonymity pools.
2. **[Specs still to write, L1 to L4](#specs-still-to-write-l1-to-l4)**: proposed specs the lower layers lack, the other
   gaps and a suggested order.
3. **[Every other spec, by subject](#every-other-spec-by-subject)**: specs that fit no layer of that stack, such as
   governance, the DEX and the chain families.

## How to read the state words

| Column | Words | Meaning |
|---|---|---|
| Spec | a link | the spec, on `dev` |
| | rules only | no spec here; the rules live in the component doc named |
| | **no spec** | nothing written yet |
| Plan | a link | the implementation plan, on `dev` |
| | in *x* plan | the work was a task group of plan *x* |
| | **no plan yet** | no plan written |
| Review | Fable: …; Codex: … (date) | what each reviewer read (spec, plan or code) and when; every row names both |
| | clean | the last round left no P0, P1 or P2 open |
| | Owner (date) | the owner ruled on the spec; no AI review is recorded in it |
| | **not reviewed** | that reviewer has not reviewed it |
| | **not recorded** | no record names the reviewer |
| | R-1025, CH-1019, … | a review tag of the core indexes ([L0 §7](2026-12-02-core-l0.md#7-reviews-and-audits), [L1 §5](2026-12-05-core-l1.md#5-reviews-and-audits), [L2 §6](2026-12-05-core-l2.md#6-reviews-and-audits)); register: [security-review-record](../../research/security-review-record.md) |
| AI audit | **not audited** | no round of the AI audit ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)) has covered it: the label is `UNAUDITED`. The pre-freeze round has not run |
| | early run | single units run ahead of a round; they change no label |
| | — | nothing built to audit |
| Build | Built (dev) | code and tests are on `dev` |
| | Partly built (dev) | some sections are on `dev`; the component doc says which |
| | Built (branch `x`) | built on branch `x`, **not merged** |
| | **Not built** | nothing built |
| | Frame | a spec above the SDK, written ahead of the code (allowed by [architecture §3.1](../../architecture.md#layers)) |

Words in **bold** mark what is missing.

## The layer table

The layers are those of [architecture §3.1](../../architecture.md#layers). Each layer is specified, reviewed and built
bottom-up: a layer is built once the layer below is merged and reviewed clean
([ARCH-POS-0022](../../review.md#ARCH-POS-0022)).

**Side services and the cross-layer rows.** The node and the verifier service are separate services that run outside
the layered stack, so they sit in their own rows after L7, not in a layer ([ARCH-POS-0039](../../decisions/ARCH-POS-0039.md)).
The last rows hold what spans every layer: vectors and `clientkeys`, deploy and the catalogue, gas rows.

**Zether ≠ PQZ.** Each row names one of them. "PQZ tokens" and "Zether tokens" are the core; "PQZ pool" and "Zether
pool" are the anonymity pools.

**The pools.** Each pool has an overview spec (rulings, build order, diagram):
[pqz-anonymity](2026-11-30-pqz-anonymity.md) and [zether-anonymity](2026-11-30-zether-anonymity.md). Their research
spikes are done: [pqz-anonymity-spike](../plans/2026-11-30-pqz-anonymity-spike.md),
[zether-anonymity-spike](../plans/2026-11-30-zether-anonymity-spike.md). Every pool build waited until branch
`core-l0-spec` was merged into `dev` (owner 2026-12-02); it is (PR #66). The PQZ pool's precompile ops: proofs 8–12
and 14, the Merkle hash 13, the self-test 15 (owner 2026-12-08, [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)).

| Layer | Item | Spec | Plan | Review | AI audit | Build |
|---|---|---|---|---|---|---|
| **L0 core math** | PQZ tokens: `pqz-core` | index [core-l0](2026-12-02-core-l0.md). Rules: [pq-zero-knowledge](../../contracts/pq-zero-knowledge.md) | [p6e-relations](../plans/2026-10-14-p6e-relations.md), [pqzl-rust-port](../plans/2026-10-17-pqzl-rust-port.md), [pqzl-fs3](../plans/2026-10-19-pqzl-fs3.md) | Fable: the index (2026-12-02); code R-1025 (adjudicating R0), R-1113 (u1–u5). Codex: the index (2026-12-02); code R-1025, R-1113 (u1–u4), R-1115. Tags: [core-l0 §7](2026-12-02-core-l0.md#7-reviews-and-audits) | early run of the L0 units by Fable and Codex (2026-12-02 to -05), not a round: **not audited** | Built (dev) |
|  | Zether tokens: `zether-prover` | the same index ([its §6](2026-12-02-core-l0.md#6-the-base-zether-zether-prover)). Rules: [zether](../../contracts/zether.md) | in [p3-zether-kinds](../plans/2026-10-11-p3-zether-kinds.md) plan | Fable: the index's area D (2026-12-02, reads the code). Codex: the same area D. Tags: [core-l0 §7](2026-12-02-core-l0.md#7-reviews-and-audits) | early run of the L0 units by Fable and Codex (2026-12-02 to -05), not a round: **not audited** | Built (dev) |
|  | PQZ pool: core | [pqz-anonymity-core](2026-11-30-pqz-anonymity-core.md) | [pqz-anonymity-l0-l1](../plans/2026-12-02-pqz-anonymity-l0-l1.md) | Spec: Fable rounds 1–4, clean 2026-12-01; Codex one pass (2026-12-02); the O4 revision Fable and Codex R1–R13, closed 2026-12-03 (`af3dc0a9a`, PR #51). Code: Fable and Codex, the L0 review (2026-12-06, `81ec73f81`) and the L0 + L1 review (`78258d94b`) | **not audited** | Built (dev, PR #87): Tasks 1–21, Tasks 1–5 reconciled with O4 (2026-12-06); UNAUDITED |
|  | Zether pool: core | [zether-anonymity-core](2026-11-30-zether-anonymity-core.md) | [zether-anonymity-l0](../plans/2026-12-02-zether-anonymity-l0.md) | Spec: Fable with the PQZ pool's core, clean 2026-12-01; Codex one pass (2026-12-02); the O4 revision Fable and Codex R1–R13, closed 2026-12-03. Code: Fable and Codex, six rounds (2026-12-06, from `8875af679`), the last fix-check with no P0–P2 open | **not audited** | Built (dev, PR #72): Tasks 1–17; UNAUDITED |
|  | UA kinds: `fndsa512-multi`, the aggregate proof | [fndsa-multi-l01](2026-12-13-fndsa-multi-l01.md) (L0 part) | [fndsa-multi-l01](../plans/2026-12-13-fndsa-multi-l01.md) | Spec and plan: Fable; Codex, six passes, a fresh Fable verifier per finding, approve with fixes 2026-12-13 (one P3 open, R6-1) | **not audited** | **Not built** in `dev`: the build started on branch `fndsa-multi-build` (2026-12-14) |
| **L1 verification** | PQZ tokens: the precompile (`pqz-core/nethermind`) | index [core-l1](2026-12-05-core-l1.md). Rules: [pq-zero-knowledge](../../contracts/pq-zero-knowledge.md) | [p6f-precompiles](../plans/2026-10-14-p6f-precompiles.md) | Fable: the index, clean at round 5 (2026-12-05); code R-1113 (u4 the plugin), the 3zh build (2026-11-15). Codex: code CH-1019 (re-run at `fe2faf0`), R-1025 (R4 the precompile surface), R-1026 (C1, C2), R-1113 (u4). Tags: [core-l1 §5](2026-12-05-core-l1.md#5-reviews-and-audits) | **not audited**: unit 13 `nethermind-precompiles` not run | Built (dev) |
|  | UA kinds: ML-DSA precompile or expanded-key cache | [mldsa-precompile-cache](2026-11-15-mldsa-precompile-cache.md); the same index ([its §2](2026-12-05-core-l1.md#2-ml-dsa-the-precompiles-or-the-expanded-key-cache)) | **no plan** (built from the spec) | Fable: spec (2026-11-15), the 3zh build. Codex: **not reviewed** | **not audited** | Built (dev) |
|  | UA kinds: Falcon precompile or Solidity | [fndsa-precompile](2026-12-08-fndsa-precompile.md) | [pqz-merkle-hash](../plans/2026-12-08-pqz-merkle-hash.md), revision 2 (tracks spec revision 9, final): Tasks 7a to 7d before its Task 8, 9a and 9b, 11a; the contract and deploy side (was its Part C, 9c to 9g) is Part U of [pqz-anonymity-l2](../plans/2026-12-05-pqz-anonymity-l2.md) (owner 2026-12-12): U1 constructors and the cap in the address, U2 Draft and verify-only to `legacy/`, U3 `DeployBase` decides, U4 the sender, U5 sets, matrix and e2e, U6 docs; Tasks 8 to 11, 13 and 14 extended; its review owed | Spec: revisions 1 to 6 written by Opus, revisions 7 to 9 by Fable; Codex round 1 (2026-12-08): rework, 6 P1 + 7 P2 verified by Codex and fixed in revision 1; round 2: 4 P1 + 10 P2, verified, fixed in revision 2; round 3: 6 P1 + 6 P2, verified, fixed in revision 3 (with the ML-DSA deploy fixes); Fable one round on revision 3 (owner 2026-12-08): approve with fixes, 1 P1 + 6 P2, Codex verified 5, fixed in revision 4; Codex round 4: rework (1 P1 + 6 P2 verified); owner ruled Draft and verify-only refused this round; revision 5; Fable round 5: approve with fixes (1 P2 confirmed); Codex round 5 part A (narrow): 3 P2, 1 confirmed; revision 6; Codex round 5 part B (two reports): 5 P2 confirmed by a fresh Fable agent, none rejected, fixed with the P3s in revision 7; Codex round 6 on revision 7: approve with fixes, 4 P2 + 2 P3; owner ruling 2026-12-08, one deploy decider (`DeployBase`; the chain step only sends; the cap in the wrapper's address; Draft and verify-only code to `legacy/`): revision 8, which makes round 6's C-22 impossible and fixes C-23 (first part), X-22 and C-24 by text; Codex round 7 on revision 8: rework, 6 P2 + 2 P3 new; a fresh Fable agent verified them with round 6's three open rows: 1 P2 confirmed (P-19), 2 P3 confirmed, 7 wording, 1 rejected (X-26, a P3 residue); owner change 2026-12-08, two flags (`MLDSA_PRECOMPILE` as built, `FNDSA_PRECOMPILE`): revision 9 fixes them (the plan follows, its Part C against revision 9; re-review owed); revision 10 (owner rulings of 2026-12-09 and 2026-12-10: 64 gas per message word, the maximum price rule, the 65,536-byte rows; one Codex round); the rulings: [ARCH-POS-0044](../../decisions/ARCH-POS-0044.md). Code: Codex rounds 1 to 3 on the revision 10 build | **not audited** | Partly built (branch `pqz-anonymity-build`, not merged): the plugin side, Tasks 7a to 7d, 9a, 9b and 11a (the export, the vectors, the fuzz target, the two precompiles, keep and no rise, `FnDsaKat`, the price checker), and the prices installed (`fndsa512Gas` 18,000, `fndsa1024Gas` 21,904, the owner's run of 2026-12-13); the contract and deploy side (the L2 plan's Part U since 2026-12-12; was Part C, Tasks 9c to 9g), the caps on the precompile path and the published gas rows **not built**; UNAUDITED |
|  | PQZ pool: verify | [pqz-anonymity-verify](2026-11-30-pqz-anonymity-verify.md) | [pqz-anonymity-l0-l1](../plans/2026-12-02-pqz-anonymity-l0-l1.md) (L1 part); op 13: [pqz-merkle-hash](../plans/2026-12-08-pqz-merkle-hash.md) | Spec: Fable with L0, clean 2026-12-01; Codex: **not reviewed** (only the earlier single-file spec, 2026-11-30). Op 13 (PQP-0054): spec Fable and Codex (2026-12-07, -08); its plan Codex, 8 rounds, clean 2026-12-08. Code (Tasks 22–27): Fable and Codex, the L0 + L1 review (`78258d94b`) | **not audited** | Built (dev, PR #87): Tasks 22–29, the proof ops and the self-test at op 15; op 13 (the Merkle hash plan's Tasks 0 to 13); Task 30, the calibration (PQP-0053, the owner's run of 2026-12-13): the pool prices and op 13's four prices installed as schedule 1 of `chain/engine-pqz.json`; the ragequit (op 12) shapes checked per depositor kind (owner 2026-12-13: the public ragequit fits every kind, an `msig` band at `n2304-kmax4096` accepted; an unfit hidden ragequit refused by the SDK fit check, `AnonExitUnfit`); UNAUDITED |
|  | UA kinds: `fndsa512-multi`, the precompile | [fndsa-multi-l01](2026-12-13-fndsa-multi-l01.md) (L1 part) | [fndsa-multi-l01](../plans/2026-12-13-fndsa-multi-l01.md) (L1 part) | Spec and plan: Fable; Codex, six passes, a fresh Fable verifier per finding, approve with fixes 2026-12-13 (one P3 open, R6-1) | **not audited** | **Not built** in `dev`: the build started on branch `fndsa-multi-build` (2026-12-14) |
|  | Zether tokens and Zether pool | none needed: the chain's EIP-2537 precompiles; the Solidity verifiers are L2; what they require of the chain: the same index ([its §3](2026-12-05-core-l1.md#3-zether-on-the-chains-eip-2537-precompiles)) | — | — | — | — |
| **L2 contracts** | PQZ tokens: the `*_PQZ` kinds | index [core-l2](2026-12-05-core-l2.md). Rules: [pq-zero-knowledge](../../contracts/pq-zero-knowledge.md) | [p6g-contracts](../plans/2026-10-16-p6g-contracts.md) | Fable: the index, clean at round 5 (2026-12-05); code R-1026 (C0), R-1113. Codex: code R-1019 (re-run), R-1026 (C0–C2), R-1113. Tags: [core-l2 §6](2026-12-05-core-l2.md#6-reviews-and-audits) | **not audited**: unit 4 `evm-tokens-pqz` not run | Built (dev) |
|  | PQZ tokens: state and credit cap | [pqz-state-redesign](2026-10-20-pqz-state-redesign.md) | [pqz-state-redesign](../plans/2026-10-20-pqz-state-redesign.md) | Spec: Fable and Codex **not recorded**. Code: as the `*_PQZ` kinds | **not audited** | Part A built (dev); part B replaced by the set `n2304-kmax4096` |
|  | PQZ tokens: key versions (3g) | [pqz-key-versions](2026-11-06-pqz-key-versions.md) | in ua-mtx-merge plan (3g) | Spec: Codex, Fable (2026-11-06) | **not audited** | Built (dev) |
|  | PQZ tokens: proof path (3h) | [pqz-proof-path](2026-11-06-pqz-proof-path.md) | in ua-mtx-merge plan (3h) | Spec: Codex, Fable (2026-11-07) | **not audited** | Built (dev) |
|  | PQZ tokens: verifier fee (3t) | [verifier-fee](2026-11-11-verifier-fee.md) | **no plan** | Spec: Fable (2026-11-11); Codex **not reviewed** | **not audited** | Built (dev) |
|  | PQZ tokens: the three-key model | [pqz-three-keys](2026-11-13-pqz-three-keys.md) | **no plan** | Spec: Fable, Codex (2026-11-13). Build: **not reviewed** | **not audited** | Built (dev) |
|  | PQZ tokens and Zether tokens: `setAuditor` | [set-auditor](2026-11-17-set-auditor.md) | [set-auditor](../plans/2026-11-17-set-auditor.md) | Spec: Fable (2026-11-17); Codex **not reviewed**. Build: closing review (Fable) pending | **not audited** | Built (dev) |
|  | Zether tokens: the `*_ZETHER` kinds and verifiers | the same index ([its §2](2026-12-05-core-l2.md#2-the-zether-kinds)). Rules: [zether](../../contracts/zether.md) | [p3-zether-kinds](../plans/2026-10-11-p3-zether-kinds.md), [p3b-zether-modes](../plans/2026-10-11-p3b-zether-modes.md) | Fable: the L2 index, clean at round 5 (2026-12-05); code R-1026 (C0), TS-1102 (2026-11-02). Codex: code R-1026 (C0 only). The MSM verifier: Claude only. Tags: [core-l2 §6](2026-12-05-core-l2.md#6-reviews-and-audits) | **not audited**: unit 5 `evm-tokens-zether` not run | Built (dev) |
|  | UA registry, generation 1, and its first kinds | rules only: [accounts](../../contracts/accounts.md) | [ua-roadmap](../plans/2026-10-12-ua-roadmap.md), [p6c-pq-kinds](../plans/2026-10-13-p6c-pq-kinds.md) | Fable: TS-1102 (2026-11-02, the typed entries). Codex: **not reviewed** (R-1026's C4 by agy and Claude) | **not audited**: unit 1 `evm-ua-registry` not run | Built (dev) |
|  | UA kinds: encryption keys as attributes (UA-6) | [ua6-encryption-key-attributes](2026-10-20-ua6-encryption-key-attributes.md) | [ua6-encryption-key-attributes](../plans/2026-10-20-ua6-encryption-key-attributes.md) | Owner (2026-10-20). Fable, Codex: **not reviewed** | **not audited** | Built (dev) |
|  | UA kinds: portable registrations (UA-8) | [ua8-portable-registrations](2026-10-25-ua8-portable-registrations.md) | [ua8-portable-registrations](../plans/2026-10-30-ua8-portable-registrations.md), [ua8-soroban](../plans/2026-10-31-ua8-soroban.md) | Owner (2026-10-25). Fable, Codex: **not reviewed** | **not audited** | Partly built (dev): EVM and Soroban; NEAR and Algorand **not built** (each in its family's UA round) |
|  | UA kinds: nested `msig` | [msig-nested](2026-11-02-msig-nested.md) | **no plan** | Spec review 2026-11-03 (its §12; reviewer not named). Fable, Codex: **not recorded** | **not audited** | Partly built (dev): EVM; Soroban, NEAR, Algorand **not built** |
|  | UA kinds: `fndsa1024` | [fndsa1024](2026-11-04-fndsa1024.md) | [fndsa1024](../plans/2026-11-04-fndsa1024.md) | Owner (2026-11-04). Fable, Codex: **not reviewed** | **not audited** | Built (dev) |
|  | UA kinds: `mldsa87` | [mldsa87](2026-11-04-mldsa87.md) | [mldsa87](../plans/2026-11-04-mldsa87.md) | Owner (2026-11-04). Fable, Codex: **not reviewed** | **not audited** | Built (dev) |
|  | UA kinds: `bls12381-multi` | [bls12381-multi](2026-11-19-bls12381-multi.md) | [bls12381-multi](../plans/2026-11-19-bls12381-multi.md) | Spec: Fable (2026-11-19); Codex **not reviewed** | **not audited** | Built (dev) |
|  | UA registry, generation 2 (verify-only kinds) | [registry-verify-only-kinds](2026-11-19-registry-verify-only-kinds.md) | [registry-verify-only-kinds](../plans/2026-11-19-registry-verify-only-kinds.md) | Spec: Fable (2026-11-19); Codex **not reviewed** | **not audited** | Built (dev) |
|  | Public wraps (edit both pool contracts) | [public-wraps](2026-12-04-public-wraps.md) | [public-wraps](../plans/2026-12-04-public-wraps.md): Part A (the factory entry and view, the node row and lane, the SDK's read and action), Part B (the token hook, with the pool releases) | Spec: Fable rounds 1–8 (2026-12-04), Codex (2026-12-07), its fixes re-reviewed by Fable; the changes made on Part A's build reviewed 2026-12-14, approve. The publish order (PWR-0016) as joined in `dev` with the pool review's text of 2026-12-13: **not reviewed**. Plan: Fable (2026-12-06), Codex (2026-12-07) | **not audited** | **Not built** in `dev`. Part A built on branch `public-wraps-build`, not merged (UNAUDITED); Part B waits for the pool releases (PWR-0011) |
|  | PQZ pool: contract (PQP) | [pqz-anonymity-contract](2026-11-30-pqz-anonymity-contract.md) | [pqz-anonymity-l2](../plans/2026-12-05-pqz-anonymity-l2.md) (its Part U: the Falcon and ML-DSA verify kinds): Codex fixes 1–20 (2026-12-06); the fix round of 2026-12-12 for the owner's change of 2026-12-07; controller calls 21 (the release profile, owner 2026-12-13) and 22 (the sponge's IV, 2026-12-14) | Spec: Fable rounds 1–3, clean 2026-12-02; Codex **not reviewed** (only the earlier single-file spec, 2026-11-30). Plan: Fable rounds 1–3, one Codex pass (2026-12-06); the review of 2026-12-13 and its re-reviews, fixed | — | **Not built** in `dev`: being built on branch `pqz-pool-l2`, Task 25d on branch `request-kem-hash` (2026-12-14) |
|  | Zether pool: contract (ZAP) | [zether-anonymity-contract](2026-11-30-zether-anonymity-contract.md) | [zether-anonymity-l2](../plans/2026-12-05-zether-anonymity-l2.md): Fable rounds 1–3, one Codex pass (2026-12-06) | Spec: Fable rounds 1–3 with the PQZ pool's contract, clean 2026-12-02; Codex **not reviewed** (only the earlier single-file spec, 2026-11-30). Code: Fable and Codex, the L2 review (2026-12-13); Codex's re-read of its fix round 1 (`c7163c45b`, no P0–P2 open) | **not audited** | Built (dev, PR #91): Tasks 1–11 and 13–36; Task 12 (LegoGroth16) PLANNED for a round of its own; Task 34 Steps 1, 3 and 4 open (the round end: the full matrix on CI); UNAUDITED |
| **L3 signers** | `ua-rs` as the one signer | [ua-rs-sign](2026-11-05-ua-rs-sign.md) | [ua-rs-sign](../plans/2026-11-05-ua-rs-sign.md) | Spec: Fable, Codex (2026-11-05). The closing review T21 PLANNED | **not audited**: round `ua-rs-sign` T21 PLANNED | Built (dev) |
|  | No decryption oracle in the client libraries | [no-decryption-oracle](2026-11-06-no-decryption-oracle.md) | in ua-rs-sign plan (T15b–T15m) | Spec: Fable, Codex (2026-11-06). Code: Fable (2026-11-07, fix wave T15l) | **not audited** | Built (dev); the reading layer outside this repository is SPECIFIED |
|  | PQZ tokens: the three-key handle in the wallet store | [pqz3k-handle-store](2026-11-16-pqz3k-handle-store.md) | **no plan** | Fable, Codex (2026-11-16, at `a8927561e`) | **not audited** | Built (dev) |
|  | Native keys: Bitcoin, NEAR, Polkadot | [ua-rs-native](2026-11-17-ua-rs-native.md) | [ua-rs-native](../plans/2026-11-17-ua-rs-native.md) | Spec: Fable (2026-11-17); Codex **not reviewed**. The closing review T13 pending | **not audited** | Built (dev) |
|  | The `ua-*` kind libraries (UA-1) | rules only: [ua-libraries](../../clients/ua-libraries.md) | [ua-roadmap](../plans/2026-10-12-ua-roadmap.md) | Fable, Codex: **not recorded** | **not audited** | Built (dev) |
|  | PQZ pool: `ua-rs` | [pqz-anonymity-ua-rs](2026-11-30-pqz-anonymity-ua-rs.md) | [pqz-anonymity-l3](../plans/2026-12-09-pqz-anonymity-l3.md) (2026-12-09; its Codex review is starting, 2026-12-14) | Spec: Fable, clean 2026-12-02; Codex **not reviewed** (only the earlier single-file spec, 2026-11-30) | — | **Not built** |
|  | Zether pool: `ua-rs` | [zether-anonymity-ua-rs](2026-11-30-zether-anonymity-ua-rs.md) | [zether-anonymity-l3](../plans/2026-12-09-zether-anonymity-l3.md) (2026-12-09; Codex review and fix round 1 on branch `zether-pool-l3`, fix round 2 in progress, 2026-12-14: not in `dev` yet) | Spec: Fable, clean 2026-12-02; Codex **not reviewed** (only the earlier single-file spec, 2026-11-30) | — | **Not built** |
| **L4 SDK** | `scaas-sdk` | [scaas-sdk](2026-11-17-scaas-sdk.md) | [scaas-sdk](../plans/2026-11-17-scaas-sdk.md) | Spec: Fable, two rounds (2026-11-17); Codex **not reviewed** | **not audited** | Partly built (dev); see [scaas-sdk](../../clients/scaas-sdk.md) |
|  | `scaas-rpc` | [scaas-rpc](2026-11-17-scaas-rpc.md) | [scaas-rpc](../plans/2026-11-17-scaas-rpc.md) | Spec: Fable (2026-11-17); Codex **not reviewed** | **not audited** | Built (dev) |
|  | User profiles (`scaas-profile`) | [user-profiles](2026-11-27-user-profiles.md) | [user-profiles](../plans/2026-11-27-user-profiles.md) | Spec: Fable (2026-11-27, twice). Code: Fable, wave 1 (2026-11-28). Codex **not reviewed** | **not audited** | Built (dev) |
|  | QR payloads | [qr-payloads](2026-11-28-qr-payloads.md) | **no plan yet** | Spec: Fable (2026-11-28); Codex **not reviewed** | — | **Not built** (a frame) |
|  | PQZ pool: SDK | [pqz-anonymity-sdk](2026-11-30-pqz-anonymity-sdk.md) | [pqz-anonymity-l4](../plans/2026-12-09-pqz-anonymity-l4.md) (2026-12-09, not reviewed as a plan) | Spec: Fable, clean 2026-12-02 (round 3); Codex **not reviewed** (only the earlier single-file spec, 2026-11-30) | — | **Not built** |
|  | Zether pool: SDK | [zether-anonymity-sdk](2026-11-30-zether-anonymity-sdk.md) | [zether-anonymity-l4](../plans/2026-12-09-zether-anonymity-l4.md) (2026-12-09, not reviewed as a plan) | Spec: Fable, clean 2026-12-02 (round 4, with the cross check); Codex **not reviewed** (only the earlier single-file spec, 2026-11-30) | — | **Not built** |
| **L5 app cores** | PqVault: contract and `pqvault-core` | [pqvault](2026-11-17-pqvault.md) | [pqvault](../plans/2026-11-17-pqvault.md) | Spec: Fable (2026-11-17); Codex **not reviewed** | **not audited** | Built (dev) |
|  | PqChat: sessions (UA-7), contract and clients | [ua7-pq-e2e-sessions](2026-10-25-ua7-pq-e2e-sessions.md) | [ua7-pqchat](../plans/2026-11-04-ua7-pqchat.md) | Owner (2026-11-04); spec Fable (2026-11-10); Codex **not reviewed** | **not audited** | Partly built (dev): the contract; see [pqchat](../../contracts/pqchat.md) |
|  | PqChat: public topics | [pqchat-public-topics](2026-11-07-pqchat-public-topics.md) | in ua-mtx-merge plan (3c) | Spec: Fable (2026-11-10); Codex **not reviewed** | **not audited** | Built (dev) |
|  | `pqchat-core` | [pqchat-core](2026-11-17-pqchat-core.md) | [pqchat-core](../plans/2026-11-17-pqchat-core.md) | Spec: Fable (2026-11-17); Codex **not reviewed** | **not audited** | Built (dev) |
|  | PqChat: TreeKEM mode 1 | [pqchat-treekem](2026-11-23-pqchat-treekem.md) | [pqchat-treekem](../plans/2026-11-23-pqchat-treekem.md), [pqchat-signatures](../plans/2026-11-23-pqchat-signatures.md) | Spec: Fable and Codex, rounds 1–3 (2026-11-24) | **not audited** | Partly built (dev): the contract, `clientkeys`, `ua-rs`, the node's allow-list rows; T4's whole-set guard and T5–T10 **not built** |
|  | PqChat: TreeKEM path-less Adds (delta) | [treekem-pathless-add](2026-11-25-treekem-pathless-add.md) | **no plan** | Spec: Fable, Claude (2026-11-25); Codex **not reviewed** | **not audited** | Partly built (dev): the contract's path-less Adds (mode 2 since ARCH-POS-0033); the fields and checks of the delta's §5 **not built** |
|  | `scaas-matrix` | [scaas-matrix](2026-11-27-scaas-matrix.md) | [scaas-matrix](../plans/2026-11-27-scaas-matrix.md) | Spec: Fable (2026-11-27); Codex **not reviewed** | **not audited** | Built (dev), except wasm32 |
|  | PQZ pool: app | [pqz-anonymity-app](2026-11-30-pqz-anonymity-app.md) | [pqz-anonymity-l5](../plans/2026-12-09-pqz-anonymity-l5.md) (2026-12-09, not reviewed as a plan) | Fable, Codex: **not reviewed** | — | Frame |
|  | Zether pool: app | [zether-anonymity-app](2026-11-30-zether-anonymity-app.md) | [zether-anonymity-l5](../plans/2026-12-09-zether-anonymity-l5.md) (2026-12-09, not reviewed as a plan) | Fable, Codex: **not reviewed** | — | Frame |
| **L6 CLI and bindings** | The CLI `scaas` | [scaas-cli](2026-11-27-scaas-cli.md) | in scaas-sdk plan (T22) | Fable, Codex: **not reviewed** | **not audited** | Partly built (dev); see [scaas-cli](../../clients/scaas-cli.md) |
|  | The SDK's bindings | in the scaas-sdk spec | in scaas-sdk plan (T20–T20h) | With scaas-sdk: Fable; Codex **not reviewed** | **not audited** | Built (dev): Dart, C++, C#, Python, Kotlin, Swift, JS / TS, Java, Go |
|  | PQZ pool: CLI and bindings | [pqz-anonymity-cli-bindings](2026-11-30-pqz-anonymity-cli-bindings.md) | [pqz-anonymity-l6](../plans/2026-12-09-pqz-anonymity-l6.md) (2026-12-09, not reviewed as a plan) | Fable, Codex: **not reviewed** | — | Frame |
|  | Zether pool: CLI and bindings | [zether-anonymity-cli-bindings](2026-11-30-zether-anonymity-cli-bindings.md) | [zether-anonymity-l6](../plans/2026-12-09-zether-anonymity-l6.md) (2026-12-09, not reviewed as a plan) | Fable, Codex: **not reviewed** | — | Frame |
| **L7 clients** | `scaas-tui` | [scaas-tui](2026-11-17-scaas-tui.md) | [scaas-tui](../plans/2026-11-17-scaas-tui.md) | Spec: Fable (2026-11-17); Codex **not reviewed** | **not audited** | Built (branch `scaas-tui`) |
|  | PQZ pool: clients | [pqz-anonymity-clients](2026-11-30-pqz-anonymity-clients.md) | [pqz-anonymity-l7](../plans/2026-12-09-pqz-anonymity-l7.md) (2026-12-09, not reviewed as a plan) | Fable, Codex: **not reviewed** | — | Frame |
|  | Zether pool: clients | [zether-anonymity-clients](2026-11-30-zether-anonymity-clients.md) | [zether-anonymity-l7](../plans/2026-12-09-zether-anonymity-l7.md) (2026-12-09, not reviewed as a plan) | Fable, Codex: **not reviewed** | — | Frame |
| **Node** (side service) | Core | rules only: [node](../../node/README.md); each spec above has its node part | — | Fable, Codex: **no dedicated review** (round reviews only) | **not audited** | Built (dev) |
|  | PQZ pool and Zether pool | **no spec**: its own round ([ARCH-POS-0035](../../decisions/ARCH-POS-0035.md)) | **no plan yet** | — | — | **Not built** |
| **Verifier service** (side service) | PQZ tokens: the `OFFCHAIN` mode, today's `scaas-pqz-verifier` | [attested-verify](2026-11-06-attested-verify.md) | in [ua-mtx-merge](../plans/2026-11-04-ua-mtx-merge.md) plan (group 3f) | Spec: Fable, Codex (2026-11-06) | **not audited** | Built (dev) |
|  | PQZ tokens and PQZ pool: the lean verifier service | [pqz-verifier-service](2026-11-30-pqz-verifier-service.md) | [pqz-verifier-service](../plans/2026-12-09-pqz-verifier-service.md) (2026-12-09, not reviewed as a plan) | First form: Fable (2026-11-30), Codex R1–R24 (2026-12-01). Lean rewrite: Codex R25–R29 (not clean), Fable R30 (2026-12-01), applied with no further round (owner) | — | **Not built** (today's `scaas-pqz-verifier` only) |
| **Across every layer** | Vectors and `clientkeys`: the one source of bytes for every language | rules only: [vectors README](../../../smartcontracts/vectors/README.md), [signers-clientkeys](../../clients/signers-clientkeys.md); each spec lists its own vectors | — | Fable, Codex: **no dedicated review** | **not audited**: unit `clientkeys-vectors` not run | Built (dev) |
|  | Deploy and the factory catalogue: the same addresses on every chain | [chain-neutral-releases](2026-11-07-chain-neutral-releases.md) | in [ua-mtx-merge](../plans/2026-11-04-ua-mtx-merge.md) plan | Spec: Fable (2026-11-07); Codex **not reviewed** | **not audited** | Built (dev): §2–§4, §4.4, §6.1–§6.4 |
|  | Gas rows: measured per chain, read by the SDK | **no spec**: the rules sit in each component doc | [gas-8037](../plans/2026-11-30-gas-8037.md) (done) | Fable, Codex: **not reviewed** | **not audited** | Built (dev) |
|  | One index of the cross-layer rules | **no spec**: proposal S7 below | — | — | — | — |

**What is missing, in short** (2026-12-14). Merged into `dev`, and `dev` into `main` (PR #92): the Zether pool's L0
(PR #72) and L2 (PR #91), the PQZ pool's L0 and L1 (PR #87). Being built on branches, not merged: the PQZ pool's L2
(`pqz-pool-l2`; Task 25d on `request-kem-hash`), `fndsa512-multi` L0 / L1 (`fndsa-multi-build`), Part A of the public
wraps (`public-wraps-build`; Part B waits for the pool releases). Specs and plans go into `dev` before their build
(owner 2026-12-14): the public wraps spec and plan are in; the Zether pool's L3 plan is not yet (Codex review and fix
round 1 on branch `zether-pool-l3`, fix round 2 in progress); the PQZ pool's L3 plan is in, its Codex review starting.
Both pools have plans through L7 (the L4 to L7 and node plans of 2026-12-09, not reviewed). The pools' L3 and L4
specs were reviewed clean by Fable (2026-12-02); a Codex review of them runs (2026-12-12). Their L5 to L7 are
specified (2026-12-08), not reviewed.

## Specs still to write, L1 to L4

A proposal from the core L0 audit (2026-12-05), not yet ruled: specs that L1 to L4 still lack, listed in layer order
(L1, L2, L4, then across every layer); the order to write them is under "Suggested order". Most of that audit's P2
findings sat where no spec said what the code must do. Written so far: S2, [core-l2](2026-12-05-core-l2.md) (2026-12-05, not yet reviewed).

| # | Proposed spec | Layer | What it settles | Why |
|---|---|---|---|---|
| S1 | Core L1 index | L1 | As the core L0 index: the PQZ and ML-DSA precompiles, gas schedules, start-up id checks, each with its rule id, status, code, pins and reviews | The L1 rules are spread over several docs and specs |
| S2 | Core L2 index | L2 | The same for the PQZ and Zether token contracts. First correct the stale status tags (for example [pq-zero-knowledge](../../contracts/pq-zero-knowledge.md) §9.6) | Reviews and audits of L2 need one entry point |
| S3 | Confidential operation lifecycle with a verdict | L4 | A state machine for one operation: prepare, quote, confirm, sign, verdict request, attach, send, resume, resend, hand-off, path change, crash recovery. For each step: what leaves the device, the commitment point, an expired verdict, which payer nonce | About ten P2 findings of the audit came from this gap |
| S4 | What may leave the device before confirmation | L4 | Widens [CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010) to the review quote: no request that depends on a decryption result before the holder confirms ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)). A `decisions.md` entry, the owner's ruling | The review quote of a successful preview told an RPC the outcome |
| S5 | One verdict wire format for the SDK, the node and the verifier service | Across every layer (verifier service, node, L4) | One fixture file generated from the service; the SDK and the node read it | The SDK and the reference verifier disagreed on both halves of the exchange |
| S6 | Refusal parity of the signers | Across every layer (vectors, L3) | Every "must refuse" vector row records its expected outcome (for example `Input`), and every signer (`ua-rs`, `clientkeys`, the other `ua-*`) asserts it | The JS and Rust signers diverged three times in one audit |
| S7 | Cross-layer index | Across every layer | One page for what spans the layers: the vectors (generator, the readers in every language, the expected outcome of each row), `clientkeys`, deploy and the factory catalogue, gas rows; S5 and S6 become sections of it | Today these rules sit in a README, a component doc and each spec |

### Other gaps, by layer

Supplementary notes beside the specs above; plans and scope questions rather than new specs.

- **L1 verification.**
  - Zether on a chain without the EIP-2537 precompiles: the software path that
    [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md) requires is not stated in one place.
  - PQZ pool L1: the owner's price calibration ran on 2026-12-13 and its prices are installed (PQP-0053); the ragequit
    (op 12) shapes are checked per depositor kind (owner 2026-12-13); the overhead around the verifier is not measured
    (counted 0).
  - Falcon precompile: the contract and deploy side (the L2 plan's Part U; was the Merkle hash plan's Part C) is not built; the caps on the
    precompile path and the per-chain gas rows wait for a measurement on the SCaaS testnet after the owner's reset.
- **L2 contracts.**
  - The Zether pool's L2 is merged (PR #91); the PQZ pool's L2 is being built (branch `pqz-pool-l2`). Codex has read
    only the earlier single-file pool specs, not the per-layer L2 specs.
  - Public wraps: Part A is built on branch `public-wraps-build`, not merged; Part B waits for the pool releases. The
    publish order (PWR-0016) joins two fix rounds and its joined text is not reviewed.
  - Chain families: the pools' contract specs are EVM only; every other family is PLANNED and not surveyed yet. Each
    family aims at Zether, the PQ kinds, PQZ and both pools ([ARCH-POS-0040](../../decisions/ARCH-POS-0040.md), owner
    2026-12-05); a survey per family round decides what fits.
  - Nested `msig` beyond EVM needs a plan.
- **L3 signers.**
  - The other `ua-*`: settled by PQP-0125 and ZAP-0086 (owner kept them on 2026-12-05): every signer wrapper adds the pool
    builders, digests and signing calls and reads the pool vectors; an app reaches them through the SDK's bindings.
  - The pools' L3 plans (2026-12-09) are under Codex review: the Zether pool's in fix round 2 on branch
    `zether-pool-l3`, the PQZ pool's starting.
- **L4 SDK.**
  - The pools' L4 plans (2026-12-09) are not reviewed.
  - [qr-payloads](2026-11-28-qr-payloads.md) is a frame with no plan.
- **Verifier service** (a side service, like the node). The lean
  [pqz-verifier-service](2026-11-30-pqz-verifier-service.md) has no plan and is not built. Today's `scaas-pqz-verifier`
  has no authenticated route (VS-0001, `pqzAuth`). The audit also found VS-0030 and VS-0036 in conflict on who may list rows on
  a public store.
- **Node.** The pools have no node spec ([ARCH-POS-0035](../../decisions/ARCH-POS-0035.md)); the pools' SDK relays through
  the node, so that spec comes before the pools' L4 build.

### Suggested order

The specs follow the layers bottom-up, as everything else does: a layer's specs are written and reviewed clean before
the layer above ([ARCH-POS-0022](../../review.md#ARCH-POS-0022)). The audit's findings that led to them are already being
fixed in code; these specs record the rules for the next change.

| # | Spec | Note |
|---|---|---|
| 1 | S1, core L1 index | |
| 2 | S2, core L2 index | Written: [core-l2](2026-12-05-core-l2.md); the stale status tags corrected first (`5bea8e78a`) |
| 3 | S6, refusal parity of the signers | The L3 part of the vectors |
| 4 | S5 verdict wire format, S3 operation lifecycle, S4 what leaves the device before confirmation | All three are L4; S5 is an input of S3 |
| 5 | S7, cross-layer index | Gathers S5 and S6 last |

Work that is not a spec, kept apart from that order:

- a Codex pass on the pools' per-layer L2 specs (the L2 plans are written);
- a plan for the lean verifier service (the pools' `OFFCHAIN` verification needs it);
- scope for the owner to rule: the pools on the other chain families, pool operations in the other `ua-*`, the pools'
  node spec.

## Every other spec, by subject

One row per spec, oldest first. The plan column links the plan built from it. Status (BUILT, SPECIFIED) lives in the
component docs and `docs/decisions.md`.

Older plans with no spec in this directory (P0 to P6, UA-1 to UA-5, typed signing, code format) are in
[../plans/](../plans/); two roadmaps index them: [p6-roadmap](../plans/2026-10-12-p6-roadmap.md) and
[ua-roadmap](../plans/2026-10-12-ua-roadmap.md).

### Tokens, meta-transactions and the factory

| Spec | Subject | Plan |
|---|---|---|
| [metatx-split-design](2026-10-27-metatx-split-design.md) | Metatx split (variant A), with `mtxPayMeta` / `uaPayMeta` and `MtxRelayFee` | [metatx-split](../plans/2026-10-27-metatx-split.md) |
| [ua-mtx-merge](2026-11-04-ua-mtx-merge.md) | `ua*` / `mtx*` merge: one signed entry per operation, and the base token size for public chains | [ua-mtx-merge](../plans/2026-11-04-ua-mtx-merge.md) |
| [pay-meta-tax](2026-11-05-pay-meta-tax.md) | Payment metadata, free pay lanes and tax on the regulated kinds (group 3e) | in ua-mtx-merge plan |
| [regulated-kinds](2026-11-05-regulated-kinds.md) | Regulated token kinds 8–13: one regulated implementation per kind | in ua-mtx-merge plan |
| [factory-contract-index](2026-11-07-factory-contract-index.md) | `OpenFactory`: an on-chain index of every contract it creates | in ua-mtx-merge plan |
| [service-pull](2026-11-09-service-pull.md) | Service pull: the signed, contract-bound pull that replaces `approve` | in ua-mtx-merge plan |
| [t66b-library-organisation](2026-11-09-t66b-library-organisation.md) | T66b: the library organisation and the 60 M fit (registry pair, body modules) | in ua-mtx-merge plan |
| [admin-not-owner](2026-11-10-admin-not-owner.md) | Admin, not owner: the factory's record, UA admins, one name on every contract (round 3r) | — |
| [token-lists](2026-11-10-token-lists.md) | KYC, allow list, deny list (round 3s) | — |
| [wrap-limits](2026-11-10-wrap-limits.md) | Wrap and unwrap limits on the wrapped kinds | — |
| [rescue-vault](2026-11-12-rescue-vault.md) | RescueVault: the dev rescue destination becomes a two-role contract wallet | — |
| [burner-wrap-caps](2026-11-13-burner-wrap-caps.md) | Role `BURNER` (3zb) and wrapped supply caps (3zc) | — |

### DEX

| Spec | Subject | Plan |
|---|---|---|
| [dex-round-design](2026-10-30-dex-round-design.md) | DEX round (EVM): no minimum-fill floor, four matching modes, `mtxHybrid`, `mtxExchangeBatch` | [dex-round](../plans/2026-10-30-dex-round.md) |
| [dex-liquidity](2026-11-10-dex-liquidity.md) | DEX liquidity: signed `LiquidityOrder`s against AMM pools through `SCaaSDex` | — |

### Governance

| Spec | Subject | Plan |
|---|---|---|
| [governance](2026-11-02-governance.md) | `GovernanceBase`, the grant record, the router, the enum, hybrid underlying, the receiver check | [governance](../plans/2026-11-03-governance.md) |
| [governance-ua-identity](2026-11-04-governance-ua-identity.md) | Governance: identity by UA | in governance plan |

### Chain families and chain identity

| Spec | Subject | Plan |
|---|---|---|
| [near-algorand-design](2026-10-28-near-algorand-design.md) | NEAR and Algorand family bring-up | [near-algorand](../plans/2026-10-28-near-algorand.md) |
| [ua-soroban-design](2026-10-30-ua-soroban-design.md) | Soroban UA base (UA-Soroban) and the Soroban registry of UA-8 step 2 | [ua-soroban](../plans/2026-10-30-ua-soroban.md) |
| [avax-polkadot-arweave](2026-11-21-avax-polkadot-arweave.md) | Avalanche and Polkadot EVMs, an Avalanche message store, Arweave for encrypted files | [avax-polkadot-arweave](../plans/2026-11-21-avax-polkadot-arweave.md) |
| [chain-uid-derived](2026-12-02-chain-uid-derived.md) | `chain_uid` derived from the genesis hash and the chain id | [chain-uid-derived](../plans/2026-12-02-chain-uid-derived.md) |
| [ua-icp-design](2026-12-03-ua-icp-design.md) | Internet Computer (ICP): the UA base and the token family (`ua-icp`) | — |
