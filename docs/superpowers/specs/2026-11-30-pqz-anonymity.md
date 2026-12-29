# PQZ anonymity: a design modelled on Privacy Pools for PQZ tokens — overview

**Status:** SPECIFIED, except what the layer table of §0 marks BUILT (as of 2026-12-19): L0, L1 with its calibration
(PQP-0053), L2's EVM contracts (branch `pqz-pool-l2`) and the vectors' rows those layers read (PQP-0119); the code is
named in the layers' specs. Not done: L2's remaining runs on a chain with the precompile (the L2 plan's list), every
layer from L3 up. The spike the design rests on is
research code, **UNAUDITED**, and so is every relation, hash and statement below, built or not. Written 2026-11-30 on
branch `pqz-anonymity` from the owner's rulings in
[ARCH-POS-0031](../../decisions/ARCH-POS-0031.md) and its Change of 2026-11-30 (layout L3, `n2304-kmax4096` the design set,
the payment KEM record space, the verification paths), ARCH-POS-0033 on branch `gas-8037` (gas under EIP-8037,
`PqzAuth.proofHash`), CTR-PQZ-0081 and the verifier-service spec on branch `verifier-service` (its C14, C15, VS-0003; its former VS-0071 and VS-0072 are
this spec's PQP-0102 and PQP-0103), the research notes
[2026-11-28-pqz-anonymity.md](../../research/2026-11-28-pqz-anonymity.md) (the relations,
§4.7 the inputs from state) and [2026-11-30-pqz-pool-hash.md](../../research/2026-11-30-pqz-pool-hash.md) (the hash), the
spike `pqz-core/research/pool-spike/` with its runs, and its review (areas F, A, E; every row resolved). Revised the same
day in the fix round of this spec's own review (areas F, A, E) and of the hash's Codex review, on the owner's answers
in ARCH-POS-0031's Change ("PQZ pool spec review answers", "the pool hash's review"); review ids below without a prefix
are that round's (`F-n`, `A-n`, `E-n`; the hash review's `CF-n`). Revised again after Fable's re-review (`R-n`: the
`LINEAGE` nullifier `C_10(ρ, nk)`, the delivery anchor, step A's credit checks, the scan of pending deposits) and the
owner's answers to Q5–Q7 (ARCH-POS-0031 Change, "PQZ pool spec, after its fix round and Fable's re-review"). Revised
again after Codex's review of the whole spec (`ALL-n`: the payment request bound to its pool, the auditor's reads of
the link and of the sink, nothing paid before the link, the full tree, ordered pages, the gas rows) and the owner's
Q6 ruling (a linked hidden withdraw is three transactions). Revised again after Codex's re-review (`RR-n`: every
committed fee bounded at the first spend, the sink check by the auditor leg actually present, a passed line's sink
evidence, the terminal `CREATOR` memo, dependent node jobs, full spend-log keys, position-ordered blob reads, the
association scan, the payout seed over the actual keys, the creator's traversal, group custody, the verifier fee per
entry, continuations priced before the first spend, the ledger, the sparse tree's state budget, unavailable history,
the generator check) and two owner rulings of 2026-11-30 (§18 Q8 = (a): a deferred payout rechecks its receiver at
payout; no on-chain repair of a delivery record, `mtxPoolDeliver` dropped). Revised again after Codex's second
re-review (`R2-n`: step 2 priced before step 1, the payout's parent seed through the guarded sealer, the link proof
checked before its fee-deferred parent is sent, a resend to the request's custody version, key reads per scanned page,
the exported link proof with its context, the assembled verifier authorization, op 1's current ABI rows, the completion
log, the study's generator claim) and the owner's §18 Q9 answer (a), stated throughout. Revised again after Codex's
third re-review (`R3-n`: continuations priced at the verifier's maximum proof length, the link checked against the
projected parent record, the payout-key bundle, cache binding, op-14 restore from current state, the encoded verdict
shape, verdict renewal) and fourth (`R4-n`: the verifier's key checks before a fee-deferred parent, the registry's key
hashes in the bundle, the bundle from the issuer's own record and for every destination, the active auditor's key on
the common schedule, admissible signing lists, a WebAuthn member counted at VS-0034's 64 KiB (no descriptor; review P-R2-3), request authorization for
renewal, the ABI padding per set) and fifth (`R5-n`: the signing lists of the ordinary `requireAuthorized` check, the
node's cached key checks bound to the registration evidence and the checkpoint, renewal authority by request class, a
job-API route that attaches a fresh request authorization to a waiting job, the result transport's fit before a
signer is counted, the payout-key bundle only on a request offering a hidden PQZ-account payout). Revised 2026-12-02 for the owner's watch-only ruling (§1 ruling 17: three key tiers, option O4 of the watch-only research note). Docs only: no build
plan.
**PQZ ≠ Zether:** this is PQZ anonymity; Zether anonymity is a separate design with its own spec on branch
`zether-anonymity`, and nothing here applies to it.

Rule ids `PQP-<n>` are this spec's. Figures: **[measured]** the spike's runs (`pqz-core/research/pool-spike/runs/`,
file named), forge 1.9.0 `isolate = true`; **[computed]** a formula over measured inputs; **[estimate]** a figure from
stated assumptions. Every precompile price is the `R_REG` PQZH row (3,322,000 gas) until the one calibration: an
estimate for these circuits. A point the rulings do not settle is a **controller call** (§17); questions for the owner
are §18.

**Split by layer** (owner 2026-12-01): this file is the overview; each layer has a file of its own, built and reviewed
on its own, bottom-up (PQP-0107). Rule ids and section numbers are unchanged across the files; a section split between
files keeps its number in each, and `§n` names the section in the file §0's table gives. "Pool" below names the on-chain
objects of the token property (`pqzPool`, its entries, state and views), not the feature.

## 0. Layer coverage and build order (SPECIFIED)

<a id="PQP-0107"></a>**PQP-0107 — Layers, their files and the build order** (owner 2026-12-01,
[ARCH-POS-0022](../../review.md#ARCH-POS-0022)'s layer coverage, its layer order corrected the same day: the mathematics is
below the contract). Every layer the design reaches has its file, or its PLANNED reason in the table below; each layer
file opens with its interface to the layer below and what it offers the layer above. **Layers, bottom-up:** L0 core
mathematics (`pqz-core`: `pqzh`'s relations and circuits, `stmt`'s statement builder, the transcripts, the hash
constants, prove and verify, the vectors); L1 verification (the chain-side precompile `pqz-core/nethermind` through
`pqz-ffi` for `PRECOMPILE`, the verifier service for `OFFCHAIN`, both over L0's verify); L2 the contract; L3 `ua-rs`
and the other signers; L4 the SDK; L5 the app cores; L6 the CLI and the bindings; L7 the clients; the node a side service.
**Build order (b)** (owner 2026-12-01, replacing (a)): each layer built once the layer below is merged and reviewed
clean, and none while its file is missing: L0, then L1 (its exit gate the price calibration, PQP-0053, scheduled by the owner), then the contract with its
proof-carrying tests from the start,
then `ua-rs`, the SDK, the app cores, the CLI and bindings, the clients. The GovernanceRouter's exclusion op ([CTR-GOV-0034](../../decisions/CTR-GOV-0034.md))
lands before or with the contract layer. The node and the verifier service are each built in its own round against its
own spec ([ARCH-POS-0035](../../decisions/ARCH-POS-0035.md)); the vectors (PQP-0119) and operations (PQP-0120) cross every
layer.

**The layers** (one picture, one table; colours by spec status, the second line the review status):

```mermaid
flowchart BT
    X["`Cross-layer: vectors + clientkeys (PQP-0119); operations: deploy, catalogue, gas rows (PQP-0120)
    not reviewed`"]
    L0["`L0 core mathematics: -core.md
    round 1 fixed, re-review pending`"]
    L1["`L1 verification, precompile: -verify.md
    round 1 fixed, re-review pending`"]
    VS["`Verifier service (OFFCHAIN), a side service: its own spec
    reviewed R1 to R30`"]
    L2["`L2 contract: -contract.md
    round 1 fixed, re-review pending`"]
    L3["`L3 ua-rs: -ua-rs.md
    not reviewed`"]
    L4["`L4 SDK: -sdk.md
    not reviewed`"]
    L5["`L5 app cores: -app.md
    not reviewed`"]
    L6["`L6 CLI and bindings: -cli-bindings.md
    not reviewed`"]
    L7["`L7 clients: -clients.md
    not reviewed`"]
    N["`node, side service: node spec and section 19
    reviewed in its own round`"]
    L1 -->|built on| L0
    VS -->|built on| L0
    L2 -->|built on| L1
    L2 -.->|OFFCHAIN verdicts| VS
    L3 -->|built on| L2
    L4 -->|built on| L3
    L5 -->|built on| L4
    L6 -->|built on| L4
    L7 -->|built on| L6
    N -.->|relays to| L2
    X -.- L0 & L1 & L2 & L3 & L4 & L5 & L6 & L7
    subgraph Legend
        S1[SPECIFIED]
        S2[FRAME]
        S3[PLANNED]
    end
    classDef specified fill:#d8f0dc,stroke:#2e7d32,color:#000
    classDef frame fill:#fff3c4,stroke:#b58900,color:#000
    classDef planned fill:#f6d5d5,stroke:#b71c1c,color:#000
    class L0,L1,VS,L2,L3,L4,N,X,S1 specified
    class L5,L6,L7,S2 frame
    class S3 planned
```

| Layer | File | Sections, rule ids | Spec status | Depends on | Build when | Review status |
|---|---|---|---|---|---|---|
| L0 core mathematics (`pqz-core`) | [core](2026-11-30-pqz-anonymity-core.md) | §5, §7, §8 part, §25: PQP-0010 … PQP-0012, PQP-0040, PQP-0041, PQP-0052, PQP-0111 | BUILT, per section in the core spec; SPECIFIED: PQP-0011's tier handles, the byte witness for C and wasm32 and a wallet module that calls the wasm32 pool prover (the L0/L1 plan's controller call 38); PQP-0012 PLANNED | — | first | round 1 fixed, re-review pending |
| L1 verification: the precompile (`PRECOMPILE`) | [verify](2026-11-30-pqz-anonymity-verify.md) | §8: PQP-0050, PQP-0051, PQP-0053, PQP-0054 | BUILT: PQP-0050, PQP-0051, PQP-0054 (the Merkle hash op 13; library and plugin) and PQP-0053's prices (calibrated in the owner's run of 2026-12-13 and installed as schedule 1 of `pqz-core/nethermind/chain/engine-pqz.json`), with the ragequit (op 12) shapes checked per depositor kind (owner 2026-12-13) | L0 (`pqz-ffi` verify, ids) | L0 merged | round 1 fixed, re-review pending |
| Verifier service (`OFFCHAIN`), a side service ([ARCH-POS-0039](../../decisions/ARCH-POS-0039.md)) | [verifier-service spec](2026-11-30-pqz-verifier-service.md); §19 here | PQP-0062, PQP-0063, PQP-0095 (D-V rows) | SPECIFIED, in its own spec (ARCH-POS-0035) | L0 (`pqz-offchain`) | its own round | spec reviewed (R1 … R30, PR #44) |
| L2 contract: EVM | [contract](2026-11-30-pqz-anonymity-contract.md) | §3, §4, §6, §9, §10, §11, §14 part, §23, §24: PQP-0001 … PQP-0009, PQP-0020 … PQP-0042, PQP-0060, PQP-0061, PQP-0070, PQP-0071, PQP-0080, PQP-0081, PQP-0108 … PQP-0110, PQP-0124 | BUILT on branch `pqz-pool-l2`, UNAUDITED ([pq-zero-knowledge.md §9.9](../../contracts/pq-zero-knowledge.md#pqz-pool) names code and tests); owed: the runs on a chain with the precompile the L2 plan lists | L1, L0; the router op of [CTR-GOV-0034](../../decisions/CTR-GOV-0034.md) | L1 merged, the router op with it | round 1 fixed (`4bf32d340`), re-review pending |
| L2 contract: other families | [PQP-0108](2026-11-30-pqz-anonymity-contract.md#PQP-0108) | PQP-0108 | PLANNED: no PQZ kind outside EVM yet; each family's PQZ round, every family aiming at the PQZ kinds and this pool ([ARCH-POS-0040](../../decisions/ARCH-POS-0040.md)) | — | that round | — |
| L3 `ua-rs` and the other signers | [ua-rs](2026-11-30-pqz-anonymity-ua-rs.md) | §9 part, §14 part, §26: PQP-0064, PQP-0090, PQP-0112 … PQP-0115, PQP-0126 | BUILT on branch `pqz-pool-l3-build` (L3 plan Tasks 1-25), UNAUDITED | L2 (structs, purposes), L0 (prove) | L2 merged | the review of Tasks 14-26 (L3 plan Task 26) pending |
| L4 SDK | [sdk](2026-11-30-pqz-anonymity-sdk.md) | §10 part, §14 part, §20, §27: PQP-0091 … PQP-0093, PQP-0096 … PQP-0105, PQP-0116 … PQP-0118 | SPECIFIED | L3, L2 (views), node, verifier service | L3 merged | Codex review 2026-12-12 (areas A to E): fixed, three owner questions open |
| L5 app cores | [app](2026-11-30-pqz-anonymity-app.md) | §28 part: PQP-0121, PQP-0138, PQP-0139, PQP-0141 | §28.3's test BUILT (2026-12-27, branch `pools-l5`), the rest SPECIFIED (2026-12-08); [request transport](2026-11-30-pqz-anonymity-app.md#PQP-0121) SPECIFIED (2026-12-16) | L4 | L4 merged | not reviewed |
| L6 CLI and bindings | [cli-bindings](2026-11-30-pqz-anonymity-cli-bindings.md) | §28 part: PQP-0122, PQP-0125 | BUILT, UNAUDITED, in `dev` since pull request 226 (2026-12-29), but for what its status line names; open points listed | L4 | L4 merged | not reviewed |
| L7 clients (scaas-app, TUI) | [clients](2026-11-30-pqz-anonymity-clients.md) | §28 part: PQP-0123 | SPECIFIED (2026-12-08; the frame's rules, open points listed) | L6, L3 (display) | L6 merged | not reviewed |
| node (side service) | [node](2026-12-08-pqz-anonymity-node.md) (PQP-0127 … PQP-0137, 2026-12-08, not reviewed; PQP-0169, owner 2026-12-13; PQP-0170, controller call 2026-12-13); §19 here; [NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030) … NODE-JOB-0036, [NODE-STO-0011](../../node/store.md#NODE-STO-0011) | PQP-0094, PQP-0095 (D-N rows), PQP-0106 | SPECIFIED in the node spec; PQP-0106 OPEN | L2 | its own round | reviewed in its own round; PQP-0106 not reviewed |
| cross-layer: vectors + `clientkeys` | §15 here | PQP-0119 | BUILT for L0 and L1: the rows of `smartcontracts/vectors/pqz-pool/<set>/` at the three sets with a pool (the hash; `π`, `pk_pool` and the labels; the typehashes, every `ctx`, the folded `memoHash`, step 1; the note words and ciphertexts; statements, proofs, `max_proof_len`, the self-test pairs and digest; their negatives), their generators and the readers `pqzh`, `pqz-stmt`, `pqz-ffi`, `pqz-offchain`, the plugin, forge (the hash), `clientkeys`, `pqz_kat.py`. SPECIFIED: every other row (PQP-0090's seed derivations, the view-key wire forms, the registration calldata, deliveries, creator memos, payment requests) and every reader from L2 up (`ua-rs`, every `ua-*`, the SDK, the node, the verifier service) | every layer | with each layer | not reviewed |
| cross-layer: operations (deploy, catalogue, gas rows) | §22 here | PQP-0120 | SPECIFIED | every layer | with each layer | not reviewed |

## 1. Rulings this spec follows (owner; not reopened)

From ARCH-POS-0031 (2026-11-29), its Change (2026-11-30) and the coordinator's relays of 2026-11-30:

1. The pool is a **token property fixed at creation** on the PQZ kinds; PQZ and Zether anonymity designs stay separate designs.
2. **Hidden amounts from the start.** The hidden deposit is **two transactions, one SDK operation**: step 1 an ordinary
   op 1 to the pool sink whose `pqzAuth` binds a **hiding commitment `c = H(β ‖ p)`** of the new leaf, step 2
   `R_NOTE_IN` with **no signature** (anyone may send it), its label from state; step 2 refers to the step-1 credit and
   consumes it once; the credit never expires and is recovered from the seed and the chain. The **hidden withdraw ships
   in the same release**: one transaction at `n2304-kmax4096` (the merged circuit), two at `n2560-kmax16384` (step A +
   step B) and with the auditor link.
3. **Public deposits are an option, off by default:** fixed denominations, a list set at creation; no variable public
   amount.
4. **Withdraw authority is the zero-knowledge proof of the spend secret alone** (no UA signature; owner 2026-12-02,
   ruling 17's Q2, was "of `nk`"); the context word binds
   recipient, amount, relayer and fee; the recipient is any UA or address. Deposits (the public deposit, the hidden
   deposit's step 1) and ragequit are signed by the depositor UA, which must be a [CTR-PQZ-0012](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0012) holder
   (`UAPqzHolder`); the signature is checked on the UA's path ([CTR-UA-0023](../../contracts/accounts.md#CTR-UA-0023)).
5. **Ragequit, a creation option with two values.** Default `LINEAGE`: a withdraw's change note keeps the spender as
   owner (`owner2 = a`); a deposit made for another owner has no ragequit (a stated limit; on a ragequit by the
   depositor alone: the note's owner and the depositor can ragequit together, PQP-0032, controller call 127). Option `CREATOR`: the
   depositor may also ragequit a note it created for another owner, with its signature and the opening, without the
   owner's `nk`; the nullifier comes from the creator's per-note secret with the leaf index and the per-pool constant,
   so a ragequit and a withdraw of one note publish one nullifier; a note may be passed on once only, so every note
   stays ragequittable by its depositor.
6. **Pool sink:** a key expanded from a public seed, no known secret, never rolled or spent, its credits in state; not
   a UA.
7. **Auditor link** (deposit ↔ withdraw, encrypted to the auditor key and proven): an option, off by default; with it
   on, the payout is released only by the link transaction, so the link cannot be skipped: a public withdraw is two
   transactions, a hidden withdraw three (step A, the link, step B; the link inside step B would be ≈ 18 M, over 2^24)
   (2026-11-30, §18 Q6).
8. **Delivery records in contract state**, wrapped to the recipient's **payment KEM key** in its own registry record
   space (a registry release), one key per family (`pqz-pool` here), each with its own version and rotation, derived
   on its own seed path; the delivery KDF carries the family label; ML-KEM-1024 + X25519 runs in clients only; a record
   the recipient cannot open is the payer's to resend (the note stays in the pool), and the SDK shows it. **No on-chain
   repair** (owner 2026-11-30, the Zether anonymity spec's rule for the shared record): the resend reaches the payee off chain,
   is validated against its scanned pages and kept in its vault, outside seed-only recovery; there is no
   `mtxPoolDeliver` (PQP-0039, PQP-0092).
9. **Regulated kinds 12 / 13** may take the property, in any association mode (owner 2026-12-01; this changes the
   earlier "`CHAIN_DERIVED` mandatory"; `CHAIN_DERIVED` requires `ragequitMode = CREATOR`, PQP-0002). `FORCE` does not reach value in
   the pool (an accepted risk). The issuer excludes a label by a governance call with a non-zero `ref`; ragequit stays
   open; a frozen depositor ragequits to its own account, where the value stays frozen. **Neither `PAUSE` nor `FREEZE`
   is required** on a pool token: without `FREEZE` the token has no exclusion; without `PAUSE` an exclusion can be
   delayed (stated limits, PQP-0071).
10. **Tree depth 32, the last 30 roots accepted.** The association-set provider is optional, off by default.
11. **Hash:** an algebraic hash over `F_q` (S-box `x^3`), both external-matrix variants a creation option, the Cauchy
    MDS variant the default; the inputs that would absorb two sponge blocks (the precommitment, the `LINEAGE`
    nullifier) use the one-permutation compression with its own domain tag. Its pre-spec review is the AI review
    (Fable's and Codex's); an external cryptanalysis review is a gate before `scaas-mainnet` only. The SIS hash is a
    precompile op a chain switches on or off; off wherever the 2^24 cap applies (the SCaaS testnet included).
12. **Layout L3** for every relation with encryption groups, at every set. `n2304-kmax4096` is the design set; the
    other PQZH sets serve customers who ask; `n2816-kmax65536` has no pool.
13. **Verification paths:** every pool proof is PQZH, on the PQZ precompile (`PRECOMPILE`) or by the verifier UA's
    verdict (`OFFCHAIN`, threat T27 accepted); the precompile gains the relations through `pqz-ffi` / `stmt`,
    `scaas-pqz-verifier` gains them for `OFFCHAIN` pool tokens. The public deposit, the tree, the root window, the
    nullifier set, the association roots and the delivery records need no proof.
14. **The 2^24 cap stays** on the SCaaS testnet (EIP-7825); regular gas against the cap, regular + state against the
    block (ARCH-POS-0033).
15. **Never lose ciphertext; never a decryption oracle** (ARCH-POS-0013).
16. **A deferred payout rechecks its receiver at payout** (owner 2026-11-30, §18 Q8 = (a)): a payout the link or step B
    pays runs CTR-AS-0007 (no exception) when it lands; a refused receiver makes it revert with nothing consumed until the
    receiver is allowed again or frozen; an issuer that never acts holds the payout (accepted).
17. **Watch-only: three key tiers** (owner 2026-12-02, ARCH-POS-0031 Change; option O4 of
    [2026-12-02-pool-watch-only.md](../../research/2026-12-02-pool-watch-only.md)): an **incoming view key** (sees the
    notes delivered to the UA's addresses, issues payment requests; under `LINEAGE` it sees no spend), a **full view
    key** (also every spend, change and hidden amount; cannot withdraw) and the **spend key** (withdraw authority)
    (read with controller call 118 and the owner's option a of 2026-12-02: each tier's material is PQP-0011's; any
    inference from it plus public chain data and the deliveries and openings it can decrypt is possible, and the spec
    claims nothing further). The key chain `ask →
    ak → o → a_k` (PQP-0011) adds two permutations to ops 9, 10 and the `C0` ragequit (§7.3, §7.6 of the core); the
    tiers, their derivations and the export are PQP-0090 and PQP-0126; the SDK's scans by tier PQP-0117. The owner's
    answers to the note's questions, as proposed: (Q2) ruling 4 reads "the proof of the spend secret"; (Q3) one PQZ view
    key covers every pool of the UA (an address carries no pool); (Q4) a view key never re-proves a pending step B or
    link, only the spend key proves (`ρ_w`, `ρ_l` and the link seed stay on the spend branch, PQP-0090); (Q5) no change to
    CTR-PQZ-0019's derivation: a view key does not see an own hidden deposit's amount beyond what the chain gives; (Q6)
    no key version in the view branch; (Q7) no proof-based per-note disclosure. **Our chains use `n2304-kmax4096`;**
    `n2560-kmax16384` is for customer chains, where the hidden ragequit with an opening-token EOA verdict or an
    `OFFCHAIN` `mldsa65` verdict keeps ≈ 0.05 M under 2^24 after the chain (≈ 0.15 M before) [estimate, the note §6;
    recomputed 2026-12-07 with the packed wire form and the counted ABI, per shape in the contract layer's
    [table](2026-11-30-pqz-anonymity-contract.md#ragequit-n2560): Cauchy `LINEAGE` 23,656 and 25,704 under in those two
    shapes (two openings with an EOA verdict; no opening with an `mldsa65` verdict); Poseidon2 `LINEAGE` over in both;
    two openings with an `mldsa65` verdict over with either matrix]: a stated limit for customer chains, not a
    blocker. **Under `CREATOR` the incoming key sees the received lines** (owner 2026-12-02, a stated
    limit, no mechanism; review F-1):
    it carries the payment KEM seeds, so it opens each delivery and holds each received note's `ρ`, which under
    `CREATOR` gives the note's nullifier, its change secret `ρ′ = H_8(ρ)` and the change pad (PQP-0033); the key so sees
    the spends, change values and hidden amounts of every line the UA received, to the line's end (the creator's view);
    only the UA's own deposits stay hidden from it (read with call 118 and option a, as above). A note delivered with
    `β = 0` has a free `ρ′` on its kept change (PQP-0033), and the SDK's scan reports such a delivery as unpassed
    (PQP-0117; controller call 110, Codex L0 C-2); read with controller call 141, §12's known-disclosures list states each
    case as an unconditional upper bound (Codex T-4, U-7; Fable F11-2, controller call 154). The key's capabilities are its handle's (PQP-0126):
    `o` and the address seed issue addresses, the KEM seeds open deliveries, and the spend key's `ask` is the spend
    secret no withdraw is proved without (controller call 112, Codex L0 C-4; read with call 118: a view key's refusal
    to prove is the API's, and a `C1` ragequit proof needs only a note's opening). **Per-version incoming keys** (owner 2026-12-02, option 1 of
    review Z-1; owner: yes): `d_k` (`k ≥ 1`) derives from `ivkSeed_v`, the incoming branch of the payment KEM version
    the address is issued under, and the payment KEM keys from one root per UA (ZAP-0054's path); so two incoming keys:
    the shared one (the root `ivkSeed` and the KEM root: every version, so every pool on every chain, later ones
    included; Q3's one key over every pool stays as this key) and a per-version one (`ivkSeed_v` and that version's
    KEM seed: only the pools that use it). A per-pool key is the user's choice: the wallet dedicates a payment KEM
    version to the pool (one `setPaymentKemKey`) and issues that pool's requests under it (PQP-0126); otherwise every
    pool shares a version. The registry shows how many versions a UA has, never which pool uses which, except through
    a published request, which names its token and version (review R3-X-4). No circuit,
    contract or delivery-record change. **Late dedication** (owner 2026-12-02; owner: yes; a stated limit): when the
    wallet dedicates a payment KEM version to a pool that has already received under the shared version, the
    per-version key sees the pool's deliveries only from the dedication onward (the earlier ones stay under the shared
    version; to show them the user also hands over that version's key, which opens every other pool on it); payment
    requests already issued for the pool under the shared version stay usable (a request has no expiry or
    fixed amount and the payer reads no registry state for it) and are delivered under it, so the user re-issues a request under
    the dedicated version to each payer; from the dedication the wallet issues no new request for the pool under the
    shared version. No funds risk: the spend key and the root view keys see every version. The export display shows
    the dedication point (block) and names the earlier version that still covers the pool's history. The wallet's
    default: dedicate at the pool's first payment request when the user wants a per-pool key (PQP-0126, PQP-0114).
    **Published payment requests; controller call 64 restated** (owner 2026-12-02; owner: yes; both designs): a lookup
    by the payer is not a privacy defect (a wallet may read many UAs' receiving data, cache it and spread its reads
    over its ARCH-POS-0015 node list; a read proves no payment), so the payer reads nothing secret keyed by the payee (no
    secret key material; nothing of the payee is secret on chain) and may read public data keyed by the payee (the
    public `kemPk`, a published request, registry records). Optionally a UA publishes in the registry, beside the
    payment KEM record, the full `kemPk` once per version (the record already stores it) and per token a request
    `(token, kemVersion, k, a_k)`, one transaction each, so a payer pays with the payee's UA alone (ZAP-0054's
    `setPaymentRequest`, PQP-0080); an off-chain request can be shared publicly and
    reused without expiry. See [QR §3](2026-11-28-qr-payloads.md#payment-requests) for suggested amounts.
    With per-version keys, a payment through a published request falls under its version. A separate receiving
    channel uses its own dedicated version. No
    circuit or delivery-record change. **The published request may name its key** (owner 2026-12-13; owner: yes;
    both designs; Codex L3L4 review): `UAPaymentRequestRecord` gains an optional `kemPkHash`; non-zero, the payer by
    UA accepts only the key record whose key hashes to it; zero keeps the earlier behaviour with a stated limit for
    group UAs only; nothing obliges a UA to fill it. One definition:
    [ZAP-0054](2026-11-30-zether-anonymity-contract.md#request-kem-hash).
    **Payment KEM at UA registration** (owner 2026-12-02; owner: yes; both designs; with the owner's correction of
    the same day): the shared payment KEM version (version 1 of family 1, the Zether pool, and of family 2, the PQZ
    pool) is registered with the UA, as the confidential-balance key is: an optional attribute of `register`'s `attrs`
    (`paymentKems`), checked as `setPaymentKemKey` (the same typed record and signature, write-once, the version
    list), outside the PoP; the SDK's auto-split moves it into a following `setPaymentKemKey` when the registration
    would pass ARCH-POS-0033's share of the block gas limit (cited here without a figure: the figure follows
    ARCH-POS-0033 once branch `register-split-66` merges; review R5-X-4). Only for anonymity: the record serves pool tokens only, and it is per UA and
    family, never per token. Private receiving is on by default: the wallet registers both families at registration,
    whatever tokens the chain has; the user may switch it off. A UA registered without it (a UA registered from a registration blob among them, controller call 108), or an older UA, registers at its first receive (first request or publication). Dedicated versions stay `*_publish_kem` on the user's
    choice; per-token published requests stay `setPaymentRequest` (ZAP-0054, PQP-0080, PQP-0112, PQP-0114, PQP-0116).
    **The Merkle hash op, the frontier and the wire form** (owner 2026-12-07; owner: yes; [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change of 2026-12-07): the pool
    trees' hashes are computed by one precompile op, `OP_POOL_MERKLE_HASH`, with the token's hash, both matrices,
    in two modes: `APPEND` for every frontier insert and `PATH` for the association tree's stored-node write and
    the exclusion; the op hashes only and the contract writes all state, the Solidity hash staying as the software
    path with the same storage (the verify layer's
    [PQP-0054](2026-11-30-pqz-anonymity-verify.md#PQP-0054), the contract layer's PQP-0007); an insert writes only the
    frontier node at the lowest zero bit of its index, and a frontier entry is current only at a set bit of the next
    index (PQP-0007); a pool entry's output ciphertext travels in the token's stored form, as named fields, the token
    rebuilding the `be8` statement, so no relation, statement layout or pool id moves, and of the statements only the
    link's changes, in its `ctx` (the contract layer's PQP-0027); the
    Poseidon2 matrix stays a creation option; the two-step hidden withdraw stays the fallback form and
    `poolWithdrawForm()`'s conditions are unchanged (PQP-0003's re-evaluation, the contract layer's §10.1 with the
    figures and the open items).

## 2. Scope (SPECIFIED)

In: the property and its options (§3), state (§4), the hash and the note (§5), every entry with named parameters,
checks in order and errors (§6), each relation's statement (§7), the precompile and `OFFCHAIN` paths (§8, §9), gas
(§10), regulated kinds (§11), security and privacy (§12, §13), SDK / node / wallet duties (§14), vectors (§15). Out: a
build plan; the SIS-hash relations (PLANNED, PQP-0012); Zether anonymity; non-EVM families (only EVM has PQZ tokens
today; each family takes these rules in its own round, PLANNED: [PQP-0108](2026-11-30-pqz-anonymity-contract.md#PQP-0108)).

Existing rules this spec changes when built (each needs its component-doc text then): `ConfidentialConfig`
(PQP-0001); [CTR-PQZ-0007](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0007) and the credit path (a credit to the sink is a
sink record, not a pending slot, PQP-0005; op 1's opening writer, whose `openingTo` the sink leaves empty, PQP-0020);
[CTR-PQZ-0029](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0029) (a pool entry's
verdict carries the pool's PQZH id, PQP-0061); [CTR-PQZ-0030](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0030) (the
verifier's sink-key check, PQP-0062); [CTR-PQZ-0021](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0021) /
[CTR-PQZ-0022](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0022) (new entries, relay allow-lists); the precompile table of
§9.1 there (ops 8–12, 14 and 15, PQP-0050; op 13, PQP-0054); `accounts.md` (the payment KEM record space, PQP-0080); the verifier-service
spec's op map (VS-0003, PQP-0063) and its `poolNoteIn` authentication (a `requestSig`, no `poolAuth`); `TokenConfig`'s
encoding for every kind (a factory catalogue release; the field order of PQP-0001 with the node's `typed.rs` STRUCTS row,
`ua-rs`'s create-token `initArgs` builder, the SDK's create-token builder and the create-token vectors, review X-4);
`typed_ops.json`, `selector_audit/`, `mtxSelectors` / `_uaAllowed` and the
node's allow-lists (PQP-0094); the `LinkClosure` release pins of the linked libraries (PQP-0004). Size (A-21): about 12
entries and 15 views on the PQZ kinds (no contract is above 64 KiB since the body-module split; the size gate's
ratchet holds; review A-9), and two hash libraries per set; the libraries' and the token face's bytecode are measured
before a plan is written, against the 131,072 B ceiling, linked libraries first (ARCH-POS-0029). (Clarification
2026-12-06, owner: Task 1 of the L2 plan, a sketch of the faces and libraries that stops with its numbers before any
pool logic, is accepted as that measurement.)

## 12. Security (SPECIFIED)

- **Soundness** rests on Ligero (PQZH, proven regime, 127.40 bits at the design set [computed]), the hash (8-word
  digests: collisions 2^183 classical, ≈ 2^122 quantum generic at the design set, 2^168 / 2^112 at `n2048-kmax1024`;
  preimages of one-block inputs ≈ 2^183 quantum; hash note §3.3 per use; algebraic margin argued in the hash note and
  reviewed by AI, an external review before `scaas-mainnet`), the MLWE / Module-SIS assumptions of PQZ for the encryption
  groups and the sink binding (§7.2), Keccak (statement and auth digests, `memoHash`, Fiat–Shamir), the pseudorandomness
  of the permutation with a secret 8-word input (`p`, the nullifiers, `c`, `c_w`, the `H_8` chain, the value pad), and,
  on `OFFCHAIN`, the verifier UA (T27). The one-block preimage figures assume a secret drawn from the whole 8-word
  domain; a wallet's `ask`, `nk`, `d_k`, `ρ` and pads come from `poolSeed` and its view branches through HKDF-SHA256 (PQP-0090), so recovering them end to end
  is a search over the seed, at most ≈ 2^256 classical and ≈ 2^128 quantum (Grover), each candidate checkable against
  a public address or nullifier, and lower for a seed of less entropy (Codex ALL-24; hash note §3.3).
- **Conservation:** `amount + fee + v′ = v` (step A: `w + fee + feeB + v′ = v`; with the link `feeL` beside them) per
  spend, its carry ranging over the number of addends (§7.3, Codex ALL-19), nullifiers once (a withdraw and a ragequit
  share one set), so the pool cannot pay out more than was deposited unless a proof is forged; `_poolMove` reverts on an
  insufficient `SHIELD_POOL` balance as a backstop; the ledger of PQP-0009 (pending credits and committed, unpaid payouts
  counted) is checked after every receipt in the tests.
- **Nullifiers** bind the leaf index and `π` in a block the payer does not choose (`LINEAGE`: the shift on `nk`;
  `CREATOR`: the sponge's capacity), so one note in two pools or at two indices never shares one, two notes share one
  only by a collision of the hash (the payer's choice of `ρ` cannot cancel the index; Fable re-review R-2, where it
  could and the payee was the one harmed), and `nf` tells a payer nothing about `nk` (R-1; hash note §3.3). The wallet
  compares nullifiers as well (PQP-0093).
- **Inputs from state:** every row of §7 marked "state" is the token's; a test per row refuses a proof whose input was
  taken from elsewhere (another pool's `π`, a root outside the window, a ciphertext to another key, another
  depositor's label or commitment, a step B to another recipient).
- **Never lose ciphertext:** step-1 credits (op blobs), hidden payouts, link ciphertexts (stored by the link transaction
  that releases the payout) and delivery records all stay in
  state; leaves too.
- **No decryption oracle (ARCH-POS-0013):** nobody holds `pk_pool`'s secret; every PQZ ciphertext a wallet or the auditor
  decrypts is a proven one in state, and on an `OFFCHAIN` token one the reader has itself shown well formed before its
  key touches it: an opening checked by re-encryption (hidden payouts; the sink credit by the auditor and the payee,
  PQP-0020) or, for the link ciphertext, which has no opening, an op-14 proof the auditor's tool verified itself (PQP-0036,
  Codex ALL-3); the KEM delivery records and creator memos are IND-CCA hybrid KEM / AEAD
  ciphertexts, outside ARCH-POS-0013 (its Change of 2026-11-13); a wallet drops a bad record silently and its later
  actions depend only on its own notes. On an `OFFCHAIN` opening token the holder check applies to pool payouts (PQP-0064).
- **Replay:** step 2 consumes its credit; withdraws, step B and ragequits consume a nullifier or a step-A record; the
  public deposit, step 1 and `mtxPoolPostAspRoot` consume a UA nonce or `sendCounter`; `chainUid`, `token` and
  `validUntilBlock` are in every struct and `ctx`.
- **Relayers** can refuse or delay, never redirect (under assumption A6 of PQP-0011: PQZH's non-malleability, UNAUDITED): `ctx` binds recipient, amount, relayer, fee, fee recipient, salt,
  delivery and `linkCommit`; a bound `relayer` is the only sender (PQP-0026); step 2's leaf is a function of state
  (PQP-0021); the link transaction's ciphertext is bound by `linkHash` in its own `ctx` and proven against the
  withdraw's `linkCommit` (PQP-0029).
- **A full tree** (Codex ALL-9): step 1 reserves its leaf, so a funded credit always completes; at a full tree the
  withdraws revert `TreeFull()` and ragequit stays open, a stated limit unreachable in practice (PQP-0007; owner
  2026-12-01).
- **Liveness:** the 30-root window counts pool operations; 30 inserts expire every proof in flight; the SDK proves at the
  newest root and re-proves. A zero-amount, zero-fee withdraw is not refused and reinserts a change, so one note serves
  for ever: 30 of them, 30 × 12,254,104 ≈ 368 M regular gas [computed from §10], expire every proof in flight, and each
  exclusion of an inserted association leaf restarts the association window, at the direct or relayed cost of its
  path in the contract layer's [§10.1](2026-11-30-pqz-anonymity-contract.md#tree-writes) (with `PATH` ≈ 0.55 M direct on
  a frontier tree (Cauchy, the leaf's two permutations counted) and ≈ 1.5 M on a stored-node tree [estimate]; ≈ 9.2 M was the earlier direct Solidity frontier
  exclusion); excluding a pending record with no association leaf leaves the window as it is; honest load alone has the same effect above 30 inserts per
  (prove + queue + inclusion) time (review E-15, informational; a relayer orders its queued withdraws before its own newer
  inserts, PQP-0094).
- **Paying by UA alone** (ZAP-0054, PQP-0092; reviews R3-X-4, R4-X-1): a published request shows everyone that its UA
  receives that token through the pool, under which version. A payment by UA alone is built only from records the
  payer verified itself: the request's and the KEM record's signatures, both kept in the registry, checked under key
  data whose hash is the UA it was given (the registration's whole key data; an `msig` payee, at any structure
  version, only under ARCH-POS-0015's majority option with at least three nodes; a quorum needing an ERC-1271 member
  refused), else `AnonRequestUnverified` with zero sends (controller calls 79, 93, 94). A node that lies can
  only withhold the request or serve an earlier genuine one of that UA and token (or a genuine record that never
  landed), which pays the payee's own address under an earlier version, opened by its root key (the stated residue).

Accepted risks (owner): T27 for `OFFCHAIN` pools; `FORCE` outside the pool; the `LINEAGE` stealth-deposit limit (outside
`CHAIN_DERIVED`, which requires `CREATOR`, owner 2026-12-01); the
`CREATOR` creator sees its payee's spends and can take back a note of its line while it is in the pool (PQP-0033); a lost
seed loses a pending step-1 credit for good; a token without `FREEZE` has no exclusion, one without `PAUSE` a delayable
one (PQP-0071); an issuer that neither allows nor freezes a denied receiver holds its deferred payout (ruling 16); a
fee recipient of a deferred fee refused by a decision of the hook is paid nothing, its fee going to the payout's
recipient (owner 2026-12-01; the contract layer's §6 fee rules); on kinds 12 / 13 outside `CHAIN_DERIVED` the issuer cannot stop a frozen
party's notes leaving the pool (no exclusion under `ALL`, only the ASP's roots under `NAMED_ASP`; PQP-0071); an
unreadable delivery record is repaired off chain only, the replacement outside seed-only recovery (PQP-0039); on
`OFFCHAIN` an issuer that raises the verifier quorum while a step 2, step B or link is pending makes a continuation
that no longer fits 2^24 wait, in state, until it sets a quorum that fits (§18 Q9 = (a); PQP-0028, PQP-0094). View keys
(ruling 17): a view key discloses what follows from its tier's material (PQP-0011) with public chain data and the
deliveries and openings it can decrypt; the spec claims nothing further (controller call 118; owner 2026-12-02, option
a); **a full view key discloses the UA's pool history** in every pool of the UA on every chain, past and future, and
**cannot be revoked** (nothing on chain knows it; leaving it means a withdraw out of the pool and a new deposit); an
incoming view key discloses the notes delivered to the UA's addresses under its scope (a per-version key only those
under its payment KEM version, so only the pools that use it, and a pool dedicated late only from the dedication point;
the shared and the full key the versions made from the exporting seed, on an `msig` UA not those of another member's
seed, controller call 70; ruling 17) and lets its holder issue requests in the UA's name, so direct a payment made on
such a request away from the UA (a payer cannot check a request's address; review F-4); under `CREATOR` the `ρ` a
delivery carries gives that note's nullifier, so the holder of the payment KEM key, an incoming view key's included,
sees the received lines (the creator's view of PQP-0033; owner 2026-12-02, a stated limit, ruling 17); a `C1` ragequit
proof needs only a note's opening and lands only with the depositor's `poolAuth`. `ua-rs` returns no nullifier and no `ρ` on an
incoming handle and proves on no view handle (PQP-0126): the API refuses, the exported bytes hold the KEM seeds; a lost
view key costs privacy, never funds; the hidden ragequit at `n2560-kmax16384` fits or not by shape (customer chains
only; down to ≈ 0.02 M under 2^24 with the Cauchy matrix under `LINEAGE`, over in the shapes the contract layer's
[table](2026-11-30-pqz-anonymity-contract.md#ragequit-n2560) marks).

**View keys: known disclosures** (owner 2026-12-02, option a; recorded with controller call 118's withdrawn tables;
unconditional upper bounds, controller call 141, which replaces call 130's path conditions): what a holder may
compute, each item a broad "may" with no condition (examples, not exhaustive; an item may overstate a given case,
never understate it). Positive statements only; no item is a guarantee or a test, and any inference from a tier's
material plus public chain data and the deliveries and openings it can decrypt is possible (PQP-0011):

1. An incoming key may see every note delivered to, or opened for, the UA's addresses in every pool its payment KEM
   scope covers (value, `β`, `k`, deposit number, so the depositor UA), and may issue the addresses and payment
   requests of its scope.
2. Under `CREATOR` (ruling 17, review F-1) an incoming key may identify a received note's spends and learn the amounts
   and changes of those spends and of the other steps of its line, the line's deposit amount included (`seedLeg`, PQP-0081; Fable F11-1).
3. A full key may compute everything an incoming key may, for every note its seed built or received, in every pool its
   payment KEM scope covers; may see the spends, changes and hidden amounts of those notes and of the lines they start;
   and may confirm a guessed amount of an own hidden deposit against the public leaf (Fable F8-3; Q5's amount is not
   hidden from the key's material). The API shows that original amount as `unknown`, an amount read on its line from a
   memo or a payout blob as `unverified`, and a public withdraw's amount as its record states (PQP-0117; Codex T-5,
   U-12).
4. A public ragequit may link earlier steps of its note's line (its `leafIndex` equals the public `changeIndex` of the
   withdraw that made its note), and it shows its note's value to everyone.

## 13. Privacy: what each step reveals (SPECIFIED)

| Step | Public | Hidden |
|---|---|---|
| Step 1 | depositor UA, time, that it is a pool deposit (`to = POOL_SINK`), whether it carries a delivery (a deposit for another owner); the auditor (`FULL`) reads the amount | the amount, the note's owner |
| Step 2 | the leaf, time, the gap since step 1 (the depositor UA is in step 1's record, not the sender) | the note's owner, value, `ρ` |
| Public deposit | depositor UA, denomination, `passed`, time, the leaf, the precommitment `p` (calldata, and in state as the delivery anchor, PQP-0081), whether it carries a delivery | owner, `ρ` |
| Withdraw, public | recipient, amount, fee, relayer, time, the root chosen; under `CREATOR` whether the change is passed (a delivery present) | which deposit (among the association set) |
| Merged hidden withdraw | recipient UA, fee, relayer, time; under `CREATOR` kept / passed; the auditor reads `w` | `w` and which deposit |
| Step A of a two-step hidden withdraw | recipient UA, the root chosen, the nullifier, the change leaf, the commitment `cw` to the amount with `wMemo`, `fee` and the fee `feeB` set aside for step B, relayer and fee recipient, time; with the link, `linkCommit` and `feeL`; under `CREATOR` kept / passed | `w` and which deposit |
| Step B | the nullifier of its step A, so everyone ties step A, step B and the link of one withdraw together; the recipient's key version, the openings hash, the payout's ciphertexts, its relayer and fee recipient, time, the gap since step A; the auditor reads `w` | `w` |
| Ragequit | depositor, the deposit, the leaf, its nullifier, the payout; it can link the withdraw that created its change (public data: its `leafIndex` equals that withdraw's `changeIndex`); earlier hops may be inferable | — |
| Auditor link (option) | to everyone: that a withdraw is linked (`linkCommit` and `feeL` in the withdraw or in step A), and in the link's own transaction the withdraw's nullifier, `linkHash`, the link ciphertext's bytes, its relayer and fee recipient, time. To the auditor only: which deposit each withdraw spends | to everyone but the auditor: which deposit |
| View key (ruling 17, off chain) | to its holder only, what follows from its tier's material (PQP-0011) with public chain data and the deliveries it can decrypt (controller call 118; owner 2026-12-02, option a): as §12's list states (calls 141, 154): incoming, every note delivered to or opened for the UA's addresses of its scope (value, `k`, deposit number, so the depositor UA) and, under `CREATOR`, the received notes' spends and the other steps of their lines, the line's deposit amount included (`seedLeg`, PQP-0081) (ruling 17); full, all an incoming key may and the spends, changes and hidden amounts of every note its seed built or received and of their lines, in every pool, past and future; the spec claims nothing further | to everyone else as without it |
| `OFFCHAIN` verifier | to the verifier asked, its RPC nodes, a TLS terminator and, for a request row, the stores it is put on, public ones included (VS-0062); a disclosure request to the verifier asked, its RPC nodes and a TLS terminator only, on no store (VS-0030, VS-0062; round-2 review P-14): every verdict request (statement, proof, the requester's signature), including requests that never land, and who asked; a recipient that signs a `poolNoteOut` request links itself to the withdraw before it lands | nothing the chain hides from it beyond what the statement shows |
| The carrier's routing of an `OFFCHAIN` request sent on as a job | to the node that takes the job, beside the operation: the carrier's scope and producer name, the request id as the job's key and client reference, the chain and the job kind. To a store the request row is put on: the request, its verifier, its expiry and, where present, the signed form | nothing beyond the row above |
| Payment request (PQP-0092; off chain, or published) | to whoever carries or holds it, and to everyone where the payee publishes it: the recipient UA, family 2, the chain and token, the payment KEM version with `kemPk` and its hash, `k` and the address `a_k`; on a request for a hidden PQZ-account payout the payout keys of its scope with their hashes; a published one also its record's sequence and signature | the key chain behind `a_k`, and which notes were paid to it |

The anonymity set of a hidden withdraw is every admitted deposit; timing, counts, the fee and the root remain
fingerprints (the SDK uses one fee schedule and the newest root). A non-empty delivery marks a payment to another owner,
and under `CREATOR` it publishes the kept / passed witness bit of each withdraw (review E-13; a wallet may send a dummy
record to itself at ≈ 2.9 M state gas to hide it, an option, not a rule). A `CREATOR` pass of a hidden-deposit line on
an opening token tells its payee the line's deposit number and, through the sealed `seedLeg`, its step-1 amount (PQP-0020,
Codex RR-3). Without the link the auditor still reads every
deposit and payout amount with its endpoint, so unique amounts link for it.

## 15. Vectors planned (SPECIFIED; the L0 and L1 rows BUILT, as §0's table names them)

`smartcontracts/vectors/pqz-pool/`, generated once and read by `pqzh` / `pqz-ffi`, `ua-rs`, `clientkeys`,
`scaas-pqz-verifier`, the node and the forge tests (one reproducer alone is a defect): the hash per set and variant
(the spike's KAT rows: permutations, compressions, a sponge per sponge tag and a tagged compression per compression tag
with their domains, tags 13, 14 and 3 included, the depth-32 roots after 0–5 inserts, the empty root through `root()`, the last valid and first
invalid index); `π`, `pk_pool` and label derivations; the key chain `ask → ak → o → a_k` (PQP-0011; two addresses `k = 1, 2`
of one UA, each per set and `hashMatrix`); address, precommitment, leaf, nullifier (both modes, two
indices, two pools; under `LINEAGE` only `nk` varied and under `CREATOR` only `ρ` varied, pool and index fixed, each
varied row beside the row recomputed with the original secret as the equality control: PQP-0011's G4, G5, Codex U-9;
and as negatives the re-review's pairs: R-1's row restated for the key chain (a `LINEAGE` nullifier under the old argument order `C_10(nk, ρ)`, the shift on the payer's `ρ`, which differs from the row's; the crafted `ρ = κ_3 − κ_10` lost its meaning once `H_3(nk)` was retired, since no public word is a one-block hash of `nk`; review X-5),
and R-2's `ρ` shifted by the index difference, whose nullifier differs; the spike's `lineage` vector section), commitment `c`, `H_8`, the pad and `vMemo` (a repeated `ρ` with two nullifiers, two salts);
the folded `memoHash` of step 1; every typed struct's typehash and digest and every `ctx` (with a non-zero relayer,
fee recipient, recipient and salt); `PqzPoolDigest` packing and a lane `≥ q` refused; the pool self-test digest's preimage with both pool ids, changing when either does (controller call 123); each relation's statement bytes per
set and variant with a proof (fixed prover seed under `test-hooks`, marked not zero knowledge) and a negative per binding
(the spike's mutants: root, association leaf, the `aspRoot` equality, nullifier, index, limbs, carry, the low-limb
equation, high limb, bits, selection, owner, leaf, the `v` row of each encryption, encryption ranges, the L3 remainder); **one negative and one mutant each for the new constraints** (review F-10): the
key chain (ruling 17), in the public withdraw, step A, the merged hidden withdraw and the `C0` ragequit, each a
cheat witness against its drop-the-constraint mutant: `ak ≠ H_13(ask)` (a complete witness with a wrong `ask` and the
correct `ak` supplied on its own, the full view key's forgery: the intact circuit refuses it, the mutant without that
one edge accepts it; controller call 115, Codex L0 C-7), `o ≠ C_14(ak, nk)` (a witness `o`, the incoming key's forgery), `a ≠ C_3(o, d_k)`, and the
nullifier's `nk` other than the chain's (`C0`: a note opened with one `nk` and spent under another's nullifier), the
`C1` withdraw's chain likewise (`a` from a witness `o`); `β`
boolean; the witness bit `x` boolean (its fixture a `β = 0` note's change with `x = 2`; controller call 231); the `β′` rule (`β′ = β + x`, its fixture a kept change with the wrong output flag) and the kept owner `a′ = a` at
`x = 0` (red line: a note passed twice accepted; its fixture a `β = 1` note's change with only the owner changed;
Codex R9 lead, controller call 214) and no second pass `x·β = 0` (its fixture a `β = 1` note's change built as a pass,
`x = 1`; Codex Z-3, controller call 220); `ρ′ = H_8(ρ)` and its first-pass salt-keyed domain (Codex C-1); `vMemo` and its pad's domain; `p =
C_7(a, ρ)` on the spent note and on the change; `c` against `(β, p)` in `R_NOTE_IN`; the link (`n` ↔ `label` and `linkCommit` in the withdraw, the
ciphertext ↔ `linkCommit` and digits 8–15 zero in op 14; a public payout before the link, and a step B before it,
refused); the association path's own bits boolean; the self-test pairs; the delivery record and creator memo (fixed KEM
test keys, AEAD) and their malformed forms; the seed derivations of PQP-0090 (the spend key, the full and incoming branches, `nk`, `ivkSeed_v`, `d_k`), ZAP-0054's payment KEM root and per-version seed, and the view-key wire forms of PQP-0126 by tier and scope, with their dedication entries, and their malformed forms; the step-1 recovery rows (a credit, the
seed, the digits; a self-deposit and a deposit to another owner). **Contract tests** (review A-20): the association tree
with an exclusion followed by inserts against a full recompute, and the epoch restart; a pool verdict with the token's
PQZL id and an op-1 verdict with the pool id (`PqzVerdictMismatch(2)` both ways); a stop between step A and step B
recovered from `wMemo`; a key rotation between A and B (step B re-proved at the new version lands); a copied step B with
other openings refused; each statement view against the Rust builder byte for byte; the layout pin and the size-gate
rows; a gas pin per variant that changes the form (association, opening token, link, `CREATOR`); the reserved-id
refusals of PQP-0005 per entry; the fee rules with the whole note value in `fee` on kinds 12 / 13 (review E-2); the
`OP_POOL_SELFTEST` digest. **View keys** (ruling 17, PQP-0126): from one wallet's history (a public and a hidden self-deposit, a received note, a public withdraw, a step A with its step B, a `CREATOR` pass), an incoming handle finds the received notes, returns no nullifier and refuses every proving and signing call; a full handle follows every line and hidden amount as the spend wallet's `poolRecover` does, the two traces equal except the values Q5 withholds from the full handle (the hidden self-deposit's step-1 amount shown `unknown`, as every value of its line that depends on it, a step A's `w` on that line shown `unverified`, and beside it a public withdraw on that line shown with its record's amount, the spend trace showing all as recovered and checked; PQP-0117; review X-4, Codex T-5, U-12), and refuses a withdraw, a step B and a link (Q4); one spent received note through the scan and a replacement import on an incoming handle: receipt-only both ways, merged to one note, no nullifier and no traversal, the spend handle following it to its change as the control (PQP-0092; Codex U-4); by scope (review Z-1): a per-version key opens nothing delivered under another version, the shared key opens both, and a request under a version dedicated to another pool, or for a dedicated pool under another version, is refused by the SDK (`KemVersionDedicated`); a wallet restored from the seed issues no request before the dedications are confirmed by the SDK's confirm call, an empty list valid, and any handle, the spend handle included, refuses only a version first seen outside those its sealed store knows until it is confirmed there (a shared or a full view handle: until a new export), the versions listed at import that `knownVersions` alone names being shared (`KemDedicationsUnconfirmed`, controller calls 71, 76, 81, 297; the current rule is PQP-0126's); PQP-0090's two-seed `msig`: member A's shared key covers A's versions and shows B's as outside it (controller call 70), and member B's deposit on a request A issued is B's outgoing deposit and A's received note, A's full key opening and following it, each member's own self-deposit outside the other's export (Codex U-5); a note for an `a_k` of version `v` delivered under version `w` is dropped (review R2-X-1); the late dedication (owner 2026-12-02): the pool moves from version 1 to 2, the version-2 key misses the deliveries before the point, the root key sees all, and an old version-1 request still lands and is recovered by the root key, and the pool's published request is republished under version 2 (controller call 77); under `CREATOR` a delivery with `β = 0` reported by the scan as unpassed (controller call 110); the cooperative exit
(PQP-0030, controller call 127): a note deposited for another owner under `LINEAGE`, its `C0` ragequit proved by the
owner's `pqz_anon_ragequit_prove`, which refuses (`Argument`, no proof) a shown depositor or value other than the
record's, and the token refusing the proof without the depositor's `poolAuth` (`AuthRejected()`) and accepting it with
it, the payout the depositor's, run between two wallets that share no private state, the depositor's `…_sign` taking
only the handoff's typed operation and proof (PQP-0116; Codex T-7), the two wallets' encoded `PqzPoolRagequit` and
statement equal byte for byte (Codex U-1), a handoff with another `keyVersion` or `openingsHash` than the owner proved
over refused, and the same note, excluded under `NAMED_ASP`, shown by the owner's wallet with the cooperative exit and
by the depositor's as outgoing (PQP-0038, PQP-0117; Codex T-6, Fable F10-3); a `C1` ragequit proof computed by the core's prover from the opening an incoming key
recovered, refused without the depositor's `poolAuth` and accepted with it, and the mutant dropping PQP-0030's
`poolAuth` check killed by these two (PQP-0011's G6); `view_key_fields_by_tier` (PQP-0011's G2): the exact
serialized fields of the shared incoming, the per-version incoming (`ivkSeed_v` and that version's KEM seed, never
`ivkSeed` or the KEM root) and the full export, each equal to its value computed independently from the derivation
rows, none a value of a higher tier or scope, the spend branch or a signing key, the spend handle issuing each as the
positive control (Codex T-11, Fable F9-3); each refusal with its positive control on the spend handle. **Published requests** (owner 2026-12-02, ZAP-0054, PQP-0080): the record's typehash and digest; each `setPaymentRequest` check refused one at a time against an accepted record, a stale `seq` among them (controller call 73); a payment by UA to a token with none published refused (`AnonRequestNone`); the role-3 custody attestation (review R3-X-2); the issuance check before signing; a published request for token A refused when paying token B; a stored `kemPk` that does not match its `kemPkHash` refused; a payment by UA alone landing as one on an off-chain request; the payer's verification (controller call 79, review R4-X-1): a substituted `aK`, a substituted `kemPk` with its matching hash and a record signed by a key not hashing to the UA refused (`AnonRequestUnverified`), an older genuine request served as the latest paid to the payee's own address (the residue), a version-0-tagged record of an `msig` at current version 1 from one node refused and an `msig` never updated refused without three agreeing nodes (controller call 93), a MuSig2 payee read with only `Q` refused (controller call 94); a pending request dedicated late, republished (controller call 80); the dedication list's bounds and form (1,025 entries, two versions for one pool, a contradicting confirmation; controller calls 81, 82); a role-3 attestation handed with its member's own role-2 attestation for another's version refused (controller call 83). **From Codex's ALL review:** a payment request for token A refused for token B and for
another chain word, and one key set's two addresses across the matrices (ALL-1); on an `OFFCHAIN` token an invalid op-14
proof with a valid verdict lands, and the auditor's tool leaves it unread with its key never touched (a key wrapper
counting uses: 0), a valid proof read with a `ctx` other than the landed one (positive control) (ALL-3); with the link,
the balance of `SHIELD_POOL`, `totalShielded` and every output's spendability while the link is pending, the whole note
in `fee` at `maxFee = 0` paid only by the link (ALL-4); a valid step 1 and delivery with only `O_a` changed: the
auditor's sink read `Unreadable`, the payee drops the record, positive control unchanged (ALL-5); a positive payout to
zero and to the token's own address refused before the nullifier is spent, also for a payout the link would pay
(ALL-6); a fresh wallet and a fresh auditor recover against a node that serves no logs and records every request, the
test failing if a request names a nullifier, deposit number, label, leaf or change index of the recovered notes outside a
whole page, the trace continuing through a prepared and cancelled spend (ALL-7); a restored ordinary payee finds the 7
left of a received 10 after a withdraw of 3 (ALL-8); the final slots with pending credits: step 1
refused once the reserved slots fill the tree, a reserved step 2 landing at a full tree, a withdraw there refused
`TreeFull()` and a ragequit landing (ALL-9; the terminal spend dropped, owner 2026-12-01); node retries after each receipt of every continuation (ALL-10); two
adjacent deposits completing out of order, a pending exclusion and a full recomputation of the stored-node association
tree (ALL-11); checkpoint vectors: an exclusion behind the cursor shown on the next scan (a pending record's, where
`poolAssocStep() = 2`: at its completion or the next daily sweep, PQP-0092, call 292), a checkpoint on a reorganised
block discarded (ALL-12); the ASP list cases of PQP-0038's four states, a list that does not rebuild its root and one with a
duplicate position refused (ALL-13); an auditor replacement between step A and step B (the recipient named auditor)
and a key rotation before the link, both completing (ALL-14); a service request through its verdict per pool class
(ALL-16); PQP-0009's two ledgers after every receipt with `shieldScale ≠ 1`, a top-up and every fee (ALL-18); a linked
step A with every low limb `2^32 − 1` (carry 4) proved, and carry 5 refused (ALL-19); step-1 statements per class, PQZL,
split PQZL and PQZH value token (ALL-20); the state of the first insert of each tree (ALL-23). **From Codex's
re-review and the two owner rulings:** a linked public withdraw with each of its two fee fields `fee`, `feeL`, and a
linked step A with each of `fee`, `feeB`, `feeL`, at `maxFee` landing and at `maxFee + 1` refused before the nullifier
is spent (RR-1); the payee's sink check on an opening token
with the auditor `NONE`, `OPTIONAL` with the leg present and absent, and `FULL`, each with a positive control, and the
sink blob's zero `O_t` slot read by an op-1 reader at its fixed offsets (RR-2); a valid `CREATOR` pass from a
self-deposit with an unreadable auditor opening dropped by the pass payee, the same pass from a readable line accepted
(RR-3); a first submission of a linked public withdraw and of a linked step A, and a node restart between
parent and child, on `PRECOMPILE` and `OFFCHAIN` (RR-5); a state-only `poolSpends` page holding a first spend, its link
and its step B, each read by its full key (RR-6); ALL-7's recording-node test extended to blob, key-version and
statement-view reads, through a recovery and a cancelled spend (RR-7); a scan where only another depositor's old
credit completes, the reader's association tree equal to the root after its reread (RR-8); two step-B builds
differing only in the epoch auditor's key give different seeds and `(r, e1, e2)`, on the opening-token seal path too
(RR-9); RR-10's fresh restores (PQP-0091); RR-11's group vector (a two-member group with two seeds: A's KEM version
published, B's request for it refused, A's accepted and its note recovered by A after a restore); a service request
through its verdict per pool class on a token with a positive configured op-1 verifier fee (RR-12); the maximum
supported verdict and depositor shapes priced for step B, the link and both ragequits, and a hidden withdraw refused
before step A where its step B would not fit (RR-13); op 1 per relay path, auditor and authorization with an empty
and a populated delivery on a PQZH value token (RR-14); PQP-0009's ledger pin (RR-15); an out-of-order completion into a
distant subtree of a non-empty stored-node tree against the block (RR-16); an honest link on pruned history read with
zero key uses and no misconduct report, and a mismatched proof source not reported as misconduct (RR-17). Ruling 16: a
deferred public payout and a step B each revert with nothing consumed while the receiver is denied, and land once it
is allowed or frozen; a refused fee recipient does not revert them (owner ruling A-11 (b): its fee goes to the payout's
recipient, the rows of A-11 and R2-A-2 below). PQP-0039: a valid replacement opening accepted once,
a wrong one (amount or position) refused, a resend of a spent note not shown as a balance, the same opening twice and
one the scan already found merged to one note. **From Codex's second re-review** (`R2-n`): a fitting step 1 whose
`R_NOTE_IN` does not fit (a large verifier quorum, the stored-node association write) refused with zero sends (R2-1);
a payout sealed through `seal_leg` from `seed_out`: the first build, an identical retry (the same openings, no
`SeedReused`) and an auditor-only rotation between step A and step B (a new guard entry, another `(r, e1, e2)`),
recovery rebuilding the same leg seed (R2-2); a fee-deferred parent with a mismatched link proof refused with zero
parent sends, and a valid pair followed by an auditor rotation ending the child `dead` with `POOL_REPROVE` (R2-3); a group request by
member A, A's delivery unreadable, member B publishing a later KEM version, then the resend to A's version: A opens,
rebuilds and spends, B's key is not used, and the approval display names the payee as spender with no `LINEAGE`
ragequit (R2-4); two wallets with different matches over the same pages, from the same checkpoint and the same initial
cache, through a restore and a cancelled build: their common page-driven traces (every read not keyed by the reader's
own UA, key-version and key reads included) equal, and each wallet's own-UA reads asserted apart against PQP-0092's
permitted list (R2-5, R3-10); an auditor restore from its export with every history read refused, the link
re-verified and read; a local verifier fault reported as such, key untouched, no
misconduct report (R2-6); a weighted quorum (threshold 3, two members of weight 3: one signature priced) and a
versioned `msig` priced for step B and the link (R2-7); the step-1 rows of §10 recomputed from the build's fixture
with the actual proof, the populated `ua*` rows refused by name for another owner, the creator memo at step 1 on every
admitted one (R2-8); several successive completions while an early credit stays pending, the reader advancing by the
completion log with no reread from 0, and the requests counted (R2-9); a quorum raised after step A: zero broadcasts and
verdict requests while over the cap, the job `waiting` with `POOL_QUORUM_UNFIT`, completion after a fitting quorum
returns (R2-10). **From Codex's third re-review** (`R3-n`): the generated maximum proof length per relation, set and
matrix pinned beside the verifier's own bound; at `n2560-kmax16384` with the full step-2 ABI, 7 `mldsa65` verdict
signatures admitted and 8 refused before step 1 with zero sends although the measured proof would fit, and the shown
deposit availability equal to the SDK's decision (R3-1); a live fee-deferred parent with an otherwise valid link
already expired, and one expiring inside the node's margin, each with zero parent sends (R3-2); a resend only to the
request's custody version, a resend to any other key of the UA refused by the payer's SDK (R3-3); a cancelled
first-time hidden payout to a destination known only from its payout-key bundle with no read keyed by it, a bundle
whose hash, scope or chain word does not match refused, a stale bundle on the merged form refused with nothing spent
and on the two-step form left as a pending step B that the spender, restored from seed after the rotation, completes
at the current version obtained by the common pending-obligation reads, the trace equal (R3-4); a replacement branch
that reuses a delivery pointer with different bytes and republishes a key version with another key: after the
rollback the reader reads the canonical bytes and finds the canonical payment (R3-5); an auditor restore against a
node serving current state only, with every transaction body and every historical state read refused, the link
re-verified and read (R3-6); a flat 16-of-16 EOA verdict priced by its ABI rather than `_authBytes` (R3-7 as
corrected by R4-8); a verdict expiring during a `POOL_QUORUM_UNFIT` wait renewed over the same proof, `dead` with
`POOL_REPROVE` only with the struct expired (R3-8). **From Codex's fourth re-review** (`R4-n`): on an `OFFCHAIN` token a fee-deferred
parent whose link proof verifies under op 14 while its auditor registration fails the verifier's key checks, zero
parent sends, the valid registration as positive control (R4-1); the payout-key bundle's hashes against the existing
registry vectors: `kinds.json`'s 16,384-byte `pqzKey` gives its `pqzKeyHash` `0x472c8d1c…` and a bundle carrying the
raw `keccak256` `0x2c73d91a…` is refused; an opening scope's `openKemHash` is the `keccak256` of the 1,601-byte key
derived for `pqz3k_kat.json` `handles[0]` (`0x37a5b977…`); an opening-off `offchain-token` record's `openKemHash` is zero
(`pqz3k_kat.json` `scopedKeyRecords[2]`) and a bundle carrying `keccak256("")` `0xc5d24601…` is refused (R4-2); a group
whose PQZ key version its operator drew fresh: the issuing member's request carries the bundle from the group's record
and passes the payer's checks, and an issuing wallet given an opening key other than the record's refuses to issue
(R4-3); a recipient paid at version 1 rotates to version 2 and the active auditor rotates to a key no blob records yet,
with no pending record: a hidden payout to that recipient built and cancelled, no destination-specific read, the
auditor's new key from the common schedule, the common trace equal to a wallet's that built nothing (R4-4); the
mixed-weight, mixed-kind verifier of §10 (threshold 8; eight EOAs of weight 1 at slots 0–7, eight `mldsa65` of weight 8
at slots 8–15) admitted at `n2560-kmax16384`'s maximum step-2 proof where the earlier rule refused it (16,858,008), its
2,041 admissible lists enumerated by the ordinary `requireAuthorized` predicate, the pre-funding budget test asserting
the worst floor seven EOAs followed by one `mldsa65` at 15,410,072 at the 234,238 B budget, the landing test that list
over a valid proof with the floor asserted from its actual encoded length (15,182,744 at the measured 230,686 B),
accepted by `requireAuthorized` and landing on the SCaaS testnet's profile on a local Nethermind node with the ML-DSA
precompile; on the software profile that verifier refused at registration (47,963,500 over 12,000,000), and a
registrable versioned verifier of seven EOAs and one cached `mldsa65`, all required, landing the same encoded signing
list; in both landings the floor asserted exactly, the standard side measured and the binding side recorded (no
ordering of the two required), landing with `max(floor, standard) ≤ 2^24` and `regular + state ≤` the block gas
limit (R6-5, R7-2, R8-3); and an additional
signature after the threshold (eight EOAs then one `mldsa65`) refused by it; the cap-crossing verifier of §10 (one EOA
and seven `mldsa65` of weight 1, then one `mldsa65` of weight 8) refused before step 1 with zero sends (16,858,008),
the heavy member at slot 0 admitted as its positive control (16,651,160) (R4-5, R5-1); a `webauthn-p256` verifier member counted
at VS-0034's 64 KiB bound (64,512 B in ABI): a quorum of it alone admitted at `n2048-kmax1024` (16,581,528) and refused
before step 1 at `n2304-kmax4096` (17,406,872), a quorum without it admitted (R4-6, realigned to the lean service in
the SDK round, review P-1); §10's transport pins, each signer asked in JSON then in ABI: the member boundary (a
32,416 B assertion counted in JSON, `part` 65,475 B; 32,448 B not in JSON, counted in ABI), the single-key boundary
sized as the `verdict` outcome with its full `UASig` (96-byte `keyData`, each fixture accepted by `requireAuthorized`;
32,352 B: 65,562 B in JSON, ABI selected, the deposit admitted with its requests in ABI; 32,320 B in JSON, 65,498 B)
(R5-5, R6-3, R7-1; the sizes VS-0007's and VS-0010's lean forms, unpadded, no prefix); a relayed step 2 whose verdict expires with the depositor offline,
across a node restart: `waiting` with `POOL_REQUEST_AUTH`, the proof kept, no `POOL_REPROVE`, then the restarted
wallet, holding no `uid`, completing it through a separate server-side submitter (restarted, `uid` recovered by
resending its original submission) by PQP-0094's handoff: inputs handed, checked, a fresh depositor request over the
same proof signed and returned, attached through `POST /v1/jobs/{uid}/request-auth`, delivered twice with one verdict
request, and completion; a fresh install completing the same job over the retained proof after verifying it locally,
and with no submitter answering proving afresh; a handoff naming another deposit or leaf refused by the wallet
(R6-1); a handed-over proof with one change and its `proofHash` correctly recomputed: zero request signatures (R7-3);
a replacement completion observed, then reorged out, then one that becomes final: the old job `consumed`, never
`dead`, the deposit reconciled from the final `PoolDeposited` (R7-6); the request expiring at 12:02 before any verdict
(`verdictValidUntil` 12:10, verifier back at 12:03): `POOL_REQUEST_AUTH` again at 12:02, a replacement at 12:03
accepted, delivered twice with one dispatch, completed; a verdict obtained at 12:01 used until 12:10; the expiry
checks' `422`s (R6-2); a two-member quorum's second part fetched at 12:03 after the request expired at 12:02, the
depositor offline: the verdict assembled and used, no new request signature (R7-5); a rotation to a fitting verifier
before the first result: the replacement accepted at once, old-epoch results discarded, completed; the same rotation
to a quorum over the cap: `POOL_QUORUM_UNFIT` (R7-4); with PQP-0094's
negatives (another signer, verifier, epoch, statement or proof; another namespace); a `poolNoteOut` renewal signed by
the node's own lane key with nobody online; a step 1 renewed with its unexpired `pqzAuth` (R4-7, R5-3, R5-4); the node's warm scoped-key cache across a branch replacement
with the same key and another registration proof, zero parent sends (R5-2); a note-only payment request issued by a
`secp256k1` UA with a family-2 payment KEM key and no PQZ account key, a deposit for that owner delivered, opened and
its leaf rebuilt, and the same request offered for a hidden payout (a merged hidden withdraw, a step A) refused by the
payer before the first spend with zero sends (R5-6); §10's floor table regenerated per set with the
padded proof (Codex R5's recomputed figures), and a reachable 16-of-16 EOA verifier's verdict landing as the positive
path with its floor asserted at 15,123,352 (R4-8, R5). **From the contract-layer review (2026-12-01):**
per entry on kinds 12 / 13 a `DENIED` and a not-`ALLOWED` account refused as depositor, payout recipient and fee
recipient, and a frozen payout recipient of an unlinked public withdraw paid (A-1, A-4); both ragequit payouts under
`PAUSE` and for a frozen, a denied and an excluded depositor (A-3); `LINEAGE` with `CHAIN_DERIVED` refused at creation,
and a `CHAIN_DERIVED` token of kind 12 or 13 created with `ALL` and with `NAMED_ASP` (A-2, ruling 9); two pool tokens of
one chain and set reading one sink pointer, its bytes equal to the expansion (A-10), and a pointer with one
coefficient changed, one with no code and one of another chain's key each refused at creation `PoolSinkKeyMismatch()`
(R2-A-1); at the link and at step B a frozen
and a denied fee recipient paid nothing and the payout's recipient paid the fee beside its payout, `SHIELD_POOL` and
`totalShielded` reconciled (A-11); `poolExclude`'s vectors of PQP-0037 and CTR-GOV-0034 (X-1, X-6); the relay table of
PQP-0124 checked against `mtxSelectors()`, `_uaAllowed` and `selector_audit/` both ways (X-3); the create-token
encoding with both pool fields (X-4). **From the contract-layer re-review (2026-12-02):** at the link and at
step B a fee recipient refused by each of the four decisions (`FeeRecipientFrozen`, `NotAllowed`, `Denied`,
`NotEligible`) has its fee redirected and `PoolFeeRedirected(nf, from, to, amount)` emitted, while a gas-starved
registry call (`ComplianceRegistryGasStarved`, the sender's gas chosen for it) and an unavailable registry
(`ComplianceRegistryUnavailable`) revert the entry with nothing consumed and no event, an allowed fee recipient paid
with no event as the control (R2-A-2, R2-A-7); a linked step A whose fee recipient is frozen and whose recipient is
denied: the link reverts `PoolRecipientRefused(ua)` with nothing consumed and lands, fee to the recipient, once the
recipient is allowed (R2-A-3); a kind 12 token created with `ALL`, no link, the Cauchy matrix, `PRECOMPILE` at the
design set reads `poolWithdrawForm() = 1`, the same token with `NAMED_ASP` reads 2 (R2-A-4); `UAPqzPoolDepositHidden`'s
typehash pinned, a relayed step 1 whose `auth` signs it lands, and one whose `auth` signs `UAPqzTransferSingle` over
the same arguments, or omits `commitment` or `delivery`, is refused (R2-X-1); the token's `poolExclude.selector` and
`PqzPoolDigest` typehash equal to the router's constants, and CTR-GOV-0034's relayed vectors through the router landing
on the real token (R2-X-2); PQP-0124's table checked against `selector_audit/` in its classes (`SIGNED`,
`PERMISSIONLESS(reason)`, `BIT(5)`) both ways (R2-B-3). Added by the owner's ruling of 2026-12-02 (payment KEM at UA registration, ZAP-0054): the registration calldata (an ABI row, no typehash: `UAAttrs` with zero, one and two `UAPaymentKemAttr` entries; review R5-U-2) under the six registration selectors and `UARegistered`'s new topic 0, the node's `PLAIN` (`REG`) rows, `guard.rs`'s registry rule and `selector_audit/` equal to them both ways (reviews R5-X-1, R6-N-1); a registration with version 1 of both families (family 2 the PQZ pool's) landed and read back by `paymentKemAt`, `registrationOf` returning `paymentKems` empty (controller call 88); the same registration split (`register`, then one `setPaymentKemKey` per family with the entries' signatures) giving the same state, word for word, and equal `UARegistered` data (`attrs.paymentKems` empty in both; review R6-C-2); a classical-dominant `msig`'s entry refused and a PQ-eligible `msig`'s signed by its `pop` slots accepted (controller call 87); a `bls12381-multi` registration with an entry accepted; refused for an entry's bad signature (`UAUnauthorized`, nothing stored), for a second entry of one family and on a registry that lists no family (`PaymentKemFamily`); a registration front-run without its entries, repaired by `setPaymentKemKey`; a UA registered without it registering version 1 at its first payment request. Each positive row has its negative; mutants per ARCH-POS-0023.

<a id="PQP-0119"></a>**PQP-0119 — Vectors and `clientkeys`: files, generators, readers.** The rows above are generated once
and every layer reads the same rows (AGENTS.md: a reproducer alone is a defect); `clientkeys` is the reference for the
byte rows it generates, `pqz-core`'s generator for statements and proofs:

| Rows (under `smartcontracts/vectors/pqz-pool/`) | Generator | Readers |
|---|---|---|
| the hash per set and `hashMatrix` (permutations, compressions, sponges per tag with their domains, roots, the empty root, the index bounds) | the hash generator of PQP-0010 (`pqz-core/params/sets/`, its `--check`) | `pqzh`, `pqz-stmt`, the Solidity hash libraries (forge), `clientkeys`, `ua-rs` (its public tree calls among them, controller call 68), the SDK's tests (through those calls) |
| derivations: `π`, `pk_pool`, labels, PQP-0090's field elements (the spend key, both view branches, `nk`, `d_k`) and the chain they give, through the note-word rows' hash, `ivkSeed_v`, ZAP-0054's payment KEM root and per-version seed, the view-key wire forms of PQP-0126 by tier and scope (with their dedication entries) and their malformed forms, one with a dedication count and a version above 255 (the big-endian order; Codex C-13), `a_k` of one `k` under two versions (review R2-X-1), the creator memo key, PQP-0064's `seed_out` and leg seed, the link's `ρ_l` and its group seed, `wMemo`'s pad, the step-1 recovery rows | `clientkeys` | `ua-rs`, every `ua-*`, the SDK, forge (`π`, `pk_pool`, labels) (review X-2) |
| typed data: every type string, typehash and digest of PQP-0109 and of ZAP-0054's `UAPaymentRequestRecord` with family 2 (owner 2026-12-02; with its optional `kemPkHash`, owner 2026-12-13: a row with the word zero and one with it set) (the router op's rows are CTR-GOV-0034's, in `smartcontracts/vectors/typed/typed_ops.json`, no copy here; review X-7), every `ctx`, the folded `memoHash` of step 1, the envelope digest of step 1's twin (`UAPqzPoolDepositHidden`, with a non-zero relayer, fee and fee recipient), `PqzVerifyRequest` per pool class, the custody attestation of PQP-0112 | `clientkeys` | `ua-rs`, every `ua-*`, the SDK, the node, `scaas-pqz-verifier`, forge |
| ABI calldata, no typehash (ZAP-0054, owner 2026-12-02; reviews R5-X-1, R5-U-2): the registration calldata with zero, one and two `UAPaymentKemAttr` entries under the six registration selectors and `UARegistered`'s topic 0; every row of `smartcontracts/vectors/ua/portable.json` and `ua/nested.json` that carries `args.attrs`, regenerated with `attrs.paymentKems`, empty in the existing rows (their `registrationDigest` and `popMessage` unchanged; the SDK's registration blob `v: 1` omits `paymentKems`, so `registration_blobs.json` is unchanged; review R6-X-2) | `clientkeys` (`scripts/ua-portable-vectors.mjs` for both files) | `ua-rs`, every `ua-*`, the SDK, the node (its call-table, `PLAIN` (`REG`) rows and `guard.rs`'s registry rule; review R6-N-1), forge |
| the note words (the key chain's `ak`, `o`, `a_k` from fixed test `ask`, `nk`, `d_k`, which the derivations row's seed → chain rows reuse; review X-5, `nf`, `cm`, the roots, `cw`, `linkCommit`) and every ciphertext (review R3-2); a pair of salts equal modulo `q` in both 64-bit halves, one first-pass `H_8` input (Codex D-7); statements and proofs per op, set and variant, `max_proof_len` per relation, set and matrix (§10), the self-test pairs and digest (PQP-0051) | `pqz-core`'s vector generator, cross-checked by `pqz_kat.py --check` | `pqzh` / `pqz-ffi`, the precompile, `scaas-pqz-verifier`, the node, forge, `clientkeys`, `ua-rs` (review R4-1): its tests rebuild the note words and verify the proofs. The SDK rebuilds no note word and verifies no proof: it reads the statement rows and `max_proof_len` through its own calls and holds the lengths to them (controller call 2026-12-26) |
| op 13 `OP_POOL_MERKLE_HASH` (source (1) BUILT with its generator, the Python check, `pqz-ffi`'s and the plugin's tests, the fuzz seeds and the wasm32 replay; source (2) and the forge readers SPECIFIED, L2), **two sources, one rule**. (1) The fixture-independent rows: `<set>/merkle-op.json`, per set and matrix, every row of [PQP-0054](2026-11-30-pqz-anonymity-verify.md#PQP-0054)'s list (the sequences, the boundaries, the synthetic tree scenarios of PQP-0007 and PQP-0037 over chosen leaves and siblings, the all-`q − 1` compressions, the refusals), each with its full input, status, returned length and bytes; an L0 row, final before the full gate. (2) The entry-bound rows: every op 13 call a scripted entry of `entries.json` makes (the note leaf is the row's `cm`, the association leaf `H_5(H_6(π; n))` takes the fixture token's `π`), recorded in that entry's row in call order, each with its full input, native status, returned length and bytes; they exist only after the forge fixture, so they are never rows of `merkle-op.json` | (1) `pqz-core`'s vector generator (`pqz-pool-vectors`), recomputed independently by `pqz_kat.py --check` in Python from the hash generator's reference permutation and the tree rules of PQP-0007 and PQP-0054; (2) the same binary's stage `entries` (below), whose `--check` regenerates those answers from the fixture; outside the L0 Python check | (1) `pqz-ffi`'s test, the plugin's test, the fuzz target's seed corpus (PQP-0111), the gate's wasm32 precompile replay (`ffi/vectors/replay_wasm.mjs`: status, returned length and bytes, the 32-byte refusals and the 64-, 128- and 2,048-byte results); (1) and (2): forge, where the stand-in at the precompile's address matches a call's whole input against a row of either source and replays that row's status and bytes; an input found in neither fails the test, outside a negative the test configures. The Solidity path's storage differential and the deploy e2e's root comparison through the real plugin stay as PQP-0007 states them |
| delivery records and creator memos (fixed KEM test keys, AEAD) and their malformed forms; the payment request, its payout-key bundle and the off-chain resend in PQP-0115's wire forms, each with its malformed forms (review U-10) | `clientkeys` | `ua-rs`, every `ua-*`, the SDK |
| the negatives of each row above | that row's generator | every reader of the row |

Every signer wrapper (`ua-c`, `ua-cxx`, `ua-qt`, `ua-cs`, `ua-py`, `ua-go`, `ua-dart`, `ua-dart-frb`) reads the typed,
derivation and delivery rows in its own test, as it reads the PQZ rows today. A changed row moves every reader in one
commit.

**Change (owner 2026-12-09).** (a) `PqzVerifyRequest`'s rows per pool class are written at L3, the layer that signs
them, by `clientkeys` under `pqz-pool/`; they do not wait for the verifier-service round. `requestId`'s encoding
(VS-0002, VS-0007) has its first implementation there, in `clientkeys` and `ua-rs`. VS-0080's file stays the
verifier-service round's. (b) Every signer wrapper reads every row above, `ua-py`, `ua-go`, `ua-cs`, `ua-qt` and
`ua-dart` included ([PQP-0115](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0115)'s Change of the same day).

**Change (owner 2026-12-14).** For `ua-dart` alone, (b) and the sentence before this Change read with PQP-0115's
Change of 2026-12-14 (no secret in Dart): `ua-dart` reads the typed rows through its own builders, digests and
display check; for a derivation, a delivery or a signing row it answers "no entry point" and names `ua-dart-frb`'s
reader, which reads that row through `ua-rs` (Codex re-read of 2026-12-14, A-5).

**The fixture token** (clarification 2026-12-06, from the L2 plan; restated the same day after its review, X-6). L0's
statement and proof rows (`stmts.json`, `proofs/`) are built for L0's own fixture state and stay L0's KATs: of the
layouts, the lengths, the verifier. L0 is not required to make that state reachable through the token's entries, and
the contract tests do not read those rows as entry inputs. A statement reads more than a tree (registry keys and
versions, the auditor epoch, deposit records, the depositor's op-1 account), so **the entry-bound rows are made in two
steps from the token's own state**: a forge test creates the fixture tokens and writes
`smartcontracts/vectors/pqz-pool/<set>/entries-fixture.json` (the chain word, each token's address, domain separator
and pool config, `π`, `poolPsid`, the sink pointer's hash, the registry key bytes and versions of the test UAs, the
auditor epochs, the depositors' op-1 counters); `pqz-core`'s generator reads it in a stage `entries` and writes
`entries.json` (an ordered script of calls per token with each call's named arguments, statement, fixed-seed proof,
leaf and root, and the op 13 calls the entry makes with their native answers, the op 13 row's source (2) above). The forge entry tests replay the script through the token's entries, after asserting that their own
token address and digests equal the row's. The stage is code of `pqz-pool-vectors`, a binary compiled only under `test-hooks`; the contract layer's plan
writes it under the test-hooks rule (its affected steps and `--check`, no full gate), and it edits no file compiled
without that feature. The fixture's fields are a schema file beside the rows
(`smartcontracts/vectors/pqz-pool/entries-fixture.schema.json`), which the forge writer and the stage both check. No L0 row is replaced, and `entries.json` is owned by that stage alone.

**Generation order** (owner 2026-12-01, reviews X-3, X-7, X-7-reopen; fixed before any vector is generated): each
row is made by the generator the table names, from the rows it reads, and no generator recomputes a row another one
owns. The generators run in the order those reads require, which alternates between `clientkeys` and `pqz-core`'s
generator: `clientkeys` carries no PQZ arithmetic (the ciphertexts, note words and proofs are `pqz-core`'s), and the
rows that hash a ciphertext, a statement or a proof (`ctx`, `memoHash`, `PqzVerdict`, `PqzVerifyRequest`, `PqzAuth`,
`PqzPoolRagequitAuth`) are made by `clientkeys` after the rows they hash. A row whose inputs come later is refused by
its generator's `--check` (a stale or missing input row), so the order is checked, not listed (review R3: a stage list
missed a dependency in each of three rounds).

Readers added: `pqz-core`'s generator and `pqz_kat.py` read the derivation and typed rows; `scaas-pqz-verifier` and
the deploy script read `pk_pool`'s row. **Rows that carry proof bytes** (reviews P-11, X-12): every variant at the
design set under the Cauchy matrix; one variant per op at the two other sets and under the Poseidon2 matrix; the
self-test pairs; the cheat-witness and forced-circuit proofs below (review R4-2). Every other positive row carries the statement and the `keccak256` of
its fixed-seed proof, which `--check` regenerates.

**Negatives, two kinds** (review R2-P-1). (a) **Byte mutations** the reader applies to a positive's proof or statement
(a named mutation, no stored bytes): they test the decoder, the pre-checks and the transcript binding, and nothing
else, since the transcript absorbs `op`, the length and the whole statement (PQP-0052). (b) **Cheat-witness proofs**:
stored bytes at the design set, made by the `test-hooks` prover from a witness that breaks exactly one constraint (a
refusal-only row's witness also breaks others, below), one
per binding and per new constraint of §15's list (review R2-P-1-reopen) ("one negative and one mutant each"; Zether's ZAP-0073 rule, same form); each kills its drop-the-constraint mutant, which no
byte mutation can, except a row marked refusal-only, stored and refused but credited with no kill (controller call 212). **Dispatch** (reviews P-8, X-16), each with its positive control, for every reader of the statement
rows (the precompile, `pqz-offchain`): byte mutations (the op byte changed; the other matrix's pool id; a pool op under
`PQZH_ID` and under `PQZL_ID`; op 3 under each pool id); a forced-circuit proof (the `test-hooks` prover runs circuit X, with an honest witness, over a statement
carrying tag Y at the equal length; review R3-4) (`WITHDRAW` `A1` against `WITHDRAW-COMMIT`), accepted by a verifier mutant that
dispatches by length alone and refused by the real one; and both rows of each shared-length pair (PQP-0053) are
positives.

## 16. Flows

Hidden deposit, the two steps and the recovery (PQP-0020, PQP-0021, PQP-0091):

```mermaid
sequenceDiagram
    participant W as Depositor wallet (PQ holder UA)
    participant R as Relayer (any node)
    participant T as Token (pool)
    W->>W: rho from seed + salt, p = C7(a, rho), c = C11(p, beta); op 1 to POOL_SINK: R_TX proof, PqzAuth (memoHash folds c and the delivery)
    W->>R: step 1 (mtxPoolDepositHidden)
    R->>T: op 1 checks, admission on kinds 12 / 13
    T->>T: op blob in state, sinkCredit[n], deposit record (status 1, c), delivery record, association leaf
    Note over W,T: the app may stop here: the credit waits in the sink, no deadline
    W->>T: read poolDepositAt(ua, i): n, salt, c
    W->>W: leaf = H1(v, beta, label(n), p), R_NOTE_IN proof (no signature)
    W->>R: step 2 (mtxPoolDepositComplete), any sender
    R->>T: credit unconsumed, statement from state (label, c, credit), verify
    T->>T: credit consumed, leaf inserted, root pushed, status 2
    Note over W: recovery on a fresh install: own deposit records with status 1,<br/>(r, e1, e2) from seed_enc, digits from v_t - pk_pool^T r - e2 = Delta d,<br/>a = a_0 or from the creator memo, check c, then step 2
```

Withdraw (PQP-0026, PQP-0027, PQP-0028):

```mermaid
sequenceDiagram
    participant O as Note owner (spend key)
    participant R as Relayer
    participant T as Token (pool)
    O->>T: newest root, path from the leaves in state, association root, poolWithdrawForm()
    O->>O: fresh salt, ctx = hashStruct(struct), proof (root, nf, change, amount or output ciphertext)
    O->>R: named fields + proof, no signature
    R->>T: mtxPoolWithdraw / mtxPoolWithdrawHidden / step A then step B (with the link: the withdraw or step A, then mtxPoolLink, which pays or lets step B pay)
    T->>T: root and association windows, nullifier unspent, fee rules, statement from state, verify
    T->>T: nf recorded, change inserted, amount to recipient (or a PQZ credit), fee to feeRecipient
```

Ragequit (PQP-0030):

```mermaid
sequenceDiagram
    participant D as Depositor UA
    participant T as Token (pool)
    D->>T: deposit record, the note's stored leaf (LINEAGE: own note; CREATOR: any note of its line, value from vMemo)
    D->>D: proof of the opening and the nullifier, poolAuth over PqzPoolRagequitAuth
    D->>T: mtxPoolRagequit(r, out, proof, poolAuth)
    T->>T: depositor of the record signed, nf unspent, verify (no association check, open under PAUSE and FREEZE)
    T->>D: the note's value to its own account (public units or a PQZ credit; frozen stays frozen)
```

## 17. Controller calls

1. `PqzPoolConfig` as one field of `ConfidentialConfig`, its checks and the 8-denomination bound (PQP-0001, PQP-0002).
2. Step 1 as a named entry `mtxPoolDepositHidden` running the op-1 path with `to = POOL_SINK`, so `R_TX`,
   `PqzAuth` and the verifier's `transfer` class stay as they are (PQP-0020, PQP-0063).
3. The label from a token-wide deposit counter assigned at step 1 (fixed before step 2 is proved: no race) (PQP-0020).
   For the owner's Q5 answer (insert at step 2 where step 1 does not fit, index `depositNo`): `poolAssocStep()` derived
   at `initialize` from the registry's ML-DSA path; where it is 2 the association tree stores its path nodes so step 2s
   land in any order at index `depositNo` (a frontier needs in-order inserts; a path in calldata costs 64 compressions
   and races other step 2s), and the exclusion reads them instead of taking a path (PQP-0003, PQP-0009, PQP-0021, PQP-0037,
   PQP-0070).
4. The precommitment `p = C_7(a ‖ ρ)` in the leaf, so the contract can hash a public deposit's leaf (PQP-0011).
5. `CREATOR`'s passed flag `β`, the secret chain `H_8` and the proven value memo with the pad `C_9(ρ′, nf)` as the
   construction of "one hop, every note ragequittable" (PQP-0033).
6. On an opening token the sink gets no opening; hidden payouts carry openings from the payout's leg seed (PQP-0064).
7. `OPTIONAL` auditor mode treated as `FULL` on hidden pool outputs (a per-op opt-out is a fingerprint) (PQP-0035).
8. The auditor link as a separate encryption group of the deposit number in a transaction of its own (owner, §18 Q6),
   bound to the withdraw by the commitment `C_12(ρ_l, (n, 0^7))` (tag 12), paid by `feeL`, the payout released by it
   (PQP-0029, PQP-0036); that a linked hidden withdraw is three transactions is the owner's (Q6).
9. A bound `relayer` is the only sender, and a `feeRecipient` beside it (the lane key holds gas only) (PQP-0026).
10. Step B is paid by `feeB`, fixed and conserved at step A, to step B's own named fee recipient; anyone may send step B
    (PQP-0028; review A-6).
11. Exclusion by the bit-5 `FREEZE` holder; `NAMED_ASP` roots by `aspUA`, a registered UA at creation and a CTR-PQZ-0012 holder of the token's scope at each post (PQP-0037, PQP-0038; owner 2026-12-16).
12. Step 2, step B, the link, ragequit, the exclusion and `mtxPoolPostAspRoot` open under `PAUSE`; step 2 open under
    `FREEZE` (§6).
13. Withdrawn: `mtxPoolDeliver` is dropped (owner 2026-11-30, no on-chain repair of a delivery record; PQP-0039).
14. Replaced by the owner's ruling of 2026-12-01 (review A-10): one sink key per chain and set, stored once by the
    deploy script and shared (PQP-0005).
15. The hash constants keep the spike's labels (`…-V0`): the reviews cover the generated constants (PQP-0010).
16. The pqz-pool delivery plaintext and layout (PQP-0081) on ZAP-0054's record, version list and KDF; the pqz-pool leaf
    encoding in the KDF is the record's anchor, a digest in state the payer knows before inclusion: the deposit record's
    `commitment` (`c`, or a public deposit's `p` now stored there) for a deposit's record, else the leaf (a pass's
    `changeLeaf`) (Fable re-review R-3; the leaf itself is not known to the payer of a step 1 or a
    public deposit, and `p` is not public for a hidden deposit or a pass).
17. No `decisions.md` entry from this spec: `PQP-` ids are this spec's; the controller records the register entry for
    the pool's new rules (review A-22), and a build round gives them `CTR-PQZ-*` ids.
18. The tagged compression `C_tag(x, y; dom) = C(x, y + κ)` as the owner's "one-permutation compression with its own
    domain tag", tags 7, 9, 10, 11, 12 (PQP-0011), with the shift rule (the shifted block chosen only by a party that knows
    every input, or fixed): the `LINEAGE` nullifier `C_10(ρ, nk)` (Fable re-review R-1, R-2).
19. The step-1 commitment `c = C_11(p, (β, 0^7))` bound by folding it into step 1's `memoHash` word (no new statement
    word, so no new `proofSystemId`), with the delivery folded beside it, the delivery moved from step 2 to step 1
    (PQP-0020).
20. A per-build salt as `bytes16`, entering statements as two field words (PQP-0008); in every withdraw and ragequit struct.
21. The withdraw form a constant derived at `initialize` (merged only with `ALL`, no link, at `n2304` / `n2048`), so
    `NAMED_ASP` takes the two-step form as `CHAIN_DERIVED` does (PQP-0003); narrowed by item 27.
22. `maxFee` as a creation field, required non-zero on kinds 12 / 13 (PQP-0001, PQP-0002).
23. `OP_POOL_SELFTEST` as op 15 (op 13 until the owner's ruling of 2026-12-08) with its own digest, so the PQZL self-test of tokens without the property does not move
    (PQP-0051).
24. `verifierFee` 0 on every pool entry but step 1 (PQP-0061).
25. A creator memo on every non-empty delivery, in both modes (PQP-0081).
26. The pool payout blob in op 1's layout with a zero `P(v_f)` and its own `entryRef` (PQP-0027).
27. The merged form also requires `hashMatrix = 0` and `PRECOMPILE` (Codex ALL-22): the Poseidon2 matrix's larger proof
    and an `OFFCHAIN` verdict whose signer count can change after creation leave the worst merged rows at ≈ 0.13 M under
    and over 2^24; such tokens take the two-step form, the final L3 measurement may widen it (PQP-0003).
28. The auditor reads a link ciphertext on an `OFFCHAIN` token only after verifying its op-14 proof itself, the proof
    from the link transaction's calldata, no contract change (Codex ALL-3; PQP-0036), rather than an opening on the link
    (which nobody but the auditor could check, so a withdrawer could make the link unreadable).
29. The sink's `FULL` kept by the payee's check, with the step-1 leg seed sealed in the delivery (`seedLeg`, PQP-0081),
    and under `CHAIN_DERIVED` by the exclusion of an `Unreadable` sink credit (Codex ALL-5; PQP-0020).
30. With the link nothing is paid before it, the withdraw's `fee` included; the change is spendable at once (Codex
    ALL-4; PQP-0026).
31. `reservedLeaves` reserved at step 1 (Codex ALL-9; PQP-0007). The terminal spend at a full tree and the SDK's
    `TreeFull` rule are dropped (owner 2026-12-01, the contract-layer review's B-14).
32. The spend log and the ordered pages `poolDeposits` / `poolSpends`, reads of nothing secret of another UA (the
    owner's restatement of call 64, 2026-12-02; was "reads keyed by the reader's own UA only"), and
    checkpoints bound to the block hash and `assocEpoch`, taken from the Zether anonymity spec's ZAP-0056 / ZAP-0066 (Codex ALL-7,
    ALL-12; PQP-0009, PQP-0042, PQP-0092).
33. The auditor of a two-step or linked obligation is the epoch's at the withdraw / step A (`auditorEpoch` in the
    record), as CTR-PQZ-0043 keeps each entry's epoch (Codex ALL-14; PQP-0028, PQP-0029).
34. The stored-node association tree stores its level-0 node too, one `nodeAt` rule (Codex ALL-11; PQP-0009).
35. The payment request names `(chainUid, token)` and the payer refuses another, as the Zether anonymity spec's ZAP-0055 (Codex
    ALL-1; PQP-0092).
36. The sink's absent `O_t` kept in op 1's fixed layout as `OPEN` zero bytes, hashed as `keccak256(0^OPEN ‖ [O_a])`,
    the op-1 writer's one exception for `toUA = POOL_SINK` (Codex RR-2; PQP-0020).
37. A `CREATOR` pass of a hidden-deposit line on an opening token seals the line's step-1 `seed_leg`, and the pass
    payee checks the line's sink credit before showing the change, learning the line's deposit amount (Codex RR-3;
    PQP-0020, PQP-0081, §13): no contract change, no new key; an owner row was not needed.
38. Dependent node jobs accepted with their parent, persisted, released once their prerequisite records are canonical (NODE-JOB-0032), and
    ended `dead` with `POOL_REPROVE` when the state moved, on final evidence (NODE-JOB-0031) (Codex RR-5; PQP-0094; owner 2026-11-30 for the state).
39. A completion log in state (`completedDeposit[i]`, written by every step 2), which every reader follows from its
    cursor, with the association root compared at every incremental read and a difference treated as an inconsistent
    node (Codex RR-8, R2-9: the earlier reread from the lowest pending position could repeat a scan from 0 for every
    completion behind one old pending credit; PQP-0009, PQP-0092).
40. The payout's parent seed `seed_out` over both keys and both versions, rather than a fresh step-B salt kept for
    recovery, its leg seed derived by op 1's `leg_seed` through the guarded `seal_leg` (Codex RR-9, R2-2; PQP-0064);
    a step B's also over the epoch auditor's UA and the opening KEM keys' hashes (PQP-0064's Change of 2026-12-23).
41. Every mandatory continuation priced with the actual authorization shape before the first irreversible step, the
    SDK refusing there with zero sends: step 2 before step 1 too, the authorization the worst encoded `UASig` over the
    signing lists the verdict's own check accepts (`requireAuthorized` → `UARegistry._msig`: enabled and accepted
    slots in increasing order, below the threshold before the last member, at least it at the end, no minimality;
    at most 16 slots, enumerated; each member kind at its length; the registry's `_authBytes` a budget only, never the
    encoding), each list's full calldata floor and standard side (its own calldata charge included) computed before
    the maxima are taken; a WebAuthn member only at the maximum assertion length its authenticated descriptor commits
    to, else not counted (realigned in the SDK round to the lean service: VS-0034's 64 KiB result bound, the descriptor
    dropped; SDK §10); a member counted only when a configured result path carries its largest framed part in a
    selectable encoding, sized as the outcome that signer returns (a single-key verifier's `verdict` with its full
    kind-specific `UASig`, a WebAuthn signer's 96-byte `keyData` included, each fixture accepted by
    `requireAuthorized`; a member's `part`); each part checked against its member's bound before assembly and the final encoded bytes
    before every broadcast; calldata-only ceilings labelled apart from attainable quorums; the budget pins asserted at
    the maximum proof and the landing pins at a valid proof's actual length (the floor exact, the standard side
    measured and the binding side recorded, inclusion by `max(floor, standard) ≤ 2^24` and regular + state within the
    block, no ordering of the two sides required), each fixture verifier registrable on its
    profile (the 16-slot one on the precompile profile, its registration refusal pinned on the software profile, a
    seven-EOA and one-`mldsa65` verifier landing there); and §18 Q9 (a)'s wait
    applied to a pending step 2 as to step B and the link (Codex RR-13, R2-1, R2-7, R2-10, R3-7, R4-5, R4-6, R4-8,
    R5-1, R5-5, R6-3, R6-5, R7-1, R7-2, R8-3, R8-4; §10, PQP-0062, PQP-0091, PQP-0094).
42. Replaced by the owner's ruling of 2026-12-01 (review A-11): a refused fee recipient of a deferred fee is paid
    nothing and the fee goes to the payout's recipient; the paying entry lands (§6).
43. The full stored-node path (66 slots) budgeted for every association insert where `poolAssocStep() = 2`, with no
    path read (Codex RR-16; §10).
44. The auditor's tool keeps and exports the verified link proofs' bytes with their exact `ctx` and a canonical
    locator, so a restored tool re-verifies without history, the statement from current canonical state (the settled
    link's immutable inputs), the locator for misconduct attribution only; misconduct only on a match with the landed
    verdict's hashes, a local verifier fault never reported as a rejection (Codex RR-17, R2-6, R3-6; PQP-0036).
45. The node verifies a fee-deferred parent's link proof locally, checks the link against the projected parent record
    (nullifier, chain, token, recomputed `linkHash`, a deadline at least the parent's plus the node's release margin,
    the child's encoded fit), on an `OFFCHAIN` token the verifier's key checks on the link's auditor key at the same
    pinned block, its cached proof results keyed by the chain and the canonical registration evidence (`pqzPopHash`
    included) and dropped with a discarded checkpoint, the current version and ownership read afresh at the parent's
    pinned block, and its lane and fee binding, before broadcasting the parent (Codex R2-3, R3-2, R4-1, R5-2;
    PQP-0094).
46. An off-chain resend addressed to the original request's custody version only (Codex R3-3: the replacement
    transport key is withdrawn, no signed payload bound it), not the UA's latest version; the group approval names
    the payee as spender of a deposit for another owner and its `LINEAGE` ragequit limit (Codex R2-4; PQP-0039, PQP-0090).
47. Key reads chosen by the scanned pages and the token's configuration (every hidden-payout recipient's and
    auditor's version list and recorded keys, the current keys of every pending obligation's recipient and auditor
    (read by the registry's rotation lists since 2026-12-23, [PKR-0002](2026-12-23-pqz-pool-key-refresh.md#PKR-0002)),
    and the active auditor's current key and opening key), every destination's key, seen in history or not, from the
    payout-key bundle of its payment request (key class, scope, version, `pqzKey`, `openKem`, with `pqzKeyHash =
    keyHashOf(0x0142, pqzKey)` and `openKemHash` over the 1,601-byte key or zero, as the registry signs them), which
    the issuer takes from its own UA's current record (not its seed) and matches to it, whose integrity is the
    request's and which the chain binds at landing, carried only by a request offering a hidden PQZ-account payout (a
    note-only request needs the same-seed `a_k` and family-2 KEM check alone, so a UA with no PQZ account key can
    receive notes; the payer refuses it for a hidden payout); a stale bundle on the two-step form a recoverable pending
    step B (Codex R2-5, R3-4, R4-2, R4-3, R4-4, R5-6; PQP-0090, PQP-0092).
48. A continuation over the cap under the current quorum held `waiting` (`POOL_QUORUM_UNFIT`) with no verdict request or
    broadcast, the expiring job apart from the durable obligation; on resumption an expired or old-epoch verdict is
    renewed over the same proof, `dead` with `POOL_REPROVE` only for an expired struct or a changed proof-bound input; renewal
    authority by request class: step 1 and a ragequit by their unexpired `pqzAuth` / `poolAuth`, a `poolNoteOut` by
    either authorized subject (the node's bound lane key included), a step 2 only by the depositor's signer on the
    wallet side (never a subject key on the node, NODE-GEN-0001), held `waiting` (`POOL_REQUEST_AUTH`) with its proof
    until that request is attached (item 51), and returned there with the proof kept, a replacement accepted at once
    (a step 2 still journaled: only at its nonce's settlement, answered meanwhile by NODE-JOB-0030's table of answers,
    its submitter attaching only while it waits under `POOL_REQUEST_AUTH`, read from that job event or the job's
    snapshot; Codex node review R6-10, R7-10), when the attached
    request stops being usable: at its `expiresAt` with no verdict held (dispatch stopped, its verified
    parts kept and delayed results for the same digest still collected while that digest is current), when a held
    verdict expires or its epoch passes, or when the token's verifier or epoch changes (old-epoch results discarded;
    `POOL_QUORUM_UNFIT` first when the new quorum does not fit) (Codex R2-10, R3-8, R4-7, R5-3, R6-2, R7-4, R7-5;
    PQP-0063, PQP-0091, PQP-0094).
49. Every continuation priced at the verifier's maximum proof length of its relation, set and matrix (`max_len`,
    generated into the vectors) rather than a measured proof or a prover limit with retries; the consequence stated
    (a verifier whose quorum puts step 2 over leaves the token without SDK hidden deposits, self-deposits included,
    and with public denominations off without any SDK deposit route) and the deposit availability shown before
    funding (Codex R3-1; §10, PQP-0091).
50. Wallet caches of pointer bytes and key records, and the node's cached scoped-key proof results, bound to the chain
    and the canonical checkpoint they were learned under, keys identified by PKR-0001's name (registry, key class and scope, UA, version
    and pointer; was `(registry, scope, ua, version)`) (the
    node's by the registration evidence too, `pqzKeyHash` and `pqzPopHash`), entries after a discarded checkpoint
    dropped (Codex R3-5, R5-2; PQP-0092, PQP-0094).
51. A fresh request authorization attached to a waiting job by a job-API addition, `POST /v1/jobs/{uid}/request-auth`
    (namespace-scoped, named fields, idempotent on the payload hash, checked against the job's retained statement,
    proof, depositor, the token's current verifier and epoch, and both minute-aligned, ordered times within every
    asked signer's VS-0004 limits), rather than a new submission, which `NODE-JOB-0004` would answer with
    `IDEMPOTENCY_MISMATCH` or `PREVIOUS_GENERATION_LIVE`; called by the job's submitter, its namespace (a `submit`
    credential stays server-side, NODE-ADM-0006), which hands the depositor's wallet the retained request inputs by
    deposit identity and receives its signature (an SDK handoff off the node), the wallet signing only over a proof it
    recorded for that statement or verified locally; a fresh install without such a submitter proves step 2 afresh,
    the old job then `consumed` (G6), never `dead` for it, the deposit reconciled from the final event; the node spec
    carries the route (Codex R5-4, R6-1, R6-2, R7-3, R7-6; PQP-0091, PQP-0094).

52. Replaced by the owner's ruling of 2026-12-01, [CTR-GOV-0034](../../decisions/CTR-GOV-0034.md): exclusion follows the
    regulated `freeze` pattern, the token's direct entry `poolExclude` (PQP-0037, renamed from `mtxPoolExclude`) relayed
    by the GovernanceRouter's op `mtxPqzPoolExclude`, specified in the router's own rules (PQP-0110).
53. The group custody attestation as a PQZ struct of its own, `PqzPoolCustody`, with ZAP-0053's fields, under
    `PURPOSE_PQZ_POOL` (PQP-0090 took "ZAP-0053's"; one struct per design keeps PQZ and Zether apart) (PQP-0112).
54. The SDK's own refusal names (PQP-0116) and the split of the vector rows by generator (PQP-0119).
55. The relay path per entry (PQP-0124, the contract-layer review's X-3): every entry but step 1 a direct call, off
    `mtxSelectors()` / `_uaAllowed`, as NODE-JOB-0030's rows already carry them.
56. The `ConfidentialConfig` field order: `pqzPool` then `zetherPool`, both from the first release that carries either
    (PQP-0001, X-4).
57. The token checks the shared sink pointer at `initialize`: `keccak256` of the key it expands from the seed (its own
    `chainUid`, `PqzSet.NAME`) against `keccak256` of the pointer's data, else `PoolSinkKeyMismatch()` (PQP-0005; the
    contract-layer re-review, R2-A-1, its call 48). Call 48 named a per-set constant `PqzSet.POOL_SINK_KEY_HASH`
    written by `gen_set.py` and no expansion on chain; the seed carries `chainUid` (owner 2026-12-01: one key per chain
    and set), so no per-set constant can hold the key's hash, and the token expands it (under 1 M regular, no state
    [estimate]).
58. The redirect of a deferred fee applies only to the hook's named decisions (`FeeRecipientFrozen`, `NotAllowed`,
    `Denied`, `NotEligible`); any other revert (`ComplianceRegistryUnavailable`, `ComplianceRegistryGasStarved`)
    reverts the paying entry with nothing consumed (the contract layer's §6; R2-A-2, the review's call 49).
59. A redirected fee follows the payout's own path: the payout's recipient passes `_regReceiver` at the paying entry,
    at a step A's link too; a refusal holds the fee and the payout together as ruling 16's deferred payout,
    `PoolRecipientRefused(ua)` (§6; R2-A-3, the review's call 50). With it, the event `PoolFeeRedirected(nf, from, to,
    amount)` (R2-A-7).
60. Step 1's `UAEnvelope` twin signs the typed struct `UAPqzPoolDepositHidden`, the entry's named arguments in their
    order as op 1's `UAPqzTransferSingle` (PQP-0109, PQP-0112, PQP-0119; the node's `typed.rs` row with its round; R2-X-1,
    the review's call 51).
61. `mtxPoolDepositPublic` and `mtxPoolPostAspRoot` are direct `call` rows with no envelope, their signed structs
    carrying the UA nonce, as the Zether design's signed entries (PQP-0124; R2-X-4, the review's call 52).

Added by the `ua-rs` layer review's fix round (2026-12-02, `scratchpad/anonymity-uars-review-20261202-0029/`; the
owner may override):

62. `poolSeed` keyed by the note owner's `ua` (`info = "scaas.pqz-pool.v1" ‖ ua`), as the Zether design's ZAP-0053, in
    place of `u32(account) ‖ u32(i)`, which named no `(account, i)` per UA and let two UAs on one seed issue the same
    `a_k`; for an `msig` UA the building or issuing member's BIP-39 seed keyed by the `msig`'s `ua`, as CLI-SGN-0050's
    opening KEM key of a scoped record; a restore rebuilds every address secret from the mnemonic and the `ua` (PQP-0090; review U-1).
63. A `CREATOR` first pass keys `ρ′ = H_8(ρ)` with the passing build's salt (the domain `π` with the salt's two words added
    to words 0, 1, as tag 9's pad), so an expired pass to one payee does not give a later payee's `ρ′` away (Codex L0 review
    C-1, 2026-12-02); a note already passed keeps `H_8(ρ)` under `π`.

Added by the SDK layer review's fix round (2026-12-02, `scratchpad/anonymity-sdk-review-20261202-0823/`; each a
controller call the owner may override; each for both designs where it says so, the Zether side in its own files):

64. The payee's payment KEM public key travels in the payment request (`kemPk`, the canonical 1,601 B key, a
    fixed-length named field of PQP-0115's wire form); the payer checks `keccak256(kemPk)` against the request's
    `kemPkHash` and reads nothing keyed by the payee while it builds (**restated by the owner 2026-12-02**, ruling 17:
    the payer reads nothing secret of the payee; public data keyed by the payee, its `kemPk`, a published request,
    registry records, may be read); the key's match to the payee's registry record is
    checked only by the payee's own tools (the issuance check, PQP-0090), never by a build-time keyed read. Both designs
    (the Zether design's ZAP-0056 as stated) (SDK PQP-0092; review P-3, Z-1).
65. The gateway's `POST /v1/op` takes the unsigned pool entries of PQP-0124 and of the Zether design's ZAP-0084 as `call`
    rows: the proof is the authority; the node sends one only when the entry's bound `relayer` names this node (PQZ:
    one of its lane addresses, which alone may send; Zether: its fee recipient) and its fee meets the node's quote, after
    the existing simulation guard; PQZ step 2 the same, fee 0 under the gateway's existing fee-0 rule. NODE-GW-0003 and
    NODE-JOB-0030 carry it, with the Zether pool rows added to the node spec (SDK PQP-0091; review X-1, X-2).
66. The proof's root is read at the head: the 30-root window and the chain refuse a stale or reorganised root, and a
    refusal rebuilds the proof; a note is shown as received only from final blocks (CLI-SDK-0010). Both designs (SDK
    PQP-0092, PQP-0117; review Z-2).
67. Zether design only (recorded here to keep one numbering): the SDK fetches the final transcript, checks it against
    the existing `POOL_TRANSCRIPT_SHA256` and derives the powers from it; no second pin (review X-4).
68. The tree arithmetic (a root from the leaf pages, the association root, an ASP list's root, a label's path and the
    exclusion path) is exported by the `ua-rs` facade as public calls, read against PQP-0119's hash rows, and the SDK
    calls them; CLI-SDK-0001 is kept (no hash a byte format fixes is computed in SDK code). Both designs (PQP-0115,
    SDK PQP-0092; review X-5).
69. The gateway door (`POST /v1/op`) also takes the Zether design's signed pool entries (hidden and public deposit,
    ragequit, ASP root): direct calls carrying their signer's signature, which the token checks, since a Zether UA need not
    hold a native key; the hidden deposit pays the node through `t.beneficiaryUA`, the fee-0 ones under NODE-GW-0001's fee-0
    rule; `GET /v1/gateway` lists which fee-0 pool entries a gateway takes (review R2-X-1, R2-X-2, 2026-12-02).
Owner ruling (2026-12-02): a WebAuthn (`webauthn-p256`) verifier member keeps VS-0034's 64 KiB bound, no tighter one;
it counts in a step-2 quorum only at `n2048-kmax1024` (16,581,528 with the member alone), and at the larger sets
(17,406,872 at `n2304-kmax4096`, 19,196,824 at `n2560-kmax16384` [computed]) a quorum must reach its threshold without
it: a stated limit (PQP-0097, §10 of the SDK spec).
Owner ruling (2026-12-02): a self-relay of a withdraw (the user's own account as sender) is allowed, in both designs, on
the user's explicit choice after the display shows that the sender account is tied to the withdrawal; the relayer
remains the default path (PQP-0093, the Zether design's ZAP-0059; replaces review Z-4's `AnonSelfRelayRefused`).
Owner ruling (2026-12-02; owner: yes): the late dedication of a payment KEM version, in both designs, as ruling 17
states it (PQP-0126, PQP-0114, PQP-0117; the Zether design's ZAP-0087, ZAP-0075, ZAP-0078).
Owner ruling (2026-12-14; owner: yes): a per-version view handle issues a payment request only for a pool that one
of its carried entries dedicates to its own version, and refuses any other (`KemVersionDedicated`); a per-version key
of a shared version watches and issues none; no byte format changes. No funds are at risk (the spend key and the root
view keys see every version): the effect is privacy and bookkeeping separation only. Rejected: a per-version export
carrying every entry, which would give a third-party holder the private pool → version map (Codex re-read of
2026-12-14, C-1; PQP-0126's Change of that day, PQP-0114, PQP-0116, PQP-0117; both designs: the Zether design's
ZAP-0087 with its Change of that day, ZAP-0075, ZAP-0077, ZAP-0078, a token in place of a pool).
Owner ruling (2026-12-14; owner: yes): a shared or a full view handle fails closed at the handle. When it issues a
payment request for a pool of chain X, the read of X's `paymentKemVersions` that the issuance already makes decides:
a listed version its bytes do not know refuses the request (`KemDedicationsUnconfirmed`) for that chain's pools
until a new export; for watching the version is shown as unconfirmed. This replaces, for issuing, "a listed version
that no entry names is taken as shared" and R3-S-1's stated limit (calls 76 and 81). Cost: after a new version is
published on a chain, shared and full keys stop issuing for that chain's pools until the user exports again. No funds
are at risk: privacy and bookkeeping only. Rejected: watch-only shared and full keys (delegated issuing lost); a
stated limit only. A per-version handle is unchanged. How the bytes know a version is controller call 297 (Codex fix
re-read 3 of 2026-12-14, P-7; PQP-0126's second Change of that day, PQP-0116, PQP-0117; both designs: ZAP-0087's
second Change of that day, ZAP-0077, ZAP-0078).

Added by the O4 review's second-round fixes (2026-12-02, `scratchpad/anonymity-o4-review-20261202-1032/`; each a
controller call the owner may override; each for both designs, the Zether side in its own files):

70. The shared and the full view key cover the payment KEM versions made from the exporting seed, every one, later
    ones included; on an `msig` UA a version made from another member's seed is outside them (a stated limit). The
    import checks every listed version whose `kemPkHash` the carried root rebuilds, at least one, and shows the others
    as outside the key (PQP-0126, PQP-0114; the Zether design's ZAP-0087, ZAP-0075; review R2-Z-1).
71. The dedications never rest on one device's memory: a wallet restored from the seed, and any handle without the
    dedication list (or whose list does not name the version), issue no payment request until the user has confirmed
    the dedications (`KemDedicationsUnconfirmed`, PQP-0116, ZAP-0077); a per-version or shared view-key export (the full
    key's included) carries the dedication entries of its scope in its wire form, so a view handle refuses a request
    that breaks them (PQP-0126, PQP-0117; ZAP-0087, ZAP-0078; review R2-Z-2).
72. Rows R2-Z-3 … R2-X-2 as the review proposed: a dedication keyed by `(ua, family, version)` on every chain, a
    version number unused in every registry the wallet uses (R2-Z-3); a shared or full handle re-reads the watched
    UA's version list at each scan under the decryption-read rule (R2-Z-4; a read the owner's restatement of call 64,
    2026-12-02, allows as public data, not an exception); a Zether shared or full key's reach on
    another `CREATOR` token named in full (R2-Z-5); the PQZ leaf rebuilt with `a_k` under the opening key's version,
    with its vector (R2-X-1); the SDK's view-key rows and tests by tier and scope, the dedication refusals the SDK's,
    and `ua-rs` carrying the dedication entries without deciding them (R2-X-2: of the review's two options, the first).

Added by the O4 review's third-round fixes (2026-12-02, `scratchpad/anonymity-o4-review-20261202-1032/fable-R3.md`;
each a controller call the owner may override, under the owner's principle of lean specs: compute only what is
needed, remove a mechanism rather than grow it; each for both designs, the Zether side in its own files):

73. A published request binds its order: `UAPaymentRequestRecord` gains `uint32 seq` and `setPaymentRequest` requires
    `seq == paymentRequestCount(ua, family, token)` (`UAPaymentRequestSeq`), the order per `(ua, family, chainUid,
    token)`, so a record signed and never landed dies once another lands; the used-key slot and `UAPaymentRequestUsed`
    are dropped (two to four new slots per request; selector `0x55904983` → `0xd25ec809`, one more word when
    `kemPkHash` is set (Task 25d)) (ZAP-0054, PQP-0080; review R3-C-1).
74. No `channel` byte (wire form, store, tests): a dedication is token → version, and the same rule covers every
    request for that token, off-chain or published; a separate receiving channel is a token-dedicated version the
    user publishes under, with no second dimension (PQP-0126, PQP-0116; ZAP-0087, ZAP-0077, ZAP-0054; review R3-X-1).
75. The view-key wire form keeps its `u16` dedication count (the SDK's cap 1,024 entries) and carries `(chainUid,
    token, version)` per entry, 60 B; the dedication point and the earlier versions stay in the sealed store as
    display data only, the point the block at which the version's `setPaymentKemKey` landed on that chain (a restored
    wallet re-reads it), the earlier versions a list; custody role 3 stays, completed by call 78 (PQP-0126, PQP-0117,
    PQP-0114; ZAP-0087, ZAP-0078, ZAP-0075; review R3-U-1).
76. One confirm call per design, `pqz_anon_dedications_confirm` / `zether_anon_dedications_confirm` (the entries as
    named input, an empty list valid, shown and kept in the sealed store); a carried list is complete for the
    versions the registry lists at import, so such a version no entry names is shared and needs no confirmation; only
    a version first seen by a later re-read waits for confirmation; a dedication made after an export reaches a handle only by a new export (PQP-0126, PQP-0116; ZAP-0087, ZAP-0077; review R3-S-1). Amended by call 297 (a version is shared when `knownVersions` alone names it) and by PQP-0126's and ZAP-0087's definition of the confirm call (kept on the spend handle, nothing kept on a view handle).
77. A late dedication of a token with a published request republishes the token's request under the dedicated
    version (one `setPaymentRequest`, a transaction the user confirms), and the display says that payers by UA pay
    under the earlier version until it lands (PQP-0126, PQP-0116; ZAP-0087, ZAP-0077; review R3-X-3).
78. Rows R3-N-1, R3-C-2, R3-X-2 and R3-X-4 as the review proposed: the selector pinned, `setPaymentRequest` in the
    `UA_WRONG_GENERATION` list, `aK` bounded by family at the node (R3-N-1); `paymentRequestLatest` returning `(0, 0,
    "")` at count 0 and the payer's `AnonRequestNone`, the built form's chain word and token from the registry read
    and the key asked, the request list read as storage words at a pinned layout, `UAPaymentRequestVersion` for an
    unpublished version (R3-C-2); role 3 in both SDK custody rows, the cosigner's refusal of a member other than the
    version's, its vector and display (R3-X-2); a published request named in the registry's disclosure, its display
    row, the registry-read address in §12 and the deposit confirmation, and the Zether ruling 14's "of the exporting
    seed" (R3-X-4).

Added by the O4 review's fourth-round fixes (2026-12-02, `scratchpad/anonymity-o4-review-20261202-1032/fable-R4.md`;
each a controller call the owner may override, under the owner's principle of lean specs; each for both designs, the
Zether side in its own files):

79. A payment by UA alone is built only from records the payer verified itself (review R4-X-1, closed rather than
    stated): `setPaymentRequest` keeps the record's signature by SSTORE2, as `setPaymentKemKey` keeps its own, its
    pointer packed in the request's first slot (`kemVersion ‖ k ‖ sigPtr`), so no new slot; ≈ 1,530 state gas per
    stored byte and the code account's creation [estimate]: a 64 B signature ≈ + 0.1 M, an `mldsa65` one ≈ + 5.1 M;
    the views return the signature. The payer rebuilds both digests from the words read (`chainUid` the pinned chain's,
    `token` the one asked, `seq` the index read; `kemPkHash = keccak256(kemPk)`) and checks both signatures over
    `uaMessage(kind, PURPOSE_PAYMENT_KEM, digest)` under key data whose hash is the UA it was given (CTR-UA-0002; no
    rotation, CTR-UA-0013). For an `msig`, CTR-UA-0074's reader rule ties only version 0 to the id (`uaOf(0x0120, bytes(s))
    == ua`); a structure at a version ≥ 1, an `msig` member at its own version ≥ 1 and an ERC-1271 member are state the
    id does not commit to, so such a payee is paid by UA only under ARCH-POS-0015's majority option with at least three
    nodes (amended by call 93: every `msig` payee, at any version; an ERC-1271 member refused in every case, call 94).
    Any failure is `AnonRequestUnverified`, zero sends; a payer with three or more nodes reads under the
    majority option in every case (defence in depth, not the guard). The stated residue: a node withholds, or serves an
    earlier genuine request or a genuine record that never landed, each paying the payee's own address. The "a lying
    node can redirect it" limit and the deposit confirmation's registry notice are removed. Vectors and negatives: a
    forged `aK` in a valid-looking record, a substituted `kemPk` with its hash, a signature by a key not hashing to the
    UA, a replayed older genuine request (paid to the payee, asserted), an `msig` at version ≥ 1 without agreement
    (ZAP-0054, ZAP-0056, ZAP-0076, ZAP-0077, PQP-0080, PQP-0092, PQP-0115, PQP-0116, both §12 texts; the ARCH-POS-0031 owner Change's
    payer, "checking the record's chain word and token", now also verifies the signatures).
80. A signed `setPaymentRequest` is kept by the SDK as pending until it lands or is dead (the token's count passed its
    `seq`), the display saying that anyone may land a pending one; a dedication of a token with a published or a
    pending request republishes it (call 77's condition widened) (PQP-0116, PQP-0117, PQP-0126; ZAP-0077, ZAP-0078, ZAP-0087;
    review R4-C-1).
81. The confirm call adds entries for versions not yet confirmed, and an entry that contradicts a held one is
    `Argument`; a list is well formed when per chain each token has at most one version and each version at most one
    token, else `Argument` at export, import and confirm; the carried list is complete for the versions listed at the
    export, a version published and dedicated between export and import being taken as shared (the stated limit of
    R3-S-1, a new export), and the import's display shows every listed version with its status; any handle, the spend
    handle included, refuses a request under a version outside those its sealed store knows until it is confirmed
    there (PQP-0126, PQP-0116; ZAP-0087, ZAP-0077; review R4-S-1). Amended as call 76 is: by call 297 (no version is shared for being unnamed; a shared or a full view handle waits for a new export) and by the confirm call's definition in PQP-0126 and ZAP-0087 (it adds entries on the spend handle alone).
82. The 1,024-entry cap is enforced by `ua-rs` at export and import (`Argument`, before any parse), the confirm call
    takes at most as many, both SDK view-key rows name it, and both `ua-rs` test lists carry 1,024 accepted and 1,025
    refused (PQP-0126, PQP-0115, PQP-0116; ZAP-0087, ZAP-0076, ZAP-0077; review R4-U-1).
83. A cosigner checks a role-3 custody attestation against the role-2 attestation it kept in its sealed store when it
    approved that version, never one handed with the request; with none kept it shows "the version's member is not
    verified" and approves nothing by default; the vector adds a member's own role-2 attestation handed for another's
    version (PQP-0090, PQP-0116, PQP-0117; ZAP-0053, ZAP-0077, ZAP-0078; review R4-X-2).
84. A late dedication's republication is sent once the version's `setPaymentKemKey` has landed, final by the chain's
    rule. If declined or unsuccessful, the [payment notice](../../decisions/ARCH-POS-0031.md#late-dedication-notice)
    still follows publication state. The dedication point is re-read from the `UAPaymentKemSet` event,
    display data absent when the logs are not served (PQP-0116, PQP-0117,
    PQP-0126; ZAP-0077, ZAP-0078, ZAP-0087; review R4-S-2).
85. Both public-deposit rows take a payee UA alone, as the hidden deposit's, with `AnonRequestNone` and
    `AnonRequestUnverified`; both `KemVersionDedicated` tests cover the publication in both directions, the dedicated
    pair published as control (PQP-0116, ZAP-0077; review R4-X-3).

Added by the O4 review's fifth-round fixes (2026-12-02, `scratchpad/anonymity-o4-review-20261202-1032/fable-R5.md`;
calls 86–92 number the controller choices made beside the owner's ruling "payment KEM at UA registration" of
2026-12-02 (`d9d9e91ef`), as the review judged them, and calls 93–96 the round's other rows; each a controller call
the owner may override, under the owner's principle of lean specs; each for both designs, the Zether side in its own
files; the owner's rulings themselves are not reopened):

86. The registration's payment KEM entry stays outside the PoP: its own signature over `UAPaymentKemRecord` is its
    authority, so no CTR-UA-0007 typehash moves, a copy to another chain may carry or drop it, and a front-run without it
    is repaired by `setPaymentKemKey` with the same signature (ZAP-0054, PQP-0080; choice 1 of `d9d9e91ef`).
87. A group carries no entry by default (choice 2, amended; reviews R5-C-2, R5-X-3): an `msig` and the group-key kinds
    (MuSig2 `0x0110`, `0x0112`; FROST `0x0111`, `0x0113`; `bls12381-multi` `0x0121`) register with no entry and register
    their version at first receive on the group's explicit choice, the wallet showing the custody terms (PQP-0090, ZAP-0053:
    the version is derived from the seed of the participant whose wallet builds it, who alone opens and spends what is
    paid to it) before any participant signs the `UAPaymentKemRecord`. The contract's fact, corrected: a
    classical-dominant `msig` (empty `pop`) has no accepted slot at registration, so its entry fails `UAUnauthorized`;
    a PQ-eligible one's `pop` slots are accepted in the registration itself (CTR-UA-0037), so an entry they sign is
    accepted; one vector each. The wallet rule, both display tables, both `ua-rs` signing rows and texts, both SDK
    registration and first-receive rows, a FROST test (ZAP-0054, ZAP-0074, ZAP-0075, ZAP-0077; PQP-0112, PQP-0114, PQP-0116).
88. Choice 3 withdrawn (review R5-C-1): `registrationOf` returns `attrs.paymentKems` empty in every case, as a PQZ key
    added by `setPqzKey` is not in `attrs`; the registration blob does not move; the entries are read through
    `paymentKemAt` and listed by `paymentKemVersions`. The "same state" vectors hold as written: the one-transaction
    form and the split leave the registry's state equal word for word, `registrationOf` included (ZAP-0054, CTR-UA-0031's
    pointer in `accounts.md`, both overviews' vectors).
89. Six registration entries move, not five (choice 4, completed; review R5-X-1): `registerBlsMulti` `0x5f0c0ad6` →
    `0x8af5d800` beside the five stated, each recomputed as keccak-256 of the canonical signature with every old value
    reproduced first; `UARegistered`'s topic 0 moves (`0x3262…c2bd` → `0x4ec0…02da`, in full in ZAP-0054); the node's
    call-table and `PLAIN` (`REG`) rows (call 100 corrects "`TYPED`"), `guard.rs`'s registry rule,
    `selector_audit/`, NODE-GW-0003 and the `job-api.md` rows equal to the contract both ways, the indexer's filter, every log and `registrationOf` reader; `portable.json`'s registration rows regenerated
    by their generator; the calldata rows moved from typed data to an ABI row; `0x0121` may carry entries on chain.
90. The family list has one source (choice 5, completed; review R5-S-1): the registry's `paymentKemFamilies()`, a
    `uint256` bit mask; the SDK builds the registration by the registry's release (a registry without the view:
    refused by name, amended by call 98) and, on a `PaymentKemFamily` simulation refusal, registers without the
    entries, left to the first receive; the node bounds `paymentKems` by the same view; one test each (ZAP-0054, ZAP-0077,
    PQP-0116, NODE-GW-0003).
91. At most one entry per family, checked after CTR-UA-0007's step 8 through `setPaymentKemKey`'s own path (choice 6),
    which bounds the array at two (ZAP-0054).
92. The auto-split and the first receive (choice 7), its figures corrected (reviews R5-P-1, R5-X-4): an `mldsa65`
    registration with its proof and both entries is ≈ 4.9 M regular and ≈ 105–108 M in all on the precompile, and
    ≈ 21.6 M regular, ≈ 122 M in all on the cached path, so without the precompile it splits by the regular cap (2^24)
    whatever the block, each step fitting (`register` with its proof ≈ 9.1 M regular, each `setPaymentKemKey`
    ≈ 6.2 M regular and ≈ 13.8 M in all) [estimate from measured, `clients/scaas-sdk/gas/reference/` rows
    `ua-0x0131`, `pqz-pop`, `kem`]; `setPaymentKemKey`'s §10 row is ≈ 2.5 M + ≈ 1,530 a signature byte (measured since, with the KEM key's check of CTR-UA-0079 in each entry (`smartcontracts/evm/test/vectors/sdk_gas/UARegistry.json`, rows `payment-kem-0x0131`, `payment-kem-two-0x0131`): ≈ 4.6 M regular and ≈ 106–109 M in all on the precompile, ≈ 21.3 M regular and ≈ 123 M in all on the cached path, `register` with its proof ≈ 9.3 M regular, each `setPaymentKemKey` 6.04 M regular and 14.23 M in all, its state ≈ 3.1 M + ≈ 1,530 a signature byte; the split by the regular cap stands); the threshold
    is ARCH-POS-0033's block share, cited without a figure: the figure (66 %) is ARCH-POS-0033's Change on branch
    `register-split-66`, not merged here, and these texts follow ARCH-POS-0033 once it merges; the send order is
    `register`, `storePqzPop`, then one `setPaymentKemKey` per entry (ZAP-0054, its §10 rows, CLI-SDK-0009, both SDK
    rows and tests, both rulings).
93. Every `msig` payee, at any structure version, is paid by UA alone only under ARCH-POS-0015's majority read with at
    least three nodes, else refused (`AnonRequestUnverified`, zero sends); the same for a payee whose quorum uses an
    `msig` member; a single-signature payee keeps the one-node rule (review R5-F-1; this amends call 79's version
    split: the version itself is read from what the node serves, so retired version-0 slots and one lying node could
    redirect a payment). The test "an `msig` at version 0 verified from one node" is replaced by a version-0-tagged
    record of an `msig` at current version 1 from one node, refused, and an `msig` never updated refused with fewer
    than three nodes and paid with three that agree (ZAP-0054, ZAP-0076, ZAP-0077, PQP-0092, PQP-0115, PQP-0116, both §12
    texts, the ARCH-POS-0031 Change).
94. The payer's read of the key data and the forms (review R5-U-1): the registration's whole key data (as
    `registrationOf` returns it, amended by call 102) hashed against the id for every kind, the group key
    from inside it, a read of the stored key alone refused; both records' `UASig` in `requirePortable`'s form, stored
    as CTR-UA-0074 says; members read the same way within the structure's limits (256 members, two levels); a quorum that
    needs an ERC-1271 member refused in every case (pay on an off-chain request); a signature whose stored code would
    pass the chain's code-size limit refused by `setPaymentKemKey` and `setPaymentRequest` (`UAPaymentSigLength`;
    withdrawn by call 97).
    Vectors: a MuSig2 payee verified from its full key data and refused with only `Q` (ZAP-0054, ZAP-0076, PQP-0115).
95. Operators are told (review R5-N-1): NODE-GW-0003 and `sponsorship.md` carry the default registration's gas by kind
    class and the split's two follow-up jobs, quotas and registration policies counting per registration, not per job (amended by call 103: only the node's own split's follow-up jobs); an entry's `sig` outside `requirePortable`'s form is `BAD_PAYLOAD` before simulation (`job-api.md`'s row).
96. The small rows of review R5-U-2: `ua-rs` decides the dedication list's count and form and none of its other
    refusals; the registration calldata is an ABI row, not typed data; the registration display says that anyone may
    copy the record to any chain (so a family off on one chain stays on there once on anywhere) and that each family
    asks one more signature; the versions registered with the UA count as the registering handle's own publications,
    shared, never "first seen"; the choices of `d9d9e91ef` are numbered here (86–92) (PQP-0126, PQP-0114; ZAP-0087,
    ZAP-0075).

Added by the O4 review's sixth-round fixes (2026-12-02, `scratchpad/anonymity-o4-review-20261202-1032/fable-R6.md`;
each a controller call the owner may override, under the owner's principle of lean specs; each for both designs, the
Zether side in its own files; the owner's rulings are not reopened):

97. The payment KEM record stores like the chat KEM record (review R6-C-1): `setPaymentKemKey` and the registration's
    entries store `kemPk ‖ sig` by `SSTORE2.writeChunks`, exactly as `setKemKey` (pieces of at most 32,768 B), so any
    signature the kind allows is stored; `UAPaymentSigLength` is withdrawn (a contract cannot read a chain's code-size
    limit). `setPaymentRequest` keeps its signature in one `SSTORE2.write` blob (one packed pointer): stored bytes over
    65,534 B, or a `CREATE` the chain refuses, revert the library's `SSTORE2WriteFailed` at the effects, and such a UA
    is paid on an off-chain request. Vectors: a request signature of 65,535 B refused beside one that fits (corrected by call 107: a valid `msig` request signature whose stored form is over 65,534 B, beside the same `msig` with one member signature fewer); a 40 KB
    `msig` signature accepted by `setPaymentKemKey` and read back whole by `paymentKemAt` (ZAP-0054, its §10 row, PQP-0080).
98. A registry without `paymentKemFamilies()` (a release before the payment KEM record) is no target of this release
    (review R6-X-1; every chain is reset; this amends call 90): the SDK refuses to register on it by name
    (`RegistryReleaseUnsupported`, zero sends) and neither the SDK nor the node keeps the earlier registration
    selectors or `UARegistered` topic 0; the test "registered as before" becomes that refusal; the `PaymentKemFamily`
    simulation fallback stays (ZAP-0054, ZAP-0077, PQP-0116).
99. The vector rows that move are named by rule (review R6-X-2): every row of `ua/portable.json` and `ua/nested.json`
    that carries `args.attrs` gains `paymentKems`, empty in the existing rows, both written by
    `ua-portable-vectors.mjs`; the SDK's registration blob (`v: 1`) omits `paymentKems` (a copier takes the entries from
    `paymentKemAt`), so `registration_blobs.json` does not move (ZAP-0054, ZAP-0079, PQP-0119).
100. The six registration entries are the node's `PLAIN` (`REG`) rows of `typed.rs`, not `TYPED` rows: the pins name
     those rows, `guard.rs`'s registry rule and `selector_audit/` (review R6-N-1; ZAP-0054, both overviews' test and
     vector rows, NODE-GW-0003).
101. `UARegistered` emits `attrs.paymentKems` empty, as `registrationOf` returns it; the entries have their own
     `UAPaymentKemSet`; the "same state" vectors add equal `UARegistered` data for the two forms (review R6-C-2;
     ZAP-0054, both overviews' vectors).
102. The payer's key data is the one `registrationOf` returns: for `bls12381-multi` (`0x0121`) expanded from the
     pointer's `ua ‖` 48-byte-limb form, for a kind that stores no key (an `msig` among them, whose `keyPtr` after an `updateMsig` holds its current structure) the blob's key data alone (keyed on the kind by call 105), hashed whole against the id; a
     vector: a `bls12381-multi` payee verified (review R6-U-1; ZAP-0054, ZAP-0076, PQP-0115).
103. The quota counts a registration with the follow-up jobs the node's own split creates from one
     `POST /v1/ua/register`; a `setPaymentKemKey` that arrives as its own job is counted and priced by its own row
     (review R6-N-2; NODE-GW-0003, `sponsorship.md`).
104. The `msig` rule's tests pin the version tag (review R6-T-1): a genuine version-0 record that landed before an
     `updateMsig`, read with three agreeing nodes, still paid (CTR-UA-0074), and one of three nodes serving a record
     signed by the retired version-0 slots outvoted; call 79's text in `decisions.md` is marked amended by calls 93
     and 94 (ZAP-0054, ZAP-0076, ZAP-0077, PQP-0115, PQP-0116).

Added by the O4 review's seventh-round fixes (2026-12-02, `scratchpad/anonymity-o4-review-20261202-1032/fable-R7.md`;
each a controller call the owner may override; each for both designs; call 95's text above is marked amended by call
103, review R7-D-1):

105. The payer's key data is keyed on the kind, as `UAStore.registration` keys it (review R7-U-1; amends call 102's
     wording): for a kind that stores no key (an `msig` among them, whose `keyPtr` after an `updateMsig` holds its
     current structure, not key data) the blob's key data alone (ZAP-0054, ZAP-0076, PQP-0115).
106. The payer reads the payment KEM record as `setKemKey`'s is read (review R7-C-1): the pointer list's length word,
     that many pointer words, each piece's code in order, joined, the key the first 1,601 B and the rest the stored
     signature; the length word, served before any signature is checked, is bounded by the pieces the key and the
     payee kind's largest stored signature need (one for every single-key kind; an `msig` by its structure's limits),
     a larger count `AnonRequestUnverified` with no piece read; the pinned layout names the record's pointer list
     beside the request list. Vector: an oversized length word refused with no piece read (ZAP-0054, PQP-0080, both SDK
     layers).
107. The request-signature bound's vector is buildable (review R7-T-1; corrects call 97's vector): a valid `msig`
     request signature whose stored form is over 65,534 B refused `SSTORE2WriteFailed`, beside the same `msig` with
     one member signature fewer, under the bound, accepted (ZAP-0054).
108. A UA registered from a registration blob (a sponsored registration among them) carries no payment KEM entry,
     the blob's `v: 1` omitting `paymentKems` (call 99), and registers version 1 at its first receive like any UA
     registered without it (review R7-X-1; ZAP-0054, ZAP-0077, PQP-0116, both overviews). Test: a blob registration read
     back with no entry, repaired at first receive.

Added by the fixes of Codex's pass on the L0 changed by O4 (2026-12-02,
`scratchpad/anonymity-o4-review-20261202-1032/codex-L0.md`; each a controller call the owner may override; each as
Codex proposed; the owner's rulings on F-1's `CREATOR` limit, Z-1, published requests and registration stand):

109. Each opTag's constraint fingerprint joins the pool id's digest row (Codex L0 C-1): `keccak256` of the canonical
     encoding of the opTag's constraint system (constraints in builder order, wire indices, coefficients, a statement
     term by its offset), so its hash modes, tags and wiring; generated by `pqz-pool-vectors` into
     `cs-fingerprints.json`, never hand-written, read by `gen_set.py`, which writes a pool label's row only once the
     file exists. Negative: the `C0` nullifier's `nk` rewired to a free wire moves the fingerprint and refuses under the
     same label (PQP-0051, §15, PQP-0119; the L0/L1 plan's Tasks 4, 20, 21 and its rework entry for the built Task 4).
     Withdrawn by owner 2026-12-02, option a: the per-opTag constraint fingerprint is removed; PQP-0051 closes C-1 by
     process (new label, vectors in every client, full gate) and states the residual.
110. Full-line tracking by an incoming key needs `β = 1` / `passed = 1` (Codex L0 C-2): a note delivered with 0 is
     followed to its first kept change (PQZ; a passed change stays visible, `ρ′ = H_8(ρ)`) or its first withdraw
     (Zether, whose change takes `ρ′_free`); the SDK's scan accepts such a delivery and shows it as unpassed; vectors
     test both flags through a kept change (PQP-0011, ZAP-0028, both overviews' ruling and §12 texts and tables, PQP-0126,
     ZAP-0087, PQP-0117, ZAP-0078).
     Its vectors through a kept change withdrawn with the consequence tables (owner 2026-12-02, option a); the
     unpassed scan report stays.
111. ZAP-0064 names who reads a hidden Zether payout (Codex L0 C-3): whoever holds `nsec`, under `LINEAGE` the owner and
     a full view key, under `CREATOR` also the label's depositor and an incoming key that follows the line; export
     scope ZAP-0087's (ZAP-0064, the Zether overview's §12 table).
112. The tiers are described by their handles (Codex L0 C-4): one `(o, d_k)` computes one address; issuing addresses
     needs the address seed, opening deliveries the KEM seeds, the complete witness the handle's branches (`nk`,
     `d_k`); `ask` is the spend secret no withdraw or key-proving ragequit is proved without (PQP-0011, ZAP-0028, both
     overviews' rulings, ARCH-POS-0031 marked amended).
113. A Zether incoming key derives no `LINEAGE` nullifier and identifies no ordinary withdraw, but a `LINEAGE` ragequit
     (the cooperative exit of a received note) publishes the leaf index with `nf`, so a holder that recognized the
     delivered leaf identifies it (Codex L0 C-5; ZAP-0028, ZAP-0087, the Zether overview's ruling 14, §11 and §12 table;
     PQZ's narrower claim, cannot compute, stands).
     Superseded by call 118; its claim withdrawn with the consequence tables (owner 2026-12-02, option a).
114. PQP-0011's unlinkability claim covers the address values alone; two published requests of one UA name it and so
     link their addresses, the accepted disclosure of the owner's ruling on published requests (Codex L0 C-6).
115. The `ak` negative is a complete witness with a wrong `ask` and the correct `ak` supplied on its own, refused by the
     intact circuit and accepted by the single-edge mutant; Zether's `wMemo` `nk` wire case runs on the hidden
     `LINEAGE` withdraws only (Codex L0 C-7; §15, ZAP-0073, both L0 plans).
116. ZAP-0034's public-amount counterpart of the largest variant is circuit 7: 14,927 [measured] before the chain,
     ≈ 15,317 with it [estimate] (Codex L0 C-8).
117. PQZ names the address diversifier `d_k` throughout and the payout digit vector `δ` (merged hidden withdraw,
     hidden ragequit; the plan's gadget argument `dg`) (Codex L0 C-9; core §5, §7.3, §7.4, §7.6).
118. Each tier's power is one material-based rule, in both designs (Codex L0 R-4 … R-7, `codex-L0-R2.md`; it replaces
     the tier descriptions of calls 110, 112 and 113 and amends call 111): a holder of a tier computes exactly what
     follows from the tier's material (incoming: `o`, the address seed `ivkSeed` or `ivkSeed_v`, the payment KEM seeds
     of its scope; full: adds `ak`, `nk` and the full branch's derivations; spend: `poolSeed`) together with public
     chain data (events, ragequit indices, `changeIndex`, memos) and the deliveries and openings it can decrypt;
     nothing more is claimed. One table per design lists the consequences, each with its test (PQP-0011's rows 1–9,
     ZAP-0028's rows 1–9): under `LINEAGE` a ragequit of a received note or of its change shows its index and `nf`, and
     through a public `changeIndex` the withdraw that made the change (R-7); under `CREATOR` the current spend, its
     amounts and the successor's spend are stated apart (R-4: PQZ's `vMemo` pad takes the output `ρ′`, Zether's
     `wMemo` mask the input `ρ`); a reader of a hidden Zether payout holds the spent note's current `nsec`, and needs
     `v` for the change value, and the recipient and a `FULL` auditor read `w` from the credit (R-5, ZAP-0064); each
     witness input is named with its source, a received note's opening from its delivery or an imported opening, and a
     `C1` / `CREATOR` ragequit proof needs only the opening, executed only with the depositor's authorization (R-6).
     Handle restrictions read "the API refuses", apart from what the material computes. Applied at PQP-0011, ZAP-0028,
     ZAP-0064, PQP-0126, ZAP-0087, both export confirmations, both §12 privacy texts and tables; the owner's ruling texts
     (PQZ ruling 17, Zether ruling 14) are kept and annotated "read with call 118".
     Its consequence tables (PQP-0011's and ZAP-0028's rows) and the "Computes" columns of PQP-0126 and ZAP-0087 withdrawn by
     owner 2026-12-02, option a; the material rule per tier and scope, the API's refusals and the owner-ruled limits
     stay, with one sentence: any inference from the tier's material plus public chain data and the deliveries and
     openings it can decrypt is possible; the spec claims nothing further. Each overview keeps a short list of known
     disclosures, examples and not exhaustive (§12 here, §11 in the Zether design), from which the export
     confirmations are drawn, and each core lists the guarantees G1–G6 of computability with their assumptions and
     tests (PQP-0011, ZAP-0028; owner follow-up 2026-12-02); the ragequit privacy rows and confirmations read "can link the
     withdraw that created its change (public data); earlier hops may be inferable".
119. The view-key vectors test the rule (Codex L0 R-4, R-7): the two `CREATOR` deliveries (`β` / `passed` 1 and 0) are
     each spent by a hidden withdraw with a kept change and both change notes spent again, the incoming key's bytes
     checked against a full-view control over the same history; under `LINEAGE` a received note spent by an ordinary
     withdraw and its change then ragequit, identified by the incoming key through `leafIndex` = the public
     `changeIndex`; and a `C1` / `CREATOR` ragequit proof from an incoming opening, refused without the depositor's
     authorization (§15 of both overviews).
     Withdrawn by owner 2026-12-02, option a, with the consequence tables it tested; the view-key tests left are the
     API's refusals per handle and each tier's recovery of its own notes.
120. The constraint fingerprint's encoding is framed and byte-exact (Codex L0 R-1; PQP-0051): gate kinds, ordered
     operands, coefficients, literals and typed statement projections (word, low or high limb, polynomial
     coefficient) kept before constant folding; one preimage and digest pinned as the `probe` row, unchanged for another
     statement value and changed by swapping the limb projections (PQP-0051, PQP-0119, the L0/L1 plan's Task 20).
     Withdrawn by owner 2026-12-02, option a: the per-opTag constraint fingerprint is removed; PQP-0051 closes C-1 by
     process (new label, vectors in every client, full gate) and states the residual.
121. A pool label's fingerprint file may be absent only before the label's first binding; a bound label needs the
     builder's current output with exactly 31 distinct opTags per set and matrix, `gen_set.py` running
     `pqz-pool-vectors fingerprints --check` first; missing, stale and incomplete files are tested (Codex L0 R-2;
     PQP-0051, the plan's Tasks 4 and 20).
     Withdrawn by owner 2026-12-02, option a: the per-opTag constraint fingerprint is removed; PQP-0051 closes C-1 by
     process (new label, vectors in every client, full gate) and states the residual.
122. The one-edge negative binds and checks the honest output in a temporary ledger first, holds slot and constraint
     counts fixed (a spare slot both builds allocate), and asserts exactly the 13 `C0` opTags per matrix; Task 21
     generates the real ledger before R-gen checks it (Codex L0 R-3; PQP-0051, the plan's Tasks 20, 21).
     Withdrawn by owner 2026-12-02, option a: the per-opTag constraint fingerprint is removed; PQP-0051 closes C-1 by
     process (new label, vectors in every client, full gate) and states the residual.
123. Task 21's pool self-test digest (built at op 13, moved to op 15 by the Merkle hash plan's Task 0) takes both pool ids between `pool_kat` and the four result bytes, PQP-0051's order, with a
     vector that changes when either id changes (Codex L0 R-10).
124. Zether's key-chain negatives run over every variant they apply to: the complete wrong-`ask` witness and its
     mutant at all 16 withdraw circuits and the `LINEAGE` ragequit, the nullifier's `nk` at the `LINEAGE` circuits,
     the `wMemo` `nk` case at the hidden `LINEAGE` circuits 8–11 (Codex L0 R-8; ZAP-0073, the Zether L0 plan's Tasks 10,
     11).
125. The PQZ L0/L1 plan names the diversifier `d_k` in every witness declaration and address-constraint test (Tasks
     10, 11, 14; Codex L0 R-9).

Added by the fixes of Codex's third L0 check and Fable's eighth round (2026-12-02,
`scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R3.md`, `fable-R8.md`; each a controller call the owner may
override; the owner's option a rulings on the constraint fingerprint and the consequence tables applied with them):

126. The spend tier's material and the witness's sources by branch (Codex S-5, Fable F8-7; both designs): the complete
     spend handle is the BIP-39 seed for the UA, so `poolSeed` and, beside it, the payment KEM root (a sibling
     derivation, ZAP-0054's path, not below `poolSeed`); `ask` from `poolSeed`, `nk` from `fvkSeed`, `d_0` from the
     unversioned `ivkSeed`, `d_k` from `ivkSeed_v`, a received opening from its delivery under its version's KEM seed
     (PQP-0011, ZAP-0028, PQP-0126, ZAP-0087).
127. PQZ's cooperative ragequit as Zether's (Codex S-12, Fable F8-4): under `LINEAGE` the depositor alone has no
     ragequit of a note it does not own (under `CREATOR` it ragequits a note of its line whose complete opening it holds,
     always on the `β = 1` path; qualified by calls 135 and 151, Codex T-6, U-15); the note's owner proves over the statement and the depositor signs `poolAuth`, the payout the
     depositor's, two separate refusals (the owner's facade, the token); the SDK offers it with payout 1 only, as
     `pqz_anon_ragequit_prove` / `_sign` (PQP-0030, PQP-0032, PQP-0114, PQP-0116, ruling 5, §15). PQZ's L0
     relation and PQP-0030's checks already accepted it; the contract prose, the SDK and the confirmations did not say so.
128. A Zether hidden-amount withdraw's auditor reads `w` whenever the withdraw carries the copy, `OPTIONAL` included
     (Codex S-10; ZAP-0063, ZAP-0064, the Zether overview's §12 table and §14).
129. The Zether L0 plan's Task 10 groups its cheats and mutants by the circuits each applies to (Codex S-15).

Added by the fixes of Codex's fourth L0 check and Fable's ninth round (2026-12-02,
`scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R4.md`, `fable-R9.md`; each a controller call the owner may
override; the owner's option-a rulings stay as ruled):

130. The known-disclosures lists are upper bounds: what a holder may compute, depending on mode and path (examples, not
     exhaustive; an item can overstate a given case, never understate it); items read "may" with their condition: an
     incoming key, each note whose authenticated delivery or replacement opening the holder has; under `CREATOR` a
     spend's amounts and change for a note delivered with `β = 1` or spent publicly (a `β = 0` kept change takes a
     free `ρ′`), a successor's amounts only with its secret, by delivery included; the privacy rows and export
     confirmations read the same (Codex T-4, T-16, Fable F9-5; both designs). Its path conditions are replaced by call
     141.
131. One display state for an own hidden deposit's original value: the transfer-recovery path's value once the chain
     confirms it, else `unknown` (no candidate: no export carries that path's seed, so every view handle); a later `w`
     on its line `unverified`; the same terms in both lists, both SDKs (PQP-0117, ZAP-0078) and the Q5 vectors (Codex T-5).
     Owner: yes, 2026-12-02 (Q5 ok): the option-a Change's "Q5's amount is shown unverified by the API" reads as these
     two states.
132. The guarantees state each assumption for the actual secret input and the observer's material: G1 adds `cheat_c1_ak`
     (PQZ) and the step B and link (PQZ: `ρ_w`, `ρ_l` on the spend branch); G2's test compares the exact serialized
     fields of the shared incoming, per-version incoming and full exports with independent values, the spend handle as
     issuer and control, listed in the L3 tests; G3 adds labelled-HKDF output separation and checks address derivation
     and KEM opening apart with same-version controls; G4 / G5 state nullifier unpredictability for an observer lacking
     the mode's secret (`nk` under `LINEAGE`; `ρ`, so the opening, under `CREATOR`) with the expected-nullifier rows and
     their controls, exclude holders of a note's opening, and limit address unlinkability to bare address values (a
     payment request names its UA by design); the Zether references read §14 (Codex T-11–T-15, Fable F9-1–F9-4).
133. The witness's sources field by field and the material by controlling seed: free and chained `ρ′`, the change's
     actual diversifier, the original hidden value from the transfer recovery; an `msig` or group-key UA (MuSig2,
     FROST, `bls12381-multi`) has one `nk` and one history per member or participant seed, its export confirmations
     likewise; Zether's token-local address scope kept apart from its cross-token KEM scope (Codex T-1, T-2).
134. Recovery records an outgoing deposit or a validated incoming opening and follows a `LINEAGE` line only with its
     owner's nullifier material; an imported opening stays receipt-only on an incoming handle (Codex T-3; PQP-0091,
     PQP-0092, ZAP-0053, ZAP-0054).
135. The cooperative exit is shown for an excluded `LINEAGE` note (PQP-0038) and at a full tree (ZAP-0069); call 127's
     denial of a unilateral depositor exit holds under `LINEAGE` only; PQZ takes ZAP-0046's lock and extortion statement
     with the wallet's warning (PQP-0030, PQP-0093), the owner's approval row names what the ragequit publishes in both
     designs, and PQZ's public payout makes a hidden deposit's value public (Codex T-6, Fable F9-8).
136. The cooperative exit's handoff: `…_prove` returns the public ragequit fields with the bounded proof; `…_sign`
     checks them against state and the confirmed terms and the proof locally (`HandoffMismatch`); tested between two
     wallets that share no private state (Codex T-7; PQP-0116, ZAP-0077).
137. ZAP-0023: a ragequit of a change note may link its immediate predecessor; earlier hops may be inferable (Codex T-8).
138. The Zether auditor reader checks the copy's presence first and returns `absent` (tested: a nonzero payout without
     the copy, a genuine zero with it); the hidden-amount withdraw takes a named `auditorCopy` input under `OPTIONAL`,
     included by default, shown on the approval (Codex T-9, Fable F9-7; ZAP-0074, ZAP-0075, ZAP-0077).
139. The Zether L0 plan's `w`-range pair runs on raw circuit inputs at circuits 0–15; the commitment and `wMemo` pairs at
     8–15 (Codex T-10, Fable F9-9).
140. PQP-0051's label bump applies to a relation released under a label; `v1` is exempt once, nothing having been built or
     released under it, so the O4 key chain enters `v1` (Fable F9-6; the L0/L1 plan's rework entry). Replaced by call 143.

Added by the fixes of Codex's fifth L0 check and Fable's tenth round (2026-12-02,
`scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R5.md`, `fable-R10.md`; each a controller call the owner may
override; the owner's option-a rulings and the Q5 reading stay as ruled). Two mechanisms that did not converge are
simplified rather than patched (calls 141, 142):

141. The known-disclosures lists are unconditional upper bounds: each item a broad "may" with no "when" or "unless"
     (an incoming key may see every note delivered to or opened for its scope's addresses in every pool its KEM scope
     covers; under `CREATOR` it may identify a received note's spends and learn the amounts of those spends and of
     the other steps of its line, the line's deposit amount included (`seedLeg`, PQP-0081; call 154); a full key may compute everything an incoming key may for every note its seed built or
     received, on every pool or token its KEM scope covers, and the spends, changes and hidden amounts of those notes'
     lines; a public ragequit may link earlier steps); call 130's path conditions are withdrawn; the privacy rows, the
     rulings' annotations and the export confirmations read the same (Codex U-7, U-12, Fable F10-6; both designs).
142. G1–G6 rest on one assumptions paragraph per design (seed entropy; every branch from the BIP-39 seed a labelled
     derivation with one-way, mutually separated outputs, siblings and signing keys included; the hash a PRF in a
     secret input and one-way per key-chain tag; the KEM / AEAD IND-CCA; the relations sound), and each guarantee
     names its secret: G1 `ask`, and for PQZ's step B and link an opening of the pending `cw` / `linkCommit` (op 14's
     opening, Task 14's `ln-drop-commit` beside Task 10's checks, the `ivk` and address-binding mutants); G4 `nk`;
     G5 per capability, the `CREATOR` nullifier unpredictable only to an observer lacking `ρ` and every material it
     follows from; the nullifier rows vary only `nk` under `LINEAGE` and only `ρ` under `CREATOR`, pool and index
     fixed, the original secret repeated as the equality control (§15, §14, both plans); tests are "exercised by", not
     proofs (Codex U-8 … U-11, Fable F10-7; T-13, T-14).
143. `v1` is the first implementation of the pool relations' proofs (the earlier hash KATs and assigned ids are hash
     rows, not relation-proof vectors); the owner's process (new label, new vectors, full gate) applies to every later
     relation edit; call 140's "released" condition is dropped (Codex U-14, Fable F10-5; PQP-0051, the plan's Task 4).
144. PQZ's cooperative-exit handoff carries the complete typed `PqzPoolRagequit` (`keyVersion` and `openingsHash`
     included); the two wallets' encoded operation and statement are compared byte for byte in the test (Codex U-1,
     Fable F10-2; PQP-0116, §15).
145. The handoff's local verification before `…_sign` applies the contract-equivalent proof-byte checks (Zether:
     ZAP-0036's canonical and per-element checks before the reference verifier; PQZ: the set's length bound and `pqz-ffi`'s
     verify over the token's statement); tested with the rejection fixtures and an honest ragequit through `…_sign`
     (Codex U-2; ZAP-0073, ZAP-0077, PQP-0116, §14).
146. An outgoing deposit for another owner is restored by its public identity (deposit number or label, value, leaf
     index); its payee and opening from the creator memo where one exists, else the sealed store, else `unknown`; no
     byte-format change; a note state "outgoing" and its kept fields (Codex U-3, Fable F10-1, F10-3; PQP-0091, PQP-0117,
     ZAP-0053, ZAP-0078; tested after a seed-only restore of a private third-party request).
147. Traversal and the duplicate-nullifier check run only on handles that return the nullifier; an incoming handle keeps
     the note receipt-only (Codex U-4; PQP-0092, PQP-0093, ZAP-0056).
148. On an `msig` or group-key UA the scope follows the seed's role: deposit reconstruction the builder, delivery
     opening the KEM custodian, traversal the note owner (B paying A tested); ZAP-0053's `nk` per UA, token and seed
     (Codex U-5, Fable F10-4; PQP-0011, ZAP-0028, PQP-0091, ZAP-0053).
149. A passed change's owner: the payee's request when built, the creator memo when recovered (Codex U-6; PQP-0011,
     ZAP-0028).
150. A received Zether hidden credit's amount is recovered only with the account's read key (the spend handle) or from a
     spend the handle reads; otherwise `unknown` (Codex U-13; ZAP-0053 (3), ZAP-0078, §11's list).
151. Under `CREATOR` the depositor's unilateral exit needs the live note's complete opening (always on the `β = 1`
     path); call 127's parenthetical and PQP-0033 say so (Codex U-15).
152. Zether's hidden-amount withdraw takes an optional change payee's request under `CREATOR`, distinct from the
     credit's recipient, tested with both `auditorCopy` choices (Codex U-16; ZAP-0077, §14).
153. PQP-0114's step-1 row carries PQP-0030's lock warning for a `LINEAGE` deposit for another owner under `NAMED_ASP`
     (Fable F10-8).

Added by the fixes of Fable's eleventh round (2026-12-02,
`scratchpad/anonymity-o4-review-20261202-1032/fable-R11.md`; a controller call the owner may override; wording and
homes only: no byte format, relation or contract check moves):

154. Fable R11's eight P3 rows, one call (both designs where they apply): (F11-1) §12's item 2, §13's view-key row,
     call 141 and PQP-0114's export row name the line's deposit amount (`seedLeg` under `CREATOR` on an opening
     token, PQP-0081) among what an incoming key may learn, still an unconditional "may"; (F11-2) the rulings'
     annotations read "states each case as an unconditional upper bound" and the privacy rows "as §12's / §11's
     list states" (the lists stay examples, not exhaustive; an item may overstate a case, never understate it);
     (F11-3) PQZ's A3 names the pending commitments' tags (`H_4`, `C_12`) beside the key chain's; (F11-4) G5 says a
     delivery "it did not build", Zether's G5 names the note's builder (the line's creator or an in-pool payer) and
     its G2 calls `ask` a sibling of `fvkSeed`; (F11-5) PQP-0116's local check is PQP-0104's call, `pqz-offchain`'s
     `verify_offchain` (PQP-0052's one pool dispatch, the precompile's too) with op 12, the token's `poolPsid` and the
     rebuilt statement, after `max_proof_len`; (F11-6) Zether's strict verify has a home: the pool crate's strict
     entry (ZAP-0073), `ua-rs`'s `poolVerifyRagequit` (ZAP-0074, ZAP-0076) that ZAP-0077's `…_sign` calls, and the L0
     plan's Task 13 refusing each point and alias fixture through it; (F11-7) PQZ's `poolRecover` restores outgoing
     deposits by their public identity and, as Zether's, returns no owner address (PQP-0091's test shows none), and
     both "Kept" lists hold an outgoing deposit's opening in `ua-rs`'s vault, by position; (F11-8) a line's
     traversal is the seed that holds its nullifier secret: under `LINEAGE` the note owner's `nk`, under `CREATOR`
     the line's `ρ` (PQP-0011, ZAP-0028, PQP-0091, ZAP-0053).

Added by the fixes of Codex's sixth L0 check (2026-12-02,
`scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R6.md`; each a controller call the owner may override; the
owner's option-a structure and the Q5 reading unchanged; no byte format, relation or contract check moves):

155. A5 is knowledge soundness of fresh proofs (an accepted fresh proof means its prover knows a witness) and the
     binding of the stored leaf and of the pending commitments (PQZ: `cw`, `linkCommit`) to their opening; G1 applies
     to the honestly generated note or pending commitment it targets. Both designs, each in its own core (PQP-0011,
     ZAP-0028) (Codex V-1, R6; owner: no; SPECIFIED).
156. G6's secret is satisfying the recorded depositor UA's authorization policy, its required quorum included (an
     `msig` member's key alone does not), not one signing key. Both designs (PQP-0011, ZAP-0028) (Codex V-2, R6; owner: no;
     SPECIFIED).
157. Traversal under `CREATOR` is the current note's `ρ`, continuing to a successor only when its `ρ′` can be derived
     (PQZ: `H_8(ρ)`; Zether: `hash2(RHO, ρ, 0)`) or its opening is held; a free change `ρ′` is the spender's. Both
     designs (PQP-0011, ZAP-0028); the known-disclosures lists stay unconditional "may" bounds (Codex V-3, R6; owner: no;
     SPECIFIED).
158. Zether only: the pool crate's `verify_strict` serves the ragequit circuits 16 and 17 only (its one consumer,
     `poolVerifyRagequit`); another `circuitId` is `UnsupportedCircuit`; the `cCp` and Σ / PoK point fixtures and
     `aliasCpEval` are tested through the verifiers that consume those fields (ZAP-0073, the Zether L0 plan's Task 13)
     (Codex V-4, R6; owner: no; SPECIFIED).
159. Zether only: `verify_strict` returns each byte-check failure as `BadProof(check)` with the check named, the
     reference verifier's refusal as `BadProof(Verify)`; `strict_refuses_fixtures` asserts `BadProof(Subgroup)` for the
     off-subgroup fixture, so `st-skip-subgroup` cannot hide behind a downstream rejection; an honest ragequit of each
     circuit passes the whole entry (Task 13) (Codex V-5, R6; owner: no; SPECIFIED).
160. Zether only: the L0 label builder takes `DepositSource { Hidden = 1, Public = 2 }` and ABI-encodes ZAP-0010's
     `uint8` word itself; one hidden and one public label are pinned against ZAP-0024's encoding, with the mutant
     `zp-label-source-swapped` (Task 4) (Codex V-6, R6; owner: no; SPECIFIED).
161. PQZ only: the self-test pairs (`RAGEQUIT-PUB C0` under each pool id) carry proof bytes at every set with a pool and
     under both matrices, an explicit exception to the one-variant-per-op selection (§15's rows that carry proof bytes
     already list them); Task 21's `pool_selftest_sources_load` loads each source row before the digest, a hash-only
     row being `SelftestRowWithoutBytes` (the L0/L1 plan's item 12, Tasks 20, 21) (Codex V-7, R6; owner: no;
     SPECIFIED).
162. PQZ only: Task 11 adds `first_pass_salt_row` (nonzero salt, `ρ′` computed independently) and
     `cheat_first_pass_bare_pi`, with the mutant `c-h8-no-salt` dropping the salt from the first pass's `H_8` only
     (Codex V-8, R6; owner: no; SPECIFIED).
163. PQZ only: `cheat_carry_m` tests the carry gadget alone (`k` free, no limb equation), since the intact low-limb
     equation already refuses carry 5 at five addends; `conserve_carry_bounds`'s carry 4 stays the positive (Task 9)
     (Codex V-9, R6; owner: no; SPECIFIED).
164. Zether only: of the flag constraints (`passed`, `x`, `passed2` boolean, `x·passed = 0`, with `passed2 = passed +
     x`) any three imply the fourth; Task 9 runs paired mutants, each killed by the cheat that meets the two kept, and
     records each single drop as an equivalent mutant, not a kill (Codex V-10, R6; owner: no; SPECIFIED).
165. PQZ only: Task 7's `pool_seed_pinned` compares `Seed::Pool`'s preimage and seed with an independently encoded
     `label ‖ u8(op) ‖ be32(len) ‖ stmt`; it kills `lig-seed-op` (Codex V-11, R6; owner: no; SPECIFIED).
166. PQZ only: Task 7's `max_len_is_first_check` requires zero calls to the first hash for a `max + 1` proof (a
     `test-hooks` counter), a `max`-length proof moving it as the control (Codex V-12, R6; owner: no; SPECIFIED).
167. Zether only: Task 5's `copy_equals_upstream` compares the copy with the pinned `jf-plonk` with masking on in both
     and identical draws; the masking-off case is `masking_check`'s mutant only (Codex V-13, R6; owner: no;
     SPECIFIED).
168. PQZ only: Task 8's `range_refuses_2_pow_32` adds the accepted `2^32 − 1` control that kills
     `cs-range-bits-minus-one` (Codex V-14, R6; owner: no; SPECIFIED).
169. PQZ only: Task 19's `fold pinned` compares the production `foldMemoHash` with an independently encoded fold for
     one fixed delivery; it kills `ck-fold-tag` (Codex V-15, R6; owner: no; SPECIFIED).
170. Zether only: Task 14's `digest_moves_with_role` holds circuit, key, row and bases fixed and varies only `role`,
     checking the preimage byte and the digest; it kills `keys-preimage-no-role` (Codex V-16, R6; owner: no;
     SPECIFIED).
171. PQZ only: PQP-0006 states that `π` is in every pool hash's domain except the key chain's `H_13`, `C_14` and the
     address's `C_3`, whose domain is zero, as the core's §5 table gives (Codex R6 lead on PQP-0006; owner: no;
     SPECIFIED).
172. PQZ only: PQP-0033's later bullets carry the section's qualification: the creator knows every later `ρ` that follows
     by `H_8` and reclaims the remainders whose `ρ′` it knows, not a kept successor's free `ρ′` of a `β = 0` delivery
     (Codex R6 lead on PQP-0033; owner: no; SPECIFIED).

Added by the fixes of Codex's seventh L0 check (2026-12-02,
`scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R7.md`; each a controller call the owner may override; the
owner's option-a structure and the Q5 reading unchanged; no byte format or contract check moves; where a claim exceeded
what the relation gives it is narrowed, and an interface with a cycle or two input sources is reshaped, not checked):

173. Zether only: the L0 plan's rework list adds Task 4 (`DepositSource`, `label_rows_pinned`,
     `zp-label-source-swapped`), Task 5 (V-13's comparison, W-8's `verify`) and Task 9's new mutants; Tasks 1, 6, 7
     stay unchanged (Codex W-1, R7, closing V-6; owner: no; SPECIFIED).
174. Zether only: ZAP-0073's list names the four flag constraints together: any three imply the fourth, a single drop is
     an equivalent mutant, recorded, and Task 9's paired drops are the kills (Codex W-2, R7, closing V-10; owner: no;
     SPECIFIED).
175. Both designs: G6's quorum example reads "the accepted signers' weight reaches the recorded threshold"
     (CTR-UA-0036), not "one member's key does not satisfy it" (PQP-0011, ZAP-0028) (Codex W-3, R7; owner: no; SPECIFIED).
176. PQZ only: Task 9's isolated `cheat_carry_m` is its own circuit's fixture, not a `Cheat` variant or a `cheat.json`
     row; Task 10's `cheat_carry_5` stays a refused production row and counts as no carry-range kill (Tasks 9, 10, 20)
     (Codex W-4, R7; owner: no; SPECIFIED).
177. PQZ only: Task 11's first-pass row cites PQP-0011's tag 8 in the core's §5 table (Codex W-5, R7; owner: no;
     SPECIFIED).
178. Zether only: ZAP-0033's depositor claims are narrowed to what the relation gives: the depositor opens and
     ragequits every note of its line on the `passed = 1` path, and otherwise only a note whose live opening it holds;
     the revocability and `PAUSE` sentences carry the same qualification (Codex W-6, R7; owner: no; SPECIFIED).
179. Zether only: the hidden withdraw's credit and auditor-link points are prepared once (`prepare_credit`,
     `prepare_auditor_link` return the public points and non-copyable openings), `ctx` is computed from those points,
     PLONK takes the prepared CP openings and `credit_sigma` / `auditor_sigma` consume them; `hidden_withdraw_linked`
     rebuilds the digest from the returned points (Tasks 5, 12) (Codex W-7, R7; owner: no; SPECIFIED).
180. Zether only: the general PLONK `verify` takes the ordered external `cCp` points; `cp_point_bound` refuses an
     honest committed proof whose supplied `cCp` alone changed, killing `plonk-skip-cp-absorb` (Task 5) (Codex W-8, R7;
     owner: no; SPECIFIED).
181. PQZ only: the public pool `prove(s, w)` draws its randomness from the OS inside; the entropy-taking body is
     private, `prove_circuit` is `pub` only under `test-hooks`, and `prove_seeded` is the one deterministic entry
     (Tasks 7, 10, 15) (Codex W-9, R7; owner: no; SPECIFIED).
182. PQZ only: the public pool `verify(op, stmt_bytes, proof)` has one canonical source: the statement decoded once,
     the matrix from its pool id, the circuit and the transcript from the same bytes; `prove` and the `test-hooks`
     provers take the matrix from the statement; `pqz-ffi`'s `verify` calls it (Tasks 10, 15, 16) (Codex W-10, R7;
     owner: no; SPECIFIED).
183. Zether only: Task 14 checks the fetched transcript by reproducibility (two `keys` runs byte-identical, nothing
     committed); the comparison with committed release rows is Task 17's, against its pinned transcript (Codex W-11,
     R7; owner: no; SPECIFIED).
184. PQZ only: Task 16's `p2_proof_verifies` (a genuine `p2` statement and proof true through production dispatch)
     kills `ffi-matrix-default-mds` (Codex W-12, R7; owner: no; SPECIFIED).
185. Zether only: Task 9 replaces the arithmetic-tag cheat with `cheat_tag_flag_detached` and the mutant
     `cr-tag-detached` (the select's flag a free wire); `PAIR + 4·passed2` on the constrained boolean is recorded as
     equivalent (Codex W-13, R7; owner: no; SPECIFIED).
186. Zether only: `sig-zero-challenge-ok` is killed by `zero_challenge_refused`, the shared challenge check fed a
     test-only derived zero, with a nonzero control; the transcript KATs stay on the production derivation (Task 12)
     (Codex W-14, R7; owner: no; SPECIFIED).
187. PQZ only: op 12's proof-carrying row is `RAGEQUIT-HID A0C0L0U1` (equal statement length to `C1`, more
     constraints); Task 20's `proof_rows_follow_selection` checks every chosen row against the rule from actual row
     counts (Codex W-15, R7; owner: no; SPECIFIED).
188. PQZ only: the conservation's addend counts are explicit: 3 public, 4 public with the link, 4 step A, 5 step A
     with the link, 3 merged (PQP-0040's text in the core) (Codex W-16, R7; owner: no; SPECIFIED).
189. Both designs: A5 adds that honest proofs are honest-verifier zero-knowledge (PQZ: PQZH's Ligero with fresh
     randomness; Zether: PLONK with ZAP-0035's blinding and masking, Σ and PoKs with ZAP-0068's fresh nonces), so G1
     holds for an observer of earlier honest proofs; one sentence per core, no new mechanism (Codex W-17, R7, UNSURE;
     owner: no; SPECIFIED; the inference about the observer withdrawn by calls 246 and 266, then stated under assumption A6 by call 267).
190. PQZ only: PQP-0006 says "every tagged hash"; the untagged tree compression `C(l, r)` takes no domain (Codex R7 lead
     on PQP-0006; owner: no; SPECIFIED).
191. PQZ only: PQP-0033's reclaim needs the complete opening, `a′` included; a passed change's `a′` is in the pass
     builder's creator memo, so a pass another payer built can leave the creator without it (Codex R7 lead on
     PQP-0033; owner: no; SPECIFIED).
192. PQZ only: PQP-0033's same-`ρ` example holds for passes under one first-pass salt (Codex R7 lead on PQP-0033; owner: no;
     SPECIFIED).

Added by the fixes of Codex's eighth L0 check (2026-12-02,
`scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R8.md`; each a controller call the owner may override; the
owner's option-a structure and the Q5 reading unchanged; no byte format or contract check moves; the review did not
converge on interface detail, so the shapes below remove each hazard rather than add checks):

193. Zether only: one consuming public entry per proof that commits a value (`prove_deposit`, `prove_withdraw`): it
     prepares the commitments, draws every scalar, takes the statement digest over the fresh points from the caller's
     `digest_of`, proves, finishes each Σ link and PoK and drops the openings; no public type holds a CP opening, so no
     public call opens one commitment twice (ZAP-0038 condition 5); Task 5's public `prove` serves circuits without a
     committed value; Task 6's `Committed` is a descriptor and `cp::prepare` is crate-internal; `pr-cache-prepared` is
     killed by `two_withdraws_fresh` (Tasks 5, 6, 12) (Codex X-1, R8, P1, and W-7; owner: no; SPECIFIED).
194. Zether only: ZAP-0070 states the forms: Σ transcripts absorb the unreduced 32-byte digest, PLONK takes `ctx = digest
     mod r`; `hidden_withdraw_linked` uses a digest `≥ r` and compares each to its own form; `sig-digest-reduced` is
     its mutant (Task 12) (Codex X-2, R8; owner: no; SPECIFIED).
195. Zether only: ZAP-0033's finality sentence and ZAP-0064's `wMemo` sentence carry the live-opening and
     depositor-authorization qualifications: a payment is never final against the depositor while it holds the live
     opening; a payer that is not the depositor has no ragequit; binding `wMemo` hides no change value from the
     holder of `nsec` and does not by itself give a ragequit (Codex W-6, R8; owner: no; SPECIFIED).
196. PQZ only: Task 16's `p2_proof_verifies` makes its genuine `p2` proof with Task 15's `prove_seeded`; Task 20 later
     replays the stored row (Codex X-4, R8; owner: no; SPECIFIED).
197. PQZ only: one deterministic `test-hooks` entry, `prove_seeded(s, w, seed, hook)` with `Hook::{Honest,
     Cheat(Cheat), Forced(..)}`, so cheat and forced proofs regenerate byte-identical; "only deterministic entry"
     is scoped to a pool statement (item 11, Tasks 9, 10, 15) (Codex X-5, R8; owner: no; SPECIFIED).
198. PQZ only: Task 10's `cheat_carry_field` (the spike's full-withdraw `carry_cheat`, conservation mod `q` only with
     a field-element carry) kills the production `w-drop-carry-range`, its test asserting the mutant accepts it;
     `cheat_carry_5` is a refusal-only row; Task 9's isolated gadget test stays (Codex X-6, R8; owner: no; SPECIFIED).
199. PQZ only: Task 15's `max_len_exact_per_matrix` checks every bound against `max_len_exact` of independently
     recorded row counts and one relation whose matrices differ; it kills `b-max-off-by-matrix` and `b-max-outer-cap`
     (Codex X-7, R8; owner: no; SPECIFIED).
200. Zether only: the plan's decision 8 matches Task 14: the fetched transcript gets a reproducibility check; `keys
     --check` against committed rows is Task 17's (Codex W-11, R8; owner: no; SPECIFIED).
201. Zether only: ZAP-0033 requires `passed` boolean in the withdraw and the ragequit, `x` and `passed2` in the withdraw
     only (Codex X-8, R8; owner: no; SPECIFIED).
202. PQZ only: `pqz-ffi`'s `rows()` re-export keeps `pqz-stmt`'s `usize`; `pqz_pool_rows` converts with a checked
     `u32::try_from` (Task 16) (Codex X-10, R8; owner: no; SPECIFIED).
203. PQZ only: `c-drop-beta-prime-rule` drops the output-flag equation `β′ = β + x` alone and is killed by
     `cheat_beta_prime_flag` (kept change, valid owner, `β′ = 1`); `cheat_passed_twice` is a refusal-only row (Task 11)
     (Codex X-11, R8, UNSURE; owner: no; SPECIFIED).
204. Zether only: `cp_point_bound` and `plonk-skip-cp-absorb` move to Task 7, where the deposit circuit exists; Task 12
     runs after Tasks 10 and 11 (Codex X-3, R8; owner: no; SPECIFIED).
205. Zether only: ZAP-0070's 1,984-byte example is a public-amount withdraw without the auditor link (Codex X-9, R8;
     owner: no; SPECIFIED).
206. PQZ only: PQP-0006 says the populated leaves carry `π` and the empty leaf `0^8` is pool-independent (Codex R8 lead on
     PQP-0006; owner: no; SPECIFIED).
207. PQZ only: PQP-0033 names a supplied complete opening (an imported opening, PQP-0092) as the other source of `a′`
     (Codex R8 lead on PQP-0033; owner: no; SPECIFIED).
208. Zether only: ZAP-0051's revocability and `PAUSE` sentence carries ZAP-0033's live-opening qualification (Codex R8 lead
     on ZAP-0051; owner: no; SPECIFIED).

Added by the fixes of Codex's ninth L0 check (2026-12-02,
`scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R9.md`; each a controller call the owner may override; the
owner's option-a structure and the Q5 reading unchanged; no byte format or contract check moves). The P2 count did not
converge and its rows sat in the plans' hand-written interface detail, so by the owner's lean-spec rule (2026-12-01)
that detail is removed and replaced by required properties:

209. Both L0 plans state their proving and verifying interfaces once, as properties, and name no signature, helper
     struct or field layout beyond them. Zether (P1–P6): one consuming entry per committing proof that takes every
     input the statement needs and cannot derive (the amounts and fee, `poolId`, the keys, the deposit's transfer
     opening), each once, and draws every other secret itself; the digest per statement; one opening per commitment,
     the auditor label's included; the plain prover for circuits without a committed value; the verifier with the
     external CP points; one seed per call under `test-hooks` for every draw. PQZ (Q1–Q4): the prover with OS
     randomness inside, the one-source verifier, one deterministic `test-hooks` prover with a hook selector created in
     Task 10 with the witness type, and the length bound from row counts each relation task records (Codex Y-1, Y-3,
     Y-4, Y-6, X-7, R9; owner: no; SPECIFIED).
210. Zether only: the statement digest is ZAP-0019's `ZetherPoolWithdrawCtx` for a public-amount withdraw, the linked
     circuit 1 included, and ZAP-0061's for a hidden one (ZAP-0070, plan P2); `public_withdraw_linked` exercises circuit 1
     (Codex Y-2, R9; owner: no; SPECIFIED).
211. Zether only: ZAP-0064 says `nsec` reveals `w`, and a holder who also knows `v` recovers `v − w − fee` (Codex Y-5,
     R9; owner: no; SPECIFIED).
212. PQZ only: the global cheat rule distinguishes killing fixtures from refusal-only rows, counted apart in
     `cheat.json`; Task 9's carry explanation is limited to the `k = 5` assignment (Codex Y-7, R9; owner: no;
     SPECIFIED).
213. PQZ only: Task 11's `cheat_passed_twice` pins `x = 0`, keeps `β′` and the chained `ρ′` valid and changes only the
     successor owner; it kills `c-drop-kept-owner` (Codex Y-8, R9; owner: no; SPECIFIED).
214. PQZ only: §15's list names the output-flag equation and the kept-owner equality separately, the red line "a note
     passed twice accepted" with the latter (Codex R9 lead; owner: no; SPECIFIED).
215. PQZ only: PQP-0033 lets the creator learn `a′` alone or the complete opening from the payer or holder (Codex R9 lead;
     owner: no; SPECIFIED).
216. Zether only: `committed_circuit_refused` runs on Task 7's deposit circuit, so Task 5 needs no CP column (Codex X-3,
     R9; owner: no; SPECIFIED).
217. Zether only: `calls_fresh_per_role` compares every returned CP point by role (the deposit's, `cCpW`, the label's)
     and the credit and auditor points across two calls, with one reuse mutant per role; `seeded_call_reproducible`
     and `pr-seed-plonk-only` check P6 (Codex Y-9, Y-4, R9; owner: no; SPECIFIED).

Added by the fixes of Codex's tenth L0 check (2026-12-02,
`scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R10.md`; each a controller call the owner may override; the
owner's option-a structure and the Q5 reading unchanged; no byte format or contract check moves; the plans keep
properties, no signature is added):

218. Zether only: the deposit's digest is `D`, the EIP-712 digest of `ZetherPoolDepositHiddenStatement`, an input of
     the deposit's consuming call (the transfer proof binds it, so it exists before the call); the deposit's Σ link
     and its PoK absorb `D`'s unreduced 32 bytes and PLONK takes `D mod r` (plan P1, P2, ZAP-0070); `deposit_linked`
     uses a fixed `D ≥ r` and compares each form, and `sig-digest-reduced` is one mutant per transcript (Codex Z-1,
     R10; owner: no; SPECIFIED).
219. Zether only: the Zether L0 plan's decision 6 fixes the digest of an L0 row by the prover that made it: a fixed
     test word for a plain-prover row and an isolated transcript or circuit fixture; the digest the seeded call
     computed from the row's fields and its own points for a committing withdraw's complete-call row
     (`"ctxSource": "call"`), regenerated by the seed; `D` as an input test word for a deposit's complete-call row.
     L2 adds the deposits with the typed `D` and has `clientkeys` recompute the `"call"` digests; no L0 row is
     replaced (Codex Z-2, R10; owner: no; SPECIFIED).
220. PQZ only: Task 11 gains `cheat_second_pass` (a `β = 1` note's change with `x = 1`, only `x·β = 0` broken) and
     `c-drop-no-second-pass`; the case where another retained constraint also refuses the fixture is call 224's
     (that case removed by call 231) (Codex Z-3, R10; owner: no; SPECIFIED).
221. Zether only: P1's closing rule reads "no caller supplies or receives a CP opening"; the deposit's transfer
     opening of `C_out` stays its input (Codex Z-4, R10; owner: no; SPECIFIED).
222. PQZ only: Task 7's `existing_proofs_byte_identical` replays the set's `proof_pqzh.json` alone (the unsuffixed
     directory at `n2048-kmax1024`, `<set>/` at the other two pool sets), never the PQZL files, and fails on a
     missing file or zero rows (Codex Z-5, R10; owner: no; SPECIFIED).

Added by the Fable check of the R10 fix (2026-12-02,
`scratchpad/anonymity-o4-review-20261202-1032/fable-L0-R10fix.md`; wording only, each a controller call the owner may
override; no test or mutant is added):

223. Zether only: plan P2 says the withdraw digest is computed by the P1 call for a committing withdraw, and P4's
     plain prover takes `ctx` from its caller (Fable F10-1, R10 fix; owner: no; SPECIFIED).
224. PQZ only: if another retained constraint also refuses `cheat_second_pass`, the single drop
     `c-drop-no-second-pass` is recorded as an equivalent mutant, not a kill, and the paired drop is the kill with
     that fixture, as call 164's form; the row is not refusal-only (Fable F10-2, R10 fix; owner: no; SPECIFIED;
     superseded by call 231).
225. Zether only: a test that recomputes a `"ctxSource": "call"` digest encodes it in the test itself, from the
     contract spec's type strings and the row's fields, never through the call's encoder (plan decision 6; Fable
     F10-3, R10 fix; owner: no; SPECIFIED).

Added by the fixes of Codex's eleventh L0 check (2026-12-02,
`scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R11.md`; each a controller call the owner may override; the
owner's option-a structure and the Q5 reading unchanged; no byte format or contract check moves; the plans keep
properties, no signature is added):

226. Zether only: the condition-4 value-mismatch fixtures (`cp_value_mismatch_<link>`) leave decision 6's test-word
     class and are entry-bound: the credit's and the auditor link's carry the digest of their own final fields and
     points, with PLONK, PoK and Σ made under it, and the deposit's takes `D` as a deposit row does, so an entry's
     Σ drop alone changes the verdict (Codex AA-1, R11; owner: no; SPECIFIED).
227. PQZ only: `cheat_beta_not_boolean` fixes `x = 0` and `β′ = β + x`; if the circuit keeps a boolean check on the
     output flag, `c-drop-beta-bool` is an equivalent mutant like `c-drop-no-second-pass`, each fixture's kill the
     paired drop with that check (Codex AA-2, R11; owner: no; SPECIFIED; the part after the semicolon superseded by
     call 231).
228. PQZ only: the L0/L1 plan's cheat rule defines a killing row by acceptance under its named mutant, the single
     drop or, where a task names a second constraint the assignment cannot avoid breaking, the paired drop credited
     on acceptance; equivalent single drops are recorded apart and a row is counted once; PQP-0119 points to that
     rule (Codex AA-3 and the R10, R11 lead; owner: no; SPECIFIED; superseded by call 231).
229. Both plans, stated once in each: a task's implementation and passing tests are committed locally before its
     mutants run, which `scripts/mutant_guard.py` requires, and the mutant record is a second commit (Codex AA-4,
     R11; owner: no; SPECIFIED).
230. Zether only: `nonce_log_no_repeat` runs over two fresh calls for the same note and intended payout, each with
     its own digest, and compares the logged draws by role and coordinate (ZAP-0035; Codex AA-5, R11; owner: no;
     SPECIFIED).

Added by the Fable check of the R11 fix (2026-12-02,
`scratchpad/anonymity-o4-review-20261202-1032/fable-L0-R11fix.md`; each a controller call the owner may override; no
byte format or contract check moves). Task 11's conditional on a boolean check of the output flag did not converge in
four rounds (Z-3, F10-2, AA-2, AA-3), so by the owner's lean-spec rule (2026-12-01) it is removed:

231. PQZ only: Task 11 states the `CREATOR` flag constraints as exactly four, `β` boolean, `x` boolean, `x·β = 0`,
     `β′ = β + x`, with no separate boolean check on `β′` (the four imply it), one fixture and one single-drop mutant
     each; `cheat_x_not_boolean` (`β = 0`, `x = 2`) kills the new `c-drop-x-bool`, and §15's list gains "`x`
     boolean". This supersedes call 224 (the paired drop and equivalent record for `c-drop-no-second-pass`), the
     second half of call 227 (the same for `c-drop-beta-bool`; its fixture's `x = 0`, `β′ = β + x` stays) and call
     228 (the paired-drop clause of the plan's cheat rule and PQP-0119's pointer to it): the cheat rule is again "a
     witness that breaks exactly one constraint, accepted by the mutant that drops it", with call 212's refusal-only
     rows, and PQP-0119 keeps call 212's refusal-only rows and loses the paired drops (Fable F11-1, R11 fix; owner:
     no; SPECIFIED).
232. Zether only: Task 15 lists the condition-4 value-mismatch fixture per link as stored rows, one fixed seed each,
     and `check_regenerates` regenerates them (Fable F11-2, R11 fix; owner: no; SPECIFIED).
233. Both plans, stated once in each: a survivor's fix (test or code) is committed before the mutants run again, and
     the last commit holds the mutant record and the runner's list only; the rework paragraphs say "its own commits
     (the global order rule)" (Fable F11-3, R11 fix; owner: no; SPECIFIED; the runner's list moved by call 239).
234. Zether only: `nonce_log_no_repeat` runs two fresh calls per entry with the same inputs, the deposit (the same
     inputs and `D`) named beside the withdraw (Fable F11-4, R11 fix; owner: no; SPECIFIED).

Added by the Fable check of that fix (2026-12-02, `scratchpad/anonymity-o4-review-20261202-1032/fable-L0-F11fix.md`;
wording only, each a controller call the owner may override; no test or mutant is added):

235. PQZ only: PQP-0119 (b) names the exception to "each kills its drop-the-constraint mutant": a row marked
     refusal-only, stored and refused but credited with no kill (call 212) (Fable F12-1; owner: no; SPECIFIED).
236. PQZ only: `cheat_beta_prime_flag` and `cheat_beta_not_boolean` state, as `cheat_x_not_boolean` does, that every
     other constraint is met as it reads at that value, `ρ′` included (Fable F12-2; owner: no; SPECIFIED).
237. PQZ only: call 220 notes that its fallback case was removed by call 231 (Fable F12-3; owner: no; SPECIFIED).

Added by the fixes of Codex's twelfth L0 check (2026-12-02,
`scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R12.md`; each a controller call the owner may override; the
owner's option-a structure and the Q5 reading unchanged; no byte format or contract check moves; the plans keep
properties, no signature is added):

238. Zether only: the credit's and the auditor link's condition-4 fixtures recompute their typed digest in the test
     from the final stored row, before the reference verdicts (plan decision 6, Task 12; Codex AB-1, R12; owner: no;
     SPECIFIED).
239. Both plans, stated once in each: a task's mutant list in the runner is committed with the implementation, so the
     SHA the record names holds it; a survivor's fix, a list entry included, is committed before the rerun; the last
     commit holds the record only. This replaces call 233's "the record and the runner's list" (Codex AB-2, R12;
     owner: no; SPECIFIED).
240. Each core on its own: assumption A5 states the Merkle-path binding G1 relies on. PQZ (PQP-0011): the tree node `C`
     is collision resistant; Zether (ZAP-0028): `hash2` under the `NODE` tag is. So a leaf and path extracted under a
     statement's root are the stored leaf of that index. No guarantee or mechanism is added (Codex AB-3, R12; owner:
     no; SPECIFIED).
241. Zether only: ZAP-0079's product-transcript proof rows are made in Task 17, by Task 15's generator over the pinned
     release transcript: one row per circuit id 0–18, verified under its release key, checked in CI, 19 rows counted.
     ZAP-0079 is unchanged (Codex AB-4, R12; owner: no; SPECIFIED).
242. PQZ only: Task 14 gains `ln-drop-enc` (the ciphertext ↔ committed-digits binding dropped alone), killed by
     `cheat_link_enc`, whose fixture keeps the high digits and the commitment valid (Codex AB-5, R12; owner: no;
     SPECIFIED).
243. PQZ only: Task 21 Step 4 first rewrites `selftest.json`'s digest and preimage with `pqz-pool-vectors proofs` at
     each pool set, then runs `gen_set.py --all`, then R-ffi and R-gen (Codex AB-6, R12; owner: no; SPECIFIED).
244. PQZ only: PQP-0119 (b)'s opening clause notes that a refusal-only row's witness breaks more than one constraint
     (Codex R12 lead; owner: no; SPECIFIED).

Added by the fixes of two Fable full passes over L0 (2026-12-02,
`scratchpad/anonymity-o4-review-20261202-1032/fable-L0-full-zether.md` and `fable-L0-full-pqz.md`; each a controller
call the owner may override; the owner's option-a structure and the Q5 reading unchanged; no byte format or contract
check moves; clauses, named tests and single-drop mutants only, no signature and no mechanism added; PQZ pairs no
drops, call 231):

245. Zether only: A5 states that `hash2` is collision resistant under `OWNER` and `IVK`, so a witness extracted for an
     honest note's `a` carries that note's chain; G1's "A5 binds the key chain" rests on it (Fable FZ-1; owner: no;
     SPECIFIED).
246. Zether only: A5's "so G1 holds also for an observer of earlier honest proofs" is withdrawn (it does not follow
     from knowledge soundness and zero knowledge) and replaced by a stated residual: simulation extractability is
     not among A1–A5 and not claimed; "fresh" means made with no honest proof as input; the CP blinders join the
     zero-knowledge basis. This narrows call 189 (Fable FZ-2; owner: no; SPECIFIED; the residual superseded by call
     267, the rest stands).
247. Zether only: Task 12 gains `cp_out_of_span`, the forged proof behind `forgedCpOnPublicRow` (accepted with the
     PoK and Σ calls both dropped, refused in full) and its mutant; Task 6's test keeps the honest refusal only
     (Fable FZ-3; owner: no; SPECIFIED).
248. Zether only: ZAP-0073's list and Tasks 7, 8, 10, 11 gain a cheat and a single-edge mutant for the change leaf's
     value and label, the equation's `v`, the `fee` range, the Merkle membership, the association root, the
     deposit's and the ragequit's leaf label, the ragequit's `poolId` and `CREATOR` `nf` secret, and `wMemo`'s `w`
     (Fable FZ-4; owner: no; SPECIFIED).
249. Zether only: Task 12 names one negative per Σ equation (`credit_wrong_s`, `credit_copy_wrong_w`,
     `credit_copy_wrong_t`, `audit_wrong_t` beside the three present) and one equation-drop mutant each (Fable FZ-5;
     owner: no; SPECIFIED).
250. Zether only: Task 10 runs Task 8's and Task 9's cheats and mutants at every `circuitId` each applies to (Fable
     FZ-6; owner: no; SPECIFIED).
251. Zether only: the withdraw tests compare each PoK's absorbed digest too; `sig-digest-reduced` on the PoK is one
     mutant per call site (Fable FZ-7; owner: no; SPECIFIED).
252. Zether only: `verify_strict` gains the mutants `st-skip-scalar`, `st-skip-curve`, `st-skip-identity`,
     `st-skip-length` (Fable FZ-8; owner: no; SPECIFIED).
253. Zether only: `selector_commitments_live` is named in Task 7 and run over every built key in Task 14 (Fable
     FZ-9; owner: no; SPECIFIED).
254. Zether only: ZAP-0033's and Task 9's passed-change witness is named `a2`, the payee's address, not `o2` (Fable
     FZ-10; owner: no; SPECIFIED).
255. Zether only: ZAP-0070 says the PLONK `β` preimage ends with the public inputs, wire commitments and `cCp_k`;
     Task 15 stores that preimage for circuit 18 and one two-column hidden circuit (Fable FZ-11; owner: no;
     SPECIFIED).
256. Zether only: the overview's §14 says the product-transcript proofs cover all 19 built circuits, as Task 17
     writes (Fable lead; owner: no; SPECIFIED).
257. PQZ only: one fixture and one single-drop mutant each for the low-limb equation (Task 9), the `aspRoot`
     equality (Task 10) and the `v` row of the encryption in op 8, op 10, op 11 and the hidden ragequit (Tasks
     12–14), ported from the spike; the overview's §15 list names them (Fable FP-1 and its lead; owner: no;
     SPECIFIED).
258. PQZ only: A5 states that tags 3 and 14 are collision resistant, so a witness extracted for an honest note's `a`
     carries its `ak`; G1's "A5 binds the key chain" rests on it (Fable FP-2; owner: no; SPECIFIED).
259. PQZ only: `c-pad-no-salt` is killed by the new `cheat_pad_bare_pi`; six cheats that had no mutant gain a
     single-drop one (`c-drop-nf`, `c-pad-free-nf`, `ni-drop-e1-range`, `ni-drop-digit-range`, `h-drop-e2a-norm`,
     `rq-drop-payout`) (Fable FP-3; owner: no; SPECIFIED).
260. PQZ only: `proof_over_max_pqzh` asserts the outer pre-check's own refusal; `oc-own-dispatch` is replaced by
     `oc-no-op14` (Fable FP-4; owner: no; SPECIFIED).
261. PQZ only: PQP-0111 and Task 26 name what moves in the gate scripts (the `vectors` step's pool checks, the fuzz
     targets), say no relation count moves and where the plugin's id check runs; Task 26's red is the missing pool
     result lines (Fable FP-5; owner: no; SPECIFIED).
262. PQZ only: the carry's range is exact, `k ∈ [0, m)`, the bit width only its encoding (core §7.3, Task 9) (Fable
     FP-6; owner: no; SPECIFIED).
263. PQZ only: the hash files carry a constants section Task 17 reads; `step1.json` joins the `proofs` stage list
     (Fable FP-7; owner: no; SPECIFIED).
264. PQZ only: Task 4 tests PQP-0051's two digest-row negatives (layout swap, IV word) with a mutant each (Fable FP-8;
     owner: no; SPECIFIED).
265. PQZ only: Task 10's chain cheats run on `WITHDRAW` and `WITHDRAW-COMMIT`, Task 14's on `PUB` and `HID`;
     `preimage_examples` has eight rows (Fable FP-9; owner: no; SPECIFIED).
266. PQZ only: the same narrowing as call 246, in PQZ's own terms: PQP-0011's A5 drops "so G1 holds also for an
     observer of earlier honest proofs" and states the residual; this narrows call 189 (same class as Fable FZ-2;
     owner: no; SPECIFIED; the residual superseded by call 267).

Added by the Fable check of that fix (2026-12-02, `scratchpad/anonymity-o4-review-20261202-1032/fable-L0-FZFPfix.md`;
each a controller call the owner may override; no byte format or contract check moves; no signature and no mechanism
added; PQZ pairs no drops):

267. Each core on its own: the residual of calls 246 and 266 contradicted the repository's relayer rule (a relayer
     can refuse or delay, never forge or alter), since a pool spend's proof is the only binding of its recipient and
     fee. It becomes a stated assumption, **A6**, UNAUDITED and named for the next AI audit round: each proof system
     of a spend (Zether: the PLONK copy with its CP column, the Σ links and PoKs under Fiat–Shamir; PQZ: PQZH's
     Ligero under the pool transcript) is simulation-extractable in the random-oracle model with its whole statement
     absorbed, so a proof seen in flight cannot be turned into an accepted proof of another statement. Under A6, G1
     holds for an observer of earlier honest proofs ("fresh" stays as defined), each G1 bullet says so, and the
     overviews' relayer rows (Zether T3, PQZ's "Relayers") point at A6. Each plan gains `retarget_refused` per spend
     kind with a mutant that drops the statement from the binding (Zether Task 12: `c-free-ctx`,
     `pr-digest-skip-<field>`; PQZ Task 16: `ffi-seed-no-stmt`). The Σ result is cited; for the PLONK copy and for
     Ligero the property is to be established by the audit. This supersedes the residual of calls 246 and 266
     (Fable F13-1, F13-2, F13-3; owner: no; SPECIFIED; the conclusion scoped to a witnessless party by call 275).
268. PQZ only: the auditor leg's two bindings are named per op: `cheat_va_digits` and `cheat_shared_r` at op 10 `U1`
     and op 11 `U1` (`no-drop-va`, `no-two-r` beside `h-drop-va`, `h-two-r`), `cheat_rq_va_digits` and
     `cheat_rq_shared_r` at the hidden ragequit `U1` (`rq-drop-va`, `rq-two-r`) (Fable F13-4; owner: no; SPECIFIED).
269. Zether only: Task 12 lists the ten Σ equations with the negative and the mutant of each, and says each
     `cp_value_mismatch_<link>` fixture's Σ is made over the linked value, so only the `cCp` equation refuses (Fable
     F13-5; owner: no; SPECIFIED).
270. Zether only: `st-skip-encoding` joins the strict entry's mutants and `strict_refuses_fixtures` asserts
     `BadProof(Length)` at 16 and 17, the killer of `st-skip-length` (Fable F13-6; owner: no; SPECIFIED).
271. PQZ only: Task 12's and Task 13's range mutants drop the range at that relation's call site only, Task 9's
     gadget mutants staying apart; Task 12's digit test is `cheat_ni_digit_16` (Fable F13-7; owner: no; SPECIFIED).
272. PQZ only: `cheat_carry_m` runs at `m = 3, 4, 5` (Fable F13-8; owner: no; SPECIFIED).
273. Both plans, each on its own: fixture parameters named. Zether: `cheat_rq_pool_id` with `poolId ≠ 0`,
     `cp_out_of_span` on circuit 1. PQZ: the variants of `cheat_ni_enc`, `cheat_h_enc`, `cheat_noteout_enc`,
     `cheat_rq_enc`, `cheat_rq_payout_value`; Task 1's `test_constants_section_equals_outputs` (Fable F13-9; owner:
     no; SPECIFIED).
274. PQZ only: the hash note's §3.3 marks `H_3(nk)` superseded and names the properties of tags 13, 14 and 3 as
     PQP-0011 uses them; A5's clause cites it (Fable F13-10; owner: no; SPECIFIED).

Added by the fixes of Codex's thirteenth L0 check (2026-12-02,
`scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R13.md`; each a controller call the owner may override; the
owner's option-a structure and the Q5 reading unchanged; no byte format or contract check moves; no signature and no
mechanism added; A6 stays an UNAUDITED assumption for the next audit round):

275. Each core on its own: A6's conclusion is scoped to a party that holds no witness for the different statement (a
     relayer, a front-runner, a view-key holder); an unchanged resubmission is no new pair, and a holder of its own
     witness (the owner, a `CREATOR` / `C1` opening holder for a ragequit) proves its own statements, G6's case. G1's
     observer clause says the holder has no witness (Codex AC-1, R13; owner: no; SPECIFIED).
276. PQZ only: A6 covers, by rule, every pool op whose entry verifies a pool proof: the proof is the witness
     holder's authorization of that attempt, alone (ops 8–11 and 14, op 8's completion binding its `validUntilBlock`
     through `ctx`) or beside the depositor's `poolAuth` (op 12); `retarget_refused` iterates PQP-0041's eight relation
     names (Codex AC-2, R13; owner: no; SPECIFIED; the rule reworded by call 286).
277. PQZ only: A6's model is the classical random-oracle model of PQZH's figure (T10); against a quantum observer the
     same property in the quantum random-oracle model is needed, UNAUDITED and in the same audit item; nothing claims
     more than T10 (Codex AC-3, R13; owner: no; SPECIFIED).
278. Zether only: A6's citation says what Faust et al.'s paper gives under its own conditions (weak simulation
     extractability in the random-oracle model, an extraction error, a simulator experiment); the composed property
     stays A6's (Codex AC-4, R13; owner: no; SPECIFIED; reworded by call 287).
279. PQZ only: A6 and `retarget_refused` describe `ctx` as each entry's own PQP-0109 digest, the `ctx` flip as a
     synthetic transcript-binding check, and pick fixtures by relation name (Codex AC-5, R13; owner: no; SPECIFIED).
280. Zether only: `retarget_refused` first asserts the call's digest equal to the test's own encoding of the
     original fields and points; the digest-omission mutants die there (Codex AC-6, R13; owner: no; SPECIFIED).
281. Zether only: `cp_out_of_span` is entry-bound, its `ctx` the typed digest of its final row, recomputed in the
     test before its verdicts (plan decision 6, Task 12) (Codex AC-7, R13; owner: no; SPECIFIED).
282. PQZ only: `test_constants_section_equals_outputs` compares the whole section with the Rust output; the Solidity
     library, which has no sponge IV, is checked through its permutation rows (Codex AC-8, R13; owner: no;
     SPECIFIED).
283. PQZ only: the rework entry for Task 4 adds the two digest-row tests and their runner entries before Task 6
     (Codex AC-9, R13; owner: no; SPECIFIED).
284. Zether only: `cheat_rq_passed_two` and `rq-drop-bool` belong to circuit 17 alone (Codex AC-10, R13; owner: no;
     SPECIFIED).
285. PQZ only: Task 22's `pc-op1-accepts-pool-id` is stated as the drop of the guard shared by ops 1–7, which its
     op-3 test reaches (Codex R13 lead; owner: no; SPECIFIED).

Added by the Fable check of that fix (2026-12-02, `scratchpad/anonymity-o4-review-20261202-1032/fable-L0-ACfix.md`;
each a controller call the owner may override; wording and test scope only; A6 stays an UNAUDITED assumption for the
next audit round). The owner closed the L0 review loop after this round:

286. PQZ only: A6's scope rule no longer excludes a signed op: it is every pool op whose entry verifies a pool proof,
     the proof alone (ops 8–11, 14) or beside the depositor's `poolAuth` (op 12), so both ragequit relations are in
     it; `ctx` binds its struct's fields and the statement the state-supplied inputs. Call 276 carries the same
     sentence (Fable F14-1; owner: no; SPECIFIED).
287. Zether only: A6's citation claims nothing specific of the Faust et al. theorem's conditions or number; whether
     the links meet them is A6's, for the audit (Fable F14-2; owner: no; SPECIFIED).
288. Zether only: A6 names `ctx` as each entry's own typed digest (the withdraws' ZAP-0019 / ZAP-0061, the ragequit's
     ZAP-0022 statement, the deposit's `D`) and its subject as each proof system of the pool's entries (Fable F14-3;
     owner: no; SPECIFIED).
289. Each record on its own: call 267 and its Change bullet note that call 275 scoped the conclusion to a
     witnessless party (Fable F14-4; owner: no; SPECIFIED).
290. Zether only: `retarget_refused` uses the linked public-amount withdraw (circuit 1) and a hidden withdraw for its
     digest-equality assertion, the `"call"` rows only; the ragequit and the deposit keep the `ctx` / `D` flip; each
     omission mutant is applied to both encoders (Fable F14-5; owner: no; SPECIFIED).
291. PQZ only: PQP-0021's "a relayer of step 2 can refuse or delay it, never change it" points at A6 (Fable lead;
     owner: no; SPECIFIED).
292. PQZ only: a reader rereads a `poolDeposits` page behind its cursor in two cases: the page of a record a
     completion entry of the read names (all the association tree needs), and every page holding a pending record
     once per 86,400 s (the display of a pending deposit excluded before its step 2). Before, every pending record
     cost every reader a page at every incremental read, for good, since a credit never expires. An excluded pending
     deposit is shown up to a day late; ALL-12's vector follows (Codex L3L4 round 2, P-12; PQP-0092; owner: no;
     SPECIFIED).
293. PQZ only: call 66 holds for both roots a proof names. The association path of a proof is built at the same
     head as its note path (`CHAIN_DERIVED`: the pages and the completion log up to the head against the newest of
     `poolAssocRoots()`; `NAMED_ASP`: the head's newest root whose verified list includes the label), since 30
     inserts or posts inside the finality lag put the final block's association root outside the window. What is
     read at the head serves the proof alone; a note's shown state stays the final block's (Codex re-read of 2026-12-14, B-3;
     SDK PQP-0092; owner: no; SPECIFIED).
294. PQZ only: the SDK's kept records that are no opening are sealed by `ua-rs` in a second form of the box (the
     same key and outer form; a record type and a scope, one pool or the UA, in the associated data) and opened to
     the SDK, which holds no sealing key; a kept entry stays opaque and the two forms never cross. SDK PQP-0117's
     Change of 2026-12-09 already had `ua-rs` seal them; `ua-rs` PQP-0112 lacked the call (Codex re-read of 2026-12-14, A-4; owner: no,
     the owner may override; SPECIFIED).
295. PQZ only: a verifier signer is counted only when its `valid_max_secs` is at least the verdict margin plus
     120 s (was plus 60 s), so that a multiple of 60 at or above head time + margin + 60 s exists at every head
     time, and only when its `request_max_secs` is at least 120 s, by the same count for `expiresAt` (Codex re-read of
     2026-12-14, B-6, C-5, and its fix re-read, P-3; SDK PQP-0098 (d), PQP-0105; owner: no; SPECIFIED).
296. Zether only: call 294's twin. The Zether SDK's kept records that are no opening are sealed by `ua-rs` in a
     second form of the box (label `"SCAAS-ZAP-RECORD-V1"`; a record type and a scope, one pool or the UA with an
     all-zero chain word and token, in the associated data) and opened to the SDK; a kept entry stays opaque and
     the two forms never cross (the same class as A-4 of the Codex re-read of 2026-12-14; Zether `ua-rs` ZAP-0074,
     SDK ZAP-0078; owner: no, the owner may override; SPECIFIED).
297. Both designs: the reading of the owner's ruling of 2026-12-14 (a shared or a full view handle fails closed on a
     version its bytes do not know; the owner-ruling line before call 70). Dedication entries name dedicated versions only, so the ruling read
     over the entries alone would refuse every wallet with a shared version. A shared or a full view-key export
     carries, after `dedications`, `knownVersions`: a `u16be` count, at most 2,048, then each version the exporting
     store knows as a `u64be`, strictly ascending; a list over the cap, out of order or with a duplicate is
     `Argument` at export and at import; a per-version export carries none. A listed version is known when
     `knownVersions` or a carried entry names it. The `check` domains become `"SCAAS-PQZ-POOL-VIEWKEY-V2"` and
     `"SCAAS-ZAP-VIEWKEY-V2"`; nothing was built on `-V1`, so nothing migrates. Amends calls 76 and 81 (no listed
     version is taken as shared for being unnamed) and call 75 (the wire form) (Codex fix re-read 3 of 2026-12-14,
     P-7; PQP-0126, PQP-0116, PQP-0117; ZAP-0087, ZAP-0077, ZAP-0078; owner: no, the owner may override; SPECIFIED).
298. Both designs: role 1 of the custody attestation binds the payee. The deposit's signed digest names no payee and a
     cosigner can open neither the commitment nor the delivery, so a proposal could show a cosigner another payee's
     valid request beside the same deposit and attestation. Role 1's `recordDigest` is the struct hash of a typed
     record, `ZetherPoolCustodyDeposit` / `PqzPoolCustodyDeposit`: the deposit's signed digest and the five payee
     terms (recipient UA, KEM version, `kemPkHash`, `k`, `a_k`; zero or empty for a self-deposit). The cosigner's check
     rebuilds it with the payee it shows; a request replaced in the proposal alone is `CustodyAttestationRefused`.
     `ZetherPoolCustody`'s and `PqzPoolCustody`'s own type strings and roles 2 and 3 do not change. Rejected: a sixth
     field in the custody struct (it moves a type string and rows already generated); a stated limit only. Stated
     limit kept: the payee is the building member's signed statement, which no cosigner can check against the
     commitment (the Zether design's Codex full read of 2026-12-14, C-1; ZAP-0053, ZAP-0074, ZAP-0075, ZAP-0077;
     PQP-0112, PQP-0114, PQP-0116; owner: no, the owner may override; SPECIFIED).
299. Zether only: `poolScan`, `poolImport` and `poolRecover` return, for a note found by a delivery, the payment KEM
     version of the key that opened it, beside `k`, so the SDK counts a used `k` for that version alone; this
     design's `poolScan` already returns it (the same read, B-26; ZAP-0074, ZAP-0077; owner: no, the owner may
     override; SPECIFIED).
300. Zether only: every public-amount (kind-1) withdraw is landed with `payout: unproven`, an in-pool transfer
     reported apart as `change: proven` by its delivery record: the delivery's bytes are public once sent and the
     change's `ρ′` is fixed by the nullifier and the payee, so another device of the seed can land another recipient
     under the same change leaf and delivery. The stated limit of 2026-12-13 (review B-1) is read over both forms; no
     event read and no record field is added (the same read, C-2; ZAP-0077; owner: no, the owner may override;
     SPECIFIED).
301. Zether only: when several attempts of one operation match the landed record (a plain public-amount withdraw
     built for two relayers at one fee: the kind-1 record holds no relayer), the operation is landed once, the result
     names every matching attempt and says that state does not tell which relayer was paid; where logs are served
     the event decides, and no event read is required (the same read, B-24; ZAP-0077; owner: no, the owner may
     override; SPECIFIED).
302. Both designs: a gateway's announce names one fee minimum per priced pool entry. The Zether object's `fee_min`
     gains `withdraw_hidden` beside `withdraw` and `deposit_hidden`; the PQZ object's gains `feeHidden`
     (`mtxPoolWithdrawHidden`) and `feeA` (`mtxPoolWithdrawStepA`) beside `fee`, `feeB`, `feeL`: entries that
     resolve through their own `functions` entries could not share one announced minimum. The SDK picks the
     minimum by entry before the confirmation and the proof (the same read, B-21; the node specs' ZAP-0089 and
     PQP-0128, NODE-JOB-0030; ZAP-0077, PQP-0116; owner: no, the owner may override; SPECIFIED).
303. Withdrawn by call 304. It said: both designs, one gateway route (`POST /v1/ua/write {chain, entry, args}`) takes
     a registered UA's standalone registry writes (the same read, B-22).
304. Both designs, replacing call 303: no gateway route for a registered UA's standalone registry writes. The job
     API's plain `registry` row, BUILT, already carries them (`setPaymentKemKey` and `setPaymentRequest` among them)
     with named `args`, the job's deadline `op.validUntil`, the target generation by CTR-UA-0065 (`holderOf(ua)` for
     a key write, `pqzHomeOf(ua)` for a PQZ write, `UA_WRONG_GENERATION` otherwise), the job API's own rules for an identical
     retry and for a distinct submission of a live call (stated once in NODE-GW-0003 "A registered UA's standalone
     write"; fix re-read 3, P-R20) and the call table's allow-list; the route's review did not converge, each open row (the fix re-read's Z-R1 to Z-R5,
     P-R2 to P-R6) being a rule that row already has, so the mechanism is removed. The SDK's own two standalone writes
     (`setPaymentKemKey`, `setPaymentRequest`, both holder writes) it self-relays from a native payer to `holderOf(ua)`
     (fix re-read 2, P-R16); with no payer it sends nothing (`SubmitPathNone`), and a record signed
     with `ua-rs` is anyone's to land, a server-side client through that row. Stated limit: an end-user wallet with
     no native payer publishes no payment KEM version or request by itself (the node's rule: NODE-GW-0003 "A
     registered UA's standalone write"; ZAP-0077, PQP-0116; owner: no, the owner may override).
305. Withdrawn by call 306. It said: Zether, on `dead` with `POOL_REPROVE` the attempt already re-proved and held for
     that job's end is the one sent (fix re-read Z-R6); this design, `POOL_REPROVE` names no cause and the SDK reads
     each input the entry's proof binds (fix re-read P-R8).
306. Both designs, replacing call 305 (the `dead`-job reading, B-23). What stands: no attempt is proved ahead and
     held unsent. An attempt is built only for a relayer of the list that holds no live job of the operation and is
     sent when built; with no such relayer nothing is built (what follows a `dead` job: call 308). Why: the held attempt's review
     did not converge (Z-R6, then fix re-read 2's Z-R11, a restart's `resume` sends a held Ready row, and Z-R12, two
     attempts' bounds read against each other), and the owner's lean-spec rule removes such a mechanism; the cost is
     a proof made later or once more, no funds (ZAP-0060, PQP-0093). Its reading of a `dead` job was withdrawn by
     call 307, itself withdrawn by call 308. It said: Zether, a `dead / POOL_REPROVE` job is read by its own attempt's facts (consumption at a
     final block, that attempt's bound, both windows at the head) and gets at most one build from those reads; this
     design, `POOL_REPROVE` names no cause, the SDK reads each input the entry's proof binds and rebuilds by that
     input's own rule, an expired step 2, step B or link proved again by its own rule (P-R13), a merged hidden
     withdraw ending its attempt on a rotated recipient key (P-R14) (owner: no, the owner may override; SPECIFIED).
307. Withdrawn by call 308. It said: both designs, a job read `dead`, whatever its error, tells the SDK only that
     its relayer holds no live job of the operation; for an operation that has not ended the SDK reads state again
     and runs the operation's build rule as at its first submission, one build per `dead` job; this design, a merged
     hidden withdraw whose kept bundle the SDK's reads show superseded is refused `PayoutBundleNotCurrent` before
     any proof, at a first submission too (fix re-read 3's Z-R16, P-R18, P-R19).
308. Both designs, replacing call 307, call 306's reading of a `dead` job and the B-23 rule: the SDK builds nothing
     automatically after a job reads `dead`. A job read `dead`, whatever its error (`POOL_REPROVE`, "expired before
     submit", any other) and whether or not it was read `queued` before, ends the SDK's work on that attempt: no
     proof and no post because of it, no cause read from it, no relayer taken as free by it, and no further attempt
     of that operation's first spend built by the SDK. The status stays a hint: it ends no row and no operation (a
     row ends by the terminal facts, ZAP-0077, PQP-0116), and the SDK reports the operation's state with the job's
     status and error. An obligation in contract state (an unconsumed credit, a pending step B, a pending link) is
     never ended by an attempt and never driven by a `dead` reading: it proceeds by its own rule alone, as that
     rule read before B-23 (step 2 by PQP-0091, the kept proof posted again, a new proof only for an expired struct
     or a changed proof-bound input; step B and the link by the spending wallet's rule, PQP-0091). A new attempt
     starts only when the caller calls the withdraw again: a new operation and a first submission from state read
     then. No node change: an entry's `intent_id` and the answer to a post under an id the
     node already holds are the node spec's (ZAP-0090; PQP-0129, PQP-0130), and the SDK passes the answer on
     (call 309 removes the restatement that stood here). Before any job of the operation reads `dead` nothing
     changes: the next relayer on a refusal, and call 306's part that stands (no attempt proved ahead and held; an
     attempt built only for a relayer holding no live job of the operation). Call 307's refusal of a merged hidden
     withdraw from a superseded bundle is withdrawn with it: a first submission does not need it, since the node's
     simulation refuses such a withdraw and nothing is spent (PQP-0092 "A stale bundle", as before call 307), and
     `PayoutBundleNotCurrent` is the issuing call's refusal only, as before. Why: the reading of a `dead` job drew
     new P2 rows in four rounds running (B-23; call 305 after Z-R6 and P-R8; call 306 after Z-R11 to Z-R12 and
     P-R13 to P-R14; call 307 after Z-R16, P-R18, P-R19; fix re-read 4's Z-R20, Z-R21, P-R23 to P-R25), and the
     owner's lean-spec rule removes a mechanism whose review does not converge. Cost: after a `dead` job a
     withdraw goes on only by the user's word, with a new proof; no funds (ZAP-0060; PQP-0092, PQP-0093, PQP-0101,
     PQP-0116; owner: no, the owner may override; SPECIFIED).
309. Both designs, after Codex's re-read 5 of call 308's text (Z-R23 to Z-R27, P-R29 to P-R33); no rule of call
     308 changes. (1) The SDK specs restate no node rule: what a post's `intent_id` is and what a post under an id
     the node already holds is answered are stated in the node specs alone (ZAP-0090; PQP-0129 with PQP-0130's
     renewal), and the SDK passes the answer on; the restatements call 308 added ("a `dead` row, a first post; a
     live row, `200`"; the Zether "same roots, relayer, fee and bounds, the same id") are removed. (2) ZAP-0090
     extends NODE-JOB-0022's first post at the next origin generation to the pool entries, and the staged
     amendment (ZAP-0088, the node plans' SH-D) names `docs/node/job-api.md`'s "Other kinds keep generation 0"
     and its `origin.generation` row beside NODE-GW-0003; PQP-0130's "every other state" is a live row's, a
     `dead` row being PQP-0129's. (3) This design: a re-proved step B or link is no first spend; on its
     relayer's refusal or timeout it goes to the next relayer of the list, whether or not a job of the
     obligation read `dead` (PQP-0092, PQP-0093, PQP-0101). (4) Zether: two withdraw calls of one device whose
     kind-1 records coincide (the second made while an attempt of the first can still land) are each landed
     with `payout: unproven`, neither recipient stated as paid; ZAP-0077's "another device" reads "another
     withdraw of the seed's". No new mechanism, no contract or node code change (ZAP-0060, ZAP-0077, ZAP-0090;
     PQP-0092, PQP-0130; owner: no, the owner may override; SPECIFIED).
310. Both designs, after Codex's re-read 6 of call 309's text (Z-R28 to Z-R31, P-R34 to P-R39); no rule of calls
     308 and 309 changes. (1) NODE-JOB-0022 is the one rule of when a door-A post takes the next origin
     generation. The staged amendment (ZAP-0088, PQP-0127, the node plans' SH-D) lists once every clause of
     `docs/node/` that names that moment: NODE-JOB-0022's "Other kinds keep generation 0", NODE-JOB-0004's
     generation sentence, the `origin.generation` row and the durable EVM door's sentence in `gateway.md`;
     ZAP-0090 names them and PQP-0129 points to it. This design's signed entries (the ragequit, the public
     deposit, the ASP root; PQP-0169) take a first post after a `dead` row as every pool entry does, and
     PQP-0130's fallback in the node plan's Task 17 is a live row's. (2) The SDK specs' last restatements of a
     node answer are removed (ZAP-0060's "another `intent_id`" and its pending refusal; PQP-0101's pending
     refusal); the wallet's choice of a relayer that holds no live job stays, citing the node rule. (3) This
     design: call 309 (3) is for a step B or link built for a relayer; PQP-0093's exits for a committed fee
     below every quote (`relayer = 0` among them) still hold, after a `dead` job too. No new mechanism, no
     contract or node code change, `docs/node/` not edited (ZAP-0060, ZAP-0090; PQP-0092, PQP-0101, PQP-0129,
     PQP-0169; owner: no, the owner may override; SPECIFIED).

## 18. Open questions for the owner

Only what the rulings do not answer:

- **Q1 — The precommitment on the merged hidden withdraw.** A public deposit's leaf must be hashed by the contract without
  seeing `a` or `ρ` (C4), which adds one permutation per leaf a relation derives: the merged withdraw at the design set
  goes from 15.78 M (0.996 M under 2^24) to ≈ 15.87 M (≈ 0.90 M under) [estimate]. **Answered (owner 2026-11-30):
  the precommitment accepted.** The margin it leaves is not part of that answer: it is Q7, open (owner clarification
  2026-12-07). With the tagged compression (owner 2026-11-30) the precommitment costs one permutation and the
  `LINEAGE` nullifier one fewer, so the merged withdraw is ≈ 15.86 M with the byte table (§10); 15,772,568 since
  2026-12-07 [computed], with the Merkle hash op, the packed wire form and the counted ABI.
- **Q2 — The auditor link's cost.** **Answered (owner 2026-11-30): the separate group; with the link the hidden
  withdraw is two transactions.** The figures it was answered on left out the link ciphertext (review A-3); Q6 has the
  corrected ones.
- **Q3 — A `PRECOMPILE` chain without the ML-DSA precompile.** **Answered (owner 2026-11-30):** step 2 carries no
  signature; the depositor commits at step 1. Applied in the fix round as a hiding commitment `c = H(β ‖ p)` (owner
  2026-11-30) bound through `memoHash` (PQP-0020, PQP-0021); the hidden-payout ragequit without the ML-DSA precompile fits
  (§10, [computed]).
- **Q4 — Where the code lives.** **Answered (owner 2026-11-30): state in the token, the pool bodies and the hash in
  linked external libraries.**
- **Q5 — Where the association leaf of a hidden deposit is inserted.** **Answered (owner 2026-11-30, after Fable's
  re-review R-4):** at step 1 where step 1 fits 2^24 (chains with the ML-DSA precompile); otherwise at step 2, and a
  `CHAIN_DERIVED` token on such a chain takes the Poseidon2-matrix hash variant (step 2 ≈ 14.8 M [estimate]); still two
  transactions; the association index stays `depositNo`; no `mtxPoolAdmit`. Applied: `poolAssocStep()` (PQP-0003), the
  creation check (PQP-0002), step 2's write (PQP-0021), the exclusion (PQP-0037), admission (PQP-0070). Fable's R-4 points as
  they bear on this answer: out-of-order step 2s at index `depositNo` need a tree that is not a frontier, so the
  association tree there stores its path nodes (≈ 15.2 M for step 2 [estimate at the time, historical: the contract
  spec's §10 now counts the leaf's two permutations, ≈ 15.4 M, and with the Merkle hash op's `PATH` the step is floor-bound at
  ≈ 13.4 M], ≈ 0.4 M above the ≈ 14.8 M that counted a frontier insert; §17 item 3, a controller call); step 2 inserts nothing for a record excluded after step 1 and
  repeats no compliance read; the exclusion reads the stored nodes, so a step 2 landing under `PAUSE` cannot void it.
  Measured in the build first.
- **Q6 — The auditor link together with an association proof.** **Answered (owner 2026-11-30, after R-4):** with the
  link on, a withdraw is two transactions and its payout is released only by the link transaction, so the link cannot
  be skipped; measured first. Applied (PQP-0029, PQP-0036, §7.8, §10): the withdraw or step A commits to `n` by
  `C_12(ρ_l, (n, 0^7))` (≈ +0.1 M); the link transaction is `R_NOTE_OUT`'s shape with one leg, ≈ 14.3 M regular and
  ≈ 28.5 M state at the design set (Fable's ≈ 14 M + ≈ 28 M, recomputed from §10's rows) [estimate; since
  2026-12-07 its floor is 14,132,120 [computed] and its ciphertext payload alone 20,410,200 of state: the token stores
  the ciphertext in its stored form, 13,340 B, and the earlier figure priced its `be8` size; the transaction's state is
  at least 20,693,250 with the account, its `STOP` byte and the `spendKey`, the contract layer's PQP-0036]; it pays a public
  withdraw's `amount` (and, Codex ALL-4, the withdraw's `fee`), and step B refuses until it lands. **Answered again
  (owner 2026-11-30, ARCH-POS-0031 Change, after Codex's ALL-17):** a public withdraw is two transactions, a hidden withdraw
  **three** (step A, the link, step B; the link inside step B would be ≈ 18 M, over 2^24). Applied in §1 ruling 7 and
  PQP-0036.
- **Q7 — The headroom on the real calldata** (review A-4). **Open at `n2304-kmax4096`** (owner clarification
  2026-12-07, ARCH-POS-0031's Change of that day): the owner has not accepted or decided the margin the merged withdraw
  leaves under 2^24; the leaf precommitment (Q1) and the form selection (PQP-0003) stand. The question as first put
  (2026-11-30) quoted ≈ 0.92 M plain, ≈ 0.71 M on an opening token, ≈ 0.50 M with an `OFFCHAIN` `mldsa65` verifier and
  ≈ 0.32 M in the worst `CREATOR` case [estimate]; the opening-token and `OFFCHAIN` shapes have since gone to the
  two-step form (PQP-0003). The merged shapes today, Cauchy, `PRECOMPILE`, at the calldata floor at `max_proof_len` with
  the packed wire form and the counted ABI (the contract layer's §10.1) [computed]:

  | Shape | Calldata | Floor | Under 2^24 at the floor |
  |---|---|---|---|
  | basic, `U0` | 245,380 B | 15,719,320 | 1,057,896 |
  | basic, `U1` | 246,212 B | 15,772,568 | 1,004,648 |
  | `CREATOR` pass delivery, `U0` | 247,236 B | 15,838,104 | 939,112 |
  | `CREATOR` pass delivery, `U1` | 248,068 B | 15,891,352 | 885,864 |

  How much of it the transaction keeps depends on the calibrated op-10 price (PQP-0053): the recorded p99s, 10,544,710
  and 13,260,150 at 373,000 gas per ms, are not calibrated prices and decide nothing. The calibration puts each
  shape's measured headroom before the owner, and `POOL_MERGED_WITHDRAW` keeps its value until the owner rules.
  **Answered (owner 2026-11-30), the other sets:** the cases that do not fit at the other sets are restricted there,
  measured first. Those cases (§10, corrected by Codex ALL-21 and ALL-22; recomputed 2026-12-07 as floors at
  `max_proof_len` with the packed wire form and the counted ABI [computed]): at the design set the Poseidon2 matrix and
  `OFFCHAIN` tokens, whose rows reach 16,444,312 and 16,778,136 (920 over), take the two-step form (controller call
  27); at `n2560-kmax16384` the hidden-payout ragequit by shape, named by matrix, `C`, auditor leg, openings and both
  signers in the contract layer's
  [table](2026-11-30-pqz-anonymity-contract.md#ragequit-n2560): with an ML-DSA-65 depositor and the auditor copy,
  Cauchy `LINEAGE` is 23,656 under with two openings and an EOA verdict and 25,704 under with no opening and a
  single-key `mldsa65` verdict, and over with two openings and an `mldsa65` verdict (16,960,408); Poseidon2 `LINEAGE`
  is over with an `mldsa65` verdict (16,917,400) and with two openings and an EOA verdict (16,919,448). The listed
  hidden shape exceeds the budget at maximum proof length. If the chosen exit fails its applicable fit check, the SDK
  returns `AnonExitUnfit` with zero sends (over only with its verdict lists: `NO_FITTING_PATH`,
  [PQP-0098](2026-11-30-pqz-anonymity-sdk.md#PQP-0098)). A public ragequit requires a separate choice, fit check,
  proof and depositor authorization. An under shape still passes the standard side and the block before its hidden
  payout is admitted.
  The other cases: at `n2560-kmax16384` the link transaction at 15,936,408 (840,808 under, inside the cap but below the ≈ 1 M headroom:
  restricted if the measurement does not fit); on a PQZH value token at `n2048-kmax1024` a step
  1 for another owner with its delivery where the actual transaction does not fit (Codex RR-14, R2-8, from the current
  op-1 ABI: on the `ua*` call with an `mldsa65` fee UA, ≈ 46 k over without the auditor and ≈ 101 k over with it, at the
  pinned proof sizes; ≈ 0.12 M under on `mtx*` with a single-key depositor, over with a 2-of-2 `mldsa65` holder,
  any other holder by its actual assembled transaction, Codex R3-9 [computed / estimate,
  §10's rows]): restricted there, the SDK pricing the assembled transaction and refusing that deposit by name; the earlier reading "the delivery after step 2" is withdrawn, since it left the creator memo, the
  depositor's only seed-recoverable copy of the payee's address, out of state between the steps (Codex ALL-2).
- **Q8 — A deferred payout to a recipient denied after its withdraw** (Codex ALL-15; kinds 12 / 13). **Answered
  (owner 2026-11-30, ARCH-POS-0031 Change): (a).** A payout that lands after the withdraw (the link's public `amount`,
  step B's credit) rechecks its receiver at payout (CTR-AS-0007, no exception); a refused receiver makes it revert
  `PoolRecipientRefused(ua)` with nothing consumed, and it lands once the receiver is allowed again or frozen; an
  issuer that never acts holds the payout (accepted). Applied: ruling 16, PQP-0028 (steps A and B), PQP-0029, §6's fee
  rules (fee recipients at payment; a fee recipient refused by a decision has its fee go to the payout's recipient,
  owner 2026-12-01, review A-11, which replaced controller call 42; calls 58, 59), §12, §15. The question as asked: the receiver check of a
  deferred payout was decided at the withdraw or step A (Fable re-review R-5). Options: **(a)** recheck at the credit
  and wait: the link or step B re-runs the
  receiver check on the credit (no freeze check since review A-4: a frozen recipient receives); a denied, unfrozen recipient makes it revert `PoolRecipientRefused(ua)` with nothing
  consumed (the obligation stays in state, no deadline) until the recipient is allowed again or frozen (a frozen one
  receives, and `FREEZE` holds the credit); nothing is lost and no exception to CTR-AS-0007 is made; cost one compliance
  read per payout (a few thousand gas [estimate]); risk: an issuer that neither allows nor freezes holds the payout
  indefinitely, inside `totalShielded`. **(b)** keep the decision at the withdraw, an explicit exception to CTR-AS-0007
  for deferred pool payouts: the denied, unfrozen recipient receives; the issuer's control is to freeze it before the
  payout lands (the pending obligation is public in the spend pages); cost none. **(c)** recheck and send a refused
  payout elsewhere: no party to send it to (the withdrawer is anonymous; a ragequit pays the label's depositor, who may
  not be the owner), so not offered.
- **Q9 — A verifier change after the first spend** (Codex RR-13; `OFFCHAIN` two-step and linked withdraws).
  **Answered (owner 2026-11-30, ARCH-POS-0031 Change): (a)**, a stated limit: the obligation waits until the issuer sets
  a quorum that fits; no counter, no refusal of the verifier change. Applied (Codex R2-10): PQP-0028 and PQP-0029 (the
  wait among a step B's and a link's reasons), PQP-0091 and PQP-0094 (the durable obligation apart from an expiring job; no
  verdict request or broadcast while over the cap, `POOL_QUORUM_UNFIT`), §10, §12's accepted risks, §15. The question
  as asked: the SDK
  refuses a spend whose step B or link would not fit under the quorum configured before the first spend (§10,
  controller call 41). `pqzSetVerifier` can still raise the quorum while a step A or a linked withdraw waits; if the new
  verdict shape pushes the continuation over 2^24, it cannot land until a fitting quorum is configured again (nothing
  is lost: the obligation stays in state, inside `totalShielded`). Numbers: the SDK file's §10 examples at
  `n2560-kmax16384` (a three-member `mldsa65` quorum puts step B over with both openings, a four-member one the link).
  Options: **(a)** a stated limit: the issuer, which already controls
  `pqzSetVerifier` and holds T27's trust, configures a fitting quorum again; cost none. **(b)** the token refuses a
  `pqzSetVerifier` while a committed obligation is pending whose continuation would no longer fit: a per-token count of
  pending step-A and linked obligations (a slot written by each first spend and cleared by its continuation, ≈ 5–20 k
  gas each [estimate]) and the new quorum's verdict size checked against a per-set bound in the contract. **(c)** step
  B and the link accept a smaller fixed verdict shape (one signer): not offered, it changes the trust of every
  `OFFCHAIN` token.

- **Q10 — Where the prover stands in the build order** (PQP-0107; layer split of 2026-12-01). **Answered (owner
  2026-12-01): (b)**, replacing the earlier answer (a): the core mathematics (L0) and verification (L1) first, then the
  contract with its proof-carrying tests from the start; ARCH-POS-0022's layer list corrected (the mathematics below the
  contract). The question as asked: ARCH-POS-0022 lists the
  contract below the prover, but the contract's proof-carrying tests (every entry that verifies a proof, the statement
  views checked byte for byte against the Rust builder, the self-test digest, §15) need the prover's statements and
  proofs, and its `PRECOMPILE` path needs ops 8–14 on a test chain. Options: **(a)** the order as listed: the contract
  merges with its tests that need no proof (state, records, fee rules, reserved ids, capacity, the ledger, layout and
  size pins, with proofs stubbed only in a forge-only harness under `test/`), and its proof-carrying tests land with the
  prover's merge; cost: the contract layer is merged before any real proof crosses it. **(b)** the prover's hash and
  statement part first (the generator, `pqz-stmt`, `pqzh`'s pool builder and the vectors), then the contract, then the
  precompile and `pqz-ffi` dispatch; cost: the order differs from ARCH-POS-0022's list for this design, and the prover
  review comes before the contract review. **(c)** the contract and the prover as one build step, reviewed as two
  areas; cost: a larger first merge.

## 19. The node and the verifier service (SPECIFIED, dependency)

The node and the verifier service are side services, specified separately
([ARCH-POS-0035](../../decisions/ARCH-POS-0035.md)): the node in `docs/node/` ([NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030)
… [NODE-JOB-0036](../../node/job-api.md#NODE-JOB-0036), [NODE-STO-0011](../../node/store.md#NODE-STO-0011)), the verifier service
in [2026-11-30-pqz-verifier-service.md](2026-11-30-pqz-verifier-service.md). This section states what the design requires
of each (PQP-0062, PQP-0063 for the verifier service, PQP-0094 for the node, PQP-0095's table of where each requirement is
written) and keeps PQP-0106's node proposals, which are OPEN. The client rules PQP-0096 … PQP-0105 were realigned to the
lean verifier service in the SDK round (2026-12-02): `NO_FITTING_PATH` is an SDK-local refusal, and the fit before an
attachment per digest is withdrawn with the path-size levels it rested on. The clients of both services (the SDK, a relayer) follow the [SDK file](2026-11-30-pqz-anonymity-sdk.md)'s §20.

### 19.1 The verifier service's duties for the design

<a id="PQP-0062"></a>**PQP-0062 — The verifier's duties** (`scaas-pqz-verifier`; its own spec defines how,
[ARCH-POS-0035](../../decisions/ARCH-POS-0035.md); this rule states what the design needs and cites the rules that exist,
review X-6): serve a pool token only if its release is configured and its pool is on (`poolOn()`, PQP-0001); rebuild the statement through
the token's view at the pinned block and require it equal, the header, the context word and the fee word inside that
rebuild ([VS-0018](2026-11-30-pqz-verifier-service.md#VS-0018) step 6; for ops 8–12 and 14 the header is PQP-0040's, the chain word
`chainUid` at 128 and no registry word; the subject by class, PQP-0063); check every key the statement names on its scoped
record by CTR-PQZ-0030 (VS-0018 step 7), and for step A also the keys its step B will name, the recipient's and the
epoch auditor's (op 9 names neither; review of 2026-12-13, S-4) and recompute `pk_pool` from the chain's sink seed (PQP-0005) for op 1's sink leg and
op 8, refusing a statement whose `pk_t` differs (the sink is no UA and has no record); verify with `pqz-offchain` over
L0's one pool dispatch (VS-0018 step 8, PQP-0052). Freshness, consumed state and the fee amount are the contract's and the
service does not read them (D-V2, D-V3). For `poolNoteOut` it takes `relayer` and `recipient` from the rebuilt `ctx`, or
for step B from the step-A record at the pinned block ([VS-0003](2026-11-30-pqz-verifier-service.md#VS-0003), PQP-0103).
Signature sizes: a result is bounded by [VS-0034](2026-11-30-pqz-verifier-service.md#VS-0034)'s 64 KiB in its record's
encoding and an input signature by [VS-0005](2026-11-30-pqz-verifier-service.md#VS-0005)'s `sig_max`; the earlier per-signer
committed WebAuthn bound is dropped (D-V5), and the SDK's pricing in §10 counts such a signer at VS-0034's 64 KiB
(realigned in the SDK round, 2026-12-02). It
decrypts nothing and holds no secret of the pool (there is none).

<a id="PQP-0063"></a>**PQP-0063 — The request classes** (verifier-service VS-0003, PQP-0103): `transfer` covers step 1 (its entry
`mtxPoolDepositHidden` maps to op byte 1 in VS-0003's map; its statement through `poolDepositHiddenStatement`);
`poolNoteIn` has no `poolAuth` any more (step 2 is unsigned): its `requestSig` is by the deposit record's depositor (a
CTR-PQZ-0012 holder) — a change the verifier-service spec takes up (review A-2 (c); [§19](#PQP-0095) D-V4); `poolRagequit` is authenticated by
`poolAuth` over `PqzPoolRagequitAuth`, binding `proofHash` (C14, C15); `poolNoteOut` covers PQP-0026, PQP-0027, both steps
of PQP-0028 and the link transaction (PQP-0029), its `requestSig` by the context word's `relayer` or the recipient, never the
note's owner; for step B and the link, whose structs name no recipient, the recipient is read from the step-A or
nullifier record at the pinned block (Codex ALL-16). The struct names above are the ones PQP-0103 refers to. Who signs a renewed request, by
class, is PQP-0104 (moved from the verifier-service spec, SPECIFIED (L4 §20); Codex R4-7, R5-3); the pool's consequence:
a step 2's
renewal comes only from the depositor's signer on the wallet side, never from a node key
([NODE-GEN-0001](../../node/README.md#NODE-GEN-0001)), and reaches the waiting job through the submitter handoff and the
node's job API (PQP-0094).

### 19.2 The node's duties for the design

<a id="PQP-0094"></a>**PQP-0094 — Node** (its own round): `typed.rs` rows and `guard.rs` per-kind rules for every pool entry,
equal to PQP-0124's relay table both ways (its `mtxSelectors()` / `_uaAllowed` column and `selector_audit/` class;
no `mtxPoolDeliver` row: PQP-0039; the payment KEM record's write `setPaymentKemKey`, PQP-0080, is a plain `registry`
row of the job API and no gateway route's, [NODE-GW-0003](../../node/gateway.md#ua-standalone-writes) "A registered
UA's standalone write", review X-8, controller call 304, fix re-read 2 P-R12); the withdraw jobs, step 2, step B
and the link carry no signer:
the node builds their bytes from named fields, refuses hex forms (`HEX_ARGS_REFUSED`), bounds every decode by length and
depth; it simulates every pool job and refuses a reverting one by name (`POOL_ROOT_STALE` for `UnknownRoot` /
`UnknownAspRoot`); never reports `dead` while the transaction may land; lane caps and quotes apply the regular and
total limits (ARCH-POS-0033). **Unsigned jobs** (review E-7, as ZAP-0057): the node sends a withdraw, step A, the link or step B only
when the job pays this node at or above its quote (`relayer` its lane key and `fee` / `feeL` / `feeB` to its fee
recipient; on a link token the withdraw and step A pay nothing until the link lands, PQP-0026, so the node takes them only
together with their link job, which the withdrawer proves at once); step 2 pays no fee, so a node sends it only for a
requester it serves (its own quote and rate limit, or the depositor's own submission), its gateway door included
(NODE-GW-0003, controller call 65). **Dependent jobs** (Codex RR-5;
controller call 38): a link depends on its withdraw or step A, a step B on its step A and, with the link, on the link.
The node **accepts** a dependent job together with its parent and persists the pair (it survives a restart), but runs
the child's simulation, its `OFFCHAIN` verdict fetch (at a pinned block that contains the parent's record) and its
broadcast only **once its prerequisite records are canonical** (NODE-JOB-0032: its exact records read at release, whatever the parent's job row or receipt says); until then the child is `waiting`, never `dead`; a parent that
fails releases nothing and the pair is reported failed. If the state at release no longer matches the
child's proof (an auditor key rotated or replaced, the recipient's key rotated), the child ends `dead` with
`POOL_REPROVE` on final evidence (NODE-JOB-0031); the spending wallet re-proves it (PQP-0091) and resubmits. **Before broadcasting a fee-deferred parent**
(a linked withdraw or linked step A, which pays this node only through its link; Codex R2-3, controller call 45) the
node verifies the supplied link proof locally (`pqz-offchain`'s op 14) against the statement the parent would create:
`π`, the parent's `linkCommit` from its named fields, the current key of the auditor of the epoch the parent will
record, the link's ciphertext and the link's `ctx`; on an `OFFCHAIN` token it then applies, at the same pinned block,
**the key checks the verifier will make** (PQP-0062, CTR-PQZ-0030; Codex R4-1) to every key the projected link names (the
auditor's at the token's scope): the record stores proof bytes that hash to its `pqzPopHash`, its `R_REG` proof
verifies under `PQZL_ID` over the scoped message (`pqz-offchain`; a record stored `CHECKED_NONE` is never taken as
checked), and no other UA or version holds its `pqzKeyHash`, every check of CTR-PQZ-0030's list. **Its cache** (Codex
R5-2; the node spec's side, [§19](#PQP-0095) D-N7): a cached result of the proof check is keyed by the chain and the **canonical registration evidence**, `(chain,
registry, scope, ua, version, pqzKeyHash, pqzPopHash)`, and carries the canonical checkpoint (block number and hash)
it was learned under; an entry learned on a checkpoint that is no longer canonical is dropped, PQP-0092's cache rule
applied to the node (a replacement branch can register the same UA, scope, version and key with another signed
registration proof, stored `CHECKED_NONE`, and become current, `UARegistryAuxLib`). At the parent's pinned block the
node always reads afresh the auditor's **current version** at the scope, the record's `pqzKeyHash` and `pqzPopHash`, and
the key's **ownership** (no other UA or version holding it), and takes a cached proof result only when that evidence
equals its key; otherwise it checks the stored proof again. A valid op-14 proof under a key the verifier must
refuse would get no verdict, while the parent's op-9 statement names no auditor key and would pass, so the node would
pay for a parent whose fee-releasing child is already dead; it refuses the pair instead. Then it checks the child
**against the parent record the parent
would write** (Codex R3-2: a proof binds `validUntilBlock` through `ctx`, but verifying it does not evaluate the
deadline, so a valid proof can already be unusable): the link struct's `nullifier`, `chainUid` and `token` equal the
parent's; `linkHash` recomputed as `keccak256(abi.encode(link))` from the supplied ciphertext, whose lengths are
checked (`BadPayload()`'s rule); a **usable deadline**, the link's `validUntilBlock` at least the parent's
`validUntilBlock` plus the node's published release margin (the blocks it needs for the child's simulation, verdict
and inclusion), so the child is live wherever the parent lands; and the child's encoded transaction, with the
verdict shape of the token's current verifier priced as §10's, within [NODE-JOB-0034](../../node/job-api.md#NODE-JOB-0034)'s
gas fit (the chain profile's cap, 2^24 on the SCaaS testnet, the lane's and the block's limits);
then the link's binding to this node: its `relayer` this node's lane key and its `feeRecipient` this node's, `feeL`
and the parent's `fee` at or above its quote, the parent's `fee` recipient its own. Any failure refuses the pair with
zero parent sends. The canonical simulation, the `OFFCHAIN` verdict and the broadcast of the link stay after its
release as above (its pending `poolLink(nf)` read at a canonical block, NODE-JOB-0032). Pins: an initially mismatched link with zero parent sends; a live parent with an otherwise
valid link already expired, and one expiring inside the margin, each with zero parent sends; on an `OFFCHAIN` token a
valid op-14 proof under an auditor registration the verifier must refuse (an `offchain-token` record stored
`CHECKED_NONE` whose `R_REG` proof fails), zero parent sends, with the same pair under a valid registration sent as the
positive control; a warm cache across a branch replacement in which the same auditor UA, scope, version and public key
carry a different registration proof (another `pqzPopHash`, stored `CHECKED_NONE`, failing `R_REG`): zero parent
sends, with the cache entry learned on the orphaned branch not used; a valid pair followed by an auditor rotation that ends the child `dead` with `POOL_REPROVE`. **A continuation
over the cap under the current quorum** (§18 Q9 = (a); Codex R2-10): the durable obligation is the record in state
(the step-1 credit, the step-A record, the link record), which has no deadline; a job is one attempt, bounded by its
struct's `validUntilBlock`, and may expire. Its verdict is not part of the proof: the verdict's `validUntil` and
`pqzVerifierEpoch` are the verifier's own, so an expired or old-epoch verdict over a still-valid statement and proof
is renewed, as a PQZ debit's verdict is ([NODE-JOB-0022](../../node/job-api.md#NODE-JOB-0022)'s deadline rule; Codex
R3-8). While the token's current verifier would put a step 2, a step B or a link over NODE-JOB-0034's gas fit (2^24 on
the SCaaS testnet; §10's worst shape before a
verdict is fetched; the actual encoded bytes once one is held), the node neither requests a verdict nor broadcasts: it
keeps the job `waiting` with the reason named (`POOL_QUORUM_UNFIT`), rechecks the verifier configuration at each new
block it reads, and resumes when a fitting quorum is set. On resumption, and whenever a held verdict expired or its
epoch passed, it needs a fresh verdict from the current verifier over the same statement and proof, and so a fresh
**request authorization** of its class (PQP-0063; Codex R4-7, R5-3): a step 1 or a ragequit renews with the job's own
`pqzAuth` / `poolAuth` while that is unexpired, as a debit does (PQP-0102 (a)); a `poolNoteOut` job it takes renews with a
request its bound lane key signs (the context word's `relayer`, above; PQP-0102's one request signature), with nobody
online; a **step 2** never renews on the node's own key: the node holds no subject key
([NODE-GEN-0001](../../node/README.md#NODE-GEN-0001)), so it keeps the job and its proof, persisted across restarts,
`waiting` with the reason `POOL_REQUEST_AUTH` (waiting for a fresh request authorization), neither `POOL_REPROVE`
nor `dead`, requests no verdict, and resumes when a fresh request signed by the depositor's signer, on the wallet side
(the depositor's wallet or SDK on its next session, PQP-0091, or the wallet process of an operator that runs both), is
attached to the job by the job's submitter. The node and verifier-service behaviour below is what the pool requires of
those specs; they carry it normatively ([§19](#PQP-0095), D-N1 … D-N8, D-V9 … D-V12). **Attaching a request
authorization** (Codex R5-4, R6-1, R6-2; a job-API addition the node spec carries, controller call 51; D-N1 … D-N3): `POST /v1/jobs/{uid}/request-auth` (scope `submit`, the job's
own namespace only, else `404` as `GET /v1/jobs/{uid}`), with named fields `verifier`, `pqzVerifierEpoch`,
`verdictValidUntil`, `expiresAt` and `requestSig` (a `UASig`). **Who calls it** (Codex R6-1): the job's submitter,
its namespace, as [NODE-JOB-0035](../../node/job-api.md#NODE-JOB-0035) states (any server that holds one of that
namespace's `submit` credentials: a relayer, or the depositor's own backend);
an API key never reaches a wallet ([NODE-ADM-0006](../../node/admin-auth.md#NODE-ADM-0006)), so a wallet never calls the
job API and needs no `uid`. A submitter that lost the `uid` finds it by resending its retained original submission
(origin tuple and payload), which `NODE-JOB-0004` answers with the job's snapshot. **The submitter handoff** (an SDK
interface between a step-2 submitter and the depositor's wallet, off the node, named fields): (1) on its next session
the wallet finds each own deposit still `status = 1` from state (PQP-0091) and asks the submitters it uses (its
configured list) by the deposit's public identity `(chainUid, token, depositor, depositNo)`; (2) a submitter holding a
step-2 job of that deposit in `POOL_REQUEST_AUTH` answers with the **retained request inputs**: the step-2 struct and
proof from its original submission, the statement the node rebuilds from them with `statementHash` and `proofHash`, the
request's other fields (family, chain id, `chainUid`, registry, token, release, set, `setDigest`, `proofSystemId`,
the class and its entry), the token's current `verifier` and `pqzVerifierEpoch`, the signers to be asked with their
VS-0004 limits from its configuration, the `verdictValidUntil` of the last attachment it posted for the job, if any
(Codex R9-1 of the verifier-service spec), and the job's origin as an opaque handle; none of it is secret (struct, statement
and proof land on chain with step 2; the deposit record is public); (3) the wallet signs only when the struct names its
own deposit and the leaf it re-derives from its seed (PQP-0091's recovery), the statement equals the one its own
statement builder rebuilds from that struct, both hashes recompute from the bytes (VS-0002), the verifier and epoch
equal its own reads (ARCH-POS-0015), and the **proof is known valid** for that statement (Codex R7-3): its `proofHash`
is one the wallet recorded when it proved (or verified) that statement, or, without such a record (a fresh install,
a proof it did not make), the wallet verifies the handed-over proof locally against its own rebuilt statement before
signing; a proof that fails gets zero request signatures and the wallet proves afresh (a verifier's refusal is never
the trigger: it is unsigned and advisory, PQP-0100, D-V10, and a signed request would already have spent the depositor's
verifier quota, VS-0018); it picks `expiresAt` and `verdictValidUntil`
by VS-0004's rule within every listed signer's limits, reusing a handed `verdictValidUntil` still within them (parts the
node holds for that digest then count, PQP-0105), leaves the transport and gas fit to the node's checks
(PQP-0104), signs the `PqzVerifyRequest` (subject the depositor) under
`PURPOSE_PQZ_VERIFY_REQUEST`, and returns the five fields with the handle; (4) the submitter posts them. A wallet
whose state was kept and a **fresh install** proceed alike, but a fresh install, which recovers the pending credit from
the seed and state, cannot rebuild the old proof (fresh prover randomness, PQP-0052), so the old `proofHash` and
`requestId` come only from the submitter's retained bytes; when no submitter answers, it proves step 2 afresh and
submits that as a new job (to any relayer or itself). The old job can no longer land once that completion consumes
the credit (a step 2 needs its credit unconsumed, below): its consumption read (the credit's `consumed`) classifies it
`consumed`, never `dead` (D-N6; [G6](../../node/README.md#NODE-GEN-0006),
[NODE-LANE-0009](../../node/submit-lanes.md#NODE-LANE-0009); Codex R7-6), its submitter reconciles the deposit from the
matching `PoolDeposited` event, which the feed delivers only when final (NODE-GEN-0008), so a completion reorged out
books nothing and leaves the credit pending for PQP-0091's recovery, and `dead` comes only by G6's existing supersession
and expiry rule. The node accepts only when the job is `waiting` with `POOL_REQUEST_AUTH` and the request passes the verifier service's
carrier checks over the job's **retained** statement, proof and class, the deposit record's depositor as subject
(PQP-0104, SPECIFIED (L4 §20)); its answers are [NODE-JOB-0035](../../node/job-api.md#NODE-JOB-0035)'s
(a refusal `422` with the reason named, a check that cannot conclude `503`, the same attachment posted again), each
leaving the job as it was. The call is idempotent on `(uid,
payload_hash)` (`NODE-JOB-0004`'s hash over the parsed fields): the same fields again return `200` with the current
snapshot and cause no second verdict dispatch; other fields while the accepted authorization is still **usable** are
`409 IDEMPOTENCY_MISMATCH`. Its usability and what ends it (the request's
expiry with no verdict held, a held verdict's expiry, a change of the token's verifier or epoch), with delivery, the
fetch of delayed results and what is kept, are the client's request lifetime (PQP-0105, SPECIFIED (L4 §20); D-V9, D-V11,
D-V12); the
node's own rules are ([NODE-JOB-0036](../../node/job-api.md#NODE-JOB-0036), [NODE-STO-0011](../../node/store.md#NODE-STO-0011)):
when it stops being usable the job returns to `POOL_REQUEST_AUTH` with its proof retained and accepts new fields at
once (or waits as `POOL_QUORUM_UNFIT` first when the new quorum does not fit), except a step 2 still journaled
(`signed` / `broadcast`), which returns only at its nonce's settlement and answers an attachment meanwhile by the node's
table of answers by state ([NODE-JOB-0030](../../node/job-api.md#pool-answers)). The node never
signs, edits or relaxes the request: the authorization is the depositor's, the node only checks and carries it.
It ends the job `dead` with `POOL_REPROVE` (a fresh `ctx` is needed) only when the pool struct's `validUntilBlock` has
passed or a proof-bound input changed (a key version the statement reads, a root that left its window, the parent
record): the job ends `dead` with `POOL_REPROVE`; the obligation stays in state and a new job completes it (owner
2026-11-30; [NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031)). Before every broadcast of a pool job the node checks the final encoded transaction,
verdict included, against 2^24 and the block (§10; every part is a result within VS-0034's 64 KiB, which §10 prices): a
transaction over the limits is not broadcast (it requests another verdict or keeps waiting). The SDK does the same for its own submissions. Pins: a
quorum raised after step A, zero broadcasts and verdict requests while over the cap, completion after a fitting quorum
returns; the same with the verdict expired during the wait and the struct still live: a renewed verdict over the same
proof, no `POOL_REPROVE`; with the struct expired: `dead` with `POOL_REPROVE`; a relayed step 2 whose verdict expires with the
depositor offline, across a node restart: `waiting` with `POOL_REQUEST_AUTH`, the proof kept, no verdict request and
no `POOL_REPROVE`, then the restarted wallet, holding no `uid`, asking a **separate server-side submitter** (the
process holding the `submit` credential, itself restarted and recovering the `uid` by resending its original
submission), checking the handed inputs and signing a fresh depositor request over the same proof, and the submitter
posting it **through `POST /v1/jobs/{uid}/request-auth`** twice (one verdict request, the second call `200` with the
same snapshot), and completion; a fresh install completing the same job over the submitter's retained proof, which it
verifies locally first (no recorded `proofHash`); the same handoff with the proof changed in one place and its
`proofHash` correctly recomputed: zero request signatures, the wallet proving afresh (Codex R7-3); a fresh install with
no submitter answering proving afresh, a replacement completion first observed and then reorged out, then one that
becomes final: the old job `consumed` (never `dead`), the deposit reconciled from the final `PoolDeposited` only
(Codex R7-6); the wallet refusing a handoff whose struct names another deposit or leaf or whose statement its
builder does not rebuild; **request expiry before any verdict** (Codex R6-2): a request expiring at 12:02 with
`verdictValidUntil` 12:10, the verifier unavailable until 12:03: at 12:02 the job is `POOL_REQUEST_AUTH` again with
the proof kept, a replacement attached at 12:03 accepted, delivered twice with one verdict dispatch, and completed; a
verdict obtained at 12:01 used after 12:02, until 12:10, with no return to `POOL_REQUEST_AUTH`; **a delayed second
part** (Codex R7-5): a two-member quorum both signing the same verdict by 12:01 (`validUntil` 12:10), one part received
before the request expires at 12:02, the second available on the direct result endpoint at 12:03, the depositor
offline: no dispatch of the expired request after 12:02, the first part kept, the second fetched at 12:03, the verdict
assembled and the job completed with no new request signature; **a rotation before the first result** (Codex R7-4):
an attachment for verifier A at epoch 7 expiring at 12:10, the token switched to a fitting verifier B at epoch 8 at
12:01 with no result yet: `POOL_REQUEST_AUTH` at once, a replacement for B at epoch 8 accepted at 12:02 (no `409`),
a late A result discarded, completion; the same switch to a B whose quorum puts the step 2 over the cap:
`POOL_QUORUM_UNFIT`, no request, an attachment refused with `422`; `422` for a time not a
multiple of 60, `expiresAt` after `verdictValidUntil` or not in the future, and either beyond a signer's VS-0004 limit;
negatives: a request signed by another UA, for another verifier or epoch, or over another
statement or proof refused with `422` and the job still waiting; the call from another namespace `404`; a `poolNoteOut`
renewal signed by the node's own lane key with nobody online; a step 1 renewed with its unexpired `pqzAuth`, no new
request signature.
**Admission and deduplication are per
operation** (Codex ALL-10: a link and a step B
continue a nullifier that is already spent): a first spend (withdraw, merged, step A, ragequit) needs its nullifier
unspent and not pending in the node's lanes (so a `CREATOR` withdraw raced by its creator's ragequit is dropped, review
E-4); a link, when released, needs its link record present and not landed, and no other link of that nullifier
pending; a step B, when released, needs its step-A record unconsumed, no other step B of it pending, and, with the
link, the link landed; a step 2 needs its credit unconsumed; a retry after each receipt is re-admitted by the same rule;
it keeps a per-source budget for simulations of unsigned
jobs (a junk proof costs a full verify to simulate); it orders a queued withdraw before newer inserts of its own lane.
Its `OFFCHAIN` verdict fetch builds the pool request classes (PQP-0102: as a `relayer` it runs `pqz-offchain` before signing a
`poolNoteOut` request); the indexer serves the pool's views from state (PQP-0042; leaves in pages of at most 100), never
from logs alone; a relayer publishes its fee schedule. A submit option that does not gossip a governance exclusion
before inclusion (covering PQP-0071's whole sequence) is PLANNED; until it exists the issuer accepts that a watched holder
can withdraw first.

### 19.3 Where each requirement is written

<a id="PQP-0095"></a>**PQP-0095 — What the pool needs from the node and verifier-service specs.** **Status: SPECIFIED
(dependency)**: each row is a requirement on its target spec, to be SPECIFIED there. The node rows are written in the
node spec (2026-11-30, branch `node-pool-deps`; the Status column names the rule); the verifier-service rows are written
in the verifier-service spec (2026-12-01, branch `verifier-service`; its Status column names the rule). Owner 2026-12-01
([ARCH-POS-0035](../../decisions/ARCH-POS-0035.md)): the node and the verifier service are specified separately, neither
spec defining the other's behaviour; the verifier-service spec holds the service only, and the client behaviour rows
D-V6, D-V9, D-V10, D-V12 and D-V14 rely on is this spec's PQP-0096 … PQP-0105 (SPECIFIED (L4 §20), not reviewed there);
a target
written `PQP-n` names that section. The
node spec is `docs/node/` (here `job-api.md`, `store.md`, `submit-lanes.md`, `README.md`); the verifier-service spec is
[2026-11-30-pqz-verifier-service.md](2026-11-30-pqz-verifier-service.md) (rule ids `VS-n`). Owner 2026-11-30: after the
Codex eighth re-review, a P2 finding
that belongs to the node or verifier-service scope is accepted as a dependency of that spec, recorded here and fixed
there; a P2 in the pool's own scope is fixed in this spec. The pool rules named in each row state what the pool
requires and point here; the target spec states the behaviour normatively, and a pool pin that exercises a row runs
once that row is written. The review column names the review rows (Codex unless marked) that raised or last changed
the item.

**Verifier-service spec** (14 rows):

| Id | Target | What the target spec states | Pool rule | Review row | Status |
|---|---|---|---|---|---|
| D-V1 | VS-0003 | The op map: step 1 (`mtxPoolDepositHidden`, class `transfer`) is op byte 1; ops 8–12 and 14 are the pool entries by class (PQP-0063). | PQP-0062, PQP-0063 | ALL-16, RR-12 | SPECIFIED in VS-0003 (the pool entry map) |
| D-V2 | VS-0018 steps 6, 7 | The statement rebuilt by entry, its header, context word and fee word inside the rebuild (step 6); the sink key recomputed from the chain's sink seed for ops 1 and 8 (step 7, PQP-0005); freshness and consumed state are the contract's, not read by the service. | PQP-0061, PQP-0062 | ALL-16, RR-12, R9-2 | SPECIFIED in VS-0018 steps 6, 7 (the merged spec's mapping) |
| D-V3 | — | Dropped: the request has no `verifierFee` field; the fee word is checked only inside the rebuild (VS-0018 step 6, VS-0025). | PQP-0062 | RR-12 | dropped in the merged spec |
| D-V4 | VS-0001, VS-0003, PQP-0103, VS-0018 step 4 | `poolNoteIn` is authenticated by a `requestSig` of the deposit record's depositor; it carries no `poolAuth` (VS-0001 and VS-0003's authentication table as well as PQP-0103, so a conforming `requestSig` is not refused `BAD_REQUEST`). The recipient subject of a recipient-signed step B or link comes from PQP-0063's pinned record, read at the pinned block **before** the subject check of VS-0018 step 4 (the step-A record for step B, the nullifier record for the link; `PqzPoolLinkOpen` carries no `recipient`), so a request signed by the recorded recipient is not refused `SUBJECT_MISMATCH`. | PQP-0063 | review A-2 (c), RR-12, R9-2, R10-1 | SPECIFIED in VS-0001, VS-0003, VS-0018 step 4, PQP-0103 |
| D-V5 | — | Dropped with the descriptor: no per-signer committed assertion bound; a result is bounded by VS-0034's 64 KiB in its record's encoding, an input signature by VS-0005's `sig_max`. | PQP-0062, §10 | R3-7, R4-6 | dropped in the merged spec; the SDK's §10 pricing realigned (2026-12-02) |
| D-V6 | PQP-0099 | Client side, assembly drops a part over VS-0034's 64 KiB (the committed bound went with D-V5; review X-6-reopen); its predicate is the ordinary `requireAuthorized` check (`UARegistry._msig`: enabled and accepted members in increasing slot order, the weight before the last member below the threshold, the total at least the threshold, no minimality), which its shortest index prefix reaching the threshold meets. The R4 minimality instruction is withdrawn. | §10, PQP-0094 | R4-6, R5-1, R6-4 | PQP-0099 still uses VS-0015's dropped `maxAssertionLen`: realigned in the SDK round (review R3-3) |
| D-V7 | VS-0010, VS-0011, VS-0034 | Results bounded by 64 KiB in the record's encoding, unpadded, no length prefix; the fit is client side (PQP-0098). | §10, PQP-0062 | R5-5, R6-3, R7-1 | SPECIFIED in VS-0010, VS-0011, VS-0034 |
| D-V8 | VS-0010 | The result's JSON serialization is fixed (separators, number forms), so a client computes a framed result's size exactly. | §10 | R6-3 | SPECIFIED in VS-0010 (the JSON form) |
| D-V9 | VS-0021, VS-0023, PQP-0100 | After a request's `expiresAt` a client may keep collecting delayed parts by id for a verdict digest whose `validUntil` and epoch are current, while it sends a replacement request; results are retained to `max(verdictValidUntil, expiresAt) + result_keep_secs`. | PQP-0094 (a) | R7-5 | SPECIFIED in VS-0021, VS-0023, PQP-0100, PQP-0105 |
| D-V10 | PQP-0100 | A refusal is not a trigger for a client to re-prove: a wallet checks a handed-over proof locally before signing a request. | PQP-0094 (handoff step 3) | R7-3 | SPECIFIED in PQP-0100, PQP-0104 |
| D-V11 | VS-0011, VS-0022 | A cached signed result answers a request only when its `verifier` and `pqzVerifierEpoch` equal the requested ones; on a mismatch the service runs the current chain checks, signs the current verdict and makes it retrievable; only the proof-verification result (`pqz-offchain`, a pure function of the bytes) is reused. The same holds for VS-0022's in-flight repeat: a request joins pending work only at the same `verifier` and `pqzVerifierEpoch`, and pending work at another epoch is never published as the answer to it. Pins there: the same proof, service and `verdictValidUntil` across a reassignment A (epoch 7) → B → A (epoch 9) before the old verdict's `validUntil`, answered with an epoch-9 verdict; overlapping epoch-7 and epoch-9 requests with the epoch-7 work finishing last, an epoch-9 verdict fetchable. | PQP-0063, PQP-0094 (c) | R8-1, node review ALL-23 | SPECIFIED in VS-0011, VS-0022 (the kept-result key), PQP-0105 pins |
| D-V12 | client side (PQP-0101, PQP-0105) | With no reply secrets, the client keeps the request and its verified parts while a verdict over it can be used. | PQP-0094 (a) | R8-2 | client side; the service's VS-0012 dropped |
| D-V13 | VS-0010 | The client's expected-verdict reconstruction takes the proof-system id by entry: the token's value `proofSystemId()` for step 1 (op 1), `poolPsid` for ops 8–12 and 14 (PQP-0061); the §15 swapped-id pair pins both. | PQP-0061 | R9-3 | SPECIFIED in VS-0010 (the expected verdict) |
| D-V14 | PQP-0102 (a) | Mirror of [NODE-JOB-0034](../../node/job-api.md#NODE-JOB-0034) / [NODE-JOB-0035](../../node/job-api.md#NODE-JOB-0035): a step 2's (`poolNoteIn`) request is never the node's; the node dispatches the depositor's request attached through `POST /v1/jobs/{uid}/request-auth` with the depositor's `verdictValidUntil` and `expiresAt`; "the node chooses `verdictValidUntil` and `expiresAt` itself" holds for the requests it authorizes with the job's own `pqzAuth` / `poolAuth` (debits, step 1, a ragequit) and for its own `poolNoteOut` requests only. | PQP-0063, PQP-0094 | R5-4, R6-1 | SPECIFIED in PQP-0102 (a), PQP-0104 |

**Node spec** (9 rows):

| Id | Target | What the target spec states | Pool rule | Review row | Status |
|---|---|---|---|---|---|
| D-N1 | `job-api.md` | The route `POST /v1/jobs/{uid}/request-auth` (scope `submit`, own namespace, named fields `verifier`, `pqzVerifierEpoch`, `verdictValidUntil`, `expiresAt`, `requestSig`) and the pool waiting reasons `POOL_REQUEST_AUTH` and `POOL_QUORUM_UNFIT`, with the return as `POOL_REPROVE` only when the struct expired or a proof-bound input changed. | PQP-0063, PQP-0094, §17 item 51 | R3-8, R4-7, R5-4 | SPECIFIED in [NODE-JOB-0035](../../node/job-api.md#NODE-JOB-0035) (the route) and [NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031) (the reasons; the pool's `waiting` is the node's `queued` under a `POOL_*` reason; the end `dead` with `POOL_REPROVE`, owner 2026-11-30) |
| D-N2 | `job-api.md` | The route's caller is the job's submitter, its namespace (any of its server-side `submit` credentials, NODE-ADM-0006; node review ALL-15); no wallet calls it; a submitter that lost the `uid` recovers it by resending its original submission (NODE-JOB-0004). | PQP-0094 | R6-1 | SPECIFIED in [NODE-JOB-0035](../../node/job-api.md#NODE-JOB-0035) |
| D-N3 | `job-api.md` | The route's checks: the request rebuilt from the job's retained statement, proof and class with the depositor as subject; the job `waiting` with `POOL_REQUEST_AUTH`; `verifier` and epoch current; both times multiples of 60 and `now < expiresAt ≤ verdictValidUntil`, within every asked signer's VS-0004 limits; `requestSig` checked by the registry; `422` with the reason named; idempotent on `(uid, payload_hash)`; `409 IDEMPOTENCY_MISMATCH` only while the accepted authorization is usable. | PQP-0094 | R5-4, R6-2 | SPECIFIED in [NODE-JOB-0035](../../node/job-api.md#NODE-JOB-0035) |
| D-N4 | `job-api.md` | Usability of an attached authorization: only while its `verifier` and `pqzVerifierEpoch` are the token's current ones, and before `expiresAt` or through a held verdict whose `validUntil` and epoch are current; on a verifier or epoch change old-epoch results are discarded and a fresh attachment is accepted at once, `POOL_QUORUM_UNFIT` first when the new quorum does not fit; a journaled step 2 only from its nonce's settlement (NODE-JOB-0030, the `POOL_REQUEST_AUTH` wait, read from its job event or the job's snapshot). | PQP-0094 (b), (c) | R6-2, R7-4 | SPECIFIED in [NODE-JOB-0036](../../node/job-api.md#NODE-JOB-0036) |
| D-N5 | `job-api.md` | The expiry transition: at `expiresAt` dispatch stops and, if no usable verdict is held, a replacement is accepted at once (a journaled step 2: from its nonce's settlement, NODE-JOB-0030; while a held verdict is usable a different attachment still gets `409`, D-N3 / D-N4); verified parts are kept and delayed results for the same still-current digest are fetched and assembled; the first usable verdict is used. | PQP-0094 (a) | R6-2, R7-5, R9-1 | SPECIFIED in [NODE-JOB-0036](../../node/job-api.md#NODE-JOB-0036) |
| D-N6 | `job-api.md`, `submit-lanes.md` NODE-LANE-0009, `README.md` G6 | A waiting step-2 job whose credit another completion consumed is classified `consumed` by its consumption read (the credit's `consumed` flag); its submitter reconciles from the final `PoolDeposited` (NODE-GEN-0008); `dead` comes only by G6's supersession and expiry rule. Replaces the R6 item ("`dead` only once that consumption is final"). | PQP-0091, PQP-0094, §17 item 51 | R6-1, R7-6 | SPECIFIED in [NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031) (linked from NODE-LANE-0009 and G6) |
| D-N7 | `job-api.md` (NODE-JOB-0022's verdict fetch) | The node's scoped-key cache keyed `(chain, registry, scope, ua, version, pqzKeyHash, pqzPopHash)` with its canonical checkpoint, dropped on a discarded checkpoint; the current version, both hashes and ownership read afresh at the parent's pinned block. | PQP-0094, §17 item 50 | R4-1, R5-2 | SPECIFIED in [NODE-JOB-0033](../../node/job-api.md#NODE-JOB-0033) |
| D-N8 | `job-api.md`, `store.md` | For each attached request the node persists its sealed-result retrieval material (`replyMaster`, or the `resultId(w)` / `resultKey(w)` derivation inputs per asked signer) and its verified parts while its verdict can still be used, across a restart and across a replacement attachment (D-V12's lifetime). Pin there: a mailbox-only path, a node restart between request expiry at 12:02 and the second part's arrival at 12:03, the depositor offline, the verdict assembled and the job completed. | PQP-0094 (a) | R8-2 | SPECIFIED in [NODE-STO-0011](../../node/store.md#NODE-STO-0011) |
| D-N9 | `job-api.md` (NODE-JOB-0022) | The node's verdict construction for a pool job uses `poolPsid` for ops 8–12 and 14 and the token's value `proofSystemId()` for step 1 (PQP-0061); the §15 swapped-id pair pins it. | PQP-0061 | R9-3 | SPECIFIED in [NODE-JOB-0034](../../node/job-api.md#NODE-JOB-0034) |

PQP-0094's other node duties are written once in the node spec too: the rows, named fields, payment of unsigned jobs, admission per operation, simulation and the indexer's rows in [NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030); the dependent jobs and the fee-deferred parent's pre-broadcast check in [NODE-JOB-0032](../../node/job-api.md#NODE-JOB-0032); verdict renewal by class, the over-cap wait and the fit before broadcast in [NODE-JOB-0034](../../node/job-api.md#NODE-JOB-0034). The submit option that holds an exclusion back from gossip stays PLANNED (PQP-0094).

### 19.4 Node proposals (OPEN, not reviewed)

<a id="PQP-0106"></a>**PQP-0106 — Node side toward the verifier service and the pool (OPEN, not reviewed).** Since the SDK
round's realignment to the lean service (2026-12-02), the items below that rest on path-size levels, `NO_FITTING_PATH`,
committed part bounds or sealed-result retrieval (`reply_master`, `resultId(w)`) are withdrawn with those mechanisms;
they stay here as the record of what was proposed. The node
text this branch carried at commit `3715f6081` and dropped when `docs/node/` returned to `dev`'s (PR #39) text under
[ARCH-POS-0035](../../decisions/ARCH-POS-0035.md); kept here as proposals for the node's own round, none in force. Each
item names the node rule it would change, its content as it stood, and the review rows (of the verifier-service spec's
Codex review unless marked) it came from.

- **[NODE-JOB-0034](../../node/job-api.md#NODE-JOB-0034), over the gas fit.** Before a step 2's attachment the node holds
  the job back as `POOL_QUORUM_UNFIT` only when no request size could fit at any digest a replacement could take: for
  every path limit among the verifier's members and for each digest (each still-usable one with the slots of the parts
  the node holds for it, each slot once; a fresh one with none), the members whose results fit and whose request paths
  carry at least that limit, with those slots, either cannot reach the threshold or put the worst admissible list over
  the gas fit. After an attachment the gas rule runs over the members the actual request reaches, with the parts held
  for its digest; once a verdict is held, over the actual encoded bytes (R6-2, R7-2, R8-2, R9-2; R10-3 open: count the
  fresh digest only where a deadline the signers permit gives a digest other than the held ones).
- **[NODE-JOB-0034](../../node/job-api.md#NODE-JOB-0034), fit before every broadcast.** The parts are assembled by the
  client assembly (PQP-0099): a part over VS-0034's 64 KiB dropped and another member asked (review P-R2-3); then the final
  encoded transaction, verdict included, against the gas fit (wording only; same content as `dev`).
- **[NODE-JOB-0035](../../node/job-api.md#NODE-JOB-0035), the attachment's checks.** After the waiting state, the carrier's
  checks (PQP-0104) over the job's retained statement, proof and class, the deposit record's depositor as `subject`,
  against every signer the node will ask: verifier and epoch current; both times multiples of 60 with
  `now < expiresAt ≤ verdictValidUntil` and within every asked signer's limits; the `requestSig` over the rebuilt
  `PqzVerifyRequest`; the actual request fits a path to each signer it asks (else that signer is not asked); the
  signers reached, with the parts already held for the same digest counted once per slot, reach the threshold with
  their worst admissible list within the gas fit. A new refusal reason `NO_FITTING_PATH` (the actual request, with the
  parts held for the same digest, reaches too few signers for the threshold, or their worst list is over the gas fit;
  zero dispatches; R6-2, R7-2, R7-3). `SIGNATURE_INVALID` only for a conclusive refusal; a check that cannot conclude
  (an RPC failure, a registry answer `UAVerifyGas`) is `503 RPC_UNAVAILABLE`, the job unchanged and the same attachment
  accepted when posted again (R2-13), with `RPC_UNAVAILABLE` added to the error table's `503` row (R3-12). R10-1 and
  R10-2 open: a `NO_FITTING_PATH` refusal handed back to the restored wallet so it can retry another deadline or list.
- **[NODE-JOB-0032](../../node/job-api.md#NODE-JOB-0032), check (2).** The key checks on every key the projected link names
  stated as the verifier's VS-0018 step 14 (CTR-PQZ-0030's checks) through NODE-JOB-0033's ownership index and cache (wording;
  under the old ARCH-POS-0035 form).
- **[NODE-JOB-0036](../../node/job-api.md#NODE-JOB-0036), usability and lifetime.** Usability, delivery and resend, the
  expiry transition, held-verdict expiry and the discard on a verifier or epoch change taken from the client's request
  lifetime (PQP-0105) instead of stated in the rule; the node keeping its `409`, persistence, returns to
  `POOL_REQUEST_AUTH` / `POOL_QUORUM_UNFIT` and settlement timing; its pins framed as PQP-0105's run against the node
  (wording; same content as `dev`).
- **[NODE-STO-0011](../../node/store.md#NODE-STO-0011), retrieval material.** `signers` records each dispatch's encoding
  (and each later dispatch to another signer, destination or encoding) before it is sent; a restarted node fetches,
  for every sealed signer, both encodings' `resultId(w, enc)` from the one `reply_master` (R3-6, R4-5); direct results
  are fetched by the four-field key (`requestId`, `verifier`, `pqzVerifierEpoch`, `verdictValidUntil`; C18, D-V11, node
  review ALL-23); the material kept while a verdict over the request can still be used (PQP-0105). Build test: a mailbox
  accepting a later ABI dispatch of a sealed request, the node stopped before anything else, restarted after
  `expiresAt` with the depositor offline: the ABI part fetched by its `resultId(w, 2)` and used (R4-5).

## 22. Operations: deploy, catalogue release, gas rows (SPECIFIED)

<a id="PQP-0120"></a>**PQP-0120 — What a release ships, deploys and measures.**

- **Factory catalogue release** (nothing deployed is upgraded): the token implementations of kinds 4, 5, 12 and 13 with
  `TokenConfig`'s new encoding (PQP-0001); the pool body libraries and one hash library per set and `hashMatrix`, linked,
  with their `LinkClosure` pins (PQP-0004); the layout pin of `scaas.pqz.pool`; the size-gate rows, measured before a plan
  (§2); `typed_ops.json`, and `selector_audit/` with the `mtxSelectors()` / `_uaAllowed` lists as PQP-0124's table
  gives them.
- **Registry release:** the payment KEM record space with family 2 (PQP-0080; ZAP-0054's record, one release for both
  designs), and the PQZ rotation lists ([CTR-UA-0078](../../contracts/accounts.md#CTR-UA-0078), owner 2026-12-23).
  **GovernanceRouter release:** `mtxPqzPoolExclude` ([CTR-GOV-0034](../../decisions/CTR-GOV-0034.md)), in the contract
  release before the pre-freeze tag with the next testnet reset (a new router address; owner 2026-12-01), with its
  size-gate row, before or with the contract layer.
- **Chains:** the precompile's proof ops 8–12 and 14 and their chainspec price rows (PQP-0050, PQP-0053), the self-test op 15
  at its scalar `poolSelftestGas` (PQP-0051), the Merkle hash op 13 and its four prices (PQP-0054), in a Nethermind plugin release
  whose start-up id check knows the pool ids (PQP-0051). A `PRECOMPILE` token has a pool only where op 15's self-test
  passes: `CUSTOM` is refused elsewhere, `DEFAULT` resolves to off (PQP-0002). An `OFFCHAIN` token makes no op 15 call:
  `DEFAULT` resolves to off, and `CUSTOM` may turn the pool on with the Solidity tree hash and the verifier's verdicts
  (PQP-0002, PQP-0060). **Publish order:** the public-wraps spec's
  [PWR-0016](2026-12-04-public-wraps.md#PWR-0016), the one statement of it (owner rulings 2026-12-14, by the release's env
  and the chain's precompile: an env without a verifier after the sink pointer check; an env with one after the pool
  schedule on a chain with this set's precompile, refused by name where the precompile is absent, another set's or
  unread); the order is bound to the
  approval, and the deploy script repeats the checks.
  The design follows PQZ's status per EVM chain ([chain-support](../../networks/chain-support.md) §3): where the owner
  disabled PQZ, the property is not offered.
- **Verifier service:** a release whose configuration serves the pool token, `pqz-offchain` with ops 8–12, 14 and 15 (PQP-0062).
- **Node:** the rows of PQP-0094 ([NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030)).
- **Deploy scripts** deploy and link the libraries; store the sink key once per chain and set by SSTORE2 (≈ 28 M of
  state, §10), checked against the expansion before its pointer is written into the release's environment (PQP-0005; the
  token checks it again at `initialize`); check that the token's creation fits the chain's block; and
  Blockscout-verify every deployed contract, the libraries included.
- **Gas rows** (ARCH-POS-0033: regular and state apart, per chain profile and signer key class, in `reference/` and
  `sdk_gas/`, §10's last paragraph), one row per entry and per variant that changes its cost, at each of the three
  sets that have a pool, for a `PRECOMPILE` and an `OFFCHAIN` token where both exist. L2 writes the rows of `sdk_gas/` and
  pins them; the rows of `reference/`, with the `variant` key that tells them apart, are the L4 plan's Task 18:

  | Entry | Variants with a row of their own |
  |---|---|
  | `mtxPoolDepositHidden` and its `UAEnvelope` twin | op-1 class (PQZL, split PQZL, PQZH value), auditor leg, delivery empty or populated, `poolAssocStep()` 1 under `CHAIN_DERIVED`, depositor key class |
  | `mtxPoolDepositComplete` | `hashMatrix`, `poolAssocStep()` 2, the slots it may create wherever it lands (the contract layer's §10, fresh slots), verification path and verifier shape |
  | `mtxPoolDepositPublic` | `CHAIN_DERIVED`, delivery, depositor key class |
  | `mtxPoolWithdraw` | flags `A`, `C`, `L`, `hashMatrix`, the delivery empty (a kept change) or populated (a `CREATOR` pass) |
  | `mtxPoolWithdrawHidden` (`PRECOMPILE` only: openings need `OFFCHAIN`, which takes the two-step form) | `C`, `U`, `hashMatrix`, the delivery empty on every merged shape and populated on a `CREATOR` pass shape |
  | `mtxPoolWithdrawStepA`, `mtxPoolWithdrawStepB`, `mtxPoolLink` | `A`, `C`, `L`, `U`, `hashMatrix`, verification path and verifier shape; on step A the delivery empty or populated (a `CREATOR` pass); the opening-payout rows on step B |
  | `mtxPoolRagequit` | payout public or hidden, `C`, `U`, `hashMatrix`, the opening-payout rows on the hidden payout, depositor key class |
  | `poolExclude` (direct, and by the router's `mtxPqzPoolExclude`), `mtxPoolPostAspRoot` | `poolAssocStep()`, signer key class |
  | the token's creation with the property; the family-2 payment KEM record | per set |

  `hashMatrix` on every entry that carries a pool proof, and a pass's delivery on the public withdraw and step A
  (Codex re-read of 2026-12-14, B-8): the contract layer's §10 gives other figures for each (step A `A1C1L1U0` at the floor: 13,505,432
  kept and 13,624,216 passed under Cauchy, 14,334,872 under Poseidon2, and a populated delivery's state gas beside
  them), so each has a row and a key of its own (PQP-0118).

  Until a row is measured the SDK quotes by its estimate rule (PQP-0118); a pin moves only with old → new figures in the
  commit.
