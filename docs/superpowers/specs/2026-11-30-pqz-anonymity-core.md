# PQZ anonymity: L0, the core mathematics (`pqz-core`)

**Status:** BUILT where a section's tag says so, with the code and tests it names (as of 2026-12-13; the full gate
ran at the four sets on `98632295c`, `runs/2026-12-13-pqz-gate-all-summary.txt`); SPECIFIED elsewhere; every relation, hash and statement is
**UNAUDITED**. Layer L0 of the PQZ anonymity
design (owner 2026-12-01: one file per layer); the overview, [2026-11-30-pqz-anonymity.md](2026-11-30-pqz-anonymity.md),
holds the rulings and the vectors (§15). Rule ids and section numbers are the design's, unchanged. PQZ ≠ Zether.
**Layer order** (owner 2026-12-01, correcting ARCH-POS-0022's list: the mathematics is below the contract): L0 core
→ L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores → L6 CLI and bindings → L7 clients; the node
a side service.

- **Consumes:** nothing below it (the bottom layer): the set parameters (`pqz-core/params/sets/`) and the hash
  generator's outputs (PQP-0010).
- **Offers (the layers above):** the hash and the note (§5), every relation and its statement layout (§7), the
  transcripts, `pqz-stmt`'s builders and canonical decoder, `pqzh`'s circuits, `pqz-ffi`'s `prove` and `verify` per op
  8–12 and 14 (PQP-0052), the pool ids and `max_proof_len(relation, set, matrix)` (PQP-0052), the vectors of PQP-0119: to L1
  ([verification](2026-11-30-pqz-anonymity-verify.md)), which verifies through `pqz-ffi`; to L2 (the
  [contract](2026-11-30-pqz-anonymity-contract.md)), which supplies each statement word from its state (PQP-0040); to L3
  ([`ua-rs`](2026-11-30-pqz-anonymity-ua-rs.md)), which proves through its `pqz` facade over `pqz-ffi`.
- **Build when:** first (L0; owner 2026-12-01, build order (b)).

## 5. The hash and the note (BUILT; the tier handles SPECIFIED)

**Built:** the permutation per set and matrix (PQP-0010): `pqz-core/params/sets/gen_pool_hash.py` with
`test_gen_pool_hash.py`, its Rust output in `pqz-core/pqzh/ligero/src/pool/hash.rs` (tests `pool_hash.rs`), its
Solidity output `smartcontracts/evm/src/pqz/PqzPoolPermMds.sol` and `PqzPoolPermP2.sol` (test
`test/pqz/pool/PqzPoolHash.t.sol`), and the JS hash in `clients/clientkeys/src/pqz-pool.js`. The modes and uses of
PQP-0011 that a relation computes: the tree node, the sponge, the tagged compression, the key chain's hashes and both
nullifier forms (`pool/hash.rs`, `pool/gadgets.rs`; tests `pool_gadgets.rs`), pinned by the hash and `derive` rows
of the vectors. **Specified:** what PQP-0011 says of the tiers as handles, the API's refusals and the witness's sources
(PQP-0090, PQP-0126: L3 and above). PQP-0012 is PLANNED.

<a id="PQP-0010"></a>**PQP-0010 — The permutation per set**, as built and measured in the spike (hash note §3–§5; generator
`gen_params.py`, constants and checks unchanged by this spec): width 16 over the set's `F_q`, S-box `x^3`, Poseidon2's
layout with internal layer `J + diag(μ)`, initial external layer included.

| Set | `q` | `hashMatrix = 0`: Cauchy MDS `(R_F, R_P)` | `hashMatrix = 1`: Poseidon2 matrix `(R_F, R_P)` | Constants label |
|---|---|---|---|---|
| `n2304-kmax4096` (design set) | 61,275,424,977,257 (46 bits) | (10, 35), 195 S-boxes | (14, 35), 259 | `SCAAS-POOL-HASH-Q46-T16-X3-V0` / `…-X3-P2-V0` |
| `n2560-kmax16384` | 2^50 − 42,310,535 | (10, 38), 198 | (14, 38), 262 | `…-Q50-…` |
| `n2048-kmax1024` | 2^42 − 215 | (10, 32), 192 | (14, 32), 256 | `…-Q42-…` |
| `n2816-kmax65536` (as built) | 2^54 − 327 | none (`gcd(3, q − 1) = 3`) | none | — |
| `n2816-kmax65536` (SPECIFIED, owner 2026-12-14) | 2^54 − 9,335,783 | (10, 42), 202 | (14, 42), 266 | `…-Q54-…` |

**The fourth pool set** (SPECIFIED, not built; owner 2026-12-14, [CTR-PQZ-0010](../../decisions/CTR-PQZ-0010.md)'s Change
of that date): `n2816-kmax65536` takes the q of the last row, where `gcd(3, q − 1) = 1` and PQZH is built, so it has
a permutation and a pool. The rounds are the generator's at that q (`gen_pool_hash.py derive`, research note
[2026-12-14-kmax65536-pool-set.md](../../research/2026-12-14-kmax65536-pool-set.md) §5). The row "as built" is
superseded with the build (the PQZ L2 plan's Task 4c), not before.

Constants by the generator from `SHAKE256(L ‖ "/rc" | "/me" ‖ be32(k) | "/mu" ‖ be32(k) | "/iv")` with rejection
sampling, the Cauchy matrix and `μ` accepted only when the characteristic polynomial of every power `M^i`,
`i ≤ max(2t, R_P)`, is irreducible of degree 16 (no invariant subspace); `M_4` of the variant checked MDS mod `q`. The
generator moves into `pqz-core/params/sets/` beside `gen_set.py`, writes the Rust and Solidity outputs per set and variant
(PQZH has no C core), and its `--check` (byte-identical regeneration and the Python cross-check of
every vector row, tagged compressions included) joins CI. Hand edits of the outputs are refused as for `PqzSet.sol`. **At every set** (review X-9): the generator writes the same
file names at every set, a stub with zero constants where there is no permutation (`n2816-kmax65536` as built), so the pool
libraries compile there and refuse at run time (`PoolUnsupportedSet()`); `script/pqz/at-set.sh` installs these files
with `PqzSet.sol` in each lane.
**Review** (owner 2026-11-30, ARCH-POS-0031 Change, review F-9): the review before this spec is the AI review (Fable's of
the study, Codex's of the study, its parameters, generator and implementations; hash note §8.1); an external
cryptanalysis review of both variants is a gate before `scaas-mainnet` only, with the other production gates.

<a id="PQP-0011"></a>**PQP-0011 — Modes and uses.** Tree node `C(l, r) = first 8 of P(l ‖ r) + l`. Sponge `H_tag(dom; m)`
for fixed-length inputs of at most 19 words: capacity word 8 = tag, word 9 = `len(m)`, words 10–15 = `IV + dom`; rate
8, absorb by addition, output the first 8 words (hash note §3.2). **Tagged compression** `C_tag(x, y; dom) = C(x, y + κ)`,
`κ = (tag, 16, IV + dom)`, for a 16-word input in one permutation (owner 2026-11-30, hash review CF-1: a two-block
sponge's generic preimage level is half the capacity's, ≈ 122 bits quantum at the design set; one permutation keeps the
one-block level, ≈ 183 bits). Tags and uses (`π` = PQP-0006; every field word `< q`):

| Tag | Mode | Name | Input (words) | `dom` | Permutations |
|---|---|---|---|---|---|
| 13 | sponge | spend image `ak = H_13(ask)` (`ask` the spend secret) | `ask` (8) | 0 | 1 |
| 14 | tagged compression | incoming view value `o = C_14(ak, nk)` | 8 + 8 | 0 | 1 |
| 3 | tagged compression | address `a_k = C_3(o, d_k)` (`d_k` the address's diversifier) | 8 + 8 | 0: one static address serves every pool | 1 |
| 7 | tagged compression | precommitment `p = C_7(a, ρ)` | 8 + 8 | `π` | 1 |
| 1 | sponge | leaf `cm = H_1(v_lo, v_hi, β, label, p)` | 19 | `π` | 3 |
| 10 | tagged compression | nullifier, `LINEAGE`: `nf = C_10(ρ, nk)` (the shift on `nk`) | 8 + 8 | `π` with the leaf index added to word 0 | 1 |
| 2 | sponge | nullifier, `CREATOR`: `nf = H_2(ρ)` | 8 | `π` with the leaf index added to word 0 | 1 |
| 6 | sponge | label `H_6(depositNo)` | 1 (`< 2^32`) | `π` | 1 |
| 5 | sponge | association leaf `H_5(label)` | 8 | `π` | 1 |
| 4 | sponge | amount commitment `c_w = H_4(w_lo, w_hi, ρ_w)` (step A) | 10 | `π` | 2 |
| 8 | sponge | `CREATOR` secret chain `ρ_next = H_8(ρ)` | 8 | `π`; on a first pass `π` with the salt's two words added to words 0, 1 (PQP-0033, Codex C-1) | 1 |
| 9 | tagged compression | `CREATOR` value pad `C_9(ρ′, nf)`, first two words | 8 + 8 | `π` with the salt's two words added to words 0, 1 | 1 |
| 11 | tagged compression | step-1 commitment `c = C_11(p, (β, 0^7))` | 8 + 8 | `π` | 1 |
| 12 | tagged compression | the auditor link's commitment `cl = C_12(ρ_l, (n, 0^7))` (PQP-0036) | 8 + 8 | `π` | 1 |

**The key chain** (owner 2026-12-02, ARCH-POS-0031 Change: watch-only option O4 of
[2026-12-02-pool-watch-only.md](../../research/2026-12-02-pool-watch-only.md)): `ask` (the spend secret) → `ak =
H_13(ask)` → `o = C_14(ak, nk)` → `a_k = C_3(o, d_k)`, with one `nk` per UA and controlling seed (an `msig` or a
group-key UA has one per member or participant seed that builds its deposits and versions; Codex T-2) and one
diversifier `d_k` per address (PQP-0090 derives them); three tiers, each a scoped handle of PQP-0126.

**What each tier holds** (Codex L0 R-4 … R-7, controller call 118, its material rule kept; its consequence table
withdrawn by the owner 2026-12-02, option a). The material, by scope: **incoming**: `o` per hash instance, the address
seed (`ivkSeed`: `d_0` and every `ivkSeed_v`, `d_k` and `a_k` of the versions made from it; or `ivkSeed_v` for one
version: that version's `d_k` and `a_k` only) and the family-2 payment KEM seeds of its scope (the root, or one
version's seed); **full**: adds `ak` and `nk` per hash instance and `fvkSeed`'s other derivations (own deposits' `ρ`,
change `ρ′`, `seed_out`, the pads, the creator memo key; PQP-0090); **spend** (the complete spend handle): the BIP-39 seed
for the UA, so `poolSeed` (its own branch: `ask`, `ρ_w`, `ρ_l`, the link seed; below it `fvkSeed`, below that
`ivkSeed` and every `ivkSeed_v`) and the payment KEM root, a sibling of `poolSeed` derived from the BIP-39 seed (ZAP-0054's
path), never below it (Codex S-5, Fable F8-7); on an `msig` or a group-key UA (MuSig2, FROST, `bls12381-multi`) every
tier is the exporting member's or participant's seed's, and what it covers follows the role of that seed (Codex U-5,
controller call 148): a deposit's reconstruction (its `ρ`, creator memo and outgoing record) the seed that built it, a
delivery's opening the seed whose payment KEM version it was sealed to, a line's traversal the seed that holds
its nullifier secret: under `LINEAGE` the note owner's `nk`, under `CREATOR` the current note's `ρ` (its builder and
each holder of its delivery or opening), continuing to a successor only when that successor's `ρ′` can be derived (a
chained `H_8(ρ)`) or its opening is held (a free `ρ′` comes from the spender's `fvkSeed`; Codex V-3, controller call
157); so a deposit member B builds on a request member A issued is B's outgoing deposit and A's received note,
which A's keys open and follow (PQP-0090; Codex T-2).
**Any inference from the tier's material plus public chain data and the deliveries and openings it can decrypt is
possible; the spec claims nothing further.** The owner-ruled limits stand as the overview's ruling 17 states them:
under `CREATOR` an incoming key sees the received lines (review F-1), a per-version key covers only the pools of its
version (review Z-1), and a pool dedicated late only from the dedication point. A `C1` ragequit proves no key, only
the note's opening `(v, β, a, ρ)` (its execution: G6 below). **The API refuses** (handle restrictions, which bind this API and not an exported key's bytes): every view
handle refuses proving and signing (`AnonTierRefused`), an incoming handle returns no nullifier and no `ρ`, and no
handle exports above its tier (PQP-0126). **The witness's sources** (Codex S-5): `ask` from `poolSeed`; `nk` from
`fvkSeed`; `d_0` (an own deposit's address) from the unversioned `ivkSeed`; `d_k` (`k ≥ 1`) from `ivkSeed_v` of the
version the address was issued under. The opening, field by field (Codex T-1): an own deposit's `ρ` from `fvkSeed`'s
deposit row; a free change's `ρ′` (`LINEAGE`, and a `CREATOR` change kept from a `β = 0` note) from `fvkSeed`'s change
row over the spent `nf ‖ salt`; a chained `ρ′ = H_8(ρ)` (a `CREATOR` note with `β = 1`, or a change passed, its first
pass under the build's salt, PQP-0033) from the spent note's `ρ`, whatever that `ρ`'s source; a change's address the
spent note's own, with its actual diversifier (a kept successor of a received note keeps the receiving `d_k`), a passed
change's `a′` from the payee's request when the payer builds it and from its creator memo when recovered (Codex U-6,
controller call 149); a received note's opening from its authenticated delivery (opened with its
version's payment KEM seed, below the KEM root; PQP-0081) or an imported opening (PQP-0092), its `ρ` chosen by its sender;
an own hidden deposit's original `v` from the step-1 transfer recovery (PQP-0091, by `seed_enc`), a public deposit's from
its denomination, a change value from its spend (`v − w − fee − feeB − feeL`, PQP-0091).

**Guarantees** (owner 2026-12-02, recorded with call 118's withdrawn tables): what a tier **cannot compute** from
its material, each naming the secret it rests on; computability only, never a claim about what a holder learns from
public data. **Assumptions**, stated once for G1–G6 (controller call 142; Codex U-10): (A1) the BIP-39 seed has full
entropy (a seed of less entropy lowers every bound, the overview's §12); (A2) every derivation branch from the BIP-39
seed is a labelled derivation whose outputs are one-way and mutually separated: `poolSeed` and the spend values on its
own branch (`ask`, `ρ_w`, `ρ_l`, the link seed), `fvkSeed`, `ivkSeed`, each `ivkSeed_v`, the payment KEM root and each
version's seed (labelled HKDF-SHA256, PQP-0090, ZAP-0054's path), and the UA's signing keys (their own derivation paths):
any set of outputs gives no output not derived below it (no parent, no sibling, no signing key); (A3) the
permutation is a PRF in a secret input and one-way in each tag the key chain and the pending commitments use (`ak = H_13(ask)`
gives no `ask`, `o = C_14(ak, nk)` neither `ak` nor `nk`; `H_4` and `C_12` no opening of `cw` or `linkCommit` without
`ρ_w` / `ρ_l`; hash note §3.3; Fable F11-3); (A4) the hybrid KEM and its AEAD are IND-CCA (PQP-0081); (A5)
the relations are knowledge-sound (PQZH, the overview's §12): from any prover that produces a fresh accepted proof (one made with no honest proof as input) a
witness meeting every constraint can be extracted, so producing one requires knowing that witness; and the stored leaf
and the pending `cw` and `linkCommit` are binding (hash note §3.3): no second opening of one honestly generated value
is computable (Codex V-1, controller call 155); and the tree node `C` (PQP-0011) is collision resistant (hash note
§3.3), so an accepted root binds the leaf at each path index: a leaf and path extracted under a statement's root are
the stored leaf of that index (Codex AB-3, controller call 240); and tags 3 and 14 are collision resistant (hash note §3.3; review
F-2), so an address has one computable `(ak, nk, d_k)`: a witness extracted for an honest note's `a` carries its `ak`
(Fable FP-2, controller call 258); and the honest proofs are honest-verifier zero-knowledge (PQZH's
Ligero with fresh randomness, PQP-0052): an honest proof's transcript reveals nothing of its witness beyond its statement
(Codex W-17, controller call 189); (A6, **UNAUDITED**, an assumption the next AI audit round must examine,
[ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)) PQZH's Ligero under the pool transcript, the proof system of every
pool relation of PQP-0041's table (no pool op uses PQZL), is simulation-extractable in the classical random-oracle model
with `op`, the length and the whole statement absorbed in its transcript (PQP-0052). The scope is by rule, not by a
list: every pool op whose entry verifies a pool proof (PQP-0041's table); the proof is the witness holder's
authorization of that attempt, alone (ops 8–11 and 14; op 8's unsigned completion binds its `validUntilBlock` only
through `ctx`, PQP-0021) or beside the depositor's `poolAuth` (op 12, PQP-0030) (Codex AC-2, Fable F14-1). Each statement
carries `ctx`, the typed digest of that entry's own PQP-0109 struct: `ctx` binds that struct's fields, which differ per
entry, and the statement binds the state-supplied inputs and its other public words (Codex AC-5). From a prover that has seen honest proofs, a witness is extracted for any accepted (statement, proof)
pair not among them. So observing proofs gives a party that holds no witness for a different statement (a relayer, a
front-runner, a view-key holder) no way to authorize that statement. Two cases are outside it: resubmitting an
observed pair unchanged is no new pair (the nullifier and the entry's own checks decide it), and a party that holds a
witness of its own (the owner; under `C1` a holder of the note's opening, for a ragequit under any `ctx`) proves its
own statements, which is its authority, not malleability: G6's depositor authorization governs that case (Codex
AC-1). **The model:** classical, as PQZH's 128-bit figure in the random-oracle model (the PQZH threat model's T10,
`docs/contracts/pq-zero-knowledge.md`); T10 assumes quantum-ROM soundness, which does not by itself give simulation
extractability, so against a quantum observer G1's observer clause and the relayer rule need simulation
extractability in the quantum random-oracle model as well, UNAUDITED and part of the same audit item; nothing here
claims more than T10 (Codex AC-3). No published result is cited for either: both are to be established by the audit.
Under A6, G1 holds also for an observer of earlier honest proofs, and the overview's relayer rule (refuse or delay,
never redirect) rests on A6 (Fable F13-1, controller calls 266, 267, 275–277, 279). Each
guarantee's tests are what exercises it: each can fail on the defect it names; none proves the guarantee.

- **G1** No view key computes a withdraw proof, a step B, a link proof or a `C0` ragequit proof against the honestly
  generated note or pending commitment it targets, and none signs, from its key material and public state (A1–A5)
  and, having observed honest proofs, under A6 (it holds no witness for the statement it targets). The secret per proof: the withdraws and the `C0`
  ragequit, `ask` (A5 binds the key chain, A3 keeps `ask` behind `ak`, A2 keeps it out of every view tier's material); a step B, an opening `(w, ρ_w)` of the pending `cw = H_4(w, ρ_w)`; a
  link, an opening `(n, ρ_l)` of the pending `linkCommit = C_12(ρ_l, (n, 0^7))` (op 14 accepts any encryption
  randomness within op 1's bounds, so its secret is that opening, not the link seed; Codex U-11): finding either
  opening without `ρ_w` or `ρ_l` is hard (A3), and both are `poolSeed`'s outputs (A2); signing, the signing keys (A2).
  Exercised by: the wrong-`ask` witnesses (a complete witness with a wrong `ask` and the correct `ak`, refused by the
  intact circuit) and their single-edge mutants at every variant that proves the chain: `cheat_ak` (the L0/L1 plan's
  Task 10), `cheat_c1_ak` (Task 11, mutant `c-drop-ak`; Codex T-15, Fable F9-1), `cheat_h_ak` (Task 13),
  `cheat_rq_ak` (Task 14); the rest of the chain by its `ivk` and address bindings (`cheat_ivk`, `cheat_addr` and
  their mutants `w-drop-ivk`, `w-drop-addr`, `c-drop-ivk`, `c-drop-addr`, `h-drop-ivk`, `h-drop-addr`, `rq-drop-ivk`,
  `rq-drop-addr`); the openings where the commitments are made (`cheat_cw`, `cheat_link_commit`, Task 10, mutants
  `w-drop-cw`, `w-drop-link-commit`) and where they are opened (`cheat_noteout_cw`, Task 13, `no-drop-cw`; op 14's
  `cheat_link_commit`, Task 14, `ln-drop-commit`; Codex U-11, Fable F9-2); the spend branch's and the signing keys'
  absence by G2's field test.
- **G2** No tier computes a higher tier's key: an incoming key no `nk`, `ak` or `ask`, a full key no `ask`. The secret:
  `nk` and `fvkSeed` (outputs beside and above the incoming material, A2), `ak` behind `o` (A3), `ask` (`poolSeed`'s
  output, a sibling of `fvkSeed`, A2; behind `ak`, A3). Exercised by (new): `view_key_fields_by_tier` (Codex T-11,
  Fable F9-3): the exact serialized fields of PQP-0126's three exportable forms, shared incoming (scope 0), per-version
  incoming (scope 1: `ivkSeed_v` and that version's KEM seed, never `ivkSeed` or the KEM root) and full, each field
  equal to its value computed independently from the derivation rows and none a value of a higher tier or scope, the
  spend branch or a signing key; the spend handle, which has no wire form, issues each form and is the positive control
  (§15 of the overview; PQP-0115's L3 tests of the view keys).
- **G3** A per-version incoming key computes neither the root `ivkSeed`, the KEM root nor another version's
  `ivkSeed_v` or KEM seed. The secret: those parent and sibling outputs (A2; review Z-1, Codex T-12). Exercised by:
  the address derivation and the KEM opening checked independently, each with a same-version control: the derivation
  and cross-version address rows (one `k` under two versions gives two addresses; a version-`v` handle rebuilds its own
  `a_k` and no other version's), and the delivery rows (a per-version key opens its own version's delivery and nothing
  delivered under another; the shared key opens both); G2's field test at scope 1; §15's scope test.
- **G4** Under `LINEAGE` an observer lacking the note owner's `nk`, an incoming key's holder among them, cannot
  predict the nullifier `C_10(ρ, nk)` of a note, even holding its `ρ`. The secret: `nk` (A3, the PRF in `nk`; G2: not
  computable from the incoming material); a wallet follows a `LINEAGE` line only with its owner's `nk` (PQP-0091).
  Public data may still show a spend (the overview's §12 list). Exercised by: §15's `LINEAGE` expected-nullifier rows
  with only `nk` varied (pool, index and `ρ` fixed), each beside the row recomputed with the original `nk` as the
  equality control (Codex U-9), so an implementation that ignores `nk` fails the varied row; `cheat_nf_nk` (Task 10),
  `cheat_h_nf_nk` (Task 13), `cheat_rq_nf_nk` (Task 14) and their mutants (the nullifier takes the chain's `nk`).
- **G5** An observer holding no key of the UA, one capability at a time (Codex U-8): it cannot link two bare address
  values of one UA (the secret: `o` and the address seeds, A3, A2; a payment request names its recipient UA by design,
  PQP-0092, so requests, off-chain or published, PQP-0080, link the addresses they carry); it cannot read a delivery it did not build (the
  secret: the payment KEM seed of its version, A4, A2); and under `CREATOR` an observer lacking a note's `ρ` and every
  material from which it follows (the line creator's `fvkSeed`; a delivery or opening of that note or of an earlier
  note of its `H_8` chain; a key that opens such a delivery) cannot predict the note's nullifier `H_2(ρ)` (the secret:
  `ρ`, A3); one handed `ρ` alone computes it. `LINEAGE` nullifiers are G4's. Exercised by: the derivation rows' two
  addresses `k = 1, 2` of one UA from distinct `d_k`, beside the control that one `d_k` gives one address; the delivery
  rows' malformed forms and a delivery opened under another version's seed, each dropped, the honest delivery opened
  (PQP-0119); §15's `CREATOR` expected-nullifier rows with only `ρ` varied (pool and index fixed), each beside the row
  recomputed with the original `ρ` as the equality control (Codex U-9); the PRF assumption itself has no test that
  could fail and rests on the hash review (PQP-0010).
- **G6** No ragequit executes without the depositor's authorization: PQP-0030 checks `poolAuth` by the deposit
  record's depositor (`AuthRejected()`). The secret: satisfying the recorded depositor UA's authorization policy, its
  required quorum included (the accepted signers' weight reaches the recorded threshold, CTR-UA-0036; A2, and each
  signature scheme's unforgeability; Codex W-3, controller call 175), with that contract check (Codex V-2, controller call 156). Exercised by: §15's ragequit authorization tests, the cooperative `C0`
  exit and a `C1` ragequit proof from an incoming opening, each refused without the depositor's `poolAuth` and
  accepted with it, and the mutant dropping the check, killed by them.

**Known disclosures (examples, not exhaustive):** the overview's list (§12).

Tag 3's sponge `H_3(nk)` is retired; tag 3 is now a tagged
compression only, so no tag is both. Each use needs preimage resistance (`ak` reveals no `ask`, `o` no `nk`) and the
pseudorandomness of the permutation with a secret input (two address values of one UA unlinkable without `o`; hash note §3.3;
the values alone: two published payment requests of one UA name it, so they link their addresses, the accepted
disclosure of the owner's ruling on published requests, PQP-0080; Codex L0 C-6, controller call 114),
and the binding of `nk` to `a`, the collision resistance of tags 14 and 3: under `LINEAGE` one note has one nullifier
only while no owner finds two chains with different `nk` and one `a` (at the tree's level; review F-2).
The chain is in the relations before the first release: the pool ids (PQP-0051), vectors and full gate are the first
ones, and no statement word or length moves (the new values are witnesses).

A note is `(v, β, label, a, ρ)`: `v < 2^64` as two 32-bit limbs, `β ∈ {0, 1}` the passed flag (always 0 in `LINEAGE`),
`label` its deposit's, `a = C_3(o, d_k)` its owner, `ρ` a per-note secret. **The precommitment `p` is new against the
spike** (whose leaf hashed `a` and `ρ` directly): a public deposit's leaf is hashed by the contract (ruling 13), which
must not see `a` or `ρ` (a public `ρ` gives away the `CREATOR` nullifier; a public `a` publishes a stealth recipient's
address), so the depositor gives `p` and the contract hashes `H_1(v, β, label, p)`. With the tagged compression the
leaf with its precommitment costs the spike's 4 permutations, and the `LINEAGE` nullifier one fewer (§10). The tags of
the tagged compressions are never sponge tags; the three modes are one compression on different inputs (hash note §3.2,
CF-5: `H_tag(m) = C(m, κ_8) − m` for one block), kept apart by position (fixed depth; every value read only by the one
hash or set that consumes it) and by the **shift rule** (Fable re-review R-1): `C_tag(x, y; dom) = C(x, y + κ)` adds
the capacity, and so the domain, to `y`, so whoever chooses `y` chooses which domain and which other hash's input the
value lands in; `y` is chosen only by a party that knows every input of the hash, or fixed by the relation. Tag 7
shifts `ρ` (the payer knows `a`), tag 9 shifts `nf` with the withdrawer's salt (the withdrawer knows `ρ′`), tag 10
shifts the owner's `nk` (the payer chooses only `ρ`, the unshifted block), tags 11 and 12 shift `(β, 0^7)` and `(n,
0^7)`, tag 14 shifts the owner's `nk` (the owner chooses both inputs), tag 3 shifts `d_k`, chosen by a holder of `o` (the owner
or an incoming key), which knows both inputs, so it can land an address in another tag's domain, and no relation reads
an address in another role (review F-3); each `y` chosen by a party that knows every input. With the old
`C_10(nk, ρ)` a payer's `ρ = κ_3 − κ_10` made `nf = a + nk` and gave the payee's `nk` away at its first spend, and a
`ρ` shifted by the index difference gave two notes one nullifier (R-2). Tags alone do not keep uses apart. The property
each use needs and its level are in hash note §3.3. The SIS hash is not a mode here.

<a id="PQP-0012"></a>**PQP-0012 — The SIS hash** (PLANNED): a precompile op a chain switches on (no per-transaction cap,
blocks large enough for its ≈ 569 KB depth-32 path [measured, `runs/2026-11-30-fix-sis.txt`]) or off. Under the 2^24
cap it is off, so `hashKind = 1` is refused today (PQP-0002); its relations, ids and precompile op are a later spec.

## 7. Relations and their statements (BUILT)

**Built:** the encoding, the opTags, the length table, the builder and the canonical decoder in
`pqz-core/stmt/src/pool.rs` (tests `stmt/tests/pool_decode.rs`, `xcheck.rs`); the constraint builder, the gadgets
and the relations of ops 8–12 and 14 in `pqz-core/pqzh/ligero/src/pool/` (`cs.rs`, `gadgets.rs`, `rel.rs`; tests
`pool_cs.rs`, `pool_withdraw.rs`, `pool_creator.rs`, `pool_note_in.rs`, `pool_hidden.rs`, `pool_ragequit_link.rs`,
`pool_bounds.rs`); the statements, proofs, negatives and cheat rows in `smartcontracts/vectors/pqz-pool/<set>/` at the
three sets with a pool. **Specified:** the contract supplying each statement word from its state (PQP-0040) is L2's.

### 7.1 Common rules

<a id="PQP-0040"></a>**PQP-0040 — Encoding.** A pool statement is the 192-byte header

| Offset | Word |
|---|---|
| 0 | `opTag` = `keccak256("SCAAS-PQZ-OP-POOL-<NAME>-<flags>-V1")` (PQP-0041) |
| 32 | `proofSystemId` = the token's `poolPsid` (PQP-0051) |
| 64 | `chainId` |
| 96 | `token` (12 zero bytes ‖ address) |
| 128 | `chainUid` |
| 160 | `ctx` (§6) |

followed by the relation's body: field words as `be8` (every one `< q`, else the precompile and the verifier refuse:
`NonCanonical`), integers `< 2^64` as `be8` (an amount, a fee, an index), polynomial vectors as in
[§5](../../contracts/pq-zero-knowledge.md#5-encodings-shared-by-contract-precompile-and-clients) (`N` coefficients for a
key or `u`, 16 for a `v`). **Every public input is supplied by the token from its state or computed from the entry's
named arguments, never taken as statement bytes from calldata**: the table of each relation names the source. One op per
circuit, a fixed layout per `(op, opTag)`, the pool's own transcript label (PQP-0052). Every encryption group proves op 1's
exact norm bounds of the set (`BETA_S`, `BETA_E`, `BETA_2`; review F-11): the recipient's noise budget (`K_MAX`) assumes
them.

<a id="PQP-0041"></a>**PQP-0041 — Variants and their opTags.** `<flags>` is always the four letters `A<0|1>C<0|1>L<0|1>U<0|1>`:
association proof, `CREATOR`, auditor link, auditor copy on a hidden output; a letter an op does not vary on is `0`,
whatever the token's options (review P-4, X-5). A token's options fix its variants (`A` an association mode other than
`ALL`, `C` `CREATOR`, `L` the auditor link, `U` `auditorMode ≠ NONE`, each fixed at creation); the precompile accepts
each `(op, opTag)` with the statement lengths of §7.7. The closed list, 31 tags, `opTag = keccak256` of the preimage:

| Op | `<NAME>` | Letters that vary | Tags | One full preimage |
|---|---|---|---|---|
| 8 | `NOTE-IN` | `C` | 2 | `SCAAS-PQZ-OP-POOL-NOTE-IN-A0C1L0U0-V1` |
| 9 | `WITHDRAW` | `A`, `C`, `L` | 8 | `SCAAS-PQZ-OP-POOL-WITHDRAW-A1C0L1U0-V1` |
| 9 | `WITHDRAW-COMMIT` | `A`, `C`, `L` | 8 | `SCAAS-PQZ-OP-POOL-WITHDRAW-COMMIT-A1C1L0U0-V1` |
| 10 | `WITHDRAW-HIDDEN` | `C`, `U` | 4 | `SCAAS-PQZ-OP-POOL-WITHDRAW-HIDDEN-A0C0L0U1-V1` |
| 11 | `NOTE-OUT` | `U` | 2 | `SCAAS-PQZ-OP-POOL-NOTE-OUT-A0C0L0U1-V1` |
| 12 | `RAGEQUIT-PUB` | `C` | 2 | `SCAAS-PQZ-OP-POOL-RAGEQUIT-PUB-A0C1L0U0-V1` |
| 12 | `RAGEQUIT-HID` | `C`, `U` | 4 | `SCAAS-PQZ-OP-POOL-RAGEQUIT-HID-A0C1L0U1-V1` |
| 14 | `LINK` | none | 1 | `SCAAS-PQZ-OP-POOL-LINK-A0C0L0U0-V1` |

The vectors carry every preimage and its hash (PQP-0119).

### 7.2 `R_NOTE_IN` (op 8, `NOTE-IN`, flags `C`)

| Body field | Words | Source |
|---|---|---|
| `π` | 6 | state (PQP-0006) |
| `label` | 8 | `H_6(π; depositNo)`, computed by the token (`depositNo` fixed at step 1) |
| `c` | 8 | the deposit record's `commitment` (state, bound at step 1 by `pqzAuth` and `R_TX`'s transcript) |
| `cm` | 8 | `n.leaf` (calldata, bound by `ctx`) |
| `pk_pool` | `N` | the sink key (state) |
| `u`, `v_t` | `N`, 16 | `sinkCredit[depositNo]` (state, the step-1 blob) |

Statement: there are short `(r, e1, e2)` (step 1's bounds), digits `d_i ∈ [0, 16)` (`i < 16`) and `(β, p)` with `u = Aᵀr +
e1`, `v_t = pk_poolᵀ r + e2 + Δ·d`, `v = Σ d_i 16^i` in two 32-bit limbs, `β = 0` under `LINEAGE` (a constant), `β ∈ {0,
1}` under `CREATOR`, `c = C_11(p, (β, 0^7); π)` and `cm = H_1(v_lo, v_hi, β, label, p)` (4 permutations, the spike's
count). Binding: the credit binds the digits (Module-SIS for `[Aᵀ | I]` at twice step 1's bounds and `Δ / 2 > ‖e2‖∞`;
research note §9.1), the spec carrying each set's numbers (`n2048-kmax1024`: 29,802 / 86,016 bits, `Δ / 2` 33.6 M;
`n2304-kmax4096`: 33,882 / 105,524 bits, `Δ / 2` 116.9 M; `n2560-kmax16384`: 38,020 / 128,000 bits, `Δ / 2` 536.9 M;
`n2816-kmax65536`, SPECIFIED: `Δ / 2` 2,147.5 M, its two bit figures computed by the note's method in the L2 plan's Task 4c, not computed here;
each against `‖e2‖∞ ≤ 64` [computed, research note §9.1]; review P-9). "Twice step 1's bounds" needs every op-1 class
to prove the exact bounds `R_NOTE_IN` proves (`BETA_S`, `BETA_E`, `BETA_2`); the build checks it for `R_TX`, `R_TX0`,
`R_TXS` and PQZH op 1 against `set.rs` (review U-1); `c` binds `(β, p)` by the tagged compression's collision resistance and hides them by its
pseudorandomness with the secret `p` (hash note §3.3). Layout L3 for `r`, `e1`.

### 7.3 Withdraw, public amount (op 9, `WITHDRAW`, flags `A C L`)

| Body field | Words | Source |
|---|---|---|
| `π` | 6 | state |
| `root` | 8 | `w.root`, checked in the 30-root window |
| `aspRoot` | 8 (`A1`) | `w.aspRoot`, checked in the association window |
| `nf` | 8 | `w.nullifier`, checked unspent |
| `changeLeaf` | 8 | `w.changeLeaf` |
| `vMemo`, `salt` | 2, 2 (`C1`) | `w.vMemo`, `w.salt` (PQP-0008) |
| `amount`, `fee` | `be8`, `be8` | `w` |
| `linkCommit`, `feeL` | 8, `be8` (`L1`) | `w` (PQP-0036; the ciphertext is the link transaction's, §7.8) |

Statement: there are `ask`, `nk`, `d_k`, `ρ`, `v`, `β`, `label`, a leaf index `idx < 2^32` (32 committed path bits) and a path such
that, with `a = C_3(C_14(H_13(ask), nk), d_k)` (PQP-0011's key chain: 3 permutations, 2 more than the former `H_3(nk)`; in
every variant, `C1` included, since `a` is the withdraw authority), `p = C_7(a, ρ; π)`, `cm = H_1(v_lo, v_hi, β, label, p)`: `cm` is leaf `idx` under `root`;
`nf = C_10(ρ, nk)` (`C0`, the same `nk` wire as the chain's) or `H_2(ρ)` (`C1`) in the domain `π` with `idx` added to word 0 (the index from the path
bits); `A1`: `H_5(label)` is a leaf under `aspRoot` (a depth-32 path of `C(l, r)` nodes, PQP-0011, with 32 committed index bits
and the empty subtrees `z_h` of PQP-0007; its path bits boolean, as the note path's; review F-10, P-7);
`amount + fee + v′ = v` (`L1`: `amount + fee + feeL + v′ = v`) limb-wise, every limb in `[0, 2^32)`, with one carry
`k ∈ [0, m)`, the range exact (`k = m … 2^bits − 1` refused; the bit width is only its encoding; Fable FP-6), for `m` addends on the left (Codex ALL-19: the low sum of `m` limbs is below `m · 2^32`; `m` = 3 public
(`amount`, `fee`, `v′`), 4 public with the link, 4 step A (`w`, `fee`, `feeB`, `v′`), 5 step A with the link, 3 merged,
so `k` takes three bits at 5; Codex W-16, controller call 188), and the high limbs `Σ hi + k = v_hi` exact
in `F_q` (at most `5 · 2^32 + 4 < q` at every set); the change `changeLeaf = H_1(v′_lo, v′_hi, β′, label, C_7(a′, ρ′;
π))` (no zero-leaf alternative: the terminal spend is dropped, owner 2026-12-01, PQP-0007), with `owner2 = a′ = a` and `β′ = 0` under `C0`
(PQP-0032) and PQP-0033's rule under `C1`; `C1`: PQP-0033's memo `vMemo_j = v′_j + pad_j` for `j = 0, 1`, the pad's domain from `salt`, and on a first pass `ρ′`'s
`H_8` domain from `salt` too (PQP-0033; a negative: a first-pass `ρ′` computed under bare `π`); `L1`:
`label = H_6(π; n)` with `n < 2^32` and
`linkCommit = C_12(ρ_l, (n, 0^7); π)` (PQP-0036). `ctx` binds recipient, amount, relayer, fee, fee recipient, salt,
delivery, `linkCommit`, `feeL`, chain, token and pool.

**Step A** (op 9, `WITHDRAW-COMMIT`): the same, `amount` replaced by `cw` (8 words, from `w.cw`) with `cw = H_4(w_lo,
w_hi, ρ_w)`, plus `feeB` (`be8`) placed right after `fee` (the body's suffix is `cw, fee, feeB` without `L1`, `cw, fee,
feeB, linkCommit, feeL` with it; Codex C-5; the linked layout vector gives `feeB`, `feeL` and the commitment lanes
distinct values) in the conservation `w + fee + feeB + v′ = v` (`L1`: `w + fee + feeB + feeL + v′ = v`).

### 7.4 Merged hidden withdraw (op 10, `WITHDRAW-HIDDEN`, flags `C U`)

The body of §7.3 without `amount`, `aspRoot` and the link (the merged form has neither, PQP-0003), plus `pk_R` (`N`, the
recipient's key at `recipientKeyVersion`, current, and the token's scope, from the registry), `pk_a` (`N`, `U1`,
state), `u` (`N`), `v_R` (16), `v_a` (16, `U1`) from `out`. Statement: §7.3 with `w` hidden: the payout digits `δ = (δ_0, …, δ_15)`,
`δ_i < 16`, forming `w`'s limbs in the conservation, and `u = Aᵀr + e1`, `v_R = pk_Rᵀ r + e2_R + Δ·δ`, `v_a = pk_aᵀ r +
e2_a + Δ·δ` with one short `(r, e1)` at op 1's bounds (CTR-PQZ-0004's shared randomness, two legs as op 1). Layout L3.
The payout digits are `δ`, the address diversifier `d_k` (Codex L0 C-9, controller call 117); §7.5 and the hidden
ragequit (§7.6) take the same names.

### 7.5 `R_NOTE_OUT` (op 11, `NOTE-OUT`, flags `U`): step B

Body: `π`, `cw` (step-A record), `pk_R` (the recipient's key at step B's `recipientKeyVersion`, current), `[pk_a]`, `u`,
`v_R`, `[v_a]` (`out`); `ctx` = `hashStruct(PqzPoolWithdrawStepB)`. Statement: there are `w`, `ρ_w`, digits, `(r, e1,
e2)` at op 1's bounds with `cw = H_4(w_lo, w_hi, ρ_w)` and the encryption of §7.4. Layout L3.

### 7.6 Ragequit (op 12, `RAGEQUIT`, flags `C U`, and `PUB` / `HID` in `<NAME>`)

| Body field | Words | Source |
|---|---|---|
| `depositor` | one 32-byte word | the deposit record (state) |
| `π` | 6 | state |
| `idx` | `be8` | `r.leafIndex` |
| `cm` | 8 | `leaves[idx]` (state; no path) |
| `label` | 8 | `H_6(π; depositNo)` |
| `nf` | 8 | `r.nullifier` |
| payout | `amount` (`be8`), or `pk_D`, `[pk_a]`, `u`, `v_D`, `[v_a]` | `r`; the depositor's key at `keyVersion` (registry), the auditor key (state), `out` |

Statement: there is an opening `(v, β, a, ρ)` and, under `C0`, `ask`, `nk`, `d_k` with `a = C_3(C_14(H_13(ask), nk), d_k)`
(PQP-0011's key chain, 2 permutations more than the former `H_3(nk)`; the `C1` ragequit proves no key), such that `cm = H_1(v_lo, v_hi,
β, label, C_7(a, ρ; π))` and `nf` is the note's nullifier at `idx` (`C0`: `C_10(ρ, nk)`, the chain's `nk`, `C1`: `H_2(ρ)`); the payout is
`v` in public, or `v`'s payout digits `δ` encrypted as §7.4 at op 1's bounds. The depositor is bound by the statement and by
`poolAuth`.

### 7.7 Statement lengths

With `N` = 2,048 / 2,304 / 2,560 (the set's ring dimension) and `+64` for `A1`, `+32` for `C1` (the memo and the
salt), `+72` for `L1` (`linkCommit`, `feeL`; the link's own statement, §7.8, is `432 + 16N`): `R_NOTE_IN` `560 + 16N`; withdraw `448`;
step A `512`; merged hidden `568 + 16N` (`U0`) / `696 + 24N` (`U1`); `R_NOTE_OUT` `432 + 16N` / `560 + 24N`; ragequit
public `480`, hidden `600 + 16N` / `728 + 24N` (bytes, from the tables above). At `n2304-kmax4096` the largest input
(merged, `U1 C1`) is 56,024 B of statement and ≈ 227 KB of proof before the key chain of PQP-0011, ≈ 1.0–1.6 KB more
with its two permutations [estimate: ≈ 0.7 Ligero rows and 0.5–0.8 KB each, watch-only note §6], under `MAX_INPUT`
524,288 and `MAX_PROOF_PQZH` 327,680. The lengths above do not move. The generated lengths are pinned in the vectors (§15).

### 7.8 The link (op 14, `LINK`, no flags)

Body: `π` (state), `linkCommit` (8, the link record), `pk_a` (`N`, state), `u_l` (`N`), `v_l` (16) (`link`, bound by
`linkHash` in `ctx` = `hashStruct(PqzPoolLinkOpen)`). Statement: there are `n`, `ρ_l`, digits `d_i < 16` with `d_8 … d_15
= 0` and `n = Σ d_i 16^i`, and `(r_l, e1_l, e2_l)` at op 1's bounds with `linkCommit = C_12(ρ_l, (n, 0^7); π)`, `u_l =
Aᵀr_l + e1_l`, `v_l = pk_aᵀ r_l + e2_l + Δ·d` (one leg). Layout L3. The shape of `R_NOTE_OUT` `U0` with `C_12` in
place of `H_4`.

## 8. Statement and prover code (part of §8; BUILT; the byte witness and a shipped wasm32 caller SPECIFIED)

**Built:** `pqz-stmt`'s part as §7 names it; `pqzh`'s pool circuit builder, transcript, prover and fallible verifier
(`pqzh/ligero/src/pool/rel.rs`; tests as §7, and `ffi/tests/pool_oom.rs`); `max_proof_len`
(`pqzh/ligero/src/pool/mod.rs`, the `max-proof-len.json` rows); `pqz-ffi`'s one dispatch, `verify`, the native
`prove`, its wasm32 counterpart `prove_with_host_randomness` (PQP-0052), the length table and its C export
(`ffi/src/pool.rs`, `ffi/src/lib.rs`; tests `ffi/tests/pool.rs`, `pool_vectors.rs`, `pool_precompile.rs`, `ffi.rs`, and
`host_tests` in `ffi/src/pool.rs`, which run the wasm32 entry's body natively); the self-test pairs and the pool self-test digest
(`ffi/src/selftest.rs`; op 15 since the [Merkle hash plan](../plans/2026-12-08-pqz-merkle-hash.md)'s Task 0, with `merkle_kat` in its digest), which `pqz-offchain` exposes (`ffi/offchain/src/lib.rs`; test `offchain/tests/pool.rs`); one
fuzz target per op 8–12, 14 and the self-test (`pqz-core/fuzz/targets/`; the self-test's is `pool_op15`); op 13, the Merkle hash
(PQP-0054): the optimised compression `compress_opt` and the table `empty_subtrees` in `pqzh/ligero/src/pool/hash.rs`
(tests `opt_equals_reference_kat`, `opt_equals_reference_random`, `opt_equals_reference_all_q_minus_1` and
`z_table_matches_recurrence` in `pqzh/ligero/tests/pool_hash.rs`), the op in `ffi/src/merkle.rs` (test
`ffi/tests/pool_merkle.rs`), its rows `<set>/merkle-op.json` (stage `merkle` of `pqz-pool-vectors`; module `merkle_op` of
`ffi/tests/pool_vectors.rs`; the wasm32 replay `ffi/vectors/replay_wasm.mjs`) and its fuzz target `pool_merkle`. **Specified, not built:** the byte witness for C and wasm32
(both `prove` entries are Rust functions that take the typed witness), and a wallet module that calls the wasm32 entry:
the one in `ffi/wallet-wasm` has no pool call, and only a research harness
(`pqz-core/research/prove-cost`) calls it. The first layer that ships a wasm32 caller (L3 or later) builds both and
pays its own full gate (the [L0/L1 plan](../plans/2026-12-02-pqz-anonymity-l0-l1.md)'s controller call 38, as the
controller Change of 2026-12-07 in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md) leaves it). **The wasm32 prover's peak
memory** is measured at `n2304-kmax4096` only, on the dearest rows of ops 8–12 and 14 under both matrices: at most
98.8 MiB, op 10 with Poseidon2 (`pqz-core/nethermind/runs/2026-12-07-pool-prove-cost-n2304.txt`, taken through the
entry's first form, which took the 32 bytes as an argument, in a harness with `test-hooks` compiled in for its
fixtures). Not done: that figure at `n2048-kmax1024` and
`n2560-kmax16384`; the full gate on the final core tree (plan Task 28); the AI audit round. The code is UNAUDITED.

<a id="PQP-0052"></a>**PQP-0052 — `pqz-stmt`, `pqzh` and `pqz-ffi` additions.** `pqz-stmt`: the op and opTag constants (PQP-0041), the
per-set length table of §7.7 (exported, so the schedule check of PQP-0051 reads it), the builder and the canonical
decoder, bounded by length (no recursion). **The builder takes named inputs and hashes no EIP-712 struct** (review X-7):
`ctx` and step 1's folded `memoHash` word are 32-byte inputs computed by the typed-data code above it (the token on
chain; `clientkeys` and `ua-rs` off chain, PQP-0119's typed rows). **The decoder's rules**, one negative vector each
(review P-6): every field word and coefficient `< q`; a digest eight such words; an integer word (`amount`, `fee`,
`feeB`, `feeL`) a `be8` below `2^64`; `idx` below `2^32` (the link's `n` is a witness: its bound is the circuit's, §7.8, review R2-P-2); the salt's two words `< q`; the `token`
word's 12 leading zero bytes; the ragequit's `depositor` one 32-byte word taken as is. `pqzh`: the pool circuit builder
from the statement alone (the spike's `Rel` / `build`; depth fixed at 32), layout L3 only in release builds (L0–L2
stay measurement options behind a feature), the transcript `keccak256("SCAAS-PQZH-POOL-LIGERO-V1" ‖ u8(op) ‖ be32(len)
‖ stmt)` then the Fiat–Shamir chain of the set's `PQZH_ID` named by its label in the pool id's digest row (reviews X-11, R2-X-2), prover randomness from fresh OS
randomness hedged as PQZH's (a fixed seed only under `test-hooks`), fallible buffers as `pqzh_ligero::try_verify`.
**The prover's witness check** (L0+L1 review Fable R-1 / C-5; final review F-1): before any proving, one branch-free
check that every field word of the typed witness (digests, key words, digits, `β`) is `< q`, else no proof
(`witness`). The amounts are not field words: `v`, `change_v`, step A's `w` and the ragequit's `v` are 64-bit
integers that enter `F_q` only through their two 32-bit limbs, so they are never compared with `q`, and a note worth
`q` or more (up to `2^64 − 1`) proves.
**On wasm32**, where the library draws no OS randomness, the prover takes the host's: a fallible source, called once per
proof and before any proving, writes 32 bytes of the host's CSPRNG, hedged the same way. A source that reports an error
and a buffer still all zero after a reported success are each a named error and no proof. A fixed, reused or
predictable non-zero value is not caught: the host's source must be a CSPRNG. Native builds have no such entry.
**`max_proof_len(relation, set, matrix)`** is the verifier's `max_len_exact` from the relation's row count and the
set's preset, the verifier's first check (`1 ≤ len(proof) ≤ max_proof_len`), the inner tier beside the precompile's
outer `MAX_PROOF_PQZH` (PQP-0050; review X-11). **Stated limit of that check** (L0 review group 4; L0+L1 review Codex
E-2): an empty proof is refused before any build. The upper bound is applied before the build only once the variant's
row count is known in the process, which is after one circuit of that variant and matrix was built there. So a
variant's first verify in a process builds its circuit once before the inner length is checked; the verifier then
checks the length as its first step, before it reads the proof. The verdict is the same on the first call and on
every later one. The cost is one build per variant and matrix per process, under a price that pays for a full verify;
the outer tier bounds the input on every call. A fixed row table per set would remove that build; it is not built.
`pqz-ffi`: **one pool dispatch function** (ops 8–12 and 14, by id and opTag)
that both `verify_input` (the precompile) and `pqz-offchain`'s `verify_offchain` call, so the two verify paths cannot
diverge (review X-4); `prove` for the SDK; the self-test pairs and the op 15 digest (PQP-0051), which `pqz-offchain` also
exposes so that its callers compare it with `PqzSet.POOL_SELFTEST` at start; the length table's export; the
precompile's fault rules apply unchanged. The prover's peak memory per relation on wasm32 is recorded with the
calibration (PQP-0053); the browser proves pool relations only once that figure fits its budget (review X-13). Every
addition is in a full-gate path: the release runs the full gate at every PQZH set, a fuzz target per op, and an AI audit
round (ARCH-POS-0014); on `scaas-mainnet` only after the production gates.

## 25. Implementation homes, vectors and gate steps (BUILT; the gate run and the audit round SPECIFIED)

**Built:** every home of the table below at ops 8–12, 14 and the self-test (built as op 13; op 15 from the
[Merkle hash plan](../plans/2026-12-08-pqz-merkle-hash.md)'s Task 0), on chain included (the plugin through `pqz-ffi`,
`pqz-core/nethermind/Nethermind.Pqz/`); the vector generators and readers (`ffi/src/bin/pqz-pool-vectors.rs`,
`clients/clientkeys/scripts/pqz-pool-vectors.mjs`, `smartcontracts/vectors/pqz/pqz_kat.py`); the gate steps this rule
adds, in `pqz-core/gate.sh` and `ffi/vectors/run.sh`: the pool rows of the `vectors` step, the `ffi/offchain` pool
test, the wasm32 replay and the native = wasm32 digest, the seven fuzz targets, the pool's tests in the Ligero step,
and the pool provers in `cth` (`pqzh/ligero/src/bin/ct.rs`, `pqzh/ligero/runs/ct.sh`). The wasm32 replay verifies;
it proves nothing (§8, controller call 38). **Specified, not done:** the full-gate run on the final core tree with
its summary under `runs/` (plan Task 28), and the AI audit round.

<a id="PQP-0111"></a>**PQP-0111 — Where each relation lives, what pins it, which gate steps run.** §7 defines the relations;
this rule changes none of them and names their homes.

| Relation or part | Statement: builder, decoder, lengths | Circuit and prover | Verify dispatch | On chain | Vector rows (PQP-0119) |
|---|---|---|---|---|---|
| the hash (PQP-0010, PQP-0011) | — | `pqzh`'s pool hash, from the generator's Rust output | — | the Solidity hash libraries (contract layer) | the hash rows |
| op 8 `R_NOTE_IN` (§7.2) | `pqz-stmt` | `pqzh`'s pool circuit builder (PQP-0052), layout L3 | `pqz-ffi`, `pqz-offchain` | the precompile through `pqz-ffi` (`pqz-core/nethermind`) | its statements, proofs, `max_proof_len` |
| op 9 public withdraw and step A (§7.3) | `pqz-stmt` | the same builder, flags `A C L` | the same | the same | the same, per variant |
| op 10 merged hidden withdraw (§7.4) | `pqz-stmt` | the same, `C U` | the same | the same | the same |
| op 11 `R_NOTE_OUT`, step B (§7.5) | `pqz-stmt` | the same, `U` | the same | the same | the same |
| op 12 ragequit, `PUB` and `HID` (§7.6) | `pqz-stmt` | the same, `C U` | the same | the same | the same |
| op 13 the Merkle hash, modes `APPEND` and `PATH` ([PQP-0054](2026-11-30-pqz-anonymity-verify.md#PQP-0054); BUILT: `ffi/src/merkle.rs`, `ffi/tests/pool_merkle.rs`; UNAUDITED; owner 2026-12-07 and 2026-12-08) | none: no statement, no proof, no pool id | none; the optimised compression beside the reference in `pqzh`'s pool hash, equal to it on every vector | `pqz-ffi`'s precompile entry only: `pqz-offchain`'s `verify_offchain` returns a verdict, not bytes, and answers an op 13 input `Ok(false)` as any undecodable input; op 13 is outside the proof-verdict parity of the two entries | the precompile; the Solidity hash libraries are the software path (the contract layer's PQP-0007) | its inputs, outputs and refusals per mode, set and matrix; its known answers in op 15's digest |
| op 14 the link (§7.8) | `pqz-stmt` | the same builder as ops 8 to 12 | as ops 8 to 12 | as ops 8 to 12 | as ops 8 to 12 |
| op 15 self-test (PQP-0051; op 13 until the owner's ruling of 2026-12-08) | — | compiled-in pairs per pool id | `pqz-ffi` | the precompile | the pairs and their digest |
| step 1, op 1 to the sink (PQP-0020) | op 1's builders, taking the folded `memoHash` word as a named input (PQP-0052), computed by the typed-data code as the token computes it and checked by `pqz_kat.py` | op 1's relation per class (`R_TX`, `R_TX0`, `R_TXS`, PQZH op 1), unchanged | unchanged | unchanged | op 1's statement rows per class with the fold |

Every statement a client proves over is built by `pqz-stmt` from named fields (a wallet never calls a statement view
with its own values, PQP-0092); the views serve the verifier, the node and the tests, which compare them with the builder
byte for byte. **Gate:** every change to `pqzh`, `stmt`, `ffi/src` or `ffi/offchain` for these ops runs the full gate (`pqz-gate.yml`,
every step at the four sets, [ARCH-POS-0026](../../decisions/ARCH-POS-0026.md)), the pool's rows at every set that
has a pool (three as built; four with `n2816-kmax65536`, the L2 plan's Task 4c), once, on the final core tree (AGENTS.md). The steps it adds beside `kat … fuzz` of `gate.sh`: the hash
generator's `--check`; the pool rows of the `vectors` step (statements, proofs, `max_proof_len`, the self-test digest)
and of `pqz_kat.py --check`; one fuzz target per op 8–15 in `fuzz` (op 13's is `pool_merkle`, BUILT: in the target list,
the build list and the gate's runner, its harness with room for the 2,048-byte result, checking status, length and
bytes, over both modes, `APPEND`'s 64-byte last result and refusals within `MAX_INPUT`); the Nethermind plugin's
start-up id check (`PqzSetIds`); `ffi/offchain` runs the pool rows of the vectors (positives and every negative) as its
own test (op 13's rows excepted: it serves no verdict), and the pool rows run in the gate's wasm32 replay and in its
native = wasm32 digest step (reviews X-4, X-13); op 13's rows replay on the wasm32 build's precompile entry, checking
status, returned length and bytes, and op 15's extended digest (with `merkle_kat`) stays equal native and wasm32.
What moves in the gate scripts, in the same edit and before the run: the `vectors` step's pool checks, the wasm32 replay harness (`ffi/vectors/replay_wasm.mjs`: op 13's rows with their status, actual returned length and bytes, the 32-byte refusals and the 64-, 128- and 2,048-byte results, beside its fixed 32-byte op 15 read) and the fuzz target list; the `fnv` step's 16 relations are the PQZL bench relations and do not move; the plugin's id check runs in the plugin's own CI job, not in `pqz-gate.yml` (Fable FP-5). **The constant-time step** (clarification 2026-12-06, the [L0/L1 plan](../plans/2026-12-02-pqz-anonymity-l0-l1.md)'s controller call 26): the gate's `cth` step, the PQZH prover under memcheck over the relation mask of `pqzh/ligero/src/bin/ct.rs` and the wasm32 division count, gained after this rule was written, covers the pool provers too: the eight relation names of PQP-0041's table join the mask, each with the witness values that are secret for it marked (the spend secret `ask`, `nk`, the note openings and the amounts), and a secret-dependent report is a gate failure: the constant-time rule [CTR-PQZ-0009](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0009) sets for every prover. Code compiled only
under `test-hooks` (the fixed prover seed) runs its affected steps only. The release then takes an AI audit round
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)), PQP-0052.
