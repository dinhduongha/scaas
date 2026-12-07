# Zether anonymity: L0, the core mathematics (`zether-prover`)

**Status:** BUILT at L0 for circuits 0–18 (`clients/zether-prover/pool`, and `zether-prover`'s pool transfer; plan
2026-12-02-zether-anonymity-l0 Tasks 1–16); circuit 19 (LegoGroth16) and the release keys from the pinned transcript
(Task 17) PLANNED; Jellyfish (`jf-plonk` 0.8.0) and the CP column are unaudited, every circuit and Σ
link **UNAUDITED**. Layer L0 of the Zether anonymity design (owner 2026-12-01: one file per layer); the overview,
[2026-11-30-zether-anonymity.md](2026-11-30-zether-anonymity.md), holds the rulings, security (§11) and the vectors
(§14). Rule ids and section numbers are the design's, unchanged. Zether ≠ PQZ.
**Layer order** (owner 2026-12-01, correcting ARCH-POS-0022's list: the mathematics is below the contract): L0 core
→ L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores → L6 CLI and bindings → L7 clients; the node
a side service. **L1 for this design has no file:** verification is EIP-2537 on the chain (ruling 12), no new
precompile and no verifier service; the design adds the pairing precompile `0x0f` to those Zether uses, checked at
creation (ZAP-0037); the Solidity verifiers and key libraries are the contract layer's, over this
layer's circuits and keys.

- **Consumes:** nothing below it (the bottom layer): the curve (EIP-2537's encodings) and the setup's transcripts (§8).
  The Zether transfer relation (CTR-ZTH-0018) is shared code this layer changes, not only consumes: its statement builder
  and prover take the pool `opTag` (§2; ZAP-0073's first row; review Z-4).
- **Offers (the layers above):** the deposit, withdraw and ragequit circuits per variant with their provers and their
  public-input orders, the Σ links and opening PoKs, the transcripts, Poseidon, the key generator and the verifying keys
  and CP bases from the pinned setup (for the [contract](2026-11-30-zether-anonymity-contract.md)'s key libraries and
  verifiers, ZAP-0009), proving through `ua-rs`'s `zether` facade; the vectors of ZAP-0079.
- **Build when:** first (L0; owner 2026-12-01, build order (b)).

## 6. Circuits and their statements (BUILT: circuits 0–18; circuit 19 PLANNED)

<a id="ZAP-0027"></a>**ZAP-0027 — The hash.** Poseidon over BLS12-381 `Fr`: `t = 3`, S-box `x^5`, `R_F = 8`, `R_P = 57` (the reference instance
`poseidonperm_x5_255_3.sage`, IAIK `hadeshash` [cited]); `hash2(tag, x, y) = perm([tag, x, y])[1]`. Tags: `OWNER 1`,
`PAIR 2`, `LEAF 3`, `NF 4`, `NODE 5` (the spike's), `PASSED 6`, `RHO 7`, `ASSOC 8`, `WMEMO 9` (new), `AK 10`, `IVK 11`
(the key chain of ZAP-0028, owner 2026-12-02). The constants are regenerated
once from the Grain LFSR (`generate_parameters_grain.sage 1 0 255 3 8 57 <r>`) and their equality with the hash-pinned
reference file is recorded with a KAT in Rust and Solidity; the published full-round margin stays, no reduced-round or
`*_optimized` form without a KAT (review F-8). Every input word is `< r`.

<a id="ZAP-0028"></a>**ZAP-0028 — Note, leaf, owner, nullifier.** **The key chain** (owner 2026-12-02, ARCH-POS-0031 Change:
watch-only option O4 of [2026-12-02-pool-watch-only.md](../../research/2026-12-02-pool-watch-only.md)): `ask` (the
spend secret) → `ak = hash2(AK, ask, 0)` → `o = hash2(IVK, ak, nk)` → `a_k = hash2(OWNER, o, d_k)`, with one `nk` per
UA, token and controlling seed (an `msig` or a group-key UA has one per member or participant seed that builds its
deposits and versions; Codex T-2) and one diversifier `d_k` per address (ZAP-0053 derives them; `OWNER`'s third input, 0 before, is now
`d_k`); three tiers, each a scoped handle of ZAP-0087.

**What each tier holds** (Codex L0 R-4 … R-7; controller call 118 of the PQZ anonymity spec's §17, the same rule as
its PQP-0011, its material rule kept; its consequence table withdrawn by the owner 2026-12-02, option a). The material,
per token: **incoming**: `o`, the address seed (`ivkSeed`: `d_0` and every `ivkSeed_v`, `d_k` and `a_k` on that token
of the versions made from it; or `ivkSeed_v` for one version: that version's `d_k` and `a_k` only) and the family-1
payment KEM seeds of its scope (the root, or one version's seed; per UA and version, not per token, so they open the
UA's deliveries on every Zether pool token under those versions); **full**: adds `ak`, `nk` and `fvkSeed`'s other
derivations (own deposits' `ρ`, change `ρ′`, `wMemo`'s masks, the creator memo key; ZAP-0053); **spend** (the complete
spend handle): the BIP-39 seed for the UA, so `poolSeed` (`ask`; below it, per token, `fvkSeed`, below that `ivkSeed`
and every `ivkSeed_v`) and the payment KEM root, a sibling of `poolSeed` derived from the BIP-39 seed (ZAP-0054's path),
never below it (Codex S-5, Fable F8-7); on an `msig` or a group-key UA (MuSig2, FROST, `bls12381-multi`) every tier is
the exporting member's or participant's seed's, and what it covers follows the role of that seed (Codex U-5,
controller call 148 of the PQZ anonymity spec's §17): a deposit's reconstruction (its `ρ`, creator memo and outgoing
record) the seed that built it, a delivery's opening the seed whose payment KEM version it was sealed to, a line's
traversal the seed that holds its nullifier secret: under `LINEAGE` the note owner's `nk`, under `CREATOR` the current note's `ρ` (its builder and each holder of its delivery or opening), continuing to a
successor only when that successor's `ρ′` can be derived (a chained `hash2(RHO, ρ, 0)`) or its opening is held (a free
`ρ′_free` comes from the spender's `fvkSeed`; Codex V-3, controller call 157 of the PQZ anonymity spec's §17); so a deposit member B builds on a request member A issued is B's outgoing
deposit and A's received note, which A's keys open and follow (ZAP-0053; Codex T-2). The address branches are per token,
the payment KEM seeds per UA and version: the scope of the addresses a key issues (its token) is not the scope of the
deliveries its KEM seeds open (every Zether pool token under its versions; ZAP-0087). **Any
inference from the tier's material plus public chain data and the deliveries and openings it can decrypt is possible;
the spec claims nothing further.** The owner-ruled limits stand as the overview's ruling 14 states them: under
`CREATOR` an incoming key sees the received lines (review F-1), a per-version key covers only the tokens of its version
(review Z-1), and a token dedicated late only from the dedication point. A `CREATOR` ragequit proves no key, only the
opening `(a, ρ, passed)` with `v` and `label` (its execution: G6 below). **The API refuses** (handle
restrictions, which bind this API and not an exported key's bytes): every view handle refuses proving and signing
(`AnonTierRefused`), an incoming handle returns no nullifier and no `ρ`, and no handle exports above its tier
(ZAP-0087). **The witness's sources** (Codex S-5): `ask` from `poolSeed`; `nk` from `fvkSeed`; `d_0` (an own deposit's
address) from the unversioned `ivkSeed`; `d_k` (`k ≥ 1`) from `ivkSeed_v` of the version the address was issued
under. The opening, field by field (Codex T-1): an own deposit's `ρ` from `fvkSeed`'s deposit row; a free change's
`ρ′` (`LINEAGE`, and under `CREATOR` `ρ′_free` for a `passed = 0` note) from `fvkSeed`'s change row (ZAP-0053); a
chained `ρ′ = hash2(RHO, ρ, 0)` (a `passed = 1` note, ZAP-0033) from the spent note's `ρ`, whatever that `ρ`'s source;
a change's owner the spent note's own `a`, with its actual diversifier (a kept successor of a received note keeps the
receiving `d_k`), an in-pool transfer's `owner2` the payee's `a_k` from its request when the payer builds it and from the change leaf's
creator memo when recovered (ZAP-0053 (2); Codex U-6, controller call 149); a received note's opening from its
authenticated delivery (opened with its version's payment KEM seed, below the KEM root; ZAP-0055) or an imported opening
(ZAP-0054's import), its `ρ` chosen by its sender; an own hidden deposit's original `v` from the transfer recovery of
ZAP-0053 (1) (`R` with the memo or `s`, CTR-ZTH-0030, CTR-ZTH-0050), a public deposit's from its denomination, a change value
from its spend (`v − w − fee`).

**Guarantees** (owner 2026-12-02, recorded with call 118 of the PQZ anonymity spec's §17, its tables withdrawn):
what a tier **cannot compute** from its material, each naming the secret it rests on; computability only, never a
claim about what a holder learns from public data. **Assumptions**, stated once for G1–G6 (controller call 142 of the
PQZ anonymity spec's §17; Codex U-10): (A1) the BIP-39 seed has full entropy; (A2) every derivation branch from the
BIP-39 seed is a labelled derivation whose outputs are one-way and mutually separated: `poolSeed` and `ask` on its own
branch, per token `fvkSeed`, `ivkSeed`, each `ivkSeed_v`, the payment KEM root and each version's seed (labelled
HKDF-SHA256, ZAP-0053, ZAP-0054's path), the Zether account key, and the UA's signing keys (their own derivation paths):
any set of outputs gives no output not derived below it (no parent, no sibling, no signing key); (A3)
Poseidon's `hash2` is a PRF in a secret input and one-way in each tag the key chain uses (`ak = hash2(AK, ask, 0)`
gives no `ask`, `o = hash2(IVK, ak, nk)` neither `ak` nor `nk`); (A4) the hybrid KEM and its AEAD are IND-CCA (ZAP-0055);
(A5) the circuits and Σ links are knowledge-sound (§6 to §8): from any prover that produces a fresh accepted proof (one made with no honest proof as input) a
witness meeting every constraint can be extracted, so producing one requires knowing that witness; and the stored leaf
is binding (Poseidon, A3): no second opening of one honestly generated leaf is computable (Codex V-1, controller call
155 of the PQZ anonymity spec's §17); and `hash2` under the tree's `NODE` tag is collision resistant, so an accepted
root binds the leaf at each path index: a leaf and path extracted under a statement's root are the stored leaf of that
index (Codex AB-3, controller call 240 of the PQZ anonymity spec's §17); and `hash2` is collision resistant under
`OWNER` and `IVK` as well (the tags of the nullifier paragraph below; review F-2), so an address has one computable
`(o, d)` and `o` one `(ak, nk)`: the chain of a witness extracted for an honest note's `a` is that note's, `ak`
included (Fable FZ-1, controller call 245 of the PQZ anonymity spec's §17); and the honest proofs are honest-verifier zero-knowledge (the PLONK proof with
ZAP-0035's blinding and quotient masking and ZAP-0038 condition 5's CP blinders, the Σ links and PoKs with ZAP-0068's fresh
nonces): an honest proof's transcript reveals nothing of its witness beyond its statement (Codex W-17, controller call
189 of the PQZ anonymity spec's §17); (A6, **UNAUDITED**, an assumption the next AI audit round must examine,
[ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)) each proof system of the pool's entries, the PLONK copy with its CP column and the
Σ links and PoKs under Fiat–Shamir, is simulation-extractable in the random-oracle model with its whole statement
absorbed in its transcript (the public inputs with `ctx`, each entry's own typed digest: the withdraws' ZAP-0019 /
ZAP-0061, the ragequit's ZAP-0022 statement, the deposit's `D`; the CP points; the Σ and PoK `stmt`, ZAP-0070; Fable F14-3): from a prover that has seen
honest proofs, a witness is extracted for any accepted (statement, proof) pair not among them. So observing proofs
gives a party that holds no witness for a different statement (a relayer, a front-runner, a view-key holder) no way to
authorize that statement. Two cases are outside it: resubmitting an observed pair unchanged is no new pair (the
nullifier and the entry's own checks decide it), and a party that holds a witness of its own (the owner; under
`CREATOR` a holder of the note's opening, for a ragequit under any `ctx`) proves its own statements, which is its
authority, not malleability: G6's depositor authorization governs that case (Codex AC-1). A narrower published
property exists: for Fiat–Shamir Σ protocols meeting that paper's conditions, Faust, Kohlweiss, Marson, Venturi ("On
the Non-malleability of the Fiat-Shamir Transform", 2012) give weak simulation extractability in the random-oracle
model, with an extraction error, in a simulator experiment. Whether these links meet its conditions, and the property
of the links as composed and of this PLONK copy (the CP column, the quotient masking), are A6's, to be established by
the audit with ZAP-0038 condition 6's unit (Codex AC-4, Fable F14-2). Under A6, G1 holds also
for an observer of earlier honest proofs, and the overview's T3 (a relayer cannot redirect or re-price a spend) rests
on A6 (Fable FZ-2, F13-1, controller calls 246, 267, 275, 278 of the PQZ anonymity spec's §17). Each
guarantee's tests are what exercises it: each can fail on the defect it names; none proves the guarantee.

- **G1** No view key computes a withdraw proof or a `LINEAGE` ragequit proof against the honestly generated note it
  targets, and none signs, from its key material and public state (A1–A5) and, having observed honest proofs, under A6 (it holds no witness for the statement it targets). The secret: `ask` (A5 binds the key chain, A3 keeps `ask` behind `ak`, A2 keeps it out of every view tier's material); signing, the
  signing keys (A2). Exercised by: the wrong-`ask` witnesses (a complete witness with a wrong `ask` and the correct
  `ak`, refused by the intact circuit) and their single-edge mutants: `cheat_ak` (the L0 plan's Task 8), `cheat_h_ak`
  at circuits 0–15 (Task 10), `cheat_rq_ak` at 16 (Task 11), with the chain's `IVK` and `OWNER` bindings (ZAP-0073's
  negatives); the signing keys' absence by G2's field test.
- **G2** No tier computes a higher tier's key: an incoming key no `nk`, `ak` or `ask`, a full key no `ask`. The secret:
  `nk` and `fvkSeed` (outputs beside and above the incoming material, A2), `ak` behind `o` (A3), `ask` (`poolSeed`'s
  output, a sibling of `fvkSeed`, A2; behind `ak`, A3). Exercised by (new): `view_key_fields_by_tier` (Codex T-11, Fable
  F9-3): the exact serialized fields of ZAP-0087's three exportable forms, shared incoming (scope 0), per-version incoming
  (scope 1: `ivkSeed_v` and that version's KEM seed, never `ivkSeed` or the KEM root) and full, each field equal to its
  value computed independently from the derivation rows and none a value of a higher tier or scope or a signing key;
  the spend handle, which has no wire form, issues each form and is the positive control (§14 of the overview;
  ZAP-0076's L3 tests).
- **G3** A per-version incoming key computes neither the root `ivkSeed`, the KEM root nor another version's
  `ivkSeed_v` or KEM seed. The secret: those parent and sibling outputs (A2; review Z-1, Codex T-12). Exercised by:
  the address derivation and the KEM opening checked independently, each with a same-version control: the derivation
  and cross-version address rows (one `k` under two versions gives two addresses; a version-`v` handle rebuilds its own
  `a_k` and no other version's), and the delivery rows (a per-version key opens its own version's delivery and nothing
  delivered under another; the shared key opens both); G2's field test at scope 1; §14's scope test.
- **G4** Under `LINEAGE` an observer lacking the note owner's `nk`, an incoming key's holder among them, cannot
  predict the nullifier `hash2(NF, nk, index + 2^32·poolId)` of a note, even holding its opening. The secret: `nk`
  (A3, the PRF in `nk`; G2: not computable from the incoming material); a wallet follows a `LINEAGE` line only with its
  owner's `nk` (ZAP-0053). Public data may still show a spend (the overview's §11 list). Exercised by: §14's `LINEAGE`
  expected-nullifier rows with only `nk` varied (pool and index fixed), each beside the row recomputed with the
  original `nk` as the equality control (Codex U-9), so an implementation that ignores `nk` fails the varied row;
  `cheat_nf_nk` (Task 8), `cheat_h_nf_nk` at circuits 0–3, 8–11 (Task 10), `cheat_rq_nf_nk` (Task 11) and their
  mutants.
- **G5** An observer holding no key of the UA, one capability at a time (Codex U-8): it cannot link two bare address
  values of one UA (the secret: `o` and the address seeds, A3, A2; a payment request names its recipient UA by design,
  ZAP-0055, so requests, off-chain or published, ZAP-0054, link the addresses they carry); it cannot read a delivery it did not build (the
  secret: the payment KEM seed of its version, A4, A2); and under `CREATOR` an observer lacking a note's `ρ` and every
  material from which it follows (the `fvkSeed` of the note's builder: the line's creator, or the payer of an in-pool
  transfer; a delivery or opening of that note or of an earlier
  note of its `hash2(RHO, ·)` chain; a key that opens such a delivery) cannot predict the note's nullifier
  `hash2(NF, ρ, index + 2^32·poolId)` (the secret: `ρ`, A3); one handed `ρ` alone computes it. `LINEAGE` nullifiers are
  G4's. Exercised by: the derivation rows' two addresses of one UA from distinct `d_k`, beside the control that one
  `d_k` gives one address; the delivery record's malformed forms and a delivery opened under another version's seed,
  each dropped, the honest delivery opened (ZAP-0079); §14's `CREATOR` expected-nullifier rows with only `ρ` varied (pool
  and index fixed), each beside the row recomputed with the original `ρ` as the equality control (Codex U-9); the PRF
  assumption itself has no test that could fail.
- **G6** No ragequit executes without the depositor's authorization: ZAP-0022's `requireAuthorized(record.depositor,
  …)`. The secret: satisfying the recorded depositor UA's authorization policy, its required quorum included (the
  accepted signers' weight reaches the recorded threshold, CTR-UA-0036; A2, and each signature scheme's unforgeability;
  Codex W-3, controller call 175 of the PQZ anonymity spec's §17), with that contract
  check (Codex V-2, controller call 156 of the PQZ anonymity spec's §17). Exercised by: §14's ragequit authorization tests, the cooperative `LINEAGE` exit and a `CREATOR` ragequit
  proof from an incoming opening, each refused without the depositor's authorization and accepted with it, and the
  mutant dropping the check, killed by them.

**Known disclosures (examples, not exhaustive):** the overview's list (§11).

The binding of `nk` to `a` is the collision
resistance of `hash2` under `IVK` and `OWNER`: under `LINEAGE` one note has one nullifier only while no owner finds two
chains with different `nk` and one `a` (review F-2). A note is `(v, label, a, ρ)` with `a =
hash2(OWNER, o, d)`; leaf `cm =
hash2(LEAF, hash2(PAIR, v, label), p)` with the right pair `p = hash2(PAIR, a, ρ)` (under `CREATOR`, `p` takes tag
`PASSED` for a passed-on note, ZAP-0033). Nullifier under `LINEAGE`: `nf = hash2(NF, nk, index + 2^32·poolId)` (the chain's `nk`), `index`
the spent leaf's position (review F-2: two leaves with one opening have two nullifiers; `poolId`: one `(nk, index)` in two
pools never shares one; one gate on the measured circuit, controller call consistent with the PQZ anonymity spec's E-4). The left pair `hash2(PAIR, v, label)` and the right pair
`hash2(PAIR, a, ρ)` share the tag; position separates them: the leaf hash is ordered, so a right pair chosen as some
`hash2(PAIR, v′, label′)` is only a note whose owner is `v′` (review Z-5).

<a id="ZAP-0029"></a>**ZAP-0029 — Deposit statement** (both proof systems; LegoGroth16 PLANNED, ZAP-0043). Public: `leaf`, `label`, `ctx`; committed: `v` (in `cCp`, ZAP-0038);
witness: `p`. Constraint: `leaf = hash2(LEAF, hash2(PAIR, v, label), p)`. No range check: `v` is the transfer's amount,
in `[0, 2^64)` by the transfer's range proof and `≤ 2^54` by CTR-ZTH-0026, and the Σ link ties the two. About 2 `hash2`;
size: 400 gates, domain 2^9 (circuit 18) [measured: `smartcontracts/vectors/zether-pool/gates.json`, the pinned counts].

<a id="ZAP-0030"></a>**ZAP-0030 — Withdraw statement, `LINEAGE`** (the spike's relation, review fixes included, plus `poolId`). Public, in this
order: `root, nf, changeLeaf, w, fee, ctx, poolId`, then `aspRoot` with association; with the auditor link one committed
value `label` (ZAP-0040). Witness: `v, label, ask, nk, d, ρ, ρ′`, the path and its 32 bits. Constraints: `ak = hash2(AK,
ask, 0)`, `o = hash2(IVK, ak, nk)`, `a = hash2(OWNER, o, d)` (ZAP-0028's key chain; two `hash2` more than the former
`hash2(OWNER, nk, 0)`, in every withdraw variant);
`cm = leaf(v, label, a, ρ)` reaches `root` through the path, each bit boolean by its own gate (the select gadget is written
for any bit, never relying on the library's witness check); `index` packed from the bits; `nf = hash2(NF, nk, index +
2^32·poolId)`; `change = v − w − fee` with `w`, `fee`, `change ∈ [0, 2^64)`; `changeLeaf = leaf(change, label, a, ρ′)`
(no zero-leaf alternative: the terminal spend is dropped, owner 2026-12-01, ZAP-0069):
**the change note keeps the spender's `a`** (ruling 11, review E-2); with association, `hash2(ASSOC, label, 0)` reaches
`aspRoot` through a second path (positions free: one label has one association leaf). One gate on zero wires keeps every
selector commitment live (review A-12). Size, with `poolId` and the key chain: 8,578 gates (circuit 0, domain 2^14);
with association 15,112 (circuit 2) [measured: `smartcontracts/vectors/zether-pool/gates.json`, the pinned counts].

<a id="ZAP-0031"></a>**ZAP-0031 — Ragequit statement, `LINEAGE`.** Public: `leaf, index, label, v, nf, poolId, ctx`. Witness: `ask, nk, d, ρ`.
Constraints: ZAP-0028's key chain to `a = hash2(OWNER, o, d)`, `leaf = leaf(v, label, a, ρ)`, `nf = hash2(NF, nk, index + 2^32·poolId)`. The same
nullifier as the note's withdraw, so whichever lands first wins. A deposit made for another owner has no ragequit by its depositor
alone under `LINEAGE` (ruling 11); the note's owner and the depositor can ragequit it together (ZAP-0022, ZAP-0046). Size: 1,384 gates, domain 2^11 (circuit 16) [measured: `smartcontracts/vectors/zether-pool/gates.json`, the pinned counts].

<a id="ZAP-0032"></a>**ZAP-0032 — `ragequitMode`.** `LINEAGE` (default): ZAP-0030, ZAP-0031. `CREATOR` (option): ZAP-0033.

<a id="ZAP-0033"></a>**ZAP-0033 — `CREATOR` statements.** The leaf's right pair carries a flag `passed`: `p = hash2(T, a, ρ)` with `T = PAIR` for
`passed = 0`, `T = PASSED` for `passed = 1`. `nf = hash2(NF, ρ, index + 2^32·poolId)`: from the per-note secret its creator
chose. Withdraw (public inputs as ZAP-0030): spend authority stays `a`, proven through ZAP-0028's key chain from `ask`
(the withdraw's `nf` takes no `nk`, but `o` does); a boolean witness `x` (an
in-pool transfer) with `x·passed = 0`; `owner2 = x ? a2 : a` (`a2` the payee's address `a_k`, never an incoming key `o`; Fable FZ-10); `passed2 = passed + x`; `ρ′ = passed ? hash2(RHO, ρ, 0) :
ρ′_free` (`ρ′_free` a witness the SDK derives from `nf` and `owner2`, ZAP-0053); `changeLeaf = hash2(LEAF, hash2(PAIR, change, label), hash2(T(passed2), owner2, ρ′))`. So a note made for
another owner (at deposit with `passed = 1`, or by an in-pool transfer) keeps its owner, passes on no further, and its
change secret derives from the secret its creator knows: on that path (`passed = 1` from the deposit on, every `ρ′ =
hash2(RHO, ρ, 0)` and the owner kept) the depositor can open, and ragequit, every note of its label's line; it ragequits
only a note whose live opening it holds, so not a kept successor of a `passed = 0` delivery, whose `ρ′_free` is its
holder's (Codex W-6, controller call 178 of the PQZ anonymity spec's §17; ruling 11's "every note stays ragequittable by its depositor"; the `passed` flag and the derived `ρ′` are the
controller's construction of that ruling). Ragequit: public as ZAP-0031; witness `a, ρ, passed`; `leaf = hash2(LEAF,
hash2(PAIR, v, label), hash2(T(passed), a, ρ))`, `nf` as above; no key. Size: the withdraw 8,784 (circuit 4, domain
2^14), with association 15,318 (circuit 6); the ragequit 799, domain 2^10 (circuit 17) [measured: `smartcontracts/vectors/zether-pool/gates.json`, the pinned counts]. A depositor that marks a note for another
owner `passed = 0` only loses its own ragequit of the later hops (a wallet rule sets it). **Booleans (spec review F-4):**
`passed` is boolean by its own gate in the withdraw and the ragequit, `x` and `passed2` in the withdraw (the ragequit
has no transfer or successor; Codex X-8, controller call 201 of the PQZ anonymity spec's §17), and `T(·)` is a select
between the two tags, never `PAIR + 4·passed`; a leaf whose right pair carries neither tag (the deposit proof takes `p`
as a free witness) is unspendable, the depositor's own loss. **One output (spec review A-11):** an in-pool transfer
(`x = 1`) has one new leaf, the payee's; the rest of the spent note leaves the pool in the same transaction as the
public `w` (or the hidden credit, ZAP-0064), so paying part of a note in the pool links the payer's exit to the payment;
the wallet says so before proving. A second output leaf is not taken (≈ 2.7 M more regular gas, a design change).
**Revocable payments (spec review E-1; an accepted property of the owner-ruled option, ruling 11):** a note made for
another owner, and every change note of its line whose live opening the depositor holds (always on the `passed = 1`
path the wallet sets), is revocable by the label's depositor until the value leaves the pool: the depositor's ragequit (≈ 0.7 M) spends the shared nullifier, and it can front-run the payee's withdraw
(≈ 3.25 M) it sees in flight. Under `CREATOR` an in-pool payment is therefore never final against the label's depositor while the depositor holds
its live opening (always on the `passed = 1` path); a payer that is not the depositor (the holder of a `passed = 0`
delivery) has no ragequit, which is the depositor's alone (ZAP-0022; Codex W-6, controller call 195 of the PQZ anonymity
spec's §17); a wallet
shows such a note as revocable, never as money (ZAP-0059). **Under `PAUSE`** (spec review R2-5; both parts owner-ruled)
the depositor's ragequit stays open (ZAP-0022) while the payee's withdraw is stopped (ZAP-0045): for as long as the token is
paused the depositor can take back every note of its line whose live opening it holds (always on the `passed = 1`
path) and the payee has no race to win.

<a id="ZAP-0064"></a>**ZAP-0064 — Hidden-amount withdraw statement** (both `ragequitMode`s; spec review F-2). As ZAP-0030 (`LINEAGE`) or ZAP-0033
(`CREATOR`), with `w` moved out of the public inputs into a commitment. Public, in this order: `root, nf, changeLeaf,
wMemo, fee, ctx, poolId`, then `aspRoot` with association. Committed, each in its own commitment and column (ZAP-0038):
`w` (`cCpW`, row `j_w`), then with the auditor link `label` (`link.cCp`, row `j_l`); one commitment per committed value
keeps each Σ link the shape of ZAP-0039. Witness as the public-amount variant. Added constraints: `w ∈ [0, 2^64)` stays
in the circuit (the range gates of ZAP-0030, unchanged), so `change = v − w − fee` holds over the integers; `wMemo = w +
hash2(WMEMO, nsec, changeLeaf)`, `nsec` the nullifier's secret (`nk` under `LINEAGE`, `ρ` under `CREATOR`). **Who
reads `w`** (Codex L0 R-5, controller call 118 of the PQZ anonymity spec's §17; amends call 111): from `wMemo`,
whoever holds the spent note's `nsec` unmasks `w` from state (ZAP-0053; `changeLeaf = leaves[changeIndex]`), and with
`v` also the change value `v − w − fee`: under `LINEAGE` the owner and a full view key (`nk`); under `CREATOR` whoever
holds that note's `ρ` (the owner, a full view key, and anyone whose material or deliveries give it: the label's
depositor along its line, a holder of the note's delivery, an incoming key's included). From the credit: the recipient
opens `w` as an incoming transfer, and the auditor reads it from the credit copy whenever the withdraw carries one
(always under `FULL`, under `OPTIONAL` when the withdraw includes it; ZAP-0062, ZAP-0063; Codex S-10). Each key's export scope is ZAP-0087's; the proof binds `wMemo`, so a payee cannot hide `w`
from whoever holds the spent note's `nsec`, and a holder who also knows `v` recovers the change value `v − w − fee`
(Codex Y-5, controller call 211 of the PQZ anonymity spec's §17); a ragequit of the change still needs its live opening and the
depositor's authorization (ZAP-0033, ZAP-0022: on the `passed = 1` path its `ρ′` follows from `ρ`; a `ρ′_free` is its
builder's; Codex W-6). **The mask is keyed to the attempt, not the note** (spec review R-1; the leak
CTR-ZTH-0030's salted `s` stops): a withdraw that does not land is public in the mempool or a reverted transaction, and a
retry of the same note with another `w` has another `change`, so another `changeLeaf` and another mask; when only `w`
and `fee` trade off (`change` equal) the two masks are equal and the difference `wMemo₁ − wMemo₂` is the public fee
difference. A mask from `nf` would give `w₁ − w₂` in clear. `w` appears in neither
the public inputs nor `ctx`; `fee` stays public. The recipient's key `Y_rcpt` and the auditor key `Y_a` enter through the
credit's Σ transcript (ZAP-0065) and `ctx` (the credit's points, the recipient UA). Size: the public-amount variant + one
`hash2` + one addition + the commitment's row: 8,777 (circuit 8) against 8,578 (circuit 0); largest (`CREATOR`,
association, auditor link, hidden) 15,518 (circuit 15) [measured: `smartcontracts/vectors/zether-pool/gates.json`, the pinned counts].

<a id="ZAP-0034"></a>**ZAP-0034 — The size budget.** Jellyfish needs `n + 3` G1 powers for a domain of `n`, so under the 32,768-power transcript
the largest domain is 2^14 (16,384 gates). The largest variant (`CREATOR`, association, auditor link, hidden amount,
ZAP-0064) is 15,518 gates with both committed values, 866 under 2^14; the 16 withdraw circuits are 8,578 … 15,518, every
one on the 2^14 domain (ZAP-0028's key chain moved circuits 0 and 1 up from 2^13, doubling their proving time); the
public-amount variant of the same options (circuit 7, with the link) 15,319, circuit 6 (without it) 15,318; the ragequits
1,384 and 799, the deposit 400 [measured: `smartcontracts/vectors/zether-pool/gates.json`, the pinned counts] (Codex L0 C-8, call 116). A circuit change that crosses 2^14 needs a new ceremony (ruling 4) or a PLONK variant whose masking
fits the domain; the build measures all 16 withdraw variants' gate counts (ZAP-0009) and pins them, and stops for the owner
if one crosses 2^14; crossing 2^13 (the base `LINEAGE` variant had 6 gates of room, and the key chain crosses it) doubles that variant's domain and
proving time, a recorded cost, not a stop; the build measures prove time and peak memory per variant and target with
the gate counts, a timing run only with the owner's go (review Z-7).

<a id="ZAP-0035"></a>**ZAP-0035 — Proof system and transcript.** Jellyfish TurboPlonk with KZG over BLS12-381 (`jf-plonk` 0.8.0, MIT, arkworks 0.5
under the ARCH-POS-0030 exception the spike records); `SolidityTranscript` with the verifying-key header widths pinned as the
spike's `PoolTranscript` (`u32` field bits, `u64` domain size, `u64` input count, 12 zero bytes; review A-1), tested
against the verifier's bytes on every prover target, wasm32 included. The spike's wasm32 build fails today (`getrandom`
without its `js` backend, spike STATUS A-1): making it build is a named task of the build plan, not an assumption
(spec review A-17). The prover's blinding comes from fresh randomness (a fixed seed only under a test feature; review
E-5). **Quotient masking** (spec review F, informational; Codex ALL-19). Zero knowledge with low-entropy committed values
(`v`, `w`, `label`) needs the quotient pieces masked as well as the wires. The quotient `t(X)` is split into `k` pieces
`t_0 … t_{k−1}` of split degree `m` with `t = Σ_i X^{i·m}·t_i` (Jellyfish: `k` the wire count, `m = n + 2`, confirmed
on the pinned version by the build); each of the `k − 1` boundaries `i = 1 … k − 1` takes a fresh scalar `b_i`, added as
`b_i·X^m` to piece `i − 1` and subtracted as `b_i` from piece `i`, so `Σ_i X^{i·m}·t_i′ = t` exactly and the verifier
is unchanged (the PLONK paper's split blinding). Each non-final piece receives a fresh high-degree mask and each non-first piece, the last one included, subtracts the
preceding mask from its constant coefficient (Codex C-7: the pinned Jellyfish prover does this); the masks cancel only in
the recombination. The build records whether `jf-plonk` 0.8.0 does this; where it does not, adding it is part of the CP
change's audit unit (ZAP-0038 condition 6), with the zero-knowledge argument for the column and the masked pieces.
Prover-level check (test feature): the `X^m` coefficient of every piece `t_0 … t_{k−2}` is non-zero and differs
between two proofs whose other draws are fixed, and the pieces recombine to `t`; a mutant that drops the masking step
fails it. End-to-end: two fresh proofs for the same note and intended payout (the same note, `w`, fee, recipient and
relayer; on the hidden withdraw the fresh credit randomness changes `cCpW`, `creditHash` and `ctx`, so not "one
statement") differ in every commitment and evaluation. The commitments `cCp` (ZAP-0038) are absorbed after the public inputs and before `β`, in the
order of ZAP-0064.

<a id="ZAP-0036"></a>**ZAP-0036 — The `< r` checks.** The verifier refuses every public input `≥ r`: a soundness guard, because the
challenges hash the raw 32 bytes while the linearisation reduces them, so a proof whose transcript absorbs `nf + r`
verifies when the check is missing, and `nullifiers[nf + r]` is a fresh slot (review F-1, forged fixture `aliasNullifier`). It refuses
every proof evaluation `≥ r` (canonical encoding; fixtures `aliasPermNext` and `aliasCpEval`, a `π_k(ζ) + r`; review R2-Z-2), every Σ scalar `≥ r`, a zero challenge, and
every field word of an entry `≥ r` before the verify (`NotAField`). A proof of another length than its circuit's (ZAP-0070: PLONK 1,984 + 32 bytes per committed value, LegoGroth16 512) is `BadProof`. **Per element**
(Codex ALL-13; a failed check is `BadProof`, or the entry's Σ / PoK error, never a read of a precompile's failure as a
value, ZAP-0037):

| Element | Encoding | Group check | Identity `O` |
|---|---|---|---|
| G1 point: PLONK commitments and opening proofs, `cCp`, every Σ and PoK point, the credit's and the link's points, LegoGroth16's `A`, `C` | 128 B, `pad16 ‖ x ‖ pad16 ‖ y` (zether.md §3), padding zero, `x, y < p` | on the curve and in the subgroup by G1MSM or the pairing check (EIP-2537 runs both checks there; G1ADD checks the curve but not the subgroup, Codex RR-12): each point is an input of at least one, a point otherwise used only in G1ADD goes through a one-point G1MSM | refused, except where this spec names `O` (`a3 = a4 = O` and `cWa = dWa = O` without the auditor copy, ZAP-0065) |
| G2 point: LegoGroth16's `B` (PLANNED, ZAP-0043) | 256 B, EIP-2537's G2 encoding (`x = x0 ‖ x1`, `y = y0 ‖ y1`, each 64 B padded), every part `< p` | on the curve and in the subgroup by the pairing check, which EIP-2537 runs on every pairing input | refused |
| scalar: PLONK evaluation, Σ / PoK response | 32 B big-endian, `< r` | — | 0 allowed; the challenge `e ≠ 0` |

Fixtures through the actual verifiers, PLONK and (with its build round, ZAP-0043) LegoGroth16: per row a valid element and, as separate fixtures, one
off the curve, one on the curve but off the subgroup, one with a coordinate `≥ p`, and the identity; for `B` the same
four in G2. The off-subgroup fixture of a point otherwise used only in G1ADD kills a verifier mutant that drops its
one-point G1MSM (RR-12).

<a id="ZAP-0037"></a>**ZAP-0037 — Precompile calls.** A precompile answer of the wrong length is `PrecompileMissing`, never read as zeros ("success,
empty" would make G1MSM's results the identity and pass the pairing; review A-10). The pool verifier forwards `gas()` as
the Zether verifiers do ([CTR-ZTH-0015](../../contracts/zether.md#CTR-ZTH-0015)): the spike's fixed bounds (review A-2) assume
the EIP-2537 prices of one chain, which this design may not (controller call). EIP-2537 burns all forwarded gas on a
malformed input, so a proof with one bad point costs its submitter the whole limit (up to 2^24). Those encoding failures
depend on calldata alone, so the node's simulation (ZAP-0057) catches every one before sending. The state-dependent
failures (the deposit proof's `label` from `sendCounter`, the auditor link and the credit under the current `Y_a`, a
stale root) revert by name (`BadProof`, `BadAuditorLink`, `BadCreditSigma`, `UnknownRoot`) at the cost of the work
before them (≈ 4 M of transfer verify on a deposit). A submitter that does not simulate risks its gas limit. One test: a
malformed point refused by the node's simulation, zero sends (spec review E-8; every pool entry is a direct call).
**Support check** (review Z-1): the design adds the pairing precompile `0x0f` to the precompiles classical Zether uses
(`0x0b`, `0x0c`, `0x10`). The pool verifier set answers its own `isSupportedOnThisChain()`, and a pool is on only
where it answers true: `0x0f` returns 32 bytes, `…01` for a true product and `…00` for a false one, and refuses an
off-subgroup G1 and an off-subgroup G2 input; the G1MSM **refusal** calls stay as `ZetherVerifier.isSupportedOnThisChain` has them, capped at `PROBE_GAS`; the two
valid G1MSM lose their cap; the probe has no low-gas `return false` (ZAP-0002), and a must-succeed call that fails
reverts `ProbeGasLow`. The must-succeed calls forward all their gas; each `0x0f` refusal call has a cap of the same
form as the G1MSM one, a named constant of the set pinned with `probeGas()`.
On a chain that fails it a `CUSTOM` pool is refused (`VerifierUnsupportedOnThisChain`) and a `DEFAULT` one resolves to
off (ZAP-0002, owner 2026-12-04); a probe without the gas of its declared floor reverts `ProbeGasLow` and is never read
as a failed check. The refusal calls are a check that the address holds the precompile, not a defence against one
that answers wrongly: a faulty precompile is outside the threat model (owner 2026-12-04,
[ARCH-POS-0038](../../decisions/ARCH-POS-0038.md)), and a starved refusal call counts as a refusal.

## 7. The Σ links and the commit-and-prove commitment (BUILT)

<a id="ZAP-0068"></a>**ZAP-0068 — Randomness** (spec review R-1, R2-1; one rule for every Σ link and opening PoK of this section). Every Σ and
PoK nonce (`k_*`), the commitment blinders `r_0`, `r_1`, the credit's `s` and `t_w` (ZAP-0065) and the auditor link's `t`
(ZAP-0040) are fresh CSPRNG draws per proof: never derived from the note, its `nf` or the seed, never reused across
attempts, and never shared between a Σ link and the opening PoK of the same `cCp` (ZAP-0067). Why: the PoK's `a` and the
link's commitment-side point (`a2` of ZAP-0039, `a3` of ZAP-0040, `a5` of ZAP-0065) have the same form over the same bases, so
one nonce set under two challenges gives the hidden value as `(zV_link − zV_pok)/(e₁ − e₂)` and the blinders the same
way, visible to anyone and to no verifier; one `t` for two withdraws of a label gives the same `(cA, dA)` and links
them; one `s` for two `w` gives `cW₁ − cW₂ = [w₁ − w₂]G` (CTR-ZTH-0030's leak). The prover draws them inside and takes no
nonce from its caller (a test-only seed only under the test feature, ZAP-0035), so a reuse is impossible through its
API. **Test, by role and coordinate** (Codex ALL-18; aggregate points and responses alone miss a reuse of one
coordinate's nonce): under the test feature the prover records every draw with its proof, its link or PoK, its role
and its coordinate (`k_v` / `k_u`, `k_s`, `k_t`, `k_w`, `k_l`, `k_0`, `k_1`, `r_0`, `r_1`, `s`, `t_w`, `t`); the test
fails when one value appears twice, within one proof or across two proofs of one note. A prover mutant that reuses only
the amount coordinate's nonce (`k_u` of the PoK equal to `k_v` of the link, every other nonce fresh) is killed by it, in
each link and PoK pair (deposit, credit, auditor link). **Stated limit: variable-time arithmetic** (review Z-30, Fable
C-5; controller call). The prover's scalar multiplications and MSMs (the Σ and PoK responses' points, `cCp`, the KZG
commitments) run on arkworks, which has no constant-time path; the time of a multiplication by a short secret (`w`,
`v`, a 64-bit amount) can show its bit length to an observer on the same machine. The prover is a client-side
prover on the user's own device (a wallet, a browser tab); a shared or co-hosted prover is outside this model. The
same holds for `zether-prover`'s curve code. **Stated limit: memory wiping is best effort** (review CX3 C-1; controller
calls 2026-12-06, after reviews CX3 C-1, CX4 C-1, R4-2). Only the named secret buffers this crate holds are wiped:
the seeds, the witnesses and witness vectors (the circuit's assignment and committed values), the blinders and
openings, the commit-and-prove column storage and its quotient and opening-batch accumulators, the contribution's
powers. Temporaries produced inside polynomial arithmetic in this crate's prover (`src/plonk/prover.rs`: the wire,
permutation, quotient and linearisation polynomials, sums, FFT buffers) and in dependencies (arkworks' and
jellyfish's polynomials, FFT and MSM scratch, library-internal clones, the ChaCha20 state) are not wiped, nor stack
copies the compiler makes. A later finding about secret lifetime in such temporaries or in dependency memory closes
against this limit.

<a id="ZAP-0070"></a>**ZAP-0070 — Byte formats** (Codex ALL-15; one table for every transcript and derivation of this spec). Names: `u8(x)`
1 byte; `u32be(x)` 4 bytes big-endian; `u64be(x)` 8; `u256be(x)` 32; `Fr32be(x)` 32 bytes big-endian of a field
element `< r`; `addr20` an address's 20 bytes; a digest or `bytes32` 32 bytes; `G1(P)` 128 bytes (zether.md §3), `O`
128 zero bytes; a string `"…"` ASCII, no terminator, no length unless a rule adds one. zether.md's `be32` (32 bytes) is not used here (this
spec once wrote `be32` for 4 bytes, ZAP-0053, ZAP-0055); each absorb's own length word is zether.md §5's
`be4(len(data))`, i.e. `u32be(len(data))` (review Z-6). **Σ and PoK transcripts:**
zether.md §5's `absorb(label, data)` and `challenge(label)` with `init` replaced by `st = keccak256(<init string>)`;
each absorb's `label` is the ASCII name in the table, its `data` the encoding shown; the challenge is
`challenge("e")`, refused at 0. The `stmt` absorb is the unreduced 32-byte statement digest (ZAP-0019's `ZetherPoolWithdrawCtx` for a public-amount
withdraw, the linked circuit 1 included, ZAP-0061's `ZetherPoolWithdrawHiddenCtx` for a hidden one, the digest of
`ZetherPoolDepositHiddenStatement` for the deposit's Σ link and its PoK, ZAP-0015; Codex Y-2, Z-1,
controller calls 210, 218 of the PQZ anonymity spec's §17); the PLONK proof takes the
same digest as its public input `ctx = digest mod r` (ZAP-0019, ZAP-0061, ZAP-0015 (8)), a field element (Codex X-2, controller call 194 of the
PQZ anonymity spec's §17).

| Transcript, init string | Absorbs in order (`label`: encoding) |
|---|---|
| deposit Σ, `"SCAAS-ZETHER-POOL-SIGMA-V1"` (ZAP-0039) | `chainUid`: bytes32; `chainid`: u256be; `token`: addr20; `stmt`: digest; `G`, `H_pool`, `B1`, `B2`, `B3` (`O` under LegoGroth16), `C_out`, `D_out`, `cCp`: G1; `leaf`, `label`: Fr32be; `depositor`, `entryRef`: bytes32; `a1`, `a2`: G1 |
| auditor link, `"SCAAS-ZETHER-POOL-AUDIT-V1"` (ZAP-0040) | `chainUid`, `chainid`, `token`, `stmt` as above; `G`, `Y_a`: G1; `keyEpoch`: u64be; `B1` (row `j_l`), `B2`, `B3`, `cA`, `dA`, `cCp`, `a1`, `a2`, `a3`: G1 |
| hidden credit, `"SCAAS-ZETHER-POOL-CREDIT-V1"` (ZAP-0065) | `chainUid`, `chainid`, `token`, `stmt`; `G`, `Y_rcpt`: G1; `recipient`: bytes32; `Y_a` (or `O`): G1; `keyEpoch`: u64be; `B1` (row `j_w`), `B2`, `B3`, `cW`, `dW`, `cWa`, `dWa`, `cCpW`, `a1` … `a5`: G1 |
| opening PoK, `"SCAAS-ZETHER-POOL-OPENING-V1"` (ZAP-0067) | `chainUid`, `chainid`, `token`, `stmt`; `role`: u8; `proof`: digest (`keccak256` of the proof bytes); `B1`, `B2`, `B3` (`O` under LegoGroth16), `cCp`, `a`: G1 |

The PLONK transcript is `SolidityTranscript` (ZAP-0035: its header widths and Jellyfish's labels, pinned by its KAT).
After the 32-byte header it absorbs `[τ]_2`, the key's `beta_h` (the G2 point ZAP-0009's preimage holds uncompressed,
256 B), in arkworks' compressed form, 96 B (`x.c1 ‖ x.c0` big-endian, the flags in the top bits of the first byte);
then `k`, the selector and sigma commitments, the public inputs (review Z-19, Fable X-3). Every beta row of
`transcripts.json` names the 96 bytes as `srsG2Compressed`.
The HKDF `info` strings of ZAP-0053 – ZAP-0055 are the byte strings written there in these names. Vectors (§14) pin `st`
after every absorb and the challenge of each transcript, reproduced by two implementations (Rust and Solidity).
**The PLONK proof** (reviews Z-2, X-15; the spike's `PlonkVerifierBls.sol` layout): `wires[5]`, `prodPerm`, `quot[5]`,
`open`, `shiftedOpen` (13 × `G1`, 1,664 B), then the evaluations `w0 … w4`, `sigma0 … sigma3`, `permNext` (10 ×
`Fr32be`, 320 B), then one `Fr32be` evaluation `π_k(ζ)` per committed value, in ZAP-0064's order: 1,984 B for a circuit
with no committed value (the ragequits, a public-amount withdraw without the auditor link; Codex X-9, controller call 205 of the PQZ anonymity spec's §17), 2,016 B with one (the deposit's `v`, a
public-amount withdraw's `label`, a hidden withdraw's `w`), 2,048 B with two (a hidden withdraw's `w` and `label`). The
absorb order is ZAP-0035's, each `cCp_k` after the five wire commitments and immediately before `β` (the `β` preimage ends with
public inputs ‖ wire commitments 0–4 ‖ `cCp_k` in ZAP-0064's order, each point as `SolidityTranscript` absorbs it, `x ‖ y`, 48 bytes each (the
upstream form and the spike verifier's 96 bytes, not ZAP-0036's 128-byte calldata encoding; controller call 48, build
Task 6); pinned as vector rows for the one-column deposit and one two-column hidden withdraw, the L0 plan's Task 15; Codex C-6, Fable FZ-11), each `π_k(ζ)` after `permNext` and
before `v`. **The LegoGroth16 deposit proof** (PLANNED, ZAP-0043; the key library of that option; review R2-Z-1): `A` (`G1`), `B` (`G2`),
`C` (`G1`), in that order with ZAP-0036's encodings: 128 + 256 + 128 = 512 B; another length is `BadProof`. Its
commitment `D` is not in the proof: the pairing check takes the entry's `sigma.cCp`, the one point the Σ link and the
opening PoK check, so the three cannot see different commitments (review R3-1).

<a id="ZAP-0038"></a>**ZAP-0038 — The commitment.** CP-PLONK (the default): `cCp = [π(τ)]_1 = v·B_1 + r_0·B_2 + r_1·B_3` with `π = v·L_j +
(r_0 + r_1·X)·Z_H`, `B_1 = [L_j(τ)]_1`, `B_2 = [Z_H(τ)]_1`, `B_3 = [τ·Z_H(τ)]_1`, `j` the row of the committing gate,
fixed by the circuit (not by the transcript) and pinned with the key; the bases come from the reference string (§8).
**Two blinders, one more than the openings:** the proof opens `π` at `ζ`; with one blinder (`π = v·L_j + r·b`, `b`
vanishing at `ω^j`) `cCp − (π(ζ)/b(ζ))·[b(τ)]_1` is a known multiple of a public point and `v ≤ 2^54` falls to baby-step
giant-step (review F-3); with two, `cCp` keeps the uniform `r_1` on the independent base `B_3 − ζ·B_2`.

**The construction** (controller call 47, owner may override; review Z-2): the PLONK proof and its verifier are the
spike's as built and measured (`PlonkVerifierBls.sol`: 1,984 B, one G1MSM and one pairing check of two pairs, the
`SolidityTranscript` order of ZAP-0035). The spike built no commit-and-prove column, so the column takes the form the
research note sized for it (§11.3: one more evaluation per committed value, BSB22-style): for each committed value `k`
the proof carries `π_k(ζ)` after its ten evaluations (ZAP-0070), the transcript absorbs it with them before `v`, the
verifier adds `Σ_k π_k(ζ)` to `PI(ζ)` (each `π_k` is zero on every row but `j_k`, so it puts the committed value on row
`j_k` as a public input would be), and each `cCp_k` is batched with its evaluation into the opening at `ζ` under the
next powers of `v` after the ten (`v^10`, `v^11`). Two committed values (the hidden withdraw's `w` and, with the
auditor link, `label`) are two columns, each with its own row `j_k`, base `B_1^k = [L_{j_k}(τ)]_1`, commitment,
evaluation and opening PoK, absorbed and opened in ZAP-0064's order (`cCpW`, then `link.cCp`). **Required conditions**
(spec review F-3), each a rule with the test that can fail when it is broken (spec review R-9; §14): conditions 1 and 2 by
forged proofs (fixtures, as `aliasNullifier`; for condition 1 a verifier mutant that takes `π_k(ζ)` into `PI(ζ)`
without its `v^10` / `v^11` batch term, killed by a proof whose `π_k(ζ)` is not `cCp_k`'s opening, review R2-Z-2); condition 3 by a transcript KAT and a verifier mutant that moves the
absorb after `β`; condition 4 by a mutant that drops the Σ call, killed per link by an honest-prover fixture with an
in-span `cCp`, a valid proof and a valid opening PoK that commit another value than the linked one (deposit `v′ ≠ v` of
`C_out`: `BadSigma`; credit `w′ ≠ w` of `cW`: `BadCreditSigma`; auditor link `label′ ≠` the ciphertext's:
`BadAuditorLink`; spec review R2-3: since the PoK refuses an out-of-span `cCp` too, that fixture no longer kills the
Σ-drop mutant alone, and stays against the PoK-skip and Σ-drop mutants together, acceptance being the failure);
condition 5 by a prover test that the `B_3` coefficient is non-zero and fresh (two commitments to one
value differ once the opened part is removed); condition 6 is an audit-unit statement, no test:

1. **`π` is an additive column of the gate identity**, as the public-input polynomial is: the verifier takes `π(ζ)` into
   `PI(ζ)`, with the evaluation absorbed into the transcript and `cCp` batched into the opening at `ζ` (the construction
   above). A `cCp` opened only beside the proof binds nothing: any `v` would pass the
   Σ link (`2^54` out of a small deposit).
2. **Row `j` is a gate that equates one wire to that column**, the wire copy-constrained to the circuit's `v` (or `w`,
   `label`); `j` is no public-input row, and the public `PI(ζ)` leaves row `j` out, so a prover cannot move a public
   input (`leaf`, `label`, `nf`) onto the column.
3. **`cCp` is absorbed before `β`** (ZAP-0035), one commitment per committed value, in the order of ZAP-0064.
4. **The Σ link is verified in the same call, always, on the same `cCp`**, and it confines `cCp` to the span of
   `B_1..B_3`: in the algebraic group model `a2 + e·cCp` lies in that span for at most one `e` unless `cCp` does, so a
   column with non-zero values on other rows is refused (the span restriction). Soundness does not rest on this
   argument alone: the explicit opening PoK of ZAP-0067 is carried as well (owner 2026-11-30; the item below).
5. **Blinders = openings of `π` + 1.** `π` is opened once, at `ζ` (its evaluation in the proof), so two
   blinders, `r_0` and `r_1`. Each commitment is opened by exactly one proof: the crate's public proving entries draw
   the blinders, prove and finish the Σ link and PoK in one consuming call, and no public type holds a CP opening (the
   L0 plan's Task 12; Codex X-1, controller call 193 of the PQZ anonymity spec's §17).
6. **Jellyfish has no such column** [from the spike review]: the change touches the prover and the verifier of an
   unaudited library and is its own audit unit (ARCH-POS-0014).

**The proof-of-knowledge question** (spec review F-3, R-3; answered by the owner 2026-11-30). Whether condition 4
replaces a proof of knowledge of `π` is not left to a written argument before the build: every commit-and-prove
commitment carries an explicit Σ proof of knowledge of its opening from the start (ZAP-0067), so the hidden-amount entries'
soundness does not wait on that argument. The CP column is used by the hidden-amount withdraw on every token, whatever
`depositProofSystem` says (it is a PLONK circuit on the withdraw key), so LegoGroth16 does not replace it there. A written
and reviewed argument (ARCH-POS-0014) of knowledge soundness of PLONK with the column, the span restriction and the Σ link
without the PoK stays an optional later item; if it holds, a later release may drop the PoK (new transcript constants and
keys: a new release version, never a change to a token). LegoGroth16 (the option, PLANNED, ZAP-0043): `D = v·B_1 + r·B_2` with the bases of
its own setup, never opened, carried as the entry's `sigma.cCp` (ZAP-0070, review R3-1).

<a id="ZAP-0067"></a>**ZAP-0067 — The opening proof of knowledge** (owner 2026-11-30, ARCH-POS-0031's Change). Every
commit-and-prove commitment an entry carries has its own Σ proof of knowledge of `(u, r_0, r_1)` with `cCp = u·B_1 +
r_0·B_2 + r_1·B_3`, `B_1` its row's base (`u` the committed value: `v` of the deposit, `w` of the hidden withdraw
(`cCpW`), `label` of the auditor link (`link.cCp`), on both withdraws; controller call 24 for the auditor link, so no
CP commitment's soundness waits on the written argument). `ZetherPoolOpeningPok {G1 a; uint256 zV; uint256 zR0; uint256
zR1;}`, nested in the entry's Σ struct (ZAP-0039, ZAP-0040, ZAP-0065), 224 B. Prover: fresh `k_u, k_0, k_1` (ZAP-0068, never
the link's), `a = k_u·B_1 +
k_0·B_2 + k_1·B_3`, `zV = k_u + e·u`, `zR0 = k_0 + e·r_0`, `zR1 = k_1 + e·r_1`. Verifier: `zV·B_1 + zR0·B_2 + zR1·B_3 ==
a + e·cCp` as one G1MSM (EIP-2537's subgroup check), every scalar `< r`, `e ≠ 0`, `cCp ≠ O`; under LegoGroth16 the
deposit's `zR1` must be 0, `B_3` is absent and the transcript absorbs `O` (the identity's encoding) in its place, as
ZAP-0039. Transcript: zether.md §5's (bytes: ZAP-0070), initialised with
`"SCAAS-ZETHER-POOL-OPENING-V1"`, absorbing first `chainUid`, `chainid`, the token, the entry's statement digest (§5),
a role byte (1 deposit `v`, 2 withdraw `w`, 3 withdraw `label`), `keccak256` of the entry's PLONK or LegoGroth16 proof
bytes, `B_1`, `B_2`, `B_3`, `cCp`, then `a`. **What it binds:** the entry (statement digest), the commitment's role, the
one proof that uses `cCp` (its bytes; no circularity: the PoK is made after the proof and is not in the proof's
transcript), the bases and `cCp`; a PoK copied to another entry, role, proof or commitment fails. **What it gives:** by
special soundness under Fiat-Shamir (random-oracle model, no algebraic group model) an extractor obtains `(u, r_0, r_1)`,
so the column `π = u·L_j + (r_0 + r_1·X)·Z_H` is a polynomial the prover knows, fixed before `β` (condition 3; by the
commitment's binding: no relation among `B_1..B_3` is known); PLONK's own knowledge soundness then applies with `π` as one
more known column, which is the reduction the cryptography note writes down and the ARCH-POS-0014 round checks as part of
the CP audit unit (condition 6), not the optional item above. It repeats the Σ link's commitment equation under its own transcript on
purpose: its extractor needs nothing from the link's other equations. Verified in the same call as the proof and the Σ
link, after both (`BadOpeningPok`). Gas ≈ 0.06 M per commitment (one 5-point G1MSM over `B_1`, `B_2`, `B_3`, `cCp` and
`a`, ≈ 46 k at EIP-2537's prices; 224 B of calldata; the transcript) [estimate]. Vectors: the transcript and a PoK per role, both proof systems; negatives: a PoK for another `cCp`, another
role byte, another proof's bytes, another entry's digest, a scalar `≥ r`; a verifier mutant that skips the check is killed
by a fixture whose PoK is garbage.

<a id="ZAP-0039"></a>**ZAP-0039 — The deposit Σ link.** Knowledge of `(v, s, r_0, r_1)` with `C_out = v·G + s·H_pool` and `cCp = v·B_1 + r_0·B_2 +
r_1·B_3` (LegoGroth16: `r_1 = 0`, no `B_3`; `zR1` must be 0; the transcript absorbs `O` in `B_3`'s place). Prover: `a1 = k_v·G + k_s·H_pool`, `a2 = k_v·B_1 + k_0·B_2 +
k_1·B_3`; `e` from the transcript; `zV = k_v + e·v`, `zS = k_s + e·s`, `zR0 = k_0 + e·r_0`, `zR1 = k_1 + e·r_1`. Verifier:
`zV·G + zS·H_pool == a1 + e·C_out` and `zV·B_1 + zR0·B_2 + zR1·B_3 == a2 + e·cCp`, each as one G1MSM; `cCp ≠ O`. Transcript:
zether.md §5's (bytes: ZAP-0070), initialised with `"SCAAS-ZETHER-POOL-SIGMA-V1"`, absorbing first `chainUid`, `chainid`, the token, the
deposit's statement digest (§5: no proof or Σ bytes in it), `G`, `H_pool`, the bases, `C_out`, `D_out`, `cCp`, `leaf`,
`label`, the depositor UA and `entryRef`, then
`a1`, `a2`; so neither proof can be paired with another deposit (review F-4). Binding rests on nobody knowing a relation
among `G`, `H_pool` and the bases: `H_pool` is NUMS; the bases are the setup's, so the link is as sound as the setup.
`cCp`, `a1`, `a2` and 4 scalars, 512 B, plus the opening PoK of ZAP-0067 (224 B): 736 B as named fields [estimate].

<a id="ZAP-0040"></a>**ZAP-0040 — The auditor link** (option). The withdraw commits `label` (`cCp` on the withdraw key's bases) and carries an
ElGamal ciphertext to the token's current auditor key `Y_a`: `dA = t·G`, `cA = label·G + t·Y_a`, `t` fresh per proof (ZAP-0068). Σ: knowledge of `(label,
t, r_0, r_1)`: `a1 = k_t·G`, `a2 = k_l·G + k_t·Y_a`, `a3 = k_l·B_1 + k_0·B_2 + k_1·B_3`; checks `zT·G == a1 + e·dA`,
`zL·G + zT·Y_a == a2 + e·cA`, `zL·B_1 + zR0·B_2 + zR1·B_3 == a3 + e·cCp`; `dA ≠ O`, `cCp ≠ O`. Transcript: zether.md
§5's (bytes: ZAP-0070), initialised with `"SCAAS-ZETHER-POOL-AUDIT-V1"`, absorbing first `chainUid`, `chainid`, the token, the withdraw's
statement digest (ZAP-0019 or ZAP-0061), `G`, `Y_a`, `keyEpoch`, the bases `B_1` (row `j_l`), `B_2`, `B_3`, `cA`, `dA`,
`cCp`, then `a1`, `a2`, `a3` (spec review F-5: a link proven for one auditor key or ciphertext verifies for no other).
`dA` fixes `t`, so the auditor's own knowledge of `x_a` does not weaken binding. `(cA, dA, cCp)` stay in state
(ZAP-0013). The auditor computes `[label]G = cA − x_a·dA` and matches it against `[label_i]G` of the public labels: a
proven ciphertext in state, CTR-ZTH-0009's ordinary flow, no decryption oracle. The auditor reads `cA`, `dA` and the
labels from the ordered pages of ZAP-0056 (`poolSpends`, `poolDeposits`; never by `nf`, Codex ALL-1), under [ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)'s rule for a read that feeds a decryption: named or default
nodes, or a discovered node only under the majority option with at least three nodes (spec review E-3). Every withdraw
of such a token carries the link, whatever `auditorMode`'s per-transfer choice (controller call).

<a id="ZAP-0065"></a>**ZAP-0065 — The hidden credit's Σ link** (spec review F-2). Knowledge of `(w, s, t_w, r_0, r_1)` with `cW = w·G +
s·Y_rcpt`, `dW = s·G`, `cWa = w·G + t_w·Y_a`, `dWa = t_w·G` and `cCpW = w·B_1^w + r_0·B_2 + r_1·B_3` (`B_1^w` the row
`j_w`'s base). Prover: `a1 = k_s·G`, `a2 = k_w·G + k_s·Y_rcpt`, `a3 = k_t·G`, `a4 = k_w·G + k_t·Y_a`, `a5 = k_w·B_1^w +
k_0·B_2 + k_1·B_3`; `zW = k_w + e·w`, `zS = k_s + e·s`, `zT = k_t + e·t_w`, `zR0`, `zR1` as ZAP-0039. Verifier, each one
G1MSM: `zS·G == a1 + e·dW`; `zW·G + zS·Y_rcpt == a2 + e·cW`; with the auditor copy `zT·G == a3 + e·dWa` and `zW·G +
zT·Y_a == a4 + e·cWa` (without it `a3 = a4 = O`, `zT = 0`, both skipped, as CTR-ZTH-0042's opt-out); `zW·B_1^w + zR0·B_2 +
zR1·B_3 == a5 + e·cCpW`. Transcript: zether.md §5's (bytes: ZAP-0070), initialised with `"SCAAS-ZETHER-POOL-CREDIT-V1"`, absorbing first
`chainUid`, `chainid`, the token, the statement digest of ZAP-0061, `G`, `Y_rcpt`, the recipient UA, `Y_a` (or `O`),
`keyEpoch`, `B_1^w`, `B_2`, `B_3`, `cW`, `dW`, `cWa`, `dWa`, `cCpW`, then `a1..a5`. `dW` fixes `s` and `dWa` fixes `t_w`,
so neither the recipient's `x` nor the auditor's `x_a` weakens binding (as `dA` in ZAP-0040); the shared `zW` ties the
credit's and the copy's value to the circuit's `w`, so the credit is worth exactly what left the note. `w ≤ v`, the
value of what was once a Zether amount, so the recipient decrypts it as any incoming transfer. **Randomness:** `s`,
`t_w` and every nonce are fresh per proof (ZAP-0068). **The recipient's key:** `Y_rcpt` is the key the recipient UA hashes
(`UA = keccak256(TAG(zether-bls12381) ‖ Y_rcpt)`, CTR-UA-0022; no rotation, CTR-UA-0013), as the contract reads it by
`keyOf(recipient)` (ZAP-0062 (2)); P1's prover refuses another pair before it encrypts `w`, and the reference verifier
refuses it (review Z-7). Nobody needs to rebuild them: the recipient opens the credit with its own key, the auditor with `x_a`. Size: 5 G1 + 5 scalars
and the opening PoK, 1,024 B; the credit 5 G1, 640 B [estimate].

## 8. Setup (BUILT: the update checks, the key generator, the release's final transcript and keys (`srs/eip4844-2p15.json`, `keys-release.json`, `proofs-release.json`, `POOL_KEY_DIGESTS`); a contribution, LegoGroth16's phase 2 PLANNED)

<a id="ZAP-0041"></a>**ZAP-0041 — The withdraw and CP-PLONK reference string** (ruling 4). Start: the 2^15 sub-transcript of the EIP-4844 KZG
ceremony (`ethereum/kzg-ceremony` `transcript.json`, 32,768 G1 and 65 G2 powers, 141,416 contributions, 2023-01-13 to
2023-08-08 [cited, research note §11.4]). **Used as published, with no contribution of ours** (owner 2026-12-06, [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change of that day): soundness rests on the 141,416 contributions, one honest participant sufficing. The release's final transcript is that sub-transcript, extracted in this crate's form (`zether-pool-setup extract`: refused unless the published `transcript.json`'s sha256 is `8ed1c738…c848`, its Git LFS oid at `ethereum/kzg-ceremony` 38185acb, 253,714,449 bytes [cited], a provenance constant of the tool cited by ZAP-0042, not a release pin; the output is deterministic). `POOL_TRANSCRIPT_SHA256` is the sha256 of that extracted file, not of the published `transcript.json` (review R5-1), and the keys are generated from it. The contribution procedure below is kept for a later release that chooses to add one (a later contribution gives new keys and a new release version, never a change to a token). A contribution: a secret `s` from a CSPRNG on an offline machine; every G1
power `i` times `s^i`, every G2 power `j` times `s^j`; published with `[s]_2` and the ceremony's update checks
(`e([τ′]_1, [1]_2) = e([τ]_1, [s]_2)` for the first power and the random-linear-combination check of consecutive powers
in G1 and G2, as `kzg-ceremony-specs`); `s = 0` and identity points refused; `s` destroyed. Further contributors append
the same way. A release pins one final transcript by its sha256 (`POOL_TRANSCRIPT_SHA256`, ZAP-0009) and generates its keys
from it; a later contribution gives new keys and a new release version (the factory catalogue), never a change to a
token. **Operation (spec review A-17):** the contribution is run by two named operators together, on a machine with no
network, booted from a pinned image; `s` is drawn and used there only, the updated transcript leaves on removable media,
the machine's storage is wiped, and both operators publish a signed statement of the procedure (no attestation proves
`s` destroyed: soundness rests on one honest participant, ZAP-0042). The final transcript (32,768 G1 and 65 G2 points; 3,552,323
bytes as compressed points in hex, `smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json`) is committed as data;
the pinned download beside a release is that file at the release commit, the only file whose sha256 is
`POOL_TRANSCRIPT_SHA256`, and it is never fetched by a contract. CI checks the generator against the committed file
(ZAP-0042 (3)) on every run, with no network. A manual job (`pool-transcript.yml`) checks the extraction from the
published `transcript.json`: it downloads that file, runs `extract --check` against the committed file, which must be
reported current, and runs it again against a copy of the committed file with one hex digit changed, which must be
refused. The whole EIP-4844 chain (the published `transcript.json`, 253,714,449 bytes ≈ 254 MB [cited]) is verified
once by ZAP-0042 (1) and (2) and the result published with the release. **The tool's modes** (`zether-pool-setup`):
`extract <transcript.json> <out>` writes the extraction; `extract --check <transcript.json> <committed>` makes it again
and compares it byte for byte with the committed file; `extract --compare <extraction> <committed>` is that comparison
alone, for an extraction already made, and needs no published file (CI runs it on every run); `contribute <in> <out>`
and `verify-update <prev> <next>` are the contribution above and its update checks; `keys <transcript> <sha256>` and
`keys --check` generate the key rows and compare them with the committed ones (ZAP-0042 (3)). **Files:** every file these
modes and `zether-pool-vectors release` read or write is a regular file; a link or anything else at an input or output
name is refused, at an output name before any input is read, so a link's target is never written. **Label:** only the
file whose sha256 is `POOL_TRANSCRIPT_SHA256` is labelled `release`; an update made by `contribute` is labelled
`contribution`, whatever its input's label.

<a id="ZAP-0042"></a>**ZAP-0042 — Verification**, by anyone, with open tools: (1) the existing verifier (`kzg-ceremony-verifier`) over the whole
EIP-4844 chain, (2) the update checks of our and every later step, (3) a deterministic generator recomputes, per proof
system from its own pinned artefacts (ZAP-0009: the PLONK keys and the CP bases `B_1..B_3` from this transcript,
LegoGroth16's key from its phase 1 and phase 2 once that option is built, ZAP-0043) and the circuits, every verifying key and the release's
constants, and compares each key's digest with `POOL_KEY_DIGESTS` (Codex ALL-2); the generator's output is a vector
(§14) and CI checks it as the spike's `gen_params --check`. Security: the published proofs
of updatable setups without a final random beacon are in the algebraic group model with a random oracle; the last
contributor can bias the string but not break it; sound if one participant was honest (with no contribution of ours, one
of the EIP-4844 ceremony's).

<a id="ZAP-0043"></a>**ZAP-0043 — LegoGroth16** (the deposit option; **PLANNED**: specified, not built in the L0 round; owner
2026-12-06, [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change). `depositProofSystem` (ZAP-0001) names the deposit's proof
system: 0, CP-PLONK (ZAP-0038; circuit 18), the default and the one the L0 round builds; 1, LegoGroth16 (circuit 19),
specified here and built in a round of its own. **Until that round** no release carries circuit 19's key or its
verifier, a token creation naming LegoGroth16 reverts `DepositProofSystemNotBuilt` (ZAP-0002), the prover refuses circuit
19, and every LegoGroth16 clause of this design is PLANNED with it: ZAP-0009's `LEGO-V1` preimage and phase pins, ZAP-0036's
G2 row, ZAP-0070's 512 B proof, and the LegoGroth16 cases of ZAP-0038, ZAP-0039 and ZAP-0067. **What its build round settles**
(open items of the option, none a reason to drop it): (1) the phase 2 below, which runs over `δ` and `η` and which no
existing tool runs (research note §11.6): its protocol, its verifier and their cryptography review, the question of
`γ` included; (2) the crate and its arkworks major (**Crate** below); (3) the `LEGO-V1` serializer and its second-tool
preimage (ZAP-0009); (4) the measured gas of the entry (the contract spec's §10 rows are estimates). The option: a phase 1 with Groth16's terms (`τ^i` in G1 and G2, `ατ^i`, `βτ^i`) of at
least the deposit circuit's size, extended by our contribution as ZAP-0041: the Zcash Powers of Tau (BLS12-381, 2^21, 87
contributions [cited §11.4]; the EIP-4844 transcript has no `α`, `β` terms and 65 G2 powers, so it does not serve); then a
circuit-specific phase-2 MPC of our own, open to contributors, sound if one is honest, rerun whenever the deposit circuit
changes (controller call for the phase-1 choice: the one transcript with Groth16 terms obtained and verifiable; Filecoin's
was unreachable). **Phase 1, all terms (spec review F-6):** our contribution updates every term, `τ^i` in G1 and G2,
`ατ^i` and `βτ^i` in G1 and `[β]_2`, each with its proof of knowledge and the consecutive-power checks, as the Zcash
ceremony's own update; ZAP-0041's `τ`-only update does not serve here. **Phase 2:** LegoGroth16's key has elements plain
Groth16 lacks (the commitment bases, and the blinding bases over `γ` and `δ`); the usual Groth16 phase 2 fixes `γ = 1` and
contributes to `δ` only, so stock phase-2 tools do not produce this key. The build states which trapdoors the phase 2
contributes to (`δ`, and `γ` or `η` where the key needs them secret) and each step's verification, from the LegoSNARK
paper's `ccGroth16` setup and the chosen crate's key structure (UNSURE until then: a cryptography-review item); if a
custom MPC is needed, it is this option's real cost and the owner sees it before the option is built (seen 2026-12-06,
research note §11.6: a phase 2 over `δ` and `η`, no existing tool; the option is kept and waits for its build round). **Release check
(Codex ALL-2; apart from the open question of how phase 2 runs):** the ZAP-0041 transcript's hash says nothing about this
key, since two phase-2 outputs over one phase 1 differ. The release pins `LEGO_PHASE1_SHA256` and `LEGO_PHASE2_SHA256`
and the key's digest (ZAP-0009); CI verifies the phase 1 (the Zcash chain and our update, ZAP-0042 (1)–(2) for these terms)
and the final phase 2 (every contribution's checks from the circuit's initial phase-2 state), then reproduces from them
and the deposit circuit the exact verifying key and commitment bases and compares the digest; a fixture with another
valid phase-2 output (a second run over the same phase 1 and circuit) fails. **Crate (spec
review A-17):** the candidate `legogroth16` 0.18.0 is on arkworks 0.4 while `jf-plonk` 0.8.0 is on 0.5 and
`zether-prover` on 0.6 (ZAP-0074): a third arkworks major in `ua-rs`'s `zether` feature, a second ARCH-POS-0030 exception, and no audit found [cited, research note §11.1]; the option is built only
with a crate on the prover's arkworks major or with that exception written, and its library is UNAUDITED as Jellyfish.
A port of the crate to arkworks 0.6, `zether-prover`'s major, exists on the fork `dinhduongha/docknetwork-crypto`, branch
`ark-0.6`, with outputs byte-identical to the 0.4 crate's [stated by the owner 2026-12-06; not re-run for this spec]: with
it the option adds no third major and no second exception. The build round pins the crate and its revision and repeats
that equality as a test.

## 20. Implementation homes, vectors and gate steps (BUILT)

<a id="ZAP-0073"></a>**ZAP-0073 — Where each part lives, what pins it, what runs.** §6 to §8 define the circuits, links and
setup; this rule changes none of them and names their homes. The Rust side lives in the pool crate `zether-pool` under `clients/zether-prover/pool/` (beside the
Zether transfer prover, its own arkworks major, ZAP-0074; review R2-3; the spike stays under `research/anonymity/`), the Solidity side in the contract layer:

| Part | Rust (`zether-pool`) | Solidity (contract layer) | Vector rows (ZAP-0079) |
|---|---|---|---|
| the transfer statement and prover under the pool `opTag` (§2; ZAP-0015 (7); reviews Z-4, X-15) | the existing builder and prover, taking the pool `opTag`, `H_pool` as the one receiver key, `envelopeBinding = statementDigest`, the memo's `toUA_1 = 0`; in two steps, as the digest covers the transfer: the transfer (salt, leg, memo; the salt hedged over the build without the digest, CTR-ZTH-0030), then the proof of that same transfer with the digest bound (review Z-5); the first step refuses a receiver key other than the token's `H_pool` before anything is encrypted to it (reviews Z-6, R2-1) | `ZetherLib`'s builder and the transfer verifier (§2) | the transfer rows under both pool `opTag`s, byte-equal to the Solidity builder |
| `H_pool`, `poolId`, labels (ZAP-0005, ZAP-0006, ZAP-0024) | hash to curve and the two derivations | the token (contract layer) | the derivation rows |
| the note and association trees (ZAP-0007, ZAP-0012) | zeros, frontier, paths | the pool body library | the tree rows |
| `wMemo` recovery (ZAP-0064) | the mask's inverse | — | the memo rows |
| Poseidon and `hash2` (ZAP-0027) | a module with the Grain-regenerated constants and their KAT | the Poseidon library | the hash rows |
| deposit circuit (ZAP-0029), both proof systems (ZAP-0038, ZAP-0043) | the CP-PLONK circuit on `jf-plonk` with the CP column; the LegoGroth16 option behind its crate (PLANNED, ZAP-0043) | the deposit verifiers, key libraries 18 and (PLANNED) 19 | proofs, keys |
| withdraw circuits (ZAP-0028, ZAP-0030, ZAP-0033, ZAP-0064), 16 variants (ZAP-0009) | one circuit builder over the variant bits | the PLONK verifier, key libraries 0–15 | proofs per `circuitId`, gate counts (ZAP-0034) |
| ragequit circuits (ZAP-0031, ZAP-0033) | the same builder | key libraries 16, 17 | proofs |
| Σ links and opening PoKs (ZAP-0039, ZAP-0040, ZAP-0065, ZAP-0067), nonces drawn inside (ZAP-0068) | the link provers | the link verifiers in the pool body library | transcripts, links, PoKs |
| transcripts and byte formats (ZAP-0035, ZAP-0070) | `SolidityTranscript` with the pinned widths | the same, read by the verifiers | `st` after every absorb |
| verifier rules (ZAP-0036, ZAP-0037) | the fixtures (forged `+ r`, per-element points) | the checks | the fixtures |
| the strict local verify (ZAP-0036, ZAP-0077; controller calls 145, 154, 158) | a strict entry for the ragequit circuits 16 and 17 only, bytes in: the length, every scalar `< r`, every point's encoding, curve, subgroup and identity, each failure named at its check, then the reference verifier | — (the contract's own checks) | the ragequit-proof fixtures, each refused through it at its own check; the `cCp` and Σ / PoK fixtures go to the verifiers that consume them |
| setup and keys (ZAP-0041 … ZAP-0043, ZAP-0009) | the deterministic key generator and its `--check` | the key libraries it writes, with their digests | keys, preimages |

`ua-rs`'s `zether` facade proves through this crate (ZAP-0074). A local verify that gates a signature (the cooperative
ragequit's `…_sign`, ZAP-0077) calls that strict entry, through `ua-rs`'s `poolVerifyRagequit` (ZAP-0074): ZAP-0036's canonical
and per-element checks before this crate's reference verifier, which reduces mod `r` (Task 13's `alias_fixtures_live`
and `strict_refuses_fixtures`; Codex U-2, controller calls 145, 154). The entry serves circuits 16 and 17 only, its
one consumer; another circuit is refused; the key it is given must be the one the key generator made for the
`circuitId` it is asked for (each key carries its `circuitId` and ZAP-0009 digest; a crossed key is `KeyMismatch`, as in the
deposit and withdraw entries; review Z-1), and the `cCp` and Σ / PoK point fixtures are tested through the verifiers
that consume those fields (Codex V-4, controller call 158). **What runs, per change** (no PQZ gate applies): the
crate's tests at every target, wasm32 included (its build is a named task, ZAP-0035); the Poseidon KAT; the transcript KATs
reproduced by Rust and Solidity (ZAP-0070); the generator's `--check` against the pinned transcript and the release
libraries' key bytes (ZAP-0042 (3)); the nonce log and its mutants (ZAP-0068); the quotient-masking check and its mutant
(ZAP-0035); the CP conditions' tests (ZAP-0038); the gate counts pinned per variant, a crossing of 2^14 stopping for the
owner (ZAP-0034); mutants per [ARCH-POS-0023](../../decisions/ARCH-POS-0023.md). The circuits, the CP column, the links and the
verifiers are each an audit unit ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)) before the release; the pool
statement and the trees run byte-equal to the Solidity builders, as `zether-cross` does for the plain transfer.
**Per-constraint negatives** (review Z-3): every constraint of ZAP-0029 … ZAP-0033 and ZAP-0064 has a cheat witness (one
variable freed, as the spike's `Cheat`) that the circuit must refuse, and a mutant that drops the constraint, killed by
it; at least: the flag constraints (`passed`, `x`, `passed2` boolean and `x·passed = 0`; with `passed2 = passed + x`
any three imply the fourth, so a single drop is an equivalent mutant, recorded, and the L0 plan's Task 9 kills paired
drops; Codex W-2, controller call 174); `ρ′ = hash2(RHO, ρ, 0)` for a passed note; `owner2 = a` at `x = 0`; the tag select
`T(passed2)`; `nf` from `ρ` under `CREATOR`; `poolId` in `nf`; the Merkle membership (`root`); the association path's
label equal to the note's and its root the public `aspRoot`; the
committed `w` and `label` wires equal to those the relation uses; `wMemo`'s `nsec` equal to the nullifier's secret,
its `w` the relation's and its `changeLeaf` the public one; `fee` in the change equation and in range; the equation's
`v` the leaf's; the change leaf's value the range-checked `change` and its `label` the note's; the deposit's leaf
`label` the public one; the ragequit's `leaf`, `v`, `index`, its leaf `label` the public one, `poolId` in its `nf`,
under `CREATOR` its `nf`'s secret the leaf's `ρ`, and its key chain (Fable FZ-4, controller call 248 of the PQZ anonymity spec's §17);
ZAP-0028's key chain in every withdraw variant and the `LINEAGE` ragequit (owner 2026-12-02): `ak = hash2(AK, ask, 0)` (a
complete witness with a wrong `ask` and the correct `ak` supplied on its own, the full view key's forgery: the intact
circuit refuses it, the mutant without that one edge accepts it; Codex L0 C-7, call 115), `o = hash2(IVK, ak, nk)` (a
witness `o`, the incoming view key's forgery), `a = hash2(OWNER, o, d)`, and under `LINEAGE` the nullifier's `nk` equal
to the chain's, and `wMemo`'s on the hidden `LINEAGE` withdraws only (a public withdraw and a ragequit carry no
`wMemo`).
