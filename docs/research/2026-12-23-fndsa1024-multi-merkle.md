> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# `fndsa1024-multi` with a committed key set: Merkle root or Akita commitment, at degree 1024 (2026-12-23)

The owner's request (2026-12-23): a spike on aggregate Falcon-1024 (`fndsa1024`) signatures with the group's keys
committed instead of passed, starting from [2026-12-17-aerie-akita-explained.md](2026-12-17-aerie-akita-explained.md)
§10 onwards. §11.1 of that note is the core: it argues that a plain Merkle tree of keys does not help and names an
Akita commitment to the key table (`C_keys`) as the direction that could. This note checks the first claim with a gas
table, then tests the second: R1 (feasibility, read from the pinned code) and R2 (a stand-alone prototype at degree
1024). Status: **research, DRAFT: the measured numbers (Q1, R2) are pending, marked [PENDING]**. It decides nothing, adds no rule, and every line of code it describes is research code,
UNAUDITED.

- Code: `pqz-core/research/fndsa1024-merkle-spike/` (`gas.py`, the Rust crate, `run.py`; raw results as small JSON
  in `results/`).
- Tags: [measured] = run in this spike, under load, indicative only; [derived] = computed from measured or pinned
  figures by a stated formula; [published] = the upstream authors' own figure; [estimate] = a guess with its basis;
  [pin] = read in the vendored Aerie `49b6c21` or Akita `e023b6a`; [ours] = an argument of this note, not proved.
- Ruled earlier and not reopened: `fndsa1024-multi` needs a proof soundness above 128 bits, so Aerie's published
  parameter set is not enough (owner 2026-12-17, [CTR-UA-0076](../decisions/CTR-UA-0076.md)).

**[PENDING]** The gas table (ways a to d, at N = 8 to 1,024), Q1 (degree 1024 against 512, measured) and their sensitivity go here, from `gas.py results/<label>-agg.json results/<label>-keys.json`. The first table, on placeholders, is in `gas.json` at commit `2c5838a80`.

## R1. Is way (d) feasible with the pinned code?

**Where the verifier uses the keys** [pin]. Only in two places:

- **The ring functional.** Stage 3's `ring_functional` terminal is `w_ring(r3)·σ(r3)·M(r3)` with
  `w_ring(r3) = Σ_i J_i Σ_a h_{i,a} Λ_a` (falcon.md (8.11);
  `crates/aerie-falcon/src/protocol/stage3/ring_functional.rs`). Here `Λ_a` comes from the two points `r_Π` and
  `r3` alone (the prefix trie (8.9)–(8.10)), and `J_i = eq(r_Π,sig, i)·eq(r3_sig, i)`.
- **The record digest.** Under our round-3 framing the target `c_i = HashToPoint(salt ‖ m)` does not read the key
  (CTR-PQZ-0046 item 1). So the record digest is the second place: it keeps `hpk_i = SHAKE256(pk_i)` as the key's
  binding to the transcript (CTR-PQZ-0046 item 2). It needs no coefficients, but it needs a replacement (below).

**The convolution does not become a product of two committed tables.** §11.1 of the 2026-12-17 note expected one.
But `h ⊛ S2` never reaches the verifier: stage 1 to 3 already reduce it to the scalar `w_ring(r3)`, and that scalar
is linear in the key table `H(a, m)`.

So way (d) adds one stage after stage 3:

1. **The claimed value.** The prover sends `v_w`. The transcript absorbs it before any stage-4 challenge. Stage 3's
   terminal uses this same `v_w` in place of the `w_ring(r3)` it computes today.
2. **Stage 4.** It proves `v_w = Σ_{a,m} H(a,m)·Λ(a)·J'(m)`, where `J'(m) = J_i` if the bitmap's i-th signer is
   member `m`, and 0 otherwise.
   - The sumcheck has `10 + log2 G` rounds and degree 2 (a product of two multilinear tables). Each round sends 2
     elements of `K = F_{p²}`.
   - Its terminal is `H(ρ)·Λ~(ρ_a)·J'~(ρ_m)`. The verifier evaluates `Λ~(ρ_a)` in O(n) and `J'~(ρ_m)` in O(N·log G).
3. **The opening.** `H(ρ)` is opened from `C_keys` by Akita.

The verifier's key work falls from O(n·N) coefficient reads to O(n + N·log G) field operations. The group may be
larger than the signer set: 8 of 1,000 costs the same proof as 8 of 8, apart from `log2 G` rounds.

**What Akita supports as pinned** [pin]:

- **A group committed earlier can join the batched opening.** Akita's book (`how/architecture.md`, step 3): "a group
  committed under a scalar row may later be supplied as a precommitted group". Its `batched_verify` takes one point
  per group.
- **The commitment is deterministic.** It is computed from a public seed, with no randomness, and its compressed
  payload is 128 B: four storage slots.
- **What is missing is data, not configuration.** Opening `C_keys` beside the four Aerie groups needs an exact
  grouped row in the trusted width-4 catalog. The pinned catalog was built for four groups; R2 tests whether a
  fifth resolves. Such a row comes from Akita's planner (`catalog-gen`) and the catalog audit. Both are offline, and
  the row is new data that needs an audit.
- **The table's width.** Width-14 signed covers [-8192, 8191]. Key residues go up to 12,288, so the table holds the
  keys in upstream's own centred form, `[-6144, 6144]`. That is the form Aerie's canonical verifier already uses
  (`CanonicalPublicKeyBytes::centered_coefficients`, `functional.rs` `unpack_centered_14`), so this is no change of
  ours. Padding rows are zero, as upstream pads key rows.

**Updating `C_keys`** [pin + ours].

- **Recomputation always works.** A precompile op `COMMIT_KEYS` takes every member key and returns the 128 B.
- **An incremental update for one changed member is our argument, not built.**
  - Akita's inner tier `t_b = A·G⁻¹(block)` is linear in the digits of a block's cells, so one member's change moves
    only the inner images of the blocks that hold its 1,024 cells.
  - The outer gadget `t̂ = G⁻¹(t_b)` and the two compression maps are not linear. An update must therefore know the
    old `t_b` of those blocks, and the contract would have to store them and trust them.
  - Their size is not measured here.

**What binds `C_keys` to the registered keys.**

- **The construction.** The contract builds the `COMMIT_KEYS` input itself, from the registry's key blobs
  (`keyPtr`), exactly as CTR-UA-0077 items 2 and 6 build a use's keys today. It stores the returned payload. The
  keys behind `C_keys` are then the registry's, each with the proof of possession checked at its registration.
- **No proof binds them.** Nothing proves that `C_keys` commits to those keys: the trust is in the deterministic op
  and in the contract's own input.
- **Distinct keys.** "One key once per list" stays CTR-UA-0077 item 4, checked when the list changes.
- **Out-of-range bits.** A bitmap bit at or beyond the member count is refused before any work.

**What replaces `hpk_i` in the transcript** [ours]. The instance must absorb, before the first challenge:

- `C_keys` (128 B);
- the table's shape (degree, `G` padded);
- the member count `G`;
- the signers' member indexes (or the bitmap).

The record digest then carries the member index instead of `hpk_i`.

**What CTR-PQZ-0046's statement needs then** [ours]. The claim "an aggregate forgery is as hard as one `fndsa512`
signature forgery under the same signer, plus `ε_ext + δ`" changes its middle term. It now needs three more things:

- **The stage-4 sumcheck error.** `2·(10 + log2 G)/|K|` before grinding: about 2^-122.7 at G = 1,024. That is above
  the 2^-128 per site of Aerie's ledger, so the new site needs grinding like the others.
- **Evaluation binding of `C_keys` under MSIS.** No prover can open the committed table to a false `H(ρ)`. This adds
  the key group's own MSIS occurrences to the ledger.
- **Binding of the 128 B payload in the transcript**, as for the other four commitments (`ε_bind`).

It also needs a premise the statement does not have today: `C_keys` is the honest commitment of the registered table.
`hpk_i` bound each key by hash, whoever chose it. With `C_keys`, a key the table does not hold is refused only by
Akita's binding, and only if `C_keys` was formed by the op. None of this is proved.

**Where R1 lands.** No blocker. Arguments of ours without a proof:

- the stage-4 soundness term and its grinding;
- the evaluation binding of an honest, verifier-trusted commitment (it should follow from Akita's MSIS binding, but
  the reduction is not written);
- the transcript replacement of `hpk_i`;
- the incremental update.

Way (d) is a new relation: a new `proofSystemId`, a spec (Fable), a review (Codex), and UNAUDITED.

## R2. The prototype

**[PENDING]** Built (`src/main.rs`, mode `keys`), not yet run: slot 4 stayed busy. It commits a degree-1024 key table with Akita, runs stage 4 and the opening, checks `v_w` against upstream `functional_evaluation`, runs nine negatives each beside its honest twin, and looks up a grouped width-4 catalog row with the key table as a fifth group.

## Above 128 bits: the five items of the 2026-12-17 note §10, against the pinned code

The working target is 192 bits classical (ROM). 256 bits classical, which is also the parameter set a 128-bit QROM
claim would need (§13 there), is the same list with larger figures. **No parameter below is presented as secure.**
Each row names what has to change, whether the pin can be set to it, and the size and work that follow [derived]
from the pinned formulas.

| # | Item | Where 128 sits in the pin | Configurable? | What 192 takes and what follows |
|---|---|---|---|---|
| 1 | The challenge field | `OpeningField = Ext2<Fp64>` (`aerie-falcon/src/substrate.rs`), `|K| = (2^64 − 59)² ≈ 2^128` | **No.** It is a type, used throughout the stage code. jolt-field has `FpExt4` (Akita's fp32 preset uses it), but no fp64 preset with a degree-4 extension. | `K = F_{p⁴}`, `|K| ≈ 2^256` (jolt-field has no cubic extension, so `F_{p³}` would also be new code). Every `K` element doubles from 16 B to 32 B. The PIOP messages (three stages × R rounds × 3, 4 and 3 elements, plus the claims) double: about 2 KB → 4 KB at R = 20. Every field multiplication costs about 3 to 4 times as much (Karatsuba over 4 limbs against 2) [estimate]. |
| 2 | Grinding | `aerie-falcon/src/protocol/grinding.rs`: `g` is the least value with `2^g ≥ 2^128·L/|K|`; Akita's `transcript_grinding` targets "Akita's 128-bit security target" | **No** (constants). | With `|K| ≈ 2^256` most sites need no grinding at all (`L/|K|` ≤ 2^-247). With `F_{p³}` (2^192) they need about 5 to 9 bits each, as at 128 today. |
| 3 | Akita's SIS | `akita-sis-estimator` `SisSecurityPolicy` has one variant, `Quantum128BitADPS16` (`minimum_log2_rop: 128.0`). The Euclidean width table has a `target_bits` knob (default 128.0). | **Partly**: the estimator takes a target, but the policy enum, the planner and the shipped catalogs know only 128. | A 192 policy, the planner rerun and new catalogs (width 14 and width 4), then the catalog audit. Larger ranks or ring dimensions follow; under a lattice cost model, 192 bits takes roughly 1.5 times the dimension [estimate]. So larger commitments, openings and setup: the opening payload, about 59–65 KB today, perhaps 1.5 to 2.5 times [estimate; only the planner can say]. |
| 4 | The projection certificate and the ledgers | The Falcon-1024 certificate totals 2^-136.4 (`falcon-1024-ledger.md` §2), and its moment caps set the cap of 2^16 records | **No.** Needs new mathematics upstream. | 2^-192 needs more projection outputs (156 norm and 31 residual today) and a new certificate. `y` grows in proportion; every ledger is re-derived. |
| 5 | Hashes and digests | 32-byte transcript-state, record and terminal digests (Akita's `dev-protocol` last-block digests, `ε_bind`) give 128-bit collision resistance | **No** (wire constants). | 48-byte (or 64-byte) digests: a new wire version. |

**Two more that the 2026-12-17 note did not list:**

- Aerie's `ρ ≤ 2^-128` per-query address weight (`falcon-1024-ledger.md` §3) is the paper's theorem at 128. A 192
  version needs the theorem restated, by its authors.
- Akita's terminal-digest loss (`book/src/how/verifying/terminal.md` eq. (11)) has to be re-derived at the new
  digest length.

**What follows for `fndsa1024-multi`** [derived/estimate]:

- **Proof size.** About 1.3 to 2× today's 62–66 KB of opening plus about 2× the PIOP messages. Our estimate is about
  90–140 KB at N = 1,024, plus the salts.
- **Verify work.** About 2 to 4× (the extension-field arithmetic, and the larger Akita opening). On chain this raises
  the row; at 2× it is the "2×" line of the gas table below.
- **No knob in the pin reaches 192.** Items 1, 2, 4 and 5 need code. Item 3 needs a policy and new catalogs. Item 4
  and the per-query bound need new upstream theorems.

**What a review must check:**

- the new ledger, site by site;
- the projection certificate (upstream's script `falcon_projection_certificate.json`, and its order-46/60 moments);
- the SIS estimate (the tool: `akita-sis-estimator` under ADPS16 at the new target, beside the
  `lattice-estimator-53da598` the repository already vendors);
- the digest lengths on every binding;
- that the 192 claim is stated in the ROM only.

This is the upstream's work, or a fork of ours. A fork of ours puts us against CTR-PQZ-0048's "no parameter is
ours".

## §13, the QROM: what the committed table changes

Way (d) adds one more Fiat–Shamir round (stage 4) and one more commitment, `C_keys`, but no new kind of step. Its
sumcheck rounds fall under the same measure-and-reprogram argument as stages 1 to 3, with a loss that grows with the
round count. Binding an honestly formed `C_keys` needs Akita's commitment to be collapse-binding, the same property
the four prover-made commitments need.

What way (d) removes is a hash: today the keys are bound by `hpk_i = SHAKE256(pk_i)`, which in the QROM is a
collapsing-hash argument of its own. Way (d) moves that binding from SHAKE256 to MSIS. For a QROM proof that is a
change of tool, not a new gap.

A Merkle root checked inside the proof (a Keccak or SHAKE circuit) would add a hash evaluated inside the relation.
Its QROM treatment is the hardest of the three (extraction through a hash circuit). Nothing here changes that the
whole system has no QROM claim today.

## The addendum (owner 2026-12-23): does way (d) reach 10,240 signatures?

Tags in this section: **[pin]** read in the vendored Aerie `49b6c21`, Akita `e023b6a` or this repository's chain
profile; **[paper]** a published result, cited; **[ours]** this note's measurement, derivation or argument (a
measurement says "measured", an argument is not proved).

### A1. Way (d) at N = 2,048 and 4,096

@@A1@@

### A2. 10,240 signatures in batches under one `C_keys`

@@A2@@

### A3. Does the EIP-7976 floor apply on the SCaaS chains?

Yes [pin]. The SCaaS testnet runs Amsterdam from block 1 on Nethermind 2.2.0 (NET-EVM-0006), and Nethermind caps
a transaction's regular gas, intrinsic, the EIP-7976 calldata floor `15,000 + 64` a calldata byte and execution
together, at 2^24 ([networks/evm.md](../networks/evm.md), the `TxPool.MaxTxSize` paragraph); the sender pays
`max(standard, floor)` (the EIP-8037 paragraph there). Every EVM deploy target runs Amsterdam (NET-EVM-0006's Change
of 2026-12-21), so the floor holds on every chain these contracts run on. A pre-Amsterdam chain would charge the
EIP-7623 floor, `21,000 + 40` a non-zero byte, instead; it is kept in `gas.json` as `floor7623`. The tables give the
charged figure and, beside it, the standard figure without any floor (`16` a non-zero calldata byte plus execution).
@@A3@@

### A4. Salts out of calldata

**Where the salt enters the pinned verifier** [pin]:

- **The transport.** The proof frame carries the `N` live 40-byte salts in record order right after its 27-byte
  header (`specs/falcon.md` §10.2, magic `aerie/falcon/v1p`), so 40 B of every record's calldata is salt.
- **The statement.** The public-record digest (§2.3, cSHAKE256 leaves with customization
  `aerie/falcon/v1/public-records-binding`) hashes every record with its salt, before the first challenge; the
  instance record (§10.1) binds a salt-mode byte beside it.
- **The target.** The verifier derives each target itself, `C_i = HashToPoint(r_i ‖ m_i)` under our round-3
  framing (`vendor/aerie-49b6c21.local/0004-round3.patch`, CTR-PQZ-0046 item 1; upstream absorbs
  `r_i ‖ hpk_i ‖ 0x00 ‖ 0x00 ‖ m_i`), "never from prover-supplied rows" (§10.1); `C` enters the target evaluation.
  So the verifier needs the salt bytes themselves, once per record, in both the digest and the target.

**The four options.** Bytes saved are `40·N` (or `40·(N − 1)`): 40,960 B at N = 1,024, 163,840 B at 4,096 and
409,600 B at 10,240 [ours, derived], which is 2.62 M, 10.49 M and 26.21 M gas at the floor's 64 a byte. The new
largest N under 2^24 is in the table after the list.

1. **Salts committed inside the proof** (the verifier never sees `r_i`). The verifier can then no longer derive
   `C_i`, so the proof must show `C_i = HashToPoint(r_i ‖ m_i)` for a committed `r_i`: a SHAKE256 (Keccak-f[1600])
   relation with HashToPoint's rejection sampling (16-bit draws below `5q = 61,445`, reduced mod `q`). At degree
   1,024 that is about `2·1,024·65,536/61,445 ≈ 2,185` B of output, so about 17 permutations a record: about 17,400
   at N = 1,024 and 174,000 at 10,240 [ours, derived]. Neither Aerie nor Akita has a hash relation [pin]. Committing
   the salts or the targets **without** proving the hash is unsound: the prover then picks the target, and anyone
   forges by choosing short `s1, s2` and setting `c = s1 + s2·h mod q` [ours, elementary]. Soundness cost: a new
   relation with its own error terms and grinding in the ledger, a new `proofSystemId`, and knowledge extraction
   through a hash circuit, which is the hardest case for a QROM argument (§13 below) [ours, not proved]. It saves the
   40 B a record and adds an unmeasured proof and verify cost; not prototyped.
2. **Salts in a blob, the contract checking only their versioned hash.** The EVM cannot read a blob: it sees only
   `BLOBHASH` and the point-evaluation precompile `0x0a` (EIP-4844, 50,000 gas an opening of one 32-byte field
   element) [paper: EIP-4844]. A 40 B salt spans two elements, so about 100,000 gas a salt through `0x0a`, against
   2,560 gas of calldata at the floor [ours, derived]: 40 times worse. The other route, a KZG opening checked inside
   the proof, needs a BLS12-381 pairing relation. **KZG is not post-quantum**: its binding rests on pairing
   assumptions that Shor's algorithm breaks, so a quantum adversary could open the blob to other salts and the
   aggregate would lose the binding its 128-bit ledger assumes [paper: KZG10 binding under q-SDH; ours: the
   consequence]. Blobs are also pruned after about 18 days, and whether the SCaaS testnet's Clique sealer includes
   type-3 transactions is not documented (its chainspec has Cancun active, `networks/evm.md`; not checked). Not viable.
3. **Salts derived from a short seed or from the message (deterministic salts).** The proof needs no change: the
   salts stay public inputs, and our precompile could expand them before it calls the verifier [ours]. What
   changes is Falcon's security argument, and the facts are:
   - The only ROM proof of Falcon draws a fresh salt on every signing attempt (inside the retry loop), and proves
     unforgeability under that change; Falcon-1024 meets its claimed level, Falcon-512 barely [paper: Fouque,
     Gajland, de Groote, Janneck, Kiltz, *A Closer Look at Falcon*, ePrint 2024/1769].
   - Two calls of Falcon's sampler on the same target, with small floating-point differences between them (for
     example the "dynamic" and "tree" signing paths), output two lattice points whose difference reveals the
     secret key about once in a few thousand calls; the salt is what normally prevents the same target twice
     [paper: Lin, Tibouchi, Yu, Zhang, *Do Not Disturb a Sleeping Falcon*, ePrint 2024/1709].
   - A deterministic Falcon (fixed salt, sampler randomness derived from the key and the message) returns the same
     signature for the same target, so it never gives two preimages; that is Lazar and Peikert's deterministic
     Falcon, used by Algorand with one fixed salt [paper: Lazar, Peikert, *Deterministic Falcon Signatures*, cited
     by `specs/falcon.md` §10.2 [pin]]. A single fault in its PRNG gives two signatures on one input, and the key
     follows by lattice reduction [paper: Bauer, De Santis, *A Differential Fault Attack against Deterministic
     Falcon Signatures*, ePrint 2023/422].
   So a salt chosen by anyone but the signer at signing time needs a derandomized signer, and its unforgeability
   is then an assumption, not covered by 2024/1769 [paper; pin: §10.2 says so of the common salt]. A seed per
   batch saves 40·N − 32 B; a salt from the message saves 40·N, but it fixes one target per key and message for
   ever. A per-signer seed shorter than 40 B lowers the salt's entropy below Falcon's 320 bits; no source read here
   shows a shorter salt is enough. Neither is a mode of the pinned wire: both need our own frame expansion.
4. **One common salt per batch.** This is a mode of the pin [pin]: frame magic `aerie/falcon/v1c`, exactly one
   40-byte salt in the frame, the digest's customization `…/public-records-binding/common-salt`, the mode byte 1
   in the instance, and re-encoding a proof under the other mode fails (`specs/falcon.md` §10.1–10.2,
   `README.md`). The proof system is unchanged, so its soundness and the 128-bit ledger are unchanged [pin]. The
   signer changes: it hashes with the supplied salt, retries at that fixed target, and MUST derive its sampler
   randomness from a dedicated 256-bit secret (independent of the Falcon key), the salt and the message, so a
   repeated request returns the same signature; one key signs with one implementation, version and feature set
   (floating-point bit-identity). The pin states plainly: "Unforgeability under fixed-target retries is an
   assumption of common-salt mode; no attack on it is known" [pin, citing 2024/1769 and Lazar–Peikert]. For us it
   adds a coordination step (the salt is fixed before anyone signs), a derandomization secret beside each
   `fndsa1024` key in `ua-rs`, and a bit-stability requirement on falcon-rs's round-3 signer, none of which exists
   [ours]. CTR-PQZ-0046's claim would carry that assumption. It saves `40·(N − 1)` B.

@@A4@@

### A5. Recursive aggregation

Open research only, no design here: proving the verification of one aggregate (or of several batches under one
`C_keys`) inside another proof, so that one short proof stands for many batches and the calldata and verify rows
no longer grow with N. Nothing in the pin does it, and it would add a new relation with its own soundness ledger.
