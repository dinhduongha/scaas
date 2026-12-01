# PQZ anonymity: the prover layer (`pqz-core` and the precompile)

**Status:** SPECIFIED; nothing built; every relation, hash and statement is **UNAUDITED**. One layer of the PQZ anonymity
design, split by layer (owner 2026-12-01); the overview, [2026-11-30-pqz-anonymity.md](2026-11-30-pqz-anonymity.md),
holds the rulings, the hash and the note (§5, PQP-10 … PQP-12) and the vectors (§15). Rule ids and section numbers are
the design's, unchanged. PQZ ≠ Zether.

- **Consumes (the layer below):** the [contract](2026-11-30-pqz-anonymity-contract.md)'s statements as the token builds
  them (§6's sources, the statement views of PQP-61), its `ctx` structs (PQP-109) and the set's parameters
  (`pqz-core/params/sets/`); the hash generator's Rust outputs (PQP-10).
- **Offers (the layers above):** per op 8–14, `pqz-stmt`'s statement builder from named fields and its canonical
  decoder, `pqz-ffi`'s `prove` and `verify`, `pqz-offchain`'s verify for the verifier service and the node, the pool
  ids and `max_proof_len(relation, set, matrix)` (§10), the precompile's ops (PQP-50); the vectors of PQP-119.
- **Build when:** the contract layer is merged (PQP-107; the contract's proof-carrying tests land with this layer's
  merge, owner 2026-12-01, the overview's §18 Q10).

## 7. Relations and their statements (SPECIFIED)

### 7.1 Common rules

<a id="PQP-40"></a>**PQP-40 — Encoding.** A pool statement is the 192-byte header

| Offset | Word |
|---|---|
| 0 | `opTag` = `keccak256("SCAAS-PQZ-OP-POOL-<NAME>-<flags>-V1")` (PQP-41) |
| 32 | `proofSystemId` = the token's `poolPsid` (PQP-51) |
| 64 | `chainId` |
| 96 | `token` (12 zero bytes ‖ address) |
| 128 | `chainUid` |
| 160 | `ctx` (§6) |

followed by the relation's body: field words as `be8` (every one `< q`, else the precompile and the verifier refuse:
`NonCanonical`), integers `< 2^64` as `be8` (an amount, a fee, an index), polynomial vectors as in
[§5](../../contracts/pq-zero-knowledge.md#5-encodings-shared-by-contract-precompile-and-clients) (`N` coefficients for a
key or `u`, 16 for a `v`). **Every public input is supplied by the token from its state or computed from the entry's
named arguments, never taken as statement bytes from calldata**: the table of each relation names the source. One op per
circuit, a fixed layout per `(op, opTag)`, the pool's own transcript label (PQP-52). Every encryption group proves op 1's
exact norm bounds of the set (`BETA_S`, `BETA_E`, `BETA_2`; review F-11): the recipient's noise budget (`K_MAX`) assumes
them.

<a id="PQP-41"></a>**PQP-41 — Variants.** `<flags>` is `A<0|1>C<0|1>L<0|1>U<0|1>`: association proof, `CREATOR`, auditor
link, auditor copy on a hidden output. A token's options fix its variants; the precompile accepts each `(op, opTag)` with
the statement lengths of §8.

### 7.2 `R_NOTE_IN` (op 8, `NOTE-IN`, flags `C`)

| Body field | Words | Source |
|---|---|---|
| `π` | 6 | state (PQP-6) |
| `label` | 8 | `H_6(π; depositNo)`, computed by the token (`depositNo` fixed at step 1) |
| `c` | 8 | the deposit record's `commitment` (state, bound at step 1 by `pqzAuth` and `R_TX`'s transcript) |
| `cm` | 8 | `n.leaf` (calldata, bound by `ctx`) |
| `pk_pool` | `N` | the sink key (state) |
| `u`, `v_t` | `N`, 16 | `sinkCredit[depositNo]` (state, the step-1 blob) |

Statement: there are short `(r, e1, e2)` (step 1's bounds), digits `d_i ∈ [0, 16)` (`i < 16`) and `(β, p)` with `u = Aᵀr +
e1`, `v_t = pk_poolᵀ r + e2 + Δ·d`, `v = Σ d_i 16^i` in two 32-bit limbs, `β = 0` under `LINEAGE` (a constant), `β ∈ {0,
1}` under `CREATOR`, `c = C_11(p, (β, 0^7); π)` and `cm = H_1(v_lo, v_hi, β, label, p)` (4 permutations, the spike's
count). Binding: the credit binds the digits (Module-SIS for `[Aᵀ | I]` at twice step 1's bounds and `Δ / 2 > ‖e2‖∞`;
research note §9.1), the spec carrying each set's numbers (`n2304-kmax4096`: 33,882 / 105,524 bits, `Δ / 2` 116.9 M
against 64 [computed]); `c` binds `(β, p)` by the tagged compression's collision resistance and hides them by its
pseudorandomness with the secret `p` (hash note §3.3). Layout L3 for `r`, `e1`.

### 7.3 Withdraw, public amount (op 9, `WITHDRAW`, flags `A C L`)

| Body field | Words | Source |
|---|---|---|
| `π` | 6 | state |
| `root` | 8 | `w.root`, checked in the 30-root window |
| `aspRoot` | 8 (`A1`) | `w.aspRoot`, checked in the association window |
| `nf` | 8 | `w.nullifier`, checked unspent |
| `changeLeaf` | 8 | `w.changeLeaf` |
| `vMemo`, `salt` | 2, 2 (`C1`) | `w.vMemo`, `w.salt` (PQP-8) |
| `amount`, `fee` | `be8`, `be8` | `w` |
| `linkCommit`, `feeL` | 8, `be8` (`L1`) | `w` (PQP-36; the ciphertext is the link transaction's, §7.8) |

Statement: there are `nk`, `ρ`, `v`, `β`, `label`, a leaf index `idx < 2^32` (32 committed path bits) and a path such
that, with `a = H_3(nk)`, `p = C_7(a, ρ; π)`, `cm = H_1(v_lo, v_hi, β, label, p)`: `cm` is leaf `idx` under `root`;
`nf = C_10(ρ, nk)` (`C0`) or `H_2(ρ)` (`C1`) in the domain `π` with `idx` added to word 0 (the index from the path
bits); `A1`: `H_5(label)` is a leaf under `aspRoot` (its path bits boolean, as the note path's; review F-10);
`amount + fee + v′ = v` (`L1`: `amount + fee + feeL + v′ = v`) limb-wise, every limb in `[0, 2^32)`, with one carry
`k ∈ [0, m)` for `m` addends on the left (Codex ALL-19: the low sum of `m` limbs is below `m · 2^32`; `m` = 3 merged,
4 public and step A, 5 step A with the link, so `k` takes three bits there), and the high limbs `Σ hi + k = v_hi` exact
in `F_q` (at most `5 · 2^32 + 4 < q` at every set); the change `changeLeaf = H_1(v′_lo, v′_hi, β′, label, C_7(a′, ρ′;
π))`, or **`changeLeaf = 0^8` only with `v′ = 0`** and, under `C1`, `vMemo = 0` (the terminal spend at a full tree,
PQP-7; an is-zero gadget on the public `changeLeaf`, `z` boolean, `z = 1` exactly when `changeLeaf = 0^8`, each limb
`z · v′_lo = z · v′_hi = 0`, under `C1` each memo word `z · vMemo_0 = z · vMemo_1 = 0`, `(1 − z) · (changeLeaf −
H_1(…)) = 0`, ≈ 5–7 gates [estimate]; the Zether anonymity spec's ZAP-69), with `owner2 = a′ = a` and `β′ = 0` under `C0`
(PQP-32) and PQP-33's rule under `C1`; `C1`: the ordinary memo **gated by `1 − z`**, `(1 − z) · (vMemo_j − v′_j −
pad_j) = 0` for `j = 0, 1`, PQP-33's memo with the pad's domain from `salt` (Codex RR-4: ungated, a terminal spend
needed both a zero memo and the pad of a zero change, which differ, so no `CREATOR` terminal exit was provable); `L1`:
`label = H_6(π; n)` with `n < 2^32` and
`linkCommit = C_12(ρ_l, (n, 0^7); π)` (PQP-36). `ctx` binds recipient, amount, relayer, fee, fee recipient, salt,
delivery, `linkCommit`, `feeL`, chain, token and pool.

**Step A** (op 9, `WITHDRAW-COMMIT`): the same, `amount` replaced by `cw` (8 words, from `w.cw`) with `cw = H_4(w_lo,
w_hi, ρ_w)`, plus `feeB` (`be8`) in the conservation `w + fee + feeB + v′ = v` (`L1`: `w + fee + feeB + feeL + v′ = v`).

### 7.4 Merged hidden withdraw (op 10, `WITHDRAW-HIDDEN`, flags `C U`)

The body of §7.3 without `amount`, `aspRoot` and the link (the merged form has neither, PQP-3), plus `pk_R` (`N`, the
recipient's key at `recipientKeyVersion`, current, and the token's scope, from the registry), `pk_a` (`N`, `U1`,
state), `u` (`N`), `v_R` (16), `v_a` (16, `U1`) from `out`. Statement: §7.3 with `w` hidden: digits `d_i < 16` forming
`w`'s limbs in the conservation, and `u = Aᵀr + e1`, `v_R = pk_Rᵀ r + e2_R + Δ·d`, `v_a = pk_aᵀ r + e2_a + Δ·d` with one
short `(r, e1)` at op 1's bounds (CTR-PQZ-04's shared randomness, two legs as op 1). Layout L3.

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

Statement: there is an opening `(v, β, a, ρ)` and, under `C0`, `nk` with `a = H_3(nk)`, such that `cm = H_1(v_lo, v_hi,
β, label, C_7(a, ρ; π))` and `nf` is the note's nullifier at `idx` (`C0`: `C_10(ρ, nk)`, `C1`: `H_2(ρ)`); the payout is
`v` in public, or `v`'s digits encrypted as §7.4 at op 1's bounds. The depositor is bound by the statement and by
`poolAuth`.

### 7.7 Statement lengths

With `N` = 2,048 / 2,304 / 2,560 (the set's ring dimension) and `+64` for `A1`, `+32` for `C1` (the memo and the
salt), `+72` for `L1` (`linkCommit`, `feeL`; the link's own statement, §7.8, is `432 + 16N`): `R_NOTE_IN` `560 + 16N`; withdraw `448`;
step A `512`; merged hidden `568 + 16N` (`U0`) / `696 + 24N` (`U1`); `R_NOTE_OUT` `432 + 16N` / `560 + 24N`; ragequit
public `480`, hidden `600 + 16N` / `728 + 24N` (bytes, from the tables above). At `n2304-kmax4096` the largest input
(merged, `U1 C1`) is 56,024 B of statement and ≈ 227 KB of proof, under `MAX_INPUT` 524,288 and `MAX_PROOF_PQZH`
327,680. The generated lengths are pinned in the vectors (§15).

### 7.8 The link (op 14, `LINK`, no flags)

Body: `π` (state), `linkCommit` (8, the link record), `pk_a` (`N`, state), `u_l` (`N`), `v_l` (16) (`link`, bound by
`linkHash` in `ctx` = `hashStruct(PqzPoolLinkOpen)`). Statement: there are `n`, `ρ_l`, digits `d_i < 16` with `d_8 … d_15
= 0` and `n = Σ d_i 16^i`, and `(r_l, e1_l, e2_l)` at op 1's bounds with `linkCommit = C_12(ρ_l, (n, 0^7); π)`, `u_l =
Aᵀr_l + e1_l`, `v_l = pk_aᵀ r_l + e2_l + Δ·d` (one leg). Layout L3. The shape of `R_NOTE_OUT` `U0` with `C_12` in
place of `H_4`.

## 8. The precompile path (SPECIFIED)

<a id="PQP-50"></a>**PQP-50 — Ops.** The PQZ precompile gains ops 8 `OP_POOL_NOTE_IN`, 9 `OP_POOL_WITHDRAW` (public and
step A), 10 `OP_POOL_WITHDRAW_HIDDEN`, 11 `OP_POOL_NOTE_OUT`, 12 `OP_POOL_RAGEQUIT`, 13 `OP_POOL_SELFTEST` and 14
`OP_POOL_LINK` (PQP-29); input,
output and failure rules as §9.1 there (`…01` valid, `…00` otherwise, never a revert on cryptographic failure). Before
any cryptography it checks the `opTag` belongs to the op, the `proofSystemId` is a pool id it implements, the length is
one of that `(op, opTag)`'s fixed lengths at the set, every field word `< q`, `1 ≤ len(proof) ≤ MAX_PROOF_PQZH`.

<a id="PQP-51"></a>**PQP-51 — Ids and the self-test.** Per PQZH set and `hashMatrix`, one pool id generated by
`gen_set.py` into `PqzSet` (`PQZH_POOL_ID_MDS`, `PQZH_POOL_ID_P2`): `keccak256("scaas/pqz/pqzh-pool/ligero-fq<log2q>-
n<n>k<k>t<t>-<mds|p2>-keccak256-zk-proven/v1")` at the set's preset. A transcript, relation or layout change moves it,
with new vectors in every client and a full gate. **`OP_POOL_SELFTEST`** (review A-16) returns its own digest over one
valid and one invalid compiled-in public-ragequit pair per pool id (the smallest relation, ≈ 165 KB at the design set,
proves the pool circuits are present as well as the merged one would), compared with `PqzSet.POOL_SELFTEST`; the PQZ
self-test's digest (op 6, `pq-zero-knowledge.md` §9.1) and `PqzSet.SELFTEST` do not move, so a PQZ token without the property is unaffected. A pool token's
`initialize` (PQP-2) calls op 13 and refuses a chain whose precompile lacks the relations before any value can enter a
sink. The Nethermind plugin's start-up id check (`PqzSetIds`) learns the pool ids.

<a id="PQP-52"></a>**PQP-52 — `pqz-stmt` and `pqz-ffi` additions.** `pqz-stmt`: the op and opTag constants, the
per-set length table of §7.7, the canonical decoder (field words `< q`, digests, the `ctx` word opaque), bounded by
length (no recursion). `pqzh`: the pool circuit builder from the statement alone (the spike's `Rel` / `build`: the
verifier builds its circuit from the statement, depth fixed at 32), layout L3 only in release builds (L0–L2 stay
measurement options behind a feature), the transcript `keccak256("SCAAS-PQZH-POOL-LIGERO-V1" ‖ u8(op) ‖ be32(len) ‖
stmt)` then PQZH Ligero v1's chain, prover randomness from fresh OS randomness hedged as PQZH's (a fixed seed only under
`test-hooks`), fallible buffers as `pqzh_ligero::try_verify`. `pqz-ffi`: dispatch of ops 8–14 to `pqzh`, `prove` for the
SDK, the self-test pairs; the precompile's fault rules apply unchanged. Every addition is in a full-gate path: the release
runs the full gate at every PQZH set, a fuzz target per op, and an AI audit round (ARCH-POS-14); on `scaas-mainnet` only
after the production gates.

<a id="PQP-53"></a>**PQP-53 — Prices.** One chainspec row per `(op, id, stmtLen)` from the one calibration of verify
per relation (`pool_calib`, on a quiet host, after the builder optimisation; owner rule: no other timing). Where two
variants share a length (the ragequit's `C0` / `C1`), the row is the dearer variant's (review A-16). Until then every
figure here uses the `R_REG` PQZH row, 3,322,000 [estimate].

## 25. Implementation homes, vectors and gate steps (SPECIFIED)

<a id="PQP-111"></a>**PQP-111 — Where each relation lives, what pins it, which gate steps run.** §7 defines the relations;
this rule changes none of them and names their homes.

| Relation or part | Statement: builder, decoder, lengths | Circuit and prover | Verify dispatch | On chain | Vector rows (PQP-119) |
|---|---|---|---|---|---|
| the hash (PQP-10, PQP-11) | — | `pqzh`'s pool hash, from the generator's Rust output | — | the Solidity hash libraries (contract layer) | the hash rows |
| op 8 `R_NOTE_IN` (§7.2) | `pqz-stmt` | `pqzh`'s pool circuit builder (PQP-52), layout L3 | `pqz-ffi`, `pqz-offchain` | the precompile through `pqz-ffi` (`pqz-core/nethermind`) | its statements, proofs, `max_proof_len` |
| op 9 public withdraw and step A (§7.3) | `pqz-stmt` | the same builder, flags `A C L` | the same | the same | the same, per variant |
| op 10 merged hidden withdraw (§7.4) | `pqz-stmt` | the same, `C U` | the same | the same | the same |
| op 11 `R_NOTE_OUT`, step B (§7.5) | `pqz-stmt` | the same, `U` | the same | the same | the same |
| op 12 ragequit, `PUB` and `HID` (§7.6) | `pqz-stmt` | the same, `C U` | the same | the same | the same |
| op 13 self-test (PQP-51) | — | compiled-in pairs per pool id | `pqz-ffi` | the precompile | the pairs and their digest |
| op 14 the link (§7.8) | `pqz-stmt` | the same builder | the same | the same | the same |
| step 1, op 1 to the sink (PQP-20) | op 1's builders; the folded `memoHash` word computed by `pqz-stmt`'s builder and `pqz_kat.py` as the token computes it | op 1's relation per class (`R_TX`, `R_TX0`, `R_TXS`, PQZH op 1), unchanged | unchanged | unchanged | op 1's statement rows per class with the fold |

Every statement a client proves over is built by `pqz-stmt` from named fields (a wallet never calls a statement view
with its own values, PQP-92); the views serve the verifier, the node and the tests, which compare them with the builder
byte for byte. **Gate:** every change to `pqzh`, `stmt` or `ffi/src` for these ops runs the full gate (`pqz-gate.yml`,
every step at the four sets, [ARCH-POS-26](../../decisions.md#ARCH-POS-26)), the pool's rows at the three sets that
have a pool, once, on the final core tree (AGENTS.md). The steps it adds beside `kat … fuzz` of `gate.sh`: the hash
generator's `--check`; the pool rows of the `vectors` step (statements, proofs, `max_proof_len`, the self-test digest)
and of `pqz_kat.py --check`; one fuzz target per op 8–14 in `fuzz`; the Nethermind plugin's start-up id check
(`PqzSetIds`). The gate scripts' relation counts gain the seven ops in the same edit, before the run. Code compiled only
under `test-hooks` (the fixed prover seed) runs its affected steps only. The release then takes an AI audit round
([ARCH-POS-14](../../decisions.md#ARCH-POS-14)), PQP-52.
