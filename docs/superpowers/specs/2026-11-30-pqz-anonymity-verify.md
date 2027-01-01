# PQZ anonymity: L1, verification (the precompile)

**Status:** PQP-0050, PQP-0051 and PQP-0054 BUILT, with the code and tests §8 names (as of 2026-12-13): plan Tasks 27
to 29 at ops 8 to 12 and 14 (`7b06cc0a3`, `0a1a91e0c`, `63299c1b6`) and the [Merkle hash plan](../plans/2026-12-08-pqz-merkle-hash.md)'s
Tasks 0 to 13, which moved the self-test from op 13 to op 15 (owner 2026-12-08) and built the Merkle hash op 13.
PQP-0053 BUILT: the prices are calibrated and installed (the owner's run of 2026-12-13; record
`pqz-core/nethermind/runs/2026-12-13-t13-pool-schedule.md`); the ragequit (op 12) shapes are checked per depositor kind
(owner 2026-12-13; PQP-0053, "After the owner's run").
**UNAUDITED**. Layer L1 of the PQZ anonymity design (owner 2026-12-01: one file
per layer); the overview, [2026-11-30-pqz-anonymity.md](2026-11-30-pqz-anonymity.md), holds the rulings, the verifier
service's duties for the design (§19: PQP-0062, PQP-0063, PQP-0095) and the vectors. Rule ids and section numbers are the
design's, unchanged. PQZ ≠ Zether. The verifier service is a side service beside the node, not part of L1
([ARCH-POS-0039](../../decisions/ARCH-POS-0039.md), owner 2026-12-05).
**Layer order** (owner 2026-12-01, correcting ARCH-POS-0022's list: the mathematics is below the contract): L0 core
→ L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores → L6 CLI and bindings → L7 clients; the node
a side service.

- **Consumes (L0, [core](2026-11-30-pqz-anonymity-core.md)):** `pqz-ffi`'s `verify` per op 8–12 and 14, the self-test op 15 and the dispatch, the
  pool ids, opTags and statement lengths (PQP-0051, PQP-0052, §7.7), the self-test pairs, the vectors (PQP-0119);
  for op 13 (PQP-0054) [PQP-0011](2026-11-30-pqz-anonymity-core.md#PQP-0011)'s reference compression and
  PQP-0054's equivalent optimised compression in `pqzh`'s pool hash, for both matrices (a full-gate path,
  [PQP-0111](2026-11-30-pqz-anonymity-core.md#PQP-0111)).
- **Offers (L2, the [contract](2026-11-30-pqz-anonymity-contract.md)):** on a `PRECOMPILE` token the chain-side
  precompile (`pqz-core/nethermind` through `pqz-ffi`) with ops 8–12 and 14 (PQP-0050), the self-test op 15 and its
  digest (PQP-0051), a price per `(op, id, length)` (PQP-0053), and the Merkle hash op 13 with its four prices (PQP-0054); on an
  `OFFCHAIN` token the verifier service's verdicts
  ([the verifier-service spec](2026-11-30-pqz-verifier-service.md), its own spec under ARCH-POS-0035; what the design needs
  of it: the overview's PQP-0062, PQP-0063), both over L0's verify.
- **Build when:** L0 is merged (owner 2026-12-01, build order (b)).

## 8. The precompile path (BUILT: PQP-0050, PQP-0051, PQP-0054, PQP-0053's prices; SPECIFIED: PQP-0053's ragequit shapes)

**Built:** PQP-0050's ops and pre-checks in `pqz-core/ffi/src/lib.rs` (`verify_input`) over the one dispatch of
`ffi/src/pool.rs` (test `ffi/tests/pool_precompile.rs`), the same answers from `pqz-offchain` (`ffi/offchain/src/lib.rs`;
test `offchain/tests/pool.rs`), and the plugin's entry (`pqz-core/nethermind/Nethermind.Pqz/PqzPrecompile.cs`).
PQP-0051's ids, digest rows and accept limits in `pqz-core/params/sets/gen_set.py` (test `test_gen_set.py`); the self-test (built as op 13; op 15 from the
[Merkle hash plan](../plans/2026-12-08-pqz-merkle-hash.md)'s Task 0) in `ffi/src/selftest.rs` (`pool_digest`; a fault is an error, never cached); the schedule check, the start-up refusals
and the start-up compare in the plugin (`PqzChainSpecEngineParameters.cs`, `PqzPlugin.cs`, `SelfTest.cs`,
`PqzSetIds.cs`; tests `Nethermind.Pqz.Test/SpecTests.cs`, `PqzPrecompileTests.cs`). At ops 8 to 12, 14 and the
self-test: the full gate
on the final core tree and the plugin's library pins (plan Task 28, `0a1a91e0c`); PQP-0053's inputs, the
calibration's pool rows and ceilings (`pool_ceilings.py`, `pool-ceilings.json`) and the untimed `--dry` run at each
pool set (plan Task 29, `63299c1b6`).

**Built by the [Merkle hash plan](../plans/2026-12-08-pqz-merkle-hash.md)** (Tasks 0 to 13; UNAUDITED):

- **The self-test at op 15** and `merkle_kat` in its digest: `pqz-core/ffi/src/selftest.rs`; `gen_set.py` checks
  `merkleKat` and the four answers of the set's `selftest.json` (`test_gen_set.py`, "a pool selftest.json without
  merkleKat: --check fails").
- **PQP-0054's op 13:** `pqz-core/ffi/src/merkle.rs` over the optimised compression `compress_opt` and the `z_i` table
  `empty_subtrees` of `pqz-core/pqzh/ligero/src/pool/hash.rs`. Tests: `pqz-core/pqzh/ligero/tests/pool_hash.rs`
  (`opt_equals_reference_kat`, `opt_equals_reference_random`, `opt_equals_reference_all_q_minus_1`,
  `z_table_matches_recurrence`); `pqz-core/ffi/tests/pool_merkle.rs` (`append_matches_reference_tree`,
  `append_last_index_64_bytes`, `append_input_length_follows_popcount`, `path_matches_root_of`,
  `refuses_wrong_length`, `refuses_pad_byte`, `refuses_matrix_and_mode`, `refuses_noncanonical_each_position`,
  `refusal_hashes_nothing`, `refusal_is_32_zero_bytes`, `result_lengths`, `refused_path_is_32_bytes`,
  `capacity_too_small_writes_nothing`, `max_input_boundary`, `no_pool_set_refuses`).
- **The native boundary:** the counted entry `pqz_precompile_bytes` (`pqz-core/ffi/README.md`, status 5 for a
  capacity below the result).
- **The vectors:** `smartcontracts/vectors/pqz-pool/<set>/merkle-op.json` from the stage `merkle` of
  `pqz-pool-vectors` (`pqz-core/ffi/tests/pool_vectors.rs`, module `merkle_op`), replayed on wasm32
  (`pqz-core/ffi/vectors/replay_wasm.mjs`); the fuzz target `pool_merkle` (`pqz-core/fuzz/targets/pool_merkle.c`).
- **The plugin:** the price selection from the first three bytes, the returned length and the four schedule fields
  with their start-up refusals (`PqzPrecompile.cs`, `PqzChainSpecEngineParameters.cs`). Tests:
  `PqzPrecompileTests.cs` (`MerkleHash_vector_rows_through_plugin`, `MerkleHash_refused_path_returns_32_bytes`,
  `MerkleHash_max_input_boundary`, `MerkleHash_selected_price_good_and_bad_body`,
  `MerkleHash_miss_cases_price_and_no_native_call`, `MinGas_and_selftest_price_ignore_merkle_hash`,
  `Old_selftest_probe_is_a_merkle_input`); `SpecTests.cs` (`Complete_pool_schedule_with_merkle_hash_prices_starts`,
  `One_merkle_hash_price_alone_refused`, `Each_merkle_hash_price_missing_refused`,
  `MerkleHash_price_not_positive_refused`, `MerkleHash_price_at_no_pool_set_refused`,
  `Later_schedule_dropping_a_merkle_hash_price_refused`, `Ordinary_row_naming_merkle_hash_refused`).
- **The gate and the pins:** the full gate at the four sets on `98632295c`
  (`runs/2026-12-13-pqz-gate-all-summary.txt`); the library pins
  (`pqz-core/nethermind/runs/2026-12-13-pins-pool-l1-rereview.txt`).
- **PQP-0053's prices:** op 13 in the calibration's selector and corpus (`Calibrate/`, `corpus.py --pool`; tests
  `Calibrate_pool_dry_13_15`, `MerkleHash_selector_incomplete_writes_nothing`,
  `MerkleHash_price_selection_over_fixed_samples`); the EVM-side bounds before L2
  (`pqz-core/nethermind/pool-evm-bounds/`, the plan's Task 12); the owner's timed run of 2026-12-13
  (`pqz-core/nethermind/runs/2026-12-13-t30-calib.md`); `pool-prices.json` and `pool-ceilings.json` regenerated from
  it (`pool_ceilings.py`, `test_pool_ceilings.py`); the priced pool schedule installed as schedule 1 of
  `pqz-core/nethermind/chain/engine-pqz.json` (test `Installed_schedule_starts_with_pool` in `SpecTests.cs`; record
  `pqz-core/nethermind/runs/2026-12-13-t13-pool-schedule.md`).

**Specified, not built:** a pool token's `initialize` compare (PQP-0002, L2). The schedule is in the tree's
chainspec input only: the live SCaaS testnet takes it at the owner's next reset, and until then its self-test
answers `…00` (PQP-0051).

<a id="PQP-0050"></a>**PQP-0050 — Ops.** The PQZ precompile gains ops 8 `OP_POOL_NOTE_IN`, 9 `OP_POOL_WITHDRAW` (public and
step A), 10 `OP_POOL_WITHDRAW_HIDDEN`, 11 `OP_POOL_NOTE_OUT`, 12 `OP_POOL_RAGEQUIT`, 14
`OP_POOL_LINK` (PQP-0029) and 15 `OP_POOL_SELFTEST` (op 13 until the owner's ruling of 2026-12-08, which gave 13 to
PQP-0054's Merkle hash op: [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change of that day); op 15
takes no statement and no proof and answers its digest ([PQP-0051](#PQP-0051)). For the proof ops 8–12 and 14: input,
output and failure rules as §9.1 there (`…01` valid, `…00` otherwise, never a revert on cryptographic failure).
A fault of the node's own verifier is a node fault, never an invalid-proof verdict (final review B-1): a buffer it
cannot reserve, the circuit cache's provider failing to give the variant's cached circuit, or a node-side cache
mismatch (the cached circuit is not the one the statement's constants-only pass gives). `pqz-ffi` answers status 4
(`PQZ_FFI_NODE_FAULT`, nothing written), `pqz-offchain`'s `verify_offchain` `Err(NodeFault)`; neither answers `…00`. Before
any cryptography it checks the `opTag` belongs to the op, the `proofSystemId` is a pool id it implements, the length is
one of that `(op, opTag)`'s fixed lengths at the set, every field word `< q`, `1 ≤ len(proof) ≤ MAX_PROOF_PQZH` (the outer tier; the verifier's own `max_proof_len` is
the inner, PQP-0052). A pool id serves only ops 8–12 and 14 (op 15 takes no id), and no other id serves them: ops 1–7
refuse a pool id and ops 8–12 and 14 every other id, in the precompile and in `pqz-offchain` alike (review X-16).

<a id="PQP-0051"></a>**PQP-0051 — Ids, the self-test and the schedule check.** **Ids:** per PQZH set and `hashMatrix`, one pool id
generated by `gen_set.py` into `PqzSet` (`PQZH_POOL_ID_MDS`, `PQZH_POOL_ID_P2`): `keccak256("scaas/pqz/pqzh-pool/ligero-
fq<log2q>-n<n>k<k>t<t>-<mds|p2>-keccak256-zk-proven/v1")` at the set's preset. A transcript, relation or layout change
moves it, with new vectors in every client and a full gate. The key chain of the watch-only ruling (owner 2026-12-02; the core's PQP-0011) changes ops 9, 10 and 12 before any release: the first released ids name those relations, with the first vectors and full gate; no statement length moves (§7.7 of the core). **Its digest row** (review P-5, X-8): `gen_set.py` writes an
`id-digests.json` row for each pool label over the set constants, the preset, the variant's generated hash outputs (the
constants label, the round constants, the matrix and `μ`, `R_F`, `R_P`), the depth 32, the layout tag L3, the ordered per-tag statement layout (each field's name, width and offset, §7 of the
core), the pool transcript label `"SCAAS-PQZH-POOL-LIGERO-V1"`, the generated IV words (Codex C-3; a negative: swapping two
equal-width fields or one IV word under the same label refuses), and the `PQZH_ID`
label string whose Fiat–Shamir chain the pool transcript uses (review R2-X-2: a PQZH bump moves the row); a change
under an existing label refuses ("bump the version"), and the hash generator's `--check` runs before `gen_set.py
--check`. **The accept limits** (clarification 2026-12-06, the [L0/L1 plan](../plans/2026-12-02-pqz-anonymity-l0-l1.md)'s controller call 25): the row also covers the
verifier's accept limits, as the PQZL and PQZH rows do since core-l0 F-PQP-3, one rule for every id: `MAX_INPUT` and
the pool proof's maximum, `MAX_PROOF_PQZH` (the outer tier of PQP-0050); a limit changed under an unchanged pool label
refuses as any other parameter. The inner tier, `max_proof_len` per relation, follows from the relation's row count
and stays under the next sentence's process. **A relation change the row cannot see** (Codex L0 C-1; the owner 2026-12-02 removed the per-opTag constraint
fingerprint of controller calls 109, 120–122): the ordered layout and the hash outputs do not move when only a private
wire of a relation does, so the row does not detect it. That case is closed by process: any change to a relation takes a new label and so a new pool id
(the `proofSystemId`), new vectors in every client and the full gate (AGENTS.md "Cryptography"), and the per-opTag
proof vectors (PQP-0119) catch a prover that no longer matches the verifier. Residual, stated: a relation edit made
with a forgotten label bump and consistently regenerated vectors is caught only by review. **`v1`** (controller call
143, replacing call 140; Codex U-14, Fable F10-5): `v1` is the first implementation of the pool relations' proofs,
the O4 key chain included; what exists under it before, on the unmerged `pqz-anonymity-build` branch (the hash rows,
their KATs and the assigned ids), is hash rows, not relation-proof vectors. The process above applies to every
relation edit after that first implementation (the L0/L1 plan's rework entry). At a set without a pool (`n2816-kmax65536`) the pool constants are zero and `PqzSet.HAS_POOL` is false
(review X-9); there op 15 answers `…00`, a schedule holding `poolSelftestGas` is refused at start-up, and the start-up
compare is skipped (review R2-P-3). Adding the pool constants moves `SET_DIGEST` for every PQZ token of the release (`ModuleMismatch`, a
payment request's `setDigest`), which needs no migration while every chain is test-only; op 6's `SELFTEST` does not
move. **`OP_POOL_SELFTEST`** (op 15; reviews A-16, P-2, X-2), in op 6's form (`pq-zero-knowledge.md` §9.1): input
exactly `u8(15) ‖ be4(0)` (five bytes), anything else `0` at the same price; computed at the first call in a process and cached
for its life; output `keccak256(pool_kat ‖ PQZH_POOL_ID_MDS ‖ PQZH_POOL_ID_P2 ‖ u8(mds_valid) ‖ u8(mds_invalid) ‖ u8(p2_valid) ‖ u8(p2_invalid))` with
`pool_kat = keccak256(P_mds(0, 1, …, 15) ‖ P_p2(0, 1, …, 15))` (each permutation's 16 output words as `be8`), the
four results the verify path on the `RAGEQUIT-PUB` `C0` row of the vectors under each pool id (MDS first), valid, and
under the statement with its last byte (the low byte of `amount`) flipped, which keeps it canonical and fails the
binding. It is compared with `PqzSet.POOL_SELFTEST` by a pool token's `initialize` (PQP-0002) and by the plugin at
start-up beside `SelfTest.ExpectedHash`; its price is the schedule's fixed `poolSelftestGas` (its value: PQP-0053).
**With the Merkle hash op** (PQP-0054): the preimage gains `merkle_kat` directly after `pool_kat`, so
`POOL_SELFTEST` moves and `SET_DIGEST` with it, once, before any schedule holds a pool row. **Without the pool
rows** (clarification 2026-12-06, the [L0/L1 plan](../plans/2026-12-02-pqz-anonymity-l0-l1.md)'s controller call 27): under a schedule that does not hold the complete pool row set, which has
no `poolSelftestGas`, op 15 answers `…00` at the precompile's price of any input without a row (the miss of PQP-0054),
and an input within `MAX_INPUT` fails only when out of gas, as the contract layer's PQP-0002 reads it. **The schedule
check** (reviews X-1, P-3): the plugin answers op 15 only when the schedule in force holds a price row for every `(op,
id, stmtLen)` of `pqz-stmt`'s pool length table (PQP-0052, exported by `pqz-ffi`), else `…00`; and at start-up it refuses
(`PQZ-REFUSE`) a schedule, current or later, that holds any pool row or `poolSelftestGas` without the complete row set, a complete set being every exported `(op, id, stmtLen)` row **and** a valid `poolSelftestGas`
(Codex C-4; the negative: the price field alone deleted),
and a schedule later than one that holds the pool rows that does not hold them too (review R2-X-1). **With PQP-0054**
the op's four prices are the chainspec fields `poolAppendMdsGas`, `poolAppendP2Gas`,
`poolPathMdsGas` and `poolPathP2Gas`, outside the `(op, id, stmtLen)` row table, and the check reads two terms. A
schedule **mentions the pool** when it holds any pool proof row, `poolSelftestGas` or any one of the four prices. It is
**complete** when it holds every exported `(op, id, stmtLen)` row, a positive `poolSelftestGas` and all four prices,
each positive. The start-up refusals above apply with "mentions the pool" for "holds any pool row or
`poolSelftestGas`": a schedule that mentions the pool and is not complete; one that mentions it at a set without a pool;
one later than a complete schedule that is not complete itself. Op 13 is reserved: no ordinary `(op, id, stmtLen)` row
names it, and its prices are in neither `MinGas` nor op 15's price (PQP-0053). An ordinary `(op, id, stmtLen)` row
with `op = 13` causes `PQZ-REFUSE` at start-up, even if the schedule is otherwise complete. Negatives, each beside a complete
schedule and a pool-free one as controls: one of the four prices alone (no proof row, no `poolSelftestGas`, no earlier
complete schedule); each of the four missing from an otherwise complete schedule; a price of zero; a price at a set
without a pool; a later schedule that drops one; an ordinary row naming op 13. So a token whose
`initialize` passes op 15 is on a chain that prices every pool proof it will need, and no node takes a later schedule
that drops one. The plugin's start-up id check (`PqzSetIds`) learns the pool ids.

<a id="PQP-0053"></a>**PQP-0053 — Prices, and the exit gate of L1.** One chainspec row per `(op, id, stmtLen)` from the one
calibration of verify per relation (`pool_calib`, on a quiet host, after the builder optimisation). **The calibration
is a mandatory exit gate of L1** (owner 2026-12-01, review P-1): L2 is not built before it; the owner schedules the
timing run (no other timing, and no agent runs it). It measures, per relation, set and pool id, the verify time and the
verifier's peak memory (review U-2; the prover's on wasm32 beside it, PQP-0052), and sets the prices; it then checks each
scheduled price against every eligible shape of its key under plan call 14, using the encoded ABI at padded
`max_proof_len` and the per-shape execution specified below. The historical examples use the spike's argument widths and
execution gas. With `floor = 15,000 + 64·calldata`, a figure has one of three kinds.
**`7825-margin`** (`floor ≤ 2^24 − 1,000,000`): the ceiling, the price up to which the entry fits 2^24 with 1,000,000
of headroom, `2^24 − 1,000,000 − 15,000 − 16·calldata − execution`; at the design set (Cauchy), as pre-Merkle-op spike
figures (historical: the spike's argument widths and execution, the Solidity insert), the public withdraw
7,072,820, the withdraw with the association path 6,796,340, `R_NOTE_IN` 6,759,268 [computed from
`smartcontracts/vectors/pqz-pool/n2304-kmax4096/max-proof-len.json` and the spike's
`runs/2026-11-30-fix-measure.txt`; the earlier ≈ 7.13 M, ≈ 6.88 M and ≈ 6.73 M were the spike's estimates at measured
proof lengths]. **`floor-bound`** (`2^24 − 1,000,000 < floor ≤ 2^24`): the entry has no such ceiling, its calldata
floor alone being inside the headroom; its figure is the floor-binding price, `48·calldata − execution`, the price up
to which its regular gas stays at the floor. That was the merged form at the design set before PQP-0054 and the packed
wire form: 6,318,604 (`U0`) and 6,353,932 (`U1`) [computed, the same sources; historical: `48 × 249,252` and
`48 × 249,988` less the execution with the Solidity insert, 5,645,492], the quantity PQP-0003 gave as ≈ 6.2 M; the current
shapes and figures are below. **`over-cap`** (`floor > 2^24`): no figure, no
price fits; the merged form at `n2560-kmax16384`, two-step there already (PQP-0003). Every other row is in the generated
`pqz-core/nethermind/pool-ceilings.json`; plan Task 29 pins selected shapes' exact ABI bytes, floors and kinds, and
exact figures where the fixture specifies execution. Its coverage check requires every eligible shape under its key.
A price above a `7825-margin` ceiling raises that ceiling to the measured price (owner 2026-12-07): old → new figures in
the commit and a `docs/decisions.md` Change stating the headroom the entry keeps; a price more than 1,000,000 above the
ceiling does not fit 2^24 and goes to the owner with its numbers instead (ARCH-POS-0018). A price above a `floor-bound`
figure is a hard limit, not a ceiling to raise: the entry's regular gas would rise above its calldata floor, which is
already inside the 1,000,000 margin, so the numbers go to the owner (ARCH-POS-0018) and the set's `POOL_MERGED_WITHDRAW`
keeps its value until the owner rules; at or under it the set keeps the merged form (PQP-0003). The headroom the merged
form keeps under 2^24 at the design set is an open owner question (the overview's §18 Q7; owner 2026-12-07: not
accepted, not decided), so the calibration reports each merged shape's headroom at the calibrated price, whatever its
disposition. **Shared lengths**
(reviews P-9, X-10): a row's key carries no opTag, so `pool_calib` emits one row per `(op, id, stmtLen)` at the dearest
variant sharing it: the ragequit's `C0` / `C1` (both payouts), `NOTE-IN`'s `C0` / `C1`, and op 9's `WITHDRAW` `A1` /
`WITHDRAW-COMMIT` `A0` at each `(C, L)` (four pairs). **Op 15's price**, `poolSelftestGas`, is the smallest
gas among the same schedule's proof rows, ops 8–12 and 14 under the set's pool ids (never an op 13 price), fixed and
with no length term, and not a measured time of op 15: the cached answer costs far
less and the first computation in a process, or one after a fault, verifies four pairs, so the price is the order of
one pool verify, the rule of op 6's `selftestGas` (`pq-zero-knowledge.md` §9.1; the plan's controller call 39). Before
the calibration every figure here used the `R_REG` PQZH row,
3,322,000 [estimate].

**After the owner's run** (2026-12-13; BUILT; UNAUDITED; record
`pqz-core/nethermind/runs/2026-12-13-t13-pool-schedule.md`). The pool rows, `poolSelftestGas` and op 13's four prices
are calibrated by the rule over passes ([CTR-PQZ-0011](../../decisions/CTR-PQZ-0011.md#calibration-passes)) and
installed as one schedule at `n2304-kmax4096`: 46 rows of ops 8 to 12 and 14, `poolSelftestGas` 2,439,000 and
`poolAppendMdsGas` 78,000, `poolAppendP2Gas` 90,000, `poolPathMdsGas` 71,000, `poolPathP2Gas` 87,000. The figures of
`n2048-kmax1024` and `n2560-kmax16384` are in `pqz-core/nethermind/pool-prices.json` and the run record; no schedule
holds them. `pool-ceilings.json` is regenerated with the op 13 prices, and each installed price is checked against
every eligible shape of its key. **Dispositions:**

- No price is above a `7825-margin` ceiling: no ceiling is raised and no Change is due.
- No price is above a `floor-bound` figure: `PqzSet.POOL_MERGED_WITHDRAW` keeps its value.
- Resolved shapes: 66 `7825-margin` and 8 `floor-bound` at `n2304-kmax4096` (smallest margin 777,314; 170,200 since
  the measured work below), 74 `7825-margin` at `n2048-kmax1024` (smallest margin 891,272; 479,362 since). `n2560-kmax16384` is a customer set: bytes and kind
  only.
- **Ragequit (op 12), per depositor kind** (owner 2026-12-13; no contract rule changes): `E` takes the depositor's
  authorization per CTR-PQZ-0012 holder kind, the kind's verifier cap from `DeployBase` (the registry's capped call) at
  its own signature bytes; an `msig` at its registered `w`. A hidden ragequit whose kind is over its figure is refused by
  the SDK fit check (`AnonExitUnfit`) and exits by the public ragequit. The entry's own work and the registry's overhead
  around the verifier are **measured** since 2026-12-19 (L2 re-review R2-7, `pool_ceilings.py` `WORK_RAGEQUIT` and
  `AUTH_OVERHEAD`; BUILT; UNAUDITED), the largest of 135 landed ragequits: 585,000 public, 960,000 hidden, 1,145,000
  hidden with the auditor copy, 22,000 around the verifier (the spike's 100,000, 200,000 and 0 before). At
  `n2304-kmax4096`:
  - The public ragequit fits for every single key (smallest margin 728,136, `mldsa87` on the cache; 1,235,136 before)
    and for every `msig` register admits: since the debit bound's retention term (2026-12-20, CTR-UA-0016) register
    admits `w` to 9,274,679, under the dearest shape's 9,621,128, so the owner's accepted band over the figure
    (9,621,129 to 10,195,070 on 2026-12-19, 10,119,901 to 10,195,070 before the measurement) is empty.
  - The hidden ragequit is over its figure for `mldsa65` and `mldsa87` on the cache and `fndsa1024` in Solidity in every
    shape, `mldsa44` on the cache in the two Poseidon2 shapes without the auditor copy, and an `msig` from `w` 4,216,179
    in the dearest shape.
  - The 1,000,000 keeps its value and no longer stands in for work a ragequit's figure leaves out. It covers state no run
    held (a second registry generation's walk, other cold reads), repricing, and an `msig`'s signatures beyond the
    ABI's one slot. On the other entries it also covers what a chain adds to a forge row, the shapes no pin holds and
    a pass shape's populated delivery.
- **The other entries' own work is measured** since 2026-12-19 (L2 re-review R2-10, `pool_ceilings.py` `WORK_ENTRY`;
  BUILT; UNAUDITED) on the forge pins of both figure sets, the largest rounded up to 5,000; since 2026-12-29 the pins
  hold the dearest case under their key (an auditor replaced once, a memo, a salt, a list and a log that are not zero):
  the figures are the record's own and are not repeated here (`pqz-core/nethermind/pool_ceilings.py` `WORK_ENTRY`,
  written out by its tool to `pool-ceilings.json`; each move with its reason in
  [CTR-PQZ-0011](../../decisions/CTR-PQZ-0011.md)'s Changes, the last of 2027-01-01). WITHDRAW-HIDDEN with two legs is
  measured at `n2304-kmax4096` since the Fable review's D-1; the spike's 100,000 for an entry that inserts and 200,000
  for NOTE-OUT and the link stood before. The margins that follow are those of 2026-12-29, before the proof's hash in
  state and the second auditor moved the figures; today's are the record's. No shape moved from fit to over its
  figure; the smallest margin was 170,200 at `n2304-kmax4096` (WITHDRAW-HIDDEN A0C0L0U1 p2, `floor-bound`) and 479,362
  at `n2048-kmax1024` (WITHDRAW A1C0L1U0 p2). Per entry at `n2304-kmax4096`: NOTE-IN 2,879,790, WITHDRAW 688,568,
  WITHDRAW-COMMIT 305,404, WITHDRAW-HIDDEN 170,200, NOTE-OUT 4,508,375, the link 5,572,025.
- The merged form's headroom under 2^24 at the installed prices, 332,904 to 1,057,896 at `n2304-kmax4096`, is
  reported in the record for the overview's §18 Q7, which stays the owner's.
- <a id="PQP-0053-merged-second-auditor"></a>**Change (owner 2026-12-31; owner: yes; BUILT, the room test and the rows'
  pins; UNAUDITED): the merged payout with both auditors keeps about 290,000 gas under 2^24 at `n2304-kmax4096`,
  and that room is accepted.** Old: a merged form inside the 1,000,000 headroom is reported and its headroom is the
  owner's open question. New, for the merged payout of a payment with a second auditor
  ([SAU-0061](2026-12-27-second-auditor.md#SAU-0061-merged-room)): the form stays offered; its dearest row is
  **measured** at 16,482,724 regular gas, 294,492 under 2^24 [computed]; the floor of the room test is 290,000, the
  owner's figure, and a row under it goes back to the owner with its numbers. Ops 18 to 22 have no row in
  `pool-ceilings.json`, so this floor, held by a forge test on the rows' pins, is what guards the form until they
  have one. The headroom of the merged form without a second auditor is not ruled by this: Q7 stays as it is.
**After the Merkle hash op and the packed wire form** (owner 2026-12-07; BUILT: `pool_ceilings.py`, regenerated with the
calibrated op 13 prices 2026-12-13; the figures of this paragraph are the spike's, kept as the pins' arithmetic): the figures above hold the Solidity insert in the `execution` of every entry that
inserts (5,545,492 of 5,645,492 at the design set, Cauchy) and two `be8` `v` legs in every entry that carries an output
ciphertext. Before the calibration checks a price against them, `pool_ceilings` is regenerated per entry and shape
from what the entry does and carries:

- **`execution`:** each tree write the entry makes (the contract layer's
  [§10.1](2026-11-30-pqz-anonymity-contract.md#tree-writes), the table of tree writes) costs its EVM side (an `APPEND`
  at most 247,148, the largest observed regular gas in the `n2304-kmax4096` spike harness, before the op price, with
  the spike's packing and no stored leaf [measured, spike §3]; not a measurement of this layer's insert, so a release
  ceiling takes it only under the bound rule of "The codec before L2 exists" below) plus its mode's price (PQP-0054), in place of the Solidity hashing. Ops 11, 12 and
  14 write no tree, so nothing is subtracted from their `execution` (200,000; the public ragequit 100,000). An entry
  that takes a packed ciphertext (ops 10, 11, 14 and the hidden ragequit) gains the wire codec, not measured.
- **Calldata:** the encoded ABI of each shape a token can submit (the contract layer's §10.1, the ABI bytes) at the
  padded `max_proof_len`, with the packed widths and only the legs present: one `v` without the auditor copy, and one
  in a link whatever its flags read. A row's key is shared by several shapes (op 10's `CREATOR` basic withdraw and its
  pass delivery have one `(op, id, stmtLen)`), and the key keeps **one** scheduled price: the calibration checks that
  price against each eligible shape's figure under that shape's own kind and keeps every shape's disposition. It never
  reduces the shapes to one figure: the lowest figure can carry the other kind's rule.
- **Pins of the regeneration:** a row without an insert (the link), a row with an `APPEND` and a `PATH` (step 2 where
  `poolAssocStep() = 2`), and a one-leg row against an independent byte count (on the spike's 548 B of fields op 10
  Cauchy `U0` is 230,016 + 548 + 13,248 + 96 = 243,908 B, a floor of 15,625,112).

The merged form at the design set (Cauchy) then has both kinds: the basic shapes are `7825-margin` (floors 15,719,320
`U0` and 15,772,568 `U1`, the latter 4,648 under `2^24 − 1,000,000`) and the shapes with a `CREATOR` pass delivery are
`floor-bound` (15,838,104 and 15,891,352, the latter 114,136 over it) [computed]. At the spike's execution (`E` =
100,000 + 247,148 + 88,000 = 435,148, the `APPEND` price at the spike's 88,000, before the codec) the `CREATOR` `U1` key
`(10, Cauchy id, 56,024)` has two figures for the proof call's whole charge: 11,387,676 (basic, `7825-margin`) and
11,472,116 (pass, `floor-bound`). The proof call's length charge on that key (the frame 5 + 56,024 + 230,728 =
286,757 B, 8,962 words) is 26,886, so the figures for its **scheduled** price are 11,360,790 and 11,445,230, each
less the codec [computed]. **Pins of the check**, on that key with that `E` and no codec: the generated figures are exactly 11,360,790 (basic) and 11,445,230 (pass); a scheduled price of 11,350,000 passes both shapes, and is 16,096 over the basic figure with the length charge deducted twice (11,333,904), so a double deduction fails it; a scheduled price of 11,373,114 (a whole charge of
11,400,000) crosses the basic shape's ceiling and not the pass shape's figure, and both dispositions are recorded (the
basic ceiling raised by the rule above; the pass shape at or under its figure); 11,473,114 (11,500,000) crosses both,
with both dispositions recorded (the basic ceiling raised; the pass shape's hard limit to the owner,
`POOL_MERGED_WITHDRAW` unchanged). The 11,373,114 pin is 14,562 under the figure that omits the length charge (11,387,676), so
a check that compares the scheduled price without it passes the basic shape and fails the pin.

**The codec before L2 exists.** Each shape's figure bounds the **scheduled** price `G_op` of its key:
`2^24 − 1,000,000 − 15,000 − 16·B − E` (`7825-margin`) or `48·B − E` (`floor-bound`), with `B` the shape's encoded
calldata and `E` everything else its transaction executes, each counted once: the entry's execution; the proof call's
length charge `3·ceil(len/32)` on the expanded frame `5 + stmtLen + proof` at `max_proof_len` (CTR-PQZ-0010's tariff,
which the plugin adds to `G_op`); every op 13 price; each pool hash the entry computes in Solidity, at its matrix's
bound: `H_6(label)` on step 2 (`NOTE-IN`, every shape) and on both ragequits (`RAGEQUIT-PUB`, `RAGEQUIT-HID`), whose
deposit record holds no label, and, on the stored-node step 2 (`poolAssocStep() = 2`), `H_6(label)` a second time and `H_5` of the association leaf
(the leaf's builder takes the deposit number; review of the L2 build, D-2)
(final review C-2); the codec, gross: the `be8` handling it replaces is in no other item of `E`, so its gas is not
deducted (final review C-3); and on a ragequit the depositor's authorization
(`requireAuthorized`, whose cost depends on the signer's kind and verification path: the spike's 100,000 and 200,000
allowances cover the nullifier and payout work, on a ragequit until 2026-12-19, and its calldata counts only the signature's bytes). The rules above
for a price over its row's figure apply unchanged. The codec is in `E`, and the
contract that runs it is L2's. So L1's exit check uses, for the
codec's gross gas (the `be8` copy counted, final review C-3) and for every other execution cost that replaces a spike figure, a measurement made before L2 or a
conservative upper bound with its justification, recorded with the check: the bounds of
`pqz-core/nethermind/pool-evm-bounds/bounds.json` (the Merkle hash plan's Task 12), and for the depositor's
authorization the kind's verifier cap (`pool_ceilings.py` `DEPOSITOR_KINDS`, owner 2026-12-13). A row without a
defensible bound stays unresolved: it has not passed. L2's build replaces the bound by its own measurement.

<a id="PQP-0054"></a>**PQP-0054 — The Merkle hash op** (BUILT, with the code and tests §8 names; UNAUDITED; owner 2026-12-07,
[ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change of that day; its `APPEND` mode measured in the research spike
`pqz-core/research/pool-insert-spike/RESULTS.md`, research code, UNAUDITED; its `PATH` mode not measured; numbered 13 by the owner
2026-12-08). Op 13 `OP_POOL_MERKLE_HASH` computes the hashes of one update of a depth-32 pool tree with the token's hash: the same
compression `C` as PQP-0011, natively, in place of 32 compressions in Solidity. **It computes hashes only: it reads no
state and writes none; the contract reads every input and writes every result** (the contract layer's PQP-0007). It
verifies no proof, takes no `proofSystemId` and no `opTag`, changes no relation, statement or transcript, and so
moves no pool id. It serves both matrices, Cauchy MDS and Poseidon2, in two modes.

- **Dispatch:** byte 0 equal to 13 selects this form, after the global cap and before any other byte is read as a
  frame ([serialization v1](../../contracts/pq-zero-knowledge.md#serialization), "Precompile input"): op 13 has no
  `be4(L)`, statement or proof.
- **Header**, 32 bytes, both modes: `u8(13) ‖ u8(hashMatrix) ‖ u8(mode) ‖ 25 zero bytes ‖ be4(index)`, the index a
  big-endian `uint32` at byte offsets 28 to 31; `hashMatrix` 0 Cauchy MDS, 1 Poseidon2 (the contract layer's
  PQP-0002); `mode` 0 `APPEND`, 1 `PATH`. A digest is 64 bytes, the 8 `be8` words of the contract layer's PQP-0008 (its `w0 ‖ w1`). The
  spike's own mode byte (lazy or eager output) is measurement only and is not this one.
- **`APPEND`**, the frontier append. **Input**, `96 + 64·popcount(index)` bytes, at most 2,144: the header; the
  leaf; then the frontier node of each level `i` at which bit `i` of `index` is set, in ascending `i`. **Work**,
  always 32 compressions: `cur = leaf`; for `i = 0 … 31`, `cur = C(node_i, cur)` where bit `i` is set and
  `cur = C(cur, z_i)` otherwise, with `z_i` the empty subtree of the matrix (the contract layer's PQP-0007:
  `z_0 = 0^8`, `z_(i+1) = C(z_i, z_i)`). The native code holds that table per set and matrix before it serves any
  priced call, generated or computed once at start-up, never per call, so no call's price carries it; its test checks
  each level against the recurrence computed independently and `z_32` against the hash rows' published empty root.
  The value of `cur` before the
  step at the lowest zero bit of `index` is the node to store. **Output:** the new root, then the node at the lowest
  zero bit of `index`: 128 bytes, or 64 at `index = 2^32 − 1`, which has no zero bit. It returns no other frontier
  node (the lazy rule, PQP-0007).
- **`PATH`**, the root of one leaf's path. **Input**, exactly 2,144 bytes: the header; the leaf; then its 32
  siblings, level 0 first. `index` is the leaf's index: bit `i` says whether the path's node at level `i` is a right
  child. **Work**, always 32 compressions: `cur = leaf`; for `i = 0 … 31`, `cur = C(sibling_i, cur)` where bit `i`
  is set and `cur = C(cur, sibling_i)` otherwise. **Output**, exactly 2,048 bytes: the 32 values of `cur`, the
  path's nodes at levels 1 to 32 in that order; the last is the root. The whole path is returned, not the root
  alone, because both of the contract's uses store nodes of it (the stored-node association tree keeps every node;
  the exclusion on a frontier tree repairs one frontier entry). **One path per call:** the input has one fixed
  length, the output one, and the mode one price. An exclusion that must first check its siblings against a stored
  root makes two calls with the same sibling bytes (PQP-0037); a two-path call would add a second input shape for that
  one use, and the stored-node uses need one path only.
- **Refusals**, both modes, before any hashing, fail closed: a length other than the mode's (for `APPEND`, the one
  `index` gives), a non-zero header pad byte, `hashMatrix > 1`, `mode > 1`, a field word `≥ q` in any digest (the
  bits above the set's `LOG2Q` in a lane are covered by this check). A refusal is the precompile's answer to any
  input it refuses: the call succeeds with one zero word (32 bytes). The 32-byte answer is no valid output length of
  either mode, so the caller tells a refusal from a result by the length alone. The call fails, with no result, in two
  cases only: out of gas, and an input over the global `MAX_INPUT`, which is refused before the op is looked at, as for
  every op. With enough gas, 524,288 B of op 13 input is a refusal (a wrong length) and 524,289 B a failed call.
- **The native boundary** (`pqz-ffi` to the plugin) reports a call's status and the number of bytes it wrote, apart
  from the capacity it was given, and on success the plugin returns exactly those bytes: 32 for a refusal, 64 or 128
  for `APPEND`, 2,048 for `PATH`. A refused `PATH` is therefore 32 bytes to the caller whatever the size of the
  buffer behind it. A capacity below the result's length is the plugin's error, with no partial result. The outcomes
  for an input over `MAX_INPUT`, a caught input panic and a node fault stay apart, as they are
  ([CTR-PQZ-0010](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0010)).
- **Trust in the inputs:** the op checks form only. It cannot know whether a node or a sibling is the tree's. The
  contract supplies each one from its own storage, or proves it against a stored root before it relies on it; the
  contract layer's PQP-0007 says which, per use.
- **Implementation:** the external layer's 16 products are summed unreduced and reduced once per output word (each
  product is below `2^(2·LOG2Q)`, 16 of them below `2^(2·LOG2Q + 4)`, inside 128 bits at every set). The largest sum a
  row reaches is `(q − 1)·Σ_j M[i][j]`: 88, 95 and 104 bits for Cauchy MDS and 49, 53 and 57 bits for Poseidon2 at
  `n2048-kmax1024`, `n2304-kmax4096` and `n2560-kmax16384` [computed from the generated matrices]. Its output
  equals the reference compression of `pqzh`'s pool hash on every vector, at the three sets with a pool; the
  differential test is part of the op's build. It includes, per set and matrix, a compression whose 16 input words
  are all `q − 1`: the external layer applies to those words first, so every row reaches its largest sum.
- **Price:** four fixed prices in the schedule (PQP-0051's fields), one per mode and `hashMatrix`, with no length
  term: each mode always runs 32 compressions, and the input copy at 2,144 bytes (≤ 201 gas) is inside the constant.
  They are priced by PQP-0053's rule from the calibration's p99 of one op call, in the same timing run (the owner's).
  **Calibrated 2026-12-13** (poolAppendMds / poolAppendP2 / poolPathMds / poolPathP2): `n2304-kmax4096` 78,000 /
  90,000 / 71,000 / 87,000 (installed); `n2048-kmax1024` 63,000 / 64,000 / 50,000 / 64,000; `n2560-kmax16384`
  74,000 / 85,000 / 56,000 / 63,000 (`pqz-core/nethermind/pool-prices.json`).
  **The corpus**, per pool set and matrix: valid `APPEND` inputs at an index with 32 set bits (2,144 B in, 64 B out)
  and at one with 31 set bits (2,080 B in, 128 B out), the `APPEND` price taking the larger of the two shapes' p99;
  valid `PATH` inputs (2,144 B in, 2,048 B out) for the `PATH` price. The time is taken through the plugin's call:
  native dispatch, decoding, encoding and the plugin's materialised result included; the caller's EVM memory and
  return-data copy belong to the contract's measurement. Refused inputs are separate controls and never enter a valid
  input's p99; leaving them untimed requires showing that the refusal path, an early rejection of a wrong length
  included, is bounded by the priced work. `APPEND`, spike
  measurements, not prices, at 0.373 M gas per ms [measured, spike §1–§2, host under load 3.5–4.6]:
  `n2304-kmax4096` 88,000 (MDS, 0.235 ms) and 130,000 (Poseidon2, 0.346 ms); `n2048-kmax1024` 79,000 and 103,000;
  `n2560-kmax16384` 83,000 and 98,000. `PATH` [estimate, from the same times: the same 32 compressions, 33 digests
  decoded and 32 encoded where `APPEND` decodes at most 33 and encodes 2]: about `APPEND`'s figure at each set and
  matrix, plus the larger output's encoding, not measured. Poseidon2 is the dearer one natively because both
  matrices are multiplied as dense 16 × 16 here; a structured Poseidon2 product was not built.
- **Which price an input pays** is read from its first three bytes. Under a schedule with the complete pool row set
  (PQP-0051), `u8(13)`, a `hashMatrix ≤ 1` and a `mode ≤ 1` select that fixed price, charged once; the rest of the input
  is checked apart, and a refusal costs the selected price. An input too short to hold the three bytes, an unknown
  matrix or mode, and any op 13 input under a schedule without the complete set are the precompile's existing miss:
  the zero word, no native call, at `MinGas + 3·⌈len/32⌉`. `MinGas` is the smallest gas among the schedule's
  `(op, id, stmtLen)` rows, as today; the four prices here are not among them, so they reprice no other miss.
- **The self-test** (PQP-0051) covers both modes: `merkle_kat = keccak256(append_mds ‖ append_p2 ‖ path_mds ‖
  path_p2)`. Each `append` is the 128-byte output at `index = 5` with the leaf words `0 … 7`, the level-0 node
  words `8 … 15` and the level-2 node words `16 … 23`; each `path` is the 2,048-byte output at `index = 5` with the
  leaf words `0 … 7` and the level-`i` sibling words `8(i + 1) … 8(i + 1) + 7`. It enters op 15's preimage after
  `pool_kat`.
- **The schedule check** (PQP-0051): the four prices belong to the complete pool row set, so a chain that prices any
  pool proof prices the op, and a `PRECOMPILE` pool token whose `initialize` passes op 15 always has both modes. A
  token that does not call the precompile (`OFFCHAIN`) hashes by the Solidity library, the software path of
  [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md), with the same storage (PQP-0007).
- **Homes and gate:** `pqz-ffi`'s precompile entry and the plugin; the optimised compression beside the reference in
  `pqzh`'s pool hash. Both are in the full gate's paths (the core spec's PQP-0111), so the op is built before the gate
  on the final core tree. Vector rows: the overview's
  [PQP-0119](2026-11-30-pqz-anonymity.md#PQP-0119) op 13 row holds the rule, with two sources (its generators,
  checks and readers): `<set>/merkle-op.json` for the fixture-independent rows listed here, and `entries.json` for
  the op 13 calls the token's scripted entries make, whose leaves are entry-bound and exist only after the forge
  fixture. `<set>/merkle-op.json`, per set and matrix, each row with its full input, status, returned length and bytes:
  `APPEND`'s input and output over the sequences
  the spike ran (an empty tree's first 1,000 inserts, a carry across `2^20`, the last three indices); `PATH`'s over
  a fixed sample of 32 leaves of the 1,000-insert tree in its final state, each root equal to `APPEND`'s for that tree:
  the indices 0 and 999, `2^k − 1` and `2^k` for `k = 1 … 9`, and 12 further distinct indices drawn from a fixed seed
  (owner 2026-12-08; the file records the seed); and at `2^32 − 1` on the sparse tree of the last three indices;
  the contract's scenarios as synthetic trees over chosen leaves and siblings, with the inputs the token's logic sends
  in them (the contract layer's PQP-0007 and PQP-0037; no entry-bound leaf; on the op path these run through the tree
  library's test harness, which takes the leaf as an argument, the pattern of the
  [L2 plan's](../plans/2026-12-05-pqz-anonymity-l2.md) Task 5, while an exclusion through the token is a scripted
  `entries.json` row): a
  path from the replacement leaf `0^8`, two adjacent stored-node writes in either order, a frontier repair at `h` = 0, a
  middle `h` and 31, consecutive exclusions, the exclusion at capacity; the all-`q − 1` compressions above as two positive rows per set
  and matrix, both at `index = 1`: `APPEND` with every lane of the leaf and of the sole frontier node (level 0) equal
  to `q − 1`, and `PATH` with the same leaf, the level-0 sibling all `q − 1` and siblings 1 to 31 `0^8`, so
  that each first compression reaches the bound above; their complete native answers, 128 and 2,048 bytes, pinned;
  one negative per refusal and mode, each with its positive control, the `≥ q` refusal at one lane at a time of the
  leaf, the first supplied node and the last supplied node, with the values `q` and `2^64 − 1`, in both modes
  (`APPEND` at an index with several set bits as the control). Through the real plugin and library: the four
  result lengths, a valid `PATH` among them and a refused `PATH` with a 2,048-byte buffer; the two sizes around
  `MAX_INPUT` with the call's success flag and returned length; and gas and result together for a selected price with
  a good and a bad body, a short header, an unknown matrix, an unknown mode and an incomplete schedule. The fuzz
  target: the core spec's PQP-0111. Mutants: a wrong index bit, in each mode; the
  matrix swapped; `APPEND`'s node taken at another zero bit; `PATH`'s left and right swapped at one level; a path
  node returned at the wrong level; the canonical check on the leaf only (killed by a node case); a 64-bit
  accumulator in the external layer (killed by the Cauchy rows; the Poseidon2 sums fit 64 bits, so its rows do not
  kill it).
