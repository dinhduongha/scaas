> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# Pool tree insert as one batched precompile op: native time, price, EVM side, ops 9 and 10 (2026-12-07)

Research code, UNAUDITED, never linked by a product crate. Owner-approved measurement of 2026-12-07; input:
`scratchpad/pool-gas-codex-20261207-1229/SYNTHESIS.md` (proposed order, item 1) and its two Codex reports. Nothing in
`pqzl`, `pqzh/ligero/src`, `stmt`, `ffi/src`, a set's parameters or `smartcontracts/evm` changed: the crate calls
pqzh-ligero's `pool::compress` (the same hash, PQP-0010), and the forge project imports the pool-spike harness
(`smartcontracts/evm/test/research/pool/`) unchanged.

| File | What |
|---|---|
| [`src/main.rs`](src/main.rs) | the op (`insert_op`), its input/output shape (module doc), `vectors` (the forge test's records), `bench` (native time), unit tests |
| [`sol/InsertSpike.t.sol`](sol/InsertSpike.t.sol) | `insertLazy` (Solidity hash, lazy writes), `insertPre` / `insertPreEager` (the op path), beside the harness's `insert`; the differential test |
| [`entry.py`](entry.py) | ops 9 and 10 with the insert replaced (`../pool-ring-spike/gas.py`'s formula and rows) |
| [`mutants.py`](mutants.py) | the three mutants (through `scripts/mutant_guard.py`) |
| `foundry.toml` | the spike's forge project: the main project's settings (Amsterdam, solc 0.8.38, `isolate = true`, optimizer 200) |

## 0. The op as built

The contract keeps today's storage (PoolTreeBase: `nextIndex`, `rootIndex`, `filled[32]` and `roots[30]`, each
digest packed in two slots). It refuses index 2^32 itself (`TreeFull`) and refuses a leaf word ≥ q before packing it.
It then sends the op:

- **Input**, 96 + 64·popcount(index) B, at most 2,144 B:
  - a header word: op byte, `hashMatrix`, mode (spike only: lazy or eager), the index as a u32;
  - the leaf, packed (64 B);
  - the stored `filled[i]` for each set bit i of the index, ascending (64 B each).
- **Output**: the new root (64 B), then the frontier node(s) to store:
  - lazy: only the node at the lowest zero bit of the index (none at index 2^32 − 1);
  - eager: every zero-bit node, which is what today's Solidity writes.

The contract writes the returned node(s) and the root ring. The op computes 32 compressions plus decoding and
encoding. It refuses a wrong length, a nonzero pad byte, an unknown matrix, op or mode, a word ≥ q, and a nonzero
unused bit. Every refusal has a positive control in the unit test `refuses_noncanonical`.

Two implementations of the same permutation are timed:
- `ref` is pqzh-ligero's `pool::compress`. It reduces every product.
- `opt` sums the external matrix's 16 products in a u128 and reduces once. Products are < 2^(2·LOG2Q) ≤ 2^100, so 16
  of them stay below 2^104.

`opt` equals `ref` on every op call of the vectors, 2 × 1,013 inserts × 2 modes.

## 1. Native time of one full insert (op call: decode + 32 compressions + encode)

- Build: release with fat LTO, `codegen-units = 1`.
- Run: single thread, through `scripts/capped`; 2,000 calls per batch, 100 warm-up calls first.
- Inputs: random index, random frontier and leaf, lazy mode. The compression count is always 32.
- Load: each batch starts only when the 1-minute load is < 6 (`bench` refuses otherwise). The load at the start of
  every batch was 3.50–4.59.
- Repeats: n2304 ran twice, 6 batches per row; n2048 and n2560 ran once, 3 batches each.

The table gives µs: the p50 range over batches, the p99 range, and the largest batch p99, which is the value priced.

| Set | impl | matrix | p50 | p99 | p99 priced | load at batch start |
|---|---|---|---|---|---|---|
| **n2304-kmax4096** | ref | mds | 278–282 | 383–575 | **575** | 3.50–4.24 |
| **n2304-kmax4096** | ref | p2 | 361–380 | 504–718 | **718** | 3.50–4.24 |
| **n2304-kmax4096** | opt | mds | 142–143 | 196–235 | **235** | 3.50–4.24 |
| **n2304-kmax4096** | opt | p2 | 173–174 | 237–346 | **346** | 3.50–4.24 |
| n2048-kmax1024 | ref | mds | 273 | 409–459 | 459 | 4.38–4.59 |
| n2048-kmax1024 | ref | p2 | 358–369 | 663–671 | 671 | 4.38 |
| n2048-kmax1024 | opt | mds | 136–140 | 191–210 | 210 | 4.38 |
| n2048-kmax1024 | opt | p2 | 168–169 | 239–275 | 275 | 4.38 |
| n2560-kmax16384 | ref | mds | 283 | 422–536 | 536 | 4.19 |
| n2560-kmax16384 | ref | p2 | 364 | 539–548 | 548 | 4.19 |
| n2560-kmax16384 | opt | mds | 146 | 205–220 | 220 | 4.19–4.26 |
| n2560-kmax16384 | opt | p2 | 177–178 | 245–261 | 261 | 4.26 |

Why p2 is slower natively:
- Both implementations multiply p2 by the dense 16 × 16 matrix, as pqzh-ligero does.
- So p2's 14 full rounds cost more than mds's 10.
- A structured `circ(2M4, M4, M4, M4)` product would reverse that. It was not built.

At n2304, `opt` takes about 4.5 µs per compression at p50 (mds).

## 2. Its precompile price [estimate]

The PQZ precompile's rule, at the calibration's 0.373 M gas per ms:

`price = 1000·⌈373·p99_ms⌉ + 3·⌈len/32⌉`

The second term is the per-byte input copy: at most 3·67 = **201 gas** for the 2,144 B maximum. The output copy is the
caller's RETURNDATACOPY, measured in the call segment of §3: 64–128 B lazy.

| n2304 | p99 → price | p50 → price |
|---|---|---|
| ref mds | 0.575 ms → **215,000** (+ ≤ 201) | 0.282 ms → 106,000 |
| ref p2 | 0.718 ms → **268,000** | 0.380 ms → 142,000 |
| opt mds | 0.235 ms → **88,000** | 0.143 ms → 54,000 |
| opt p2 | 0.346 ms → **130,000** | 0.174 ms → 65,000 |

At the other sets, at p99:
- n2048 mds: 172,000 (ref) / 79,000 (opt);
- n2560 mds: 200,000 (ref) / 83,000 (opt).

## 3. The EVM side of calling it (forge, n2304) [measured]

How it was measured:
- **The mock.** `vm.mockCall` stands in for the precompile at `0x…5caa0f01` and returns the Rust op's bytes for
  exactly the Rust op's input.
- **The mock costs nothing inside.** `test_callCost` sends the same 2,144 B input to three callees. A cold account
  whose code is STOP costs 3,629. The cold mock costs 3,701, which is the 3,629 plus 64 B of returndata. Warm, the
  same calls cost 495 and 577.
- **A warm precompile.** A precompile the node keeps warm therefore costs **3,124 less**. Whether Nethermind's plugin
  address is warm (EIP-2929's precompile set) is not verified here.
- **Regular gas** is `vm.lastCallGas().gasTotalUsed` of the whole isolated insert transaction: intrinsic, calldata and
  execution. That is the same figure the ceilings take for today's insert.
- **State gas** is `gasStateUsed`, kept apart (ARCH-POS-0033).
- **Segments** are `gasleft()` deltas inside `_pre`. Such a delta includes any state gas drawn in it; the regular part
  is given below. The last column, "rest", is intrinsic, calldata, dispatch, ABI and return.

The op path with lazy writes, cold mock. Both matrices give the same figures to within 12 gas: only the header's matrix
byte differs.

| Index (set bits) | regular | state | leaf check + pack | encode (frontier SLOADs) | STATICCALL | decode + node write | root ring + counters | rest |
|---|---|---|---|---|---|---|---|---|
| 0, first insert (0) | **103,204** | 587,520 | 6,297 | 2,919 | 3,307 | 25,306 (+195,840 state) | 47,050 (+391,680 state) | 18,325 |
| 999 (8) | 140,976 | 0 | 6,297 | 39,905 | 3,404 | 26,026 | 47,050 | 18,294 |
| 2^20 − 1 (20) | 200,738 | 0 | 6,297 | 95,387 | 3,558 | 30,140 | 47,050 | 18,306 |
| **2^32 − 3 (31): the largest** | **247,148** | 0 | 6,297 | 146,246 | 3,707 | 25,542 | 47,050 | 18,306 |
| 2^32 − 1 (32, no node write) | 226,851 | 0 | 6,297 | 150,870 | 3,715 | 625 | 47,050 | 18,294 |

The regular gas grows with the index's set bits: 2 cold SLOADs per set bit, about 2.4 k each with the loop. Its
largest value over the run is **247,148**: an index with 31 set bits and one node write. With a warm precompile it is
244,024.

Today's whole Solidity insert, the same transaction measured in the same contract:
- **5,545,534** (mds) / **3,988,498** (p2) regular, at index 0, its largest, plus 6,658,560 state.
- The pool spike's own harness measured 5,545,492 / 3,988,468. The extra 42 / 30 gas here is this contract's larger
  dispatcher.

The op path **saves 5.30 M (mds) / 3.74 M (p2) regular before its price**, worst case against worst case. With the
price at p99 it saves:

| Matrix | ref | opt |
|---|---|---|
| mds | 5.08 M | 5.21 M |
| p2 | 3.47 M | 3.61 M |

Codex's scenario budgeted 0.20 M for the 32 compressions and kept 0.99 M of residual. Measured, the whole insert
(storage included) costs 0.25 M on the EVM plus 0.09–0.27 M of op price.

## 4. Ops 9 and 10 at n2304 [estimate]

[`entry.py`](entry.py) (`target/logs/entry.txt`) takes gas.py's formula and pool-ceilings.json's calldata and
execution, with the insert part replaced:

`execution' = execution − today's insert (5,545,534 / 3,988,498) + the op path's largest (247,148) + price(p99)`

It uses spike C's verify p99 (`../pool-ring-spike/RESULTS.md` §6, "C + Csr + options"):

| Op | mds | p2 |
|---|---|---|
| 9 | 21.6 ms | 25.3 ms |
| 10 | 24.6 ms | 28.1 ms |

The rows below use the cold call. The warm call lowers regular gas by 3,124 and changes no entry, because every row is
floor-bound.

| Op, row | matrix | today's entry | op path, ref: regular / floor | op path, opt: regular / floor | entry | vs 2^24 | vs 2^24 − 1 M |
|---|---|---|---|---|---|---|---|
| 9 WITHDRAW-COMMIT A1C1L1U0 | mds | 17,072,492 | 11,989,301 / 13,435,800 | 11,862,301 / 13,435,800 | **13,435,800** | −3,341,416 | **−2,341,416: margin kept** |
| 9 WITHDRAW-COMMIT A1C1L1U0 | p2 | 17,102,928 | 13,629,773 / 14,265,240 | 13,491,773 / 14,265,240 | **14,265,240** | −2,511,976 | **−1,511,976: margin kept** |
| 10 WITHDRAW-HIDDEN A0C1L0U1 | mds | 18,836,100 | 13,752,909 / 16,014,232 | 13,625,909 / 16,014,232 | **16,014,232** | −762,984: fits | **+237,016: over** |
| 10 WITHDRAW-HIDDEN A0C1L0U1 | p2 | 18,722,816 | 15,249,661 / 16,567,192 | 15,111,661 / 16,567,192 | **16,567,192** | −210,024: fits | **+789,976: over** |

All four rows become **floor-bound**: the calldata floor `15,000 + 64·calldata` decides them, and the op's price and
implementation no longer move the entry.

How far below the floor the regular side sits (ref; opt has 0.13–0.14 M more):

| Op, matrix | regular headroom | verify-p99 equivalent |
|---|---|---|
| 9 mds | 1.45 M | 3.9 ms |
| 9 p2 | 0.64 M | 1.7 ms |
| 10 mds | 2.26 M | 6.1 ms |
| 10 p2 | 1.32 M | 3.5 ms |

Op 10 reaches the margin only with fewer bytes:
- mds needs 3,704 B less;
- p2 needs 12,344 B less.
- That is SYNTHESIS item 2: ciphertext or proof packing.
- These figures agree with the Codex reports' 16.01 / 16.57 M.

**Without the op**, ARCH-POS-0018's software path applies: the Solidity hash with lazy writes (§5), whose largest
regular is 4,893,409 (mds) / 3,336,385 (p2).

| Op, matrix | entry | vs 2^24 | vs 2^24 − 1 M |
|---|---|---|---|
| 9 mds | 16,420,367 | −356,849: fits | +643,151 |
| 9 p2 | 16,450,815 | −326,401: fits | +673,599 |
| 10 mds | 18,183,975 | **+1.41 M: over** | |
| 10 p2 | 18,070,703 | **+1.29 M: over** | |

So on a chain without the op, lazy writes alone bring op 9 under the cap. Op 10 stays over the cap there; per the
contract spec, such a chain takes the two-step path.

## 5. Frontier writes only where read [measured]

For a sequential append, a node stored at a zero bit is read again only once the subtree below it is complete. That
happens after the insert where every lower bit of the index is 1. So only the node at the **lowest zero bit** of the
index ever needs storing; the other zero-bit nodes are overwritten before anything reads them.

Slots written per insert (two per digest):

| Rule | frontier | root | `nextIndex` + `rootIndex` |
|---|---|---|---|
| today | 2 × (zero bits of the index) | 2 | 2 |
| lazy | 2 (0 at index 2^32 − 1) | 2 | 2 |

The table is n2304 mds, regular + state; p2 differs only in the hash's share.

| Index (zero bits) | slots today / lazy | Solidity: today | Solidity: lazy | saved | op path: eager | op path: lazy | saved |
|---|---|---|---|---|---|---|---|
| 0 (32) | 68 / 6 | 5,545,534 + 6,658,560 | 4,690,878 + 587,520 | **854,656 + 6,071,040** | 868,194 + 6,658,560 | 103,204 + 587,520 | **764,990 + 6,071,040** |
| 999 (24) | 52 / 6 | 5,379,350 | 4,745,294 | **634,056** | 709,734 | 140,976 | **568,758** |
| 2^20 − 1 (12) | 28 / 6 | 5,127,697 | 4,824,515 | 303,182 | 472,105 | 200,738 | 271,367 |
| 2^32 − 3 (1) | 6 / 6 | 4,893,320 | 4,893,409 | −89 | 247,217 | 247,148 | 69 |

State gas:
- Each fresh slot costs 97,920 (64 × CPSB).
- Today the first insert allocates all 64 frontier slots: 6.27 M.
- Lazy allocates a level's two slots when it is first written, at index 2^t − 1. A pool of N leaves therefore allocates
  2·⌈log2(N + 1)⌉ frontier slots instead of 64. Insert 1 saves **6,071,040** (62 slots), and any pool below 2^31
  leaves saves part of that for good.
- State gas is outside EIP-7825's 2^24 cap, but it counts against the block (ARCH-POS-0033).

Regular gas:
- This also saves regular gas, which the Codex reports left unmeasured.
- Each avoided node is two SSTOREs to an existing slot with a new value: **about 24.7 k regular**, or 12.4 k per slot
  under this forge's Amsterdam pricing.
- At index 999 that is 0.57–0.63 M per insert, and it falls toward 0 as the index fills up.
- The extra 89 gas at index 2^32 − 3 is the lazy loop's flag.

## 6. Correctness [measured]

The forge differential test `test_differential` runs per matrix, `InsertSpikeN2304` and `InsertSpikeN2304P2`, over
1,016 records from the Rust vectors.

What the records cover:
- the empty tree: 1,000 sequential random leaves from index 0, starting on a fresh contract;
- a state set to index 2^20 − 5 with a random canonical frontier, then 10 inserts across the 2^20 carry;
- a state set to 2^32 − 3, then 3 inserts up to the last leaf (2^32 − 1);
- then `TreeFull` on all four paths.

That is **1,013 inserts** per matrix.

What the test asserts after every insert:
- All four paths (today, lazy Solidity, op lazy, op eager) hold the **byte-identical packed root**, at slots
  `66 + 2·rootIndex`, equal to the op's. They also hold the same `nextIndex`.
- The eager op path's 64 frontier slots equal today's.
- The lazy op path's 64 slots equal the lazy Solidity path's. That is the software path the proposal keeps, and it is
  byte-identical.
- The lazy paths equal today's in every slot that a later insert reads, the set bits of the next index.

Checks in Rust:
- `vectors` asserts the op's root equals pqzh-ligero's `pool::Tree` after each of the 1,000 sequential inserts.
- It also asserts that `opt` equals `ref`, that the lazy node equals the eager node at the lowest zero bit, and that
  the lazy and eager roots are the same.
- The unit tests are `op_matches_tree` (40 inserts × 2 matrices, eager) and `refuses_noncanonical`. They pass at all
  three sets.
- `test_preRefusesNonCanonicalLeaf` shows the contract refusing leaf word = q before the call, with q − 1 as the
  control.

Results:
- The forge suites passed 3/3 + 3/3 at n2304: `forge-n2304.log`, about 25 s and 33 s.
- `mutants.py` killed **3 of 3**. Each mutant ran through `scripts/mutant_guard.py`, after a green baseline, with the
  Tree check off (`NO_TREE_CHECK=1`) so the forge comparison is what fails:

| Mutant | Killed by |
|---|---|
| op: wrong index bit (level i reads bit i xor 1) | forge: `root word 0` differs |
| contract: the returned frontier node not written | forge: `eager frontier = today's` |
| op: `hashMatrix` swapped | forge: `root word 0` differs |

## 7. What a spec must settle

1. **Op shape**, as built in §0.
   - Input: header (op, `hashMatrix`, u32 index), leaf, the stored nodes at the index's set bits.
   - Output: root plus the lowest-zero-bit node.
   - The digests travel in the **contract's packed storage form**: two words, `256/LOG2Q` field words in the first. So
     the op's byte format is tied to that packing per set, and a spec must fix both together.
   - Alternative: 8 × 32-byte words per digest. That is 4× the bytes (8 KB worst) and needs a pack or unpack loop per
     node in Solidity. It was not measured.
   - The spike's mode byte (eager) is measurement only. The proposal is lazy.
2. **Checks the contract must keep.**
   - Every leaf word < q before packing: a word ≥ 2^LOG2Q spills into its neighbour and gives a packed leaf the op
     cannot tell from an honest one. Tested, with a control.
   - `TreeFull` at `nextIndex = 2^32` before the call: the op takes a u32.
   - The frontier sent is read from the contract's own storage, never from calldata.
   - The call must succeed with the exact output length, 64 or 128 B.
   - The op itself refuses a word ≥ q, a nonzero unused bit, a wrong length and unknown bytes. The contract need not
     re-check the op's output.
3. **Lazy writes change what the stored frontier means.**
   - The entries at zero bits of `nextIndex` are stale.
   - Every reader of the frontier must use only the set-bit entries: a view, a wallet resuming with `Tree::at`, the
     op. `Tree::at` already does.
   - The software path must use the same lazy rule, so storage is byte-identical with or without the op.
   - This applies only to the sequential note tree. The association tree's stored paths are another matter.
4. **The call's account access.** Cold, the call costs 3,124 more than warm. Whether the node keeps `0x…5caa0f01`
   warm is open. It changes no entry here, because the rows are floor-bound.
5. **The op's price row.**
   - The op always does 32 compressions, so it needs one row per (set, matrix), not one per index.
   - The ref and opt implementations differ by 2–2.5×: 215 k against 88 k at n2304 mds.
   - Either price is hidden under the floor for ops 9 and 10. It still matters for op 8 and every other insert, which
     this spike did not recompute.
6. **Not measured.**
   - The EVM side at n2048 and n2560. The same slot counts apply there; only the packing differs.
   - A structured p2 matrix natively.
   - The real Nethermind call and copy cost.

## 8. Rerun

From this directory; `scripts/capped` is `../../../scripts/capped`. Logs go to the git-ignored `target/logs/`.

```sh
CARGO_TARGET_DIR=target/n2304-kmax4096 scripts/capped cargo test --release --offline -j 2
# the other sets: add --no-default-features --features set-<set>, with CARGO_TARGET_DIR=target/<set>
CARGO_TARGET_DIR=target/n2304-kmax4096 scripts/capped cargo run --release --offline -j 2 -- vectors target/vectors
scripts/capped forge test --match-path 'sol/*' -vv            # forge-n2304.log
scripts/capped target/<set>/release/pool-insert-spike bench 2000 3   # refuses a batch at load >= 6 (rc 3)
python3 -I entry.py                                           # entry.txt
python3 -I mutants.py                                         # then rerun `vectors` (the mutants overwrite target/vectors)
```
