# The EVM-side bounds before L2

UNAUDITED. The Merkle hash plan's Task 12 (PQP-0053, "The codec before L2 exists"): conservative upper bounds of the
regular gas a pool entry's transaction spends around op 13 and on the packed wire codec, before the contract layer (L2)
exists to be measured. `../pool_ceilings.py` reads them from `bounds.json`; L2's own measurement replaces them. A forge
project of its own: nothing in `smartcontracts/evm/src` imports it, and L2 does not build on it.

| File | What |
|---|---|
| `src/BoundsTree.sol` | the subject: the contract layer's storage and order of checks on the op path (PQP-0007, PQP-0008, PQP-0009, PQP-0037) for an `APPEND`, the stored-node association write, the one-call and the two-call exclusion, and the codec (PQP-0027) beside the be8 handling it replaces; each entry returns the gas of its interval |
| `src/HashCost.sol` | one pool hash of the token's own Solidity per matrix (the label `H_6(pi; n)`, the association leaf `H_5(label)`), over the set's generated `PqzPoolPermMds` / `PqzPoolPermP2` |
| `test/Bounds.t.sol` | the storage tests against `merkle-op.json`'s recorded scenarios, the interval test, the codec round trip, the two hashes against the generator's rows, and `test_write_bounds` (the figures) |
| `bounds.py` | `rows <set>` (the harness's inputs), `result` (`bounds.json`), `run` (both sets), `--check` |
| `bounds.json` | generated: per set each bound, its measured part, its allowance, its state gas, its worst case and its justification, with the commit of the harness |

**What is measured.** Regular gas, forge's, under `isolate = true` (each call its own transaction: every slot cold),
from the entry's first `gasleft()` read, before its first check, storage read or allocation, to its last, after its last
storage write. The interval holds the leaf checks, the input's encoding and memory, the `STATICCALL`, the copy, checks
and decoding of the answer, and every leaf, frontier, node, root, ring, counter, epoch and record write; for the
two-call exclusion both calls and the comparison between them. It holds neither the transaction's intrinsic gas nor its
calldata (the ceiling formula charges them apart: `test_interval_excludes_transaction_overhead`), nor the op's price.
`gasleft()` carries the state gas a fresh slot draws (EIP-8037; the state probe of `setUp` checks it), so each figure is
the interval less the meter's own cost and less the call's state gas (`vm.lastFrameGas`), which is recorded apart.

**The op's answers are replayed** from `smartcontracts/vectors/pqz-pool/<set>/merkle-op.json` by whole-input match
(`vm.mockCall` at the precompile's address, which otherwise holds a `STOP`: an input in no row gets no bytes and fails
the entry's length check), never recomputed. The stand-in costs nothing inside; the account is cold in forge (2,600)
where the precompile is warm (100), an over-count. The empty subtrees `z_0 … z_32` come from the hash generator's
reference compression (`gen_pool_hash.py`), checked against the published empty root, and the harness reads them from
a data contract (`EXTCODECOPY`) where L2 holds code constants: an over-count, and the allowance below.

**Each bound** is the largest figure over its named worst cases, both matrices, plus an allowance where the harness
cannot meet a worse case: `bounds.json` states each (`worst`, `justification`). The `PATH` uses' scenario siblings are
partly stored nodes; a stored sibling read as an empty subtree instead costs the harness one `z_h` read more, so the
allowance adds that read's cost (`ZProbe`) per stored sibling of the scenario. The codec is the packed checks and
expansion at every coefficient `q − 1`, gross: the be8 handling it replaces is in no item of the execution budget, so
its gas stands beside the figure and is not deducted. A hash is the one-permutation sponge the token computes itself.

```sh
python3 -I pqz-core/nethermind/pool-evm-bounds/bounds.py run    # both sets: rows, scripts/capped forge test, result
python3 -I pqz-core/nethermind/pool_ceilings.py                 # then the per-shape figures read the bounds
```
