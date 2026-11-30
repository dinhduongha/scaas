# PQZ anonymity research spike: the pool hash and the pool relations (2026-11-30)

Research code, UNAUDITED, never linked by a product crate. Plan:
[`docs/superpowers/plans/2026-11-30-pqz-anonymity-spike.md`](../../../docs/superpowers/plans/2026-11-30-pqz-anonymity-spike.md);
direction: [ARCH-POS-31](../../../docs/decisions.md#ARCH-POS-31); results:
[`docs/research/2026-11-30-pqz-pool-hash.md`](../../../docs/research/2026-11-30-pqz-pool-hash.md) (the hash) and
[`docs/research/2026-11-28-pqz-anonymity.md`](../../../docs/research/2026-11-28-pqz-anonymity.md) (the relations).

The crate depends on `pqzh-ligero` (path) and changes nothing in it. The parameter set is a feature, forwarded to
`pqzh-ligero`: none = `n2048-kmax1024`, `--features set-n2304-kmax4096` (the default set), `--features set-n2560-kmax16384`;
`n2816-kmax65536` has no PQZH and no permutation `x^3` (the generator reports it).

| Path | What it is |
|---|---|
| `gen_params.py` | the one generator of the hash per set (q from `pqz-core/params/sets/<set>/set.toml`): round numbers, constants, matrices and their checks; writes `src/params/<set>.rs` and, in `smartcontracts/evm/test/research/pool/`, `Poseidon2Q<TAG>.sol` and `PoolHash<TAG>.t.sol` (on the hand-written `PoolHashBase.sol`) |
| `src/hash.rs` | reference permutation, compression, sponge, depth-32 incremental tree |
| `src/kat.rs`, `src/bin/pool_kat.rs` | the vectors `smartcontracts/evm/test/research/pool/poseidon2q-kat-<set>.json` of the build's set (`write`, `check`) |
| `sis_size.py` | the SIS (Ajtai) hash sizing model (H2), output `runs/2026-11-30-h2-sis.txt`; every figure an estimate |
| `tests/hash.rs` | the vectors file is this build's; tree paths; domain separation |
| `src/lig.rs` | pqzh's Ligero prove / verify, copied and generic over the circuit (source and differences in its header) |
| `src/cs.rs` | the constraint builder: row groups and triples, linear forms, ring rows, ranges, norms, the hash gadget |
| `src/rel.rs` | the relations (a) public withdraw, (b) + association tree, (a') step A, (c) `R_NOTE_IN`, (d) `R_NOTE_OUT`, (e) merged hidden withdraw; the proven-insert variant; fixtures; mutants |
| `src/run.rs`, `src/bin/pool_measure.rs` | prove / verify helpers (the prover seed is fresh OS randomness; feature `fixed-seed` fixes it for reproducible measurement runs only, and such proofs are not zero knowledge); rows, proof bytes, gas per relation and the (f) preset search |
| `tests/lig.rs`, `tests/neg.rs`, `tests/mutants.rs` | the copy against the crate; negative tests with positive controls; the mutant records |
| `runs/` | committed summaries per step |

Rerun (from the repository root; heavy steps through `scripts/capped`, one at a time):

```sh
python3 -I pqz-core/research/pool-spike/gen_params.py --check
CARGO_INCREMENTAL=0 scripts/capped cargo test --manifest-path pqz-core/research/pool-spike/Cargo.toml --release --offline -j2
CARGO_INCREMENTAL=0 scripts/capped cargo run --manifest-path pqz-core/research/pool-spike/Cargo.toml --release --offline -j2 --bin pool_kat -- check  # + --features set-<set>
CARGO_INCREMENTAL=0 scripts/capped cargo run --manifest-path pqz-core/research/pool-spike/Cargo.toml --release --offline -j2 --bin pool_measure
(cd smartcontracts/evm && PATH=<the pinned Foundry 1.9.0>/bin:$PATH ../../scripts/capped forge test --match-path 'test/research/pool/*' -vv)
```
