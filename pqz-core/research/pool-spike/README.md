# PQZ anonymity research spike: the pool hash and the pool relations (2026-11-30)

Research code, UNAUDITED, never linked by a product crate. Plan:
[`docs/superpowers/plans/2026-11-30-pqz-anonymity-spike.md`](../../../docs/superpowers/plans/2026-11-30-pqz-anonymity-spike.md);
direction: [ARCH-POS-0031](../../../docs/decisions/ARCH-POS-0031.md); results:
[`docs/research/2026-11-30-pqz-pool-hash.md`](../../../docs/research/2026-11-30-pqz-pool-hash.md) (the hash) and
[`docs/research/2026-11-28-pqz-anonymity.md`](../../../docs/research/2026-11-28-pqz-anonymity.md) (the relations).

The crate depends on `pqzh-ligero` (path) and changes nothing in it. The parameter set is a feature, forwarded to
`pqzh-ligero`: none = `n2048-kmax1024`, `--features set-n2304-kmax4096` (the default set), `--features set-n2560-kmax16384`;
`n2816-kmax65536` has no PQZH and no permutation `x^3` (the generator reports it). Feature `matrix-p2` selects the hash's
Poseidon2-matrix variant (owner 2026-11-30: both external layers a token-creation option, the Cauchy MDS layer the
default); `fixed-seed` fixes the prover seed (reproducible measurement runs only).

| Path | What it is |
|---|---|
| `gen_params.py` | the one generator of the hash per set and variant (q from `pqz-core/params/sets/<set>/set.toml`): round numbers, constants, matrices, the sponge IV and their checks; writes `src/params/<set>[-p2].rs` and, in `smartcontracts/evm/test/research/pool/`, `Poseidon2Q<TAG>[P2].sol` and `PoolHash<TAG>[P2].t.sol` (on the hand-written `PoolHashBase.sol`); `--check` also evaluates every vector row with its own Python permutation |
| `src/hash.rs` | reference permutation, compression, sponge (capacity: tag, length, IV + the domain words), the tagged compression `C_tag(x, y; dom) = C(x, y + capacity(tag, 16, dom))` of the pool spec's 16-word inputs, the `LINEAGE` nullifier `C_10(ρ, nk)` (the shift on the owner's `nk`, Fable re-review R-1), the pool constant, the nullifier's and the value pad's domains, depth-32 incremental tree (`TreeFull` at 2^32) |
| `src/kat.rs`, `src/bin/pool_kat.rs` | the vectors `smartcontracts/evm/test/research/pool/poseidon2q-kat-<set>[-p2].json` of the build (`write`, `check`): a row per tag the pool spec uses (sponge and tagged compression) beside the spike's own rows |
| `sis_size.py` | the SIS (Ajtai) hash sizing model (H2), output `runs/2026-11-30-h2-sis.txt`; every figure an estimate (the path is measured since: `src/sis.rs`) |
| `src/lig.rs` | pqzh's Ligero prove / verify, copied and generic over the circuit (source and differences in its header) |
| `src/cs.rs` | the constraint builder: row groups and triples, linear forms, ring rows, big groups in the crate's `beta` / `ones` forms, ranges, norms, the hash gadget; the encryption's `Layout` (L0 sparse, L1 the crate's forms, the default, L2 at a column count dividing N, L3 full rows + a sparse remainder), a build option per thread (`set_layout`) or `POOL_LAYOUT` |
| `src/rel.rs` | the relations as `Rel` (op, statement bytes, circuit; the verifier's circuit from the statement alone): (a) public withdraw, (b) + association tree, (a') step A, (c) `R_NOTE_IN`, (d) `R_NOTE_OUT`, (e) merged hidden withdraw, (g) ragequit; the ragequit modes `Lineage` (default) and `Creator`; the association-root window; amount recovery; fixtures, cheats, mutants |
| `src/sis.rs` | the SIS tree path relation (extra (i) of the review round) |
| `src/tax.rs`, `src/bin/note_out_tax.rs`, `note_out_tax.sh`, `tests/tax.rs` | feature `tax`: the taxed step B `R_NOTE_OUT_TAX` on the crate's own pool builder and prover (not on `src/cs.rs`): counts, one proof per form, the derived transaction fit, negatives per new row; summary `runs/2026-12-22-note-out-tax.txt`, results in [the tax note](../../../docs/research/2026-12-22-pqz-scalar-tax.md) §6.8 |
| `src/run.rs`, `src/bin/pool_measure.rs` | prove / verify helpers (the prover seed is fresh OS randomness unless `fixed-seed`, whose proofs are not zero knowledge); rows, proof bytes, the verifier's dense work, gas, tolerance per relation (`--sis`: the SIS path per depth; `--search`: the (f) preset search) |
| `src/bin/pool_calib.rs` | the calibration runner: `lig::verify` per relation against the crate's R_REG verify. A timing run, only on a quiet host when the controller schedules it; `--dry` checks it untimed |
| `tests/` | `hash` (vectors, domains, nullifier), `lig` (the copy against the crate; fresh prover seed), `shape` (circuit from the statement, ops, beta forms), `neg` (negatives with positive controls and the expected refusal), `ragequit`, `recover`, `sis`, `mutants` (the mutant records) |
| `runs/` | committed summaries per step; `*.log` full outputs are local (git-ignored) |

Local gate of the spike (A-7; no CI job of its own: CI's default `forge test` already runs the pool's forge tests; the one
trivial addition would be the stdlib `gen_params.py --check` step, left to the controller). From the repository root,
heavy steps through `scripts/capped`, one at a time:

```sh
python3 -I pqz-core/research/pool-spike/gen_params.py --check            # every set and variant; the vectors cross-checked
M=pqz-core/research/pool-spike/Cargo.toml
for f in "" set-n2304-kmax4096 set-n2560-kmax16384 matrix-p2 set-n2304-kmax4096,matrix-p2 set-n2560-kmax16384,matrix-p2; do
  CARGO_INCREMENTAL=0 scripts/capped cargo run --manifest-path $M --release --offline -j2 ${f:+--features $f} --bin pool_kat -- check
done
for f in "" set-n2304-kmax4096 set-n2560-kmax16384; do
  for L in L0 L1 L2 L3; do   # the same test set in every layout
    POOL_LAYOUT=$L CARGO_INCREMENTAL=0 scripts/capped cargo test --manifest-path $M --release --offline -j2 ${f:+--features $f} -- --test-threads=2
  done
done
CARGO_INCREMENTAL=0 scripts/capped cargo clippy --manifest-path $M --release --offline -j2 --features set-n2304-kmax4096 --all-targets -- -D warnings
scripts/format.sh --check rust py sol
(cd smartcontracts/evm && ../../scripts/capped forge test --match-path 'test/research/pool/*' -vv)
# measurements, every layout in one run (fixed seed; --insert: the set's first insert of runs/2026-11-30-fix-forge.txt)
CARGO_INCREMENTAL=0 scripts/capped cargo run --manifest-path $M --release --offline -j2 --features set-n2304-kmax4096,fixed-seed --bin pool_measure -- --insert 5545492
```
