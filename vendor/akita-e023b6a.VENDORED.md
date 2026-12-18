# Akita at e023b6a, vendored

- Source: <https://github.com/LayerZero-Labs/akita>, commit `e023b6a46143f7b23199ccecb2684192baf7b640`, the commit
  [Aerie 49b6c21](aerie-49b6c21.VENDORED.md) pins. Akita (ePrint 2026/1983): the lattice polynomial commitment Aerie
  uses.
- License: Apache-2.0 OR MIT (`LICENSE-APACHE`, `LICENSE-MIT`): Copyright (c) 2025 a16z.
- Vendored: 2026-12-14, for `fndsa512-multi` L0 and L1 (spec
  [2026-12-13-fndsa-multi-l01](../docs/superpowers/specs/2026-12-13-fndsa-multi-l01.md) CTR-PQZ-0049). Group `core`.
  Aerie's patch `0001-join-akita.patch` points every Akita crate of its workspace here, so no build fetches Akita from
  git (`scripts/aerie_lock_check.py sources`).
- Fetched ([ARCH-POS-0024](../docs/decisions/ARCH-POS-0024.md)): `scripts/vendor.sh install core` runs `git fetch --depth 1`
  of that commit id alone and checks it out in a fresh temporary directory; the one-commit `.git` stays.
- The commit's own tree is `d92a8f13ebb88f547504f0a87fa9e980f86d9ccf`; it differs from the installed tree only by its
  submodule link `third_party/lattice-estimator`, which is not fetched (nothing here builds or runs it).
- Pins (in `scripts/vendor.sh`; `install` and `check` require all three, of the patched tree): the commit; sha256
  `65a593a6102b2670e51766ccdd7d929a7293222e86fe70eed0cdaa3c2aed0a73` over `sha256sum` of every file but `.git`, sorted by
  path; git tree id `132974cf1fb65a0c83ed9bf7efc501e78aca59a8`. The pristine tree as fetched (row `PATCHED`, checked by
  `install` before any patch): sha256 `fbfb5727cb4df902f4443ed3c2a66702303bd13bd64f83805e4aa947bbad5463`, tree
  `9a54609977469a8d0e45ff2bb400545761ea9d17`.
- Patches (`akita-e023b6a.local/`, applied by `install` in file order, each with the upstream licence notice):
  - `0001-integer-min-entropy.patch`: `SparseChallengeConfig::validate_min_entropy` (`akita-challenges/src/config.rs`)
    decides `support < 2^required_bits` in exact integers (`support_bit_length`, the bit length of
    `C(D, w) * C(w, count_pm1) * 2^w` in u64 limbs) instead of `log2_support_bits() < required_bits` in f64 with libm
    `log2`. The accept / refuse result is the same on the nine families of Aerie's catalog and on the tested grid of
    the dimensions the run-time dispatch covers (64 to 2,048); it is not the same for every generic dimension (at
    `D = 2^60 - 1`, counts (1, 0), 61 required bits, the float accepts and the exact test refuses: the float
    rounds `D` up), and there the integer result is the correct one. Reason: owner ruling 2026-12-14 (option (b)) on the floating-point
    stop of the fndsa-multi plan's Task 2: every verifier setup reaches this check through Aerie's catalog validation.
    Tests: `pqz-core/fndsa-multi/tests/entropy_check.rs`, `pqz-core/fndsa-multi/wasm32/run.sh`.
  - `0002-wasm32.patch` (CTR-PQZ-0049, 0050): `akita-params/src/sis/honest_fold_policy.rs`'s `MAX_EXACT_F64_INTEGER`
    is `u64` (`1usize << 52` overflows a 32-bit target), same value; the prover's metrics clock (`akita-pcs`
    `scheme/mod.rs`, `akita-cpu-backend` `opaque/compression.rs`) is a zero clock on `wasm32-unknown-unknown`. No
    proof byte reads it.
- Use: through Aerie's crates only (`pqz-core/fndsa-multi`), under Aerie's `dev-protocol` feature of `akita-config`.
- Status: **UNAUDITED.**
