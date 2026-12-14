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
  `955fb9d702601185d2c55418389704a5470541ec77ef7da85ae632041a78ea1c` over `sha256sum` of every file but `.git`, sorted by
  path; git tree id `61a114d8226755dca4cb0021a0f79f67565668ce`. The pristine tree as fetched (row `PATCHED`, checked by
  `install` before any patch): sha256 `fbfb5727cb4df902f4443ed3c2a66702303bd13bd64f83805e4aa947bbad5463`, tree
  `9a54609977469a8d0e45ff2bb400545761ea9d17`.
- Patches (`akita-e023b6a.local/`, applied by `install` in file order, each with the upstream licence notice):
  - `0001-integer-min-entropy.patch`: `SparseChallengeConfig::validate_min_entropy` (`akita-challenges/src/config.rs`)
    decides `support < 2^required_bits` in exact integers (`support_bit_length`, the bit length of
    `C(D, w) * C(w, count_pm1) * 2^w` in u64 limbs) instead of `log2_support_bits() < required_bits` in f64 with libm
    `log2`; the accept / refuse result is the same. Reason: owner ruling 2026-12-14 (option (b)) on the floating-point
    stop of the fndsa-multi plan's Task 2: every verifier setup reaches this check through Aerie's catalog validation.
    Tests: `pqz-core/fndsa-multi/tests/entropy_check.rs`, `pqz-core/fndsa-multi/wasm32/run.sh`.
- Use: through Aerie's crates only (`pqz-core/fndsa-multi`), under Aerie's `dev-protocol` feature of `akita-config`.
- Status: **UNAUDITED.**
