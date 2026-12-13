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
- Pins (in `scripts/vendor.sh`; `install` and `check` require all three): the commit; sha256
  `fbfb5727cb4df902f4443ed3c2a66702303bd13bd64f83805e4aa947bbad5463` over `sha256sum` of every file but `.git`, sorted by
  path; git tree id `9a54609977469a8d0e45ff2bb400545761ea9d17`. No patch file yet: the tree is the pristine one.
- Use: through Aerie's crates only (`pqz-core/fndsa-multi`), under Aerie's `dev-protocol` feature of `akita-config`.
- Status: **UNAUDITED.**
