# forge-std 1.17.0, vendored

- Source: <https://github.com/foundry-rs/forge-std>, release tag `v1.17.0`, commit
  `f3dae6e6ee381f25eb6a246f7da9b85c91a68219` (2026-09-30): tests and scripts only, never in a deployed contract. The
  contract toolchain round of ARCH-POS-30 Change (2) moved it here from the master commit
  `88c8a2886f6f64c846ae57533a36361acb81683a` (2026-08-28, after v1.16.2; its pins were sha256
  `8401226cdbba19d3640f90d1868c68fc1b9f91b0c79c598bdd7ad60903c62a35`, tree `92bb6f3538c130f4874f478d05d1c90b28e41997`).
- License: MIT or Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`).
- Fetched ([ARCH-POS-24](../docs/decisions.md#ARCH-POS-24); group `core`): `scripts/vendor.sh install core` runs `git
  fetch --depth 1` of that commit id alone (git checks every object against it) and checks it out in a fresh temporary
  directory, then moves it to `vendor/forge-std-1.17.0/`; the one-commit `.git` stays, so `git -C <dir> rev-parse HEAD`
  and a local `git clone` of the directory work. Nothing is edited.
- Pins (in `scripts/vendor.sh`; `install` and `check` require all three): the commit; sha256
  `4cc0357be33802a624b60da9a18726628190a0fc8ff7e3de16d60c7f5231226a` over `sha256sum` of every file but `.git`, sorted
  by path; git tree id `1b681a9fd4f2eb68670e529082b158903abde81e` (`git write-tree` over the same files).
- The tree id equals the commit's own tree (no submodule).
- Use: `smartcontracts/evm` tests and scripts (remapping `forge-std/` over `lib/forge-std`, a link to this directory).
- Status: **UNAUDITED** (third-party; no SCaaS audit round covers it).
