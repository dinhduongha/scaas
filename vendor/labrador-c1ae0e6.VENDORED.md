# LaBRADOR c1ae0e6, vendored

- Source: <https://github.com/lazer-crypto/labrador>, commit `c1ae0e612d5accd9e7d9d1c264951c1afe949c83` (2026-10-09):
  LaBRADOR, LaBRADOS (Dachshund), `LNP-Lite` and the packing of ePrint 2026/1289, in C with AVX-512. It is the
  `src/labrados` submodule commit of [LaZer b958e24](lazer-b958e24.VENDORED.md).
- License: Apache-2.0 (`LICENSE`).
- Fetched (group `research`): `scripts/vendor.sh install research` runs `git fetch --depth 1` of that commit id alone
  and checks it out in a fresh temporary directory, then moves it to `vendor/labrador-c1ae0e6/`; the one-commit `.git`
  stays. Nothing is edited.
- Pins (in `scripts/vendor.sh`; `install` and `check` require all three): the commit; sha256
  `26591c5176a5e4b68d37cadef5b02113e8c3a330cb56840a90c16b4cb1dd7ecd` over `sha256sum` of every file but `.git`, sorted
  by path; git tree id `8abd8ecc1dc2f569a954f8d6e432d95019d7ddd8`.
- Use: `pqz-core/research/labrador-spike/` only (`build.sh` copies it into its git-ignored LaZer clone; the wasm32
  patch `wasm32.sed` goes on a private copy there). No product crate, gate step or CI job builds it.
- Status: **UNAUDITED** (third-party; no SCaaS audit round covers it).
