# LaZer b958e24, vendored

- Source: <https://github.com/lazer-crypto/lazer>, commit `b958e247a2fdb9593b3c25c9603c6c5305c19420` (2026-10-09):
  the LaZer library with the LaBRADOS Python frontend (`python/labrados`) and the Merkle membership demo of ePrint
  2026/1289 (`python/succinct_zkp`). Its submodule `src/labrados` is not fetched: it is
  [LaBRADOR c1ae0e6](labrador-c1ae0e6.VENDORED.md), vendored on its own. An older LaZer, `lazer-3330e48`, stays the
  pqz-core KAT reference (group `kat`).
- License: MIT (`LICENSE`).
- Fetched (group `research`): `scripts/vendor.sh install research`, `git fetch --depth 1` of that commit id alone, as
  for every git package; the one-commit `.git` stays. Nothing is edited.
- Pins (in `scripts/vendor.sh`): the commit; sha256 `5d7b1036b847256db92ecdaa0677923681cd354a196ef3b44672f98945cd7fee`;
  git tree id `57d6c9dd8f08d53dac27395a35abbe57b8cdfadc`.
- Use: `pqz-core/research/labrador-spike/` only (`build.sh` clones it into its git-ignored `lazer/` and builds there).
- Status: **UNAUDITED** (third-party; no SCaaS audit round covers it).
