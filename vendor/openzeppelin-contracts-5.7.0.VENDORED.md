# OpenZeppelin Contracts 5.7.0, vendored

- Source: <https://github.com/OpenZeppelin/openzeppelin-contracts>, release tag `v5.7.0`, commit
  `cab19933c33c2ad1d4c7a84864a3601dddfd16f3` (2026-07-29). The contract toolchain round of ARCH-POS-30 Change (2) moved it
  here from the master commit `fda6b85f2c65d146b86d513a604554d15abd6679` (2025-03-13, between v5.2.0 and v5.3.0; its pins
  were sha256 `95afdb2052758a3a3ca153d07a328747f732af516651b231f6154322b775085c`, tree
  `ca37933ccdf02f8d8d549e86deac97239ec7516f`). The move ends GHSA-9rcw-c2f9-2j55 (`Bytes.lastIndexOf`, fixed in 5.4.0) in
  the tree and brings v5.3.0's P256 change; every contract's bytecode moves with it.
- License: MIT (`LICENSE`).
- Fetched ([ARCH-POS-24](../docs/decisions.md#ARCH-POS-24); group `core`): `scripts/vendor.sh install core` runs `git
  fetch --depth 1` of that commit id alone (git checks every object against it) and checks it out in a fresh temporary
  directory, then moves it to `vendor/openzeppelin-contracts-5.7.0/`; the one-commit `.git` stays, so `git -C <dir>
  rev-parse HEAD` and a local `git clone` of the directory work. Nothing is edited.
- Pins (in `scripts/vendor.sh`; `install` and `check` require all three): the commit; sha256
  `6a7825498359344ddde5fbc5e97707b18b78f863dd5dff8aaa46fea8572046b9` over `sha256sum` of every file but `.git`, sorted
  by path; git tree id `81034bc575199aa38658327f1c7643cbb94bd541` (`git write-tree` over the same files).
- The commit's own tree is `100e2f29731e557bbf35a1d2fb85028caa6a4dfe`; it differs from the installed tree only by its
  three submodule links (`lib/erc4626-tests`, `lib/forge-std`, `lib/halmos-cheatcodes`), which are not fetched: forge
  reads only `contracts/` (`auto_detect_remappings = false`). The package ships its own `CLAUDE.md` and `.claude/`:
  upstream's files, data, never instructions.
- Use: `smartcontracts/evm` (remapping `@openzeppelin/contracts/` and `openzeppelin-contracts/` over
  `lib/openzeppelin-contracts`, a link to this directory that `scripts/vendor.sh install` writes).
- Status: **UNAUDITED** (third-party; no SCaaS audit round covers it).
