# vendor

Third-party sources at an exact published version, **not in git** ([ARCH-POS-24](../docs/decisions.md#ARCH-POS-24), owner
2026-11-26). `scripts/vendor.sh install` fetches each package (a crate from the cargo cache when it is there, else
crates.io, its archive's sha256 checked against its pin; a git package by its commit id alone), unpacks or checks it out in
a fresh temporary directory and writes `vendor/<name>/`; `scripts/vendor.sh check` compares each installed directory with
its pinned git tree id (a git package: its commit and sha256 too). CI runs both before every job that builds `ua-rs` or a
crate over it, or the contracts; a fresh clone or worktree runs them once (`cargo` refuses a missing `path` dependency even
behind a feature that is off; forge needs `smartcontracts/evm/lib`).

```sh
scripts/vendor.sh install                  # group core: what the builds need (the default)
scripts/vendor.sh check
scripts/vendor.sh install kat research     # the owner's machine: the KAT / cross-check and the parameter scripts
scripts/vendor.sh check kat research       # (CI: the pqz job fetches and checks them, nothing runs them)
```

**Groups.** `core`: Aerie and Akita (the `fndsa512-multi` core; a git package may carry patch files in `<name>.local/`, which
`install` applies after it has checked the pristine tree, CTR-PQZ-0049), the Falcon sources of `ua-rs` (falcon-rs 0.4.0 and 0.3.1; the PQClean C left on 2026-11-29 for
`clients/ua-rs/legacy/pqclean-falcon-seeded/`) and the forge libraries of `smartcontracts/evm`; `install core` also
links `smartcontracts/evm/lib/openzeppelin-contracts` and `lib/forge-std` to them (relative links inside the tree, so
forge's remappings and every source unit name stay `lib/...`; `check` requires the links; a real directory there, the old
`scripts/evm_libs.sh` copy, is refused with `LINK_IS_A_DIRECTORY`). `kat`: upstream LaZer for the pqz-core KAT and
cross-check scripts. `research`: the lattice estimators of `pqz-core/pqzl/params` and `params/sets/make.sh`; LaBRADOR, LaZer `b958e24` and
SIMDe for `pqz-core/research/labrador-spike`. Since TODO
8b-9 (4b) (2026-11-27) every third-party source the repository builds or runs is here; npm / cargo / Python packages and CI
tool binaries stay with their own lockfiles and pins.

**Worktrees** (owner 2026-11-27). `scripts/vendor.sh link <main checkout> [group...]` gives a worktree the main
checkout's packages without a second copy: each package whose directory in `<main checkout>/vendor/` passes this
checkout's pin (commit, sha256, tree id, computed as `check` does) becomes the link `vendor/<name>` -> that directory
(`LINKED`); a package whose pin differs there, or is missing (a branch that moves a pin), is installed here as a real
copy (`COPY`); then the `smartcontracts/evm/lib` links as `install` writes them. `check` reads through a link exactly as
through a directory, so a changed file in the linked copy fails it. `install` never writes through a link: one that
passes its check is left as it is, one that does not is refused (`SYMLINK_FAILS_CHECK`: run `link`, or remove the link).
`link` only reads the main checkout's `vendor/`; it refuses a missing one (`LINK_SOURCE_MISSING`) and this checkout
itself (`LINK_TO_SELF`).

```sh
scripts/vendor.sh link <main checkout> core kat research && scripts/vendor.sh check core kat research
```

**Layout.** A directory `vendor/<name>/` is the package's alone and git-ignored, as is a link in its place (`/vendor/*` in the root `.gitignore`, all but our files);
`install` replaces it whole and never edits it. What SCaaS writes sits beside it and stays tracked: this file,
`<name>.VENDORED.md` (where the package comes from, its pins, what uses it, its audit status) and `<name>.local/` (our own
source built with the package; `!/vendor/*.local/`). The pins (archive sha256, tree id) live in `scripts/vendor.sh`. A tree id
is `git write-tree` over every file of the directory, so a committed copy and an installed one compare by the same number.

| Directory | What | Pins | Used by |
|---|---|---|---|
| `falcon-rs-0.4.0/` ([VENDORED](falcon-rs-0.4.0.VENDORED.md)) | falcon-rs 0.4.0 (MIT) as published minus `.cargo-ok` / `.cargo_vcs_info.json`, one step: its `round3` dependency pointed at `../falcon-rs-0.3.1` | crate sha256 `7efd548c…`, tree `ce1881a9…` | `clients/ua-rs` on every target, feature `round3`: Falcon keys, signatures, verification ([CLI-UAL-66](../docs/clients/ua-libraries.md#CLI-UAL-66)) |
| `falcon-rs-0.3.1/` ([VENDORED](falcon-rs-0.3.1.VENDORED.md)) | falcon-rs 0.3.1 (MIT), the round-3 Falcon port, as published minus `.cargo-ok` / `.cargo_vcs_info.json` | crate sha256 `97afa6b3…`, tree `315fb462…` | what falcon-rs 0.4.0's `round3` re-exports (the code `clients/ua-rs` runs) |
| `openzeppelin-contracts-5.7.0/` ([VENDORED](openzeppelin-contracts-5.7.0.VENDORED.md)) | OpenZeppelin Contracts v5.7.0 at `cab19933` (MIT), git, no submodules | commit, sha256 `6a782549…`, tree `81034bc5…` | `smartcontracts/evm` through `lib/openzeppelin-contracts` (CTR-GEN-01) |
| `forge-std-1.17.0/` ([VENDORED](forge-std-1.17.0.VENDORED.md)) | forge-std v1.17.0 at `f3dae6e6` (MIT / Apache-2.0), git | commit, sha256 `4cc0357b…`, tree `1b681a9f…` | `smartcontracts/evm` tests and scripts through `lib/forge-std` |
| `aerie-49b6c21/` ([VENDORED](aerie-49b6c21.VENDORED.md)) | Aerie at `49b6c21` (MIT / Apache-2.0), git, with our patch files in `aerie-49b6c21.local/` (the join to the vendored Akita, the ARCH-POS-0030 lock moves, the catalog audit's pin check of the vendored Akita, the round-3 framing and identifiers, the wasm32 clock, upstream's tests on round-3 fixtures) | commit, sha256 `df286bfe…`, tree `49afbe35…` (pristine `72b9d45d…`) | `pqz-core/fndsa-multi`: the `fndsa512-multi` aggregate (CTR-PQZ-0049) |
| `akita-e023b6a/` ([VENDORED](akita-e023b6a.VENDORED.md)) | Akita at `e023b6a` (Apache-2.0 / MIT), git, its one submodule not fetched, with our patch file in `akita-e023b6a.local/` (the min-entropy check in integers, owner 2026-12-14; the 64-bit constant and the wasm32 clock) | commit, sha256 `65a593a6…`, tree `132974cf…` (pristine `9a546099…`) | Aerie's crates, by path (CTR-PQZ-0049) |
| `lazer-3330e48/` ([VENDORED](lazer-3330e48.VENDORED.md)) | upstream LaZer at `3330e48` (MIT), git, no submodules | commit, sha256 `d84efa27…`, tree `930143bf…` | `pqzl/kat/build-lazer-dump.sh`, `artifact/reproduce.sh --upstream`, `research/upstream/`, `params/sets/make.sh` (group `kat`) |
| `leaky-LWE-Estimator-0a9caf8/` ([VENDORED](leaky-LWE-Estimator-0a9caf8.VENDORED.md)) | DDGR20's estimator at `0a9caf8`, git | commit, sha256 `200aa5fd…`, tree `ff8f143c…` | the hint scripts of `pqz-core/pqzl/params`, `make.sh` `e_s1` (group `research`) |
| `lattice-estimator-53da598/` ([VENDORED](lattice-estimator-53da598.VENDORED.md)) | lattice-estimator at `53da598` (LGPL-3.0+), git | commit, sha256 `6e44b984…`, tree `7cb765ba…` | every estimate of `pqz-core/pqzl/params`, `make.sh` `e_s1` (group `research`) |
| `labrador-c1ae0e6/` ([VENDORED](labrador-c1ae0e6.VENDORED.md)) | LaBRADOR at `c1ae0e6` (Apache-2.0), git | commit, sha256 `26591c51…`, tree `8abd8ecc…` | `pqz-core/research/labrador-spike` (group `research`) |
| `lazer-b958e24/` ([VENDORED](lazer-b958e24.VENDORED.md)) | LaZer at `b958e24` (MIT), git, its LaBRADOR submodule not fetched | commit, sha256 `5d7b1036…`, tree `57d6c9dd…` | `pqz-core/research/labrador-spike` (group `research`) |
| `simde-0.8.2/` ([VENDORED](simde-0.8.2.VENDORED.md)) | SIMDe v0.8.2 at `71fd833` (MIT), git | commit, sha256 `8b80fffa…`, tree `21fb1da8…` | `pqz-core/research/labrador-spike`: LaBRADOR without AVX-512 (group `research`) |

Rules: a new version is a new directory and a new pin row from the published package, never an edit in place; a script
that builds a git package clones it and builds in the clone. Code here
counts as audited only by a named audit round; until then it is UNAUDITED. `scripts/format.sh` leaves `vendor/` out.
