# Aerie at 49b6c21, vendored

- Source: <https://github.com/a16z/aerie>, commit `49b6c212c209286c536196f53618823ffdf0e899` (2026-10-16), git, no
  submodules. Aerie (ePrint 2026/2501): one proof that N Falcon signatures exist.
- License: MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`): Copyright (c) 2026 a16z and LayerZero Labs.
- Vendored: 2026-12-14, for `fndsa512-multi` L0 and L1 (spec
  [2026-12-13-fndsa-multi-l01](../docs/superpowers/specs/2026-12-13-fndsa-multi-l01.md) CTR-PQZ-0049, ruling
  [CTR-UA-0076](../docs/decisions/CTR-UA-0076.md)). Group `core`: `pqz-core/fndsa-multi` names the crates by path, and
  cargo refuses a missing path even behind a feature that is off.
- Fetched ([ARCH-POS-0024](../docs/decisions/ARCH-POS-0024.md)): `scripts/vendor.sh install core` runs `git fetch --depth 1`
  of that commit id alone and checks it out in a fresh temporary directory; the one-commit `.git` stays (the lock check
  reads the upstream `Cargo.lock` from it).
- **Pristine tree** (as fetched, before any patch; `install` checks both before it patches, row `PATCHED` of
  `scripts/vendor.sh`): sha256 `04dbf212d4408bc5c6d18ff0e2748189224ef2afb3731a6e2a878c4c5d671b50` over `sha256sum` of every
  file but `.git`, sorted by path; git tree id `72b9d45dba2c5a43a008c338dd734fa202f56a5f`, the commit's own tree.
- **Our patch files**, in [aerie-49b6c21.local/](aerie-49b6c21.local/), applied by `install` in file order with `git apply`
  (each keeps the upstream licence notice; nothing is edited in place):
  - `0001-join-akita.patch`: the join of CTR-PQZ-0049. The workspace's 13 `akita-*` entries (`Cargo.toml:63-89`) point at
    `../akita-e023b6a/crates/<name>` instead of the git URL and rev, so every consumer builds the vendored
    [Akita](akita-e023b6a.VENDORED.md); the lock loses the 16 `akita-*` source lines. No version moves.
  - `0002-lock-arch-pos-0030.patch`: the lock moves below.
  - `0003-audit-vendored-akita.patch` (owner ruling 2026-12-14): the catalog audit of
    `aerie-pcs-config/tests/schedule_catalog_regen.rs` reads the Akita revision from the workspace lock and refuses a
    path source, which `0001` makes every Akita package (Task 3's control: 2 failures). It now also accepts the vendored
    Akita by a pin check, never a bypass: every audited `akita-*` package is one package resolved by path, the workspace
    points it at `../akita-e023b6a`, and `scripts/vendor.sh pin akita-e023b6a <vendor dir>` passes (commit `e023b6a4…`,
    sha256 and tree of its row); the revision is then that commit. Any other tree fails by name (`VENDORED_AKITA`,
    `VENDORED_AKITA_PIN`, `VENDORED_AKITA_COMMIT`). Its test `vendored_akita_is_accepted_only_at_its_pin` holds the
    joined tree, a git source, another path, and a copy of the tree untouched, with one byte changed and gone.
  - `0004-round3.patch` (CTR-PQZ-0046, 0050): the registry's round-3 Falcon. The three `HashToPoint` framing sites of
    `aerie-falcon-native/src/preprocess.rs` absorb `salt || message` (upstream FN-DSA's `salt || hpk || 0x00 0x00 ||
    message`); `hpk` stays in the public-record digest; transcript root `aerie/falcon/r3` and per-record magic
    `aerie/falcon/r3p` (upstream `v1`, `v1p`). The metrics' clock reads that prove and verify reach go through
    `aerie_falcon_statement::timing::Instant`: std's clock, a zero clock on `wasm32-unknown-unknown`. Tests:
    `pqz-core/fndsa-multi/tests/round3_framing.rs`.
  - `0005-round3-fixtures.patch` (owner ruling 2026-12-14, option a): upstream's tests on the round-3 tree, three
    kinds of edit, tests only. Fixtures: the honest fixtures (`aerie-falcon-witness` `honest`, its differential test,
    `aerie/tests/facade.rs`) come from `falcon-rs` round-3 ([falcon-rs-0.4.0](falcon-rs-0.4.0.VENDORED.md), a
    workspace path dependency; the lock gains only the two `falcon-rs` path packages). Framing: the preprocess test
    pins `SHAKE256(salt || message)`, and the batch test's lengths sit at the rate boundaries of the 40-byte frame.
    Identifiers: the `r3` / `r3p` literals, the magic of the two committed per-record fuzz seeds, and the golden and
    proof digests they move, each old -> new in `runs/2026-12-14-fndsa-multi-t5-pins.txt`. No adversarial test is
    weakened or removed; the four ignored large-batch proof pins are not rerun (their N = 2048 / 4096 runs are
    upstream's release-profile checks) and stay stale.
- **Installed tree** (the pins `install` and `check` require): commit as above; sha256
  `37e492d8c31011315f70e6f9060ac2ddaefea1fbcbdc238a5bdc70f1ecfc90e4`; git tree id
  `5d2c683df47b63480313b285e895bc7a02baec6e`.
- **Lock rule** (CTR-PQZ-0049; checked by `scripts/aerie_lock_check.py lock <Cargo.lock>`, which reads the two tables
  below). Every crates.io and git package that an `aerie-*` or `akita-*` package reaches, in this tree's lock and in any
  lock that builds the crate, is the one of Aerie's own `Cargo.lock` at the pin, version and source, except the rows of
  the two tables. `scripts/aerie_lock_check.py sources <workspace>` refuses an `akita-*` package with a git source.
- **ARCH-POS-0030 exception:** what the upstream lock holds below the 14-day line stays, reason "upstream constraint:
  the pinned Aerie lock", ending with the next pin (the row `aerie-49b6c21` of `scripts/deps_exceptions.toml`).
- Status: **UNAUDITED.** A research release upstream: "Neither parameter set has passed the production acceptance
  criteria" (`README.md`, `specs/release-policy.md`; spec CTR-PQZ-0048).

## Lock moves

The releases [ARCH-POS-0030](../docs/decisions/ARCH-POS-0030.md) takes at once, over the upstream lock (the owner's rule
wins over it). In `0002-lock-arch-pos-0030.patch` and in every lock that builds the crate.

| Package | Upstream | Ours | Why |
|---|---|---|---|
| `serde_json` | 1.0.154 | 1.0.157 | RUSTSEC-2026-0649, RUSTSEC-2026-0650 (ARCH-POS-0030 Change of 2026-12-07) |
| `ctutils` | 0.4.2 | 0.4.8 | RUSTSEC-2026-0385, patched from 0.4.4 (same Change); 0.4.8 as `pqz-core/ffi` |
| `serde` | 1.0.229 | 1.0.228 | 1.0.229 yanked (ARCH-POS-0030 Change of 2026-12-13) |
| `serde_core` | 1.0.229 | 1.0.228 | yanked, as `serde` |
| `serde_derive` | 1.0.229 | 1.0.228 | yanked, as `serde` |

## Only in our lock

Packages that only our lock holds below an Aerie or Akita crate: what `getrandom` 0.2.17's `js` feature adds, turned on
for `wasm32` by `pqz-core/fndsa-multi/Cargo.toml` (CTR-PQZ-0050; the upstream lock has none of them).

| Package | Version | Brought by |
|---|---|---|
| `wasm-bindgen` | 0.2.130 | `getrandom` feature `js` |
| `js-sys` | 0.3.107 | `getrandom` feature `js` |
| `wasm-bindgen-macro` | 0.2.130 | `wasm-bindgen` (`getrandom` feature `js`) |
| `wasm-bindgen-macro-support` | 0.2.130 | `wasm-bindgen-macro` (`getrandom` feature `js`) |
| `wasm-bindgen-shared` | 0.2.130 | `wasm-bindgen` (`getrandom` feature `js`) |
| `rustversion` | 1.0.23 | `wasm-bindgen` (`getrandom` feature `js`) |
| `bumpalo` | 3.20.4 | `wasm-bindgen-macro-support` (`getrandom` feature `js`) |
| `futures-util` | 0.3.34 | `js-sys` (`getrandom` feature `js`) |
| `futures-core` | 0.3.34 | `futures-util` (`getrandom` feature `js`) |
| `futures-task` | 0.3.34 | `futures-util` (`getrandom` feature `js`) |
| `slab` | 0.4.12 | `futures-util` (`getrandom` feature `js`) |
