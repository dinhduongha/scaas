<a id="ARCH-POS-0030"></a>
### ARCH-POS-0030 — Dependencies stay current at the major and minor level (Rust first, every language)
- old: — · status: current · owner: yes · date: 2026-11-28 · normative: decisions/ARCH-POS-0030.md#ARCH-POS-0030 · superseded-by: —

**Rule.**
- **Current major and minor.** Every direct Rust dependency of every crate outside `legacy/` is on the newest major and minor
  release that is at least 14 days old and not yanked. Patch releases follow the same 14-day rule.
- **An exception is written down.** A dependency held below that line names its reason beside the pin and in this file: an
  owner ruling (its id, e.g. ARCH-POS-0012 for the toolchain cargo-near caps), or an upstream constraint (the crate and version
  that holds it, e.g. a parent requiring the older line), with the release that ends it and a review date. No exception
  without a reason.
- **Checked, not remembered.** A check lists every direct Rust dependency behind that line without a written exception, and
  fails on one; it runs in CI on a schedule beside the advisory checks.

**Status.** SPECIFIED: the inventory of 2026-11-28 and the bump round, majors included, run before the pre-freeze tag; the
check is built with that round.
**Why.** Pins set once and never revisited left the workspace a major behind on core crates (alloy 1.6 while 2.x shipped
since 2026-04-13); the advisory gates see only published advisories, not age.
**Cost if wrong.** A major bump changes APIs and may move bytes; each bump runs its crate's suites, the vectors it reads and
the pins it touches, and a bump that moves a pinned byte format follows the byte-format rule (every reader at once).
**Source.** Owner ruling 2026-11-28 (Rust libraries are kept up to date at least at the major and minor level).

Change (owner: yes, 2026-11-28): one exception to the 14-day line: alloy 2.6.1 (released 2026-11-16, its 14th day 2026-11-30; 2.6.0 of the same day is yanked) may be used now, with the alloy crates of the same release.

Change (owner: yes, 2026-12-13): a second exception to the 14-day line, for yanked releases: serde, serde_core and serde_derive 1.0.229 and ecdsa 0.16.9 / 0.17.0 are yanked. Every lock moves to serde 1.0.228 (at least 14 days old) except the four whose dependencies require serde ^1.0.229 (scaas-matrix through matrix-sdk 0.20.0, solana through solana-program-runtime 4.3.2, stark-backup and its wasm build), which take serde 1.0.230 now; ecdsa takes 0.17.1, the only unyanked 0.17 release. The exception ends on each release's 14th day: serde 1.0.230 on 2026-12-22, ecdsa 0.17.1 on 2026-12-23.

Change (controller, owner: no, owner may override, 2026-12-22): a third exception to the 14-day line, for a published security advisory: when `cargo deny`'s advisory check fails on a release and the fix is a patch release younger than 14 days, the lock moves to that patch release at once. First use: matrix-sdk, matrix-sdk-base, matrix-sdk-common, matrix-sdk-crypto, matrix-sdk-sqlite, matrix-sdk-indexeddb and matrix-sdk-store-encryption 0.20.0 to 0.20.1 in `clients/scaas-matrix/Cargo.lock` (RUSTSEC-2026-0699 to RUSTSEC-2026-0704: verification and cross-signing, in-room verification invites, unencrypted send in a new encrypted room). Lock only; `Cargo.toml` stays `0.20.0`.

Change (owner: yes, 2026-11-28): major bumps are not deferred: every Rust major behind the line moves before the pre-freeze
tag, like the minors; only a written exception (a ruling or an upstream constraint) keeps one behind.

Change (owner: yes, 2026-11-28, on the inventory of the same day): (1) the Rust toolchain stays at 1.97.1 (ARCH-POS-0012) with a
dated exception, reviewed after the tag, although cargo-near 0.23.0 exists (superseded 2026-11-29: the toolchain moved to
1.100.1, ARCH-POS-0012's Change of that date); (2) the contract toolchain moves before reset
8b-6 in one contract round: solc 0.8.37 to 0.8.38, Foundry 1.8.5 to 1.9.0, OpenZeppelin from the 2025-03 master commit to
the v5.7.0 release, with the full forge matrix at the four sets, every gas pin old to new, the size gate, and the layout and
typehash pins; (3) ARCH-POS-0025's contract-family clause holds only where the host SDK itself holds the crate's older
generation; where it does not (NEAR p256, Cosmos sha3 / ripemd), the crate takes the new generation like any other;
(4) the check fails on a major or minor behind the line and only warns on a patch behind.

Change (owner: yes, 2026-11-28): the rule covers every language and tool, not only Rust: npm, Go modules and the Go
toolchain, Python, Dart, .NET, C++ / CMake fetches, GitHub Actions and the CI tools, with the same 14-day line, majors
before the pre-freeze tag, written exceptions, and a check that fails on a major or minor behind and warns on a patch. A
reproducer's cryptography library (Go `gnark-crypto`, Python `pycryptodome` / `py_ecc`, and the like) re-runs that
language's vector readers when it moves; a formatter move (`prettier`, `ruff`) lands as a format-only commit.

Change (owner: yes, 2026-11-28): the pre-tag bump round of 2026-11-28 is exempt from the 14-day line: it takes the newest
stable release (not yanked, not a pre-release) of every dependency and tool, so the dated waits (matrix-sdk 0.20, sqlx
0.9.1, soroban-sdk 30.0.0) end now. The 14-day line applies again after this round. The Rust toolchain stays at 1.97.1
(the ruling above; superseded 2026-11-29, ARCH-POS-0012).

Change (owner: yes, 2026-11-28, on the inventory supplement for Move, C vendor and Go / Dart): (1) the contract toolchain
targets stay solc 0.8.38 and Foundry 1.9.0, as ruled before, not the newest releases; (2) the vendored `falcon-rs` moves from
0.3.1 to 0.4.0 with its `round3` feature (today's Falcon bytes), now, with every Falcon vector re-run and the new code read
in an audit round (ARCH-POS-0014; UNAUDITED until then); (3) the archived PQClean Falcon code (`pqcrypto-falcon` 0.4.1,
`pqcrypto-internals` 0.2.11) is replaced before the pre-freeze tag by a maintained implementation, with its vectors and an
audit read; (4) `vendor/lazer-3330e48` (the golden-KAT reference) and `vendor/lattice-estimator-53da598` (research) keep
dated exceptions: LaZer moves only with a new fork base, new goldens and a full gate, the estimator only when the
parameter sets are re-estimated.

Change (owner: yes, 2026-11-28, item (3) above): the replacement of the PQClean Falcon code is `falcon-rs` 0.4.0 with its
`round3` feature on the native path too, so ua-rs has one Falcon implementation (pure Rust) for wasm32 and native. The
same Falcon bytes, keys and signatures hold (every Falcon vector, the NIST KATs and the seeded key derivation re-run on
both targets); if `falcon-rs` cannot reproduce the seeded key generation the PQClean "seeded" code gives, the move stops
and the gap goes to the owner with what differs.

Change (controller, owner: no, owner may override, 2026-11-28): (1) the `wasm-streams` pin of CLI-SDK-0033 (`=0.4.2`, for
reqwest 0.12) moves with the alloy lane to the 0.5.x line reqwest 0.13 requires, restated there as an exact pin; (2) the
stark-backup `p3-*` `=0.9.0-rc.1` pins keep a dated exception (backup proof system, not built into any shipped crate),
reviewed with the next stark-backup change.

Change (owner: yes, 2026-11-29; status: BUILT on branch `deps-bump`, lanes `deps-ci` and `deps-langs`): **where an upstream
publishes an LTS line, the target is its newest LTS release at the newest patch, not a newer non-LTS release; without an
LTS line the target stays the newest stable release.** Applied: .NET major 10 (LTS), not 11 (STS), at the newest 10.0.x and
never below 10.0.15, everywhere: `clients/ua-cs`, the SDK C# smoke, CI `setup-dotnet` (`10.0.x`), and the PQZ Nethermind
plugin (`net10.0`, runtime >= 10.0.15; its base image is held, the next Change); Qt 6.12 (LTS, supported to 2031-09-30) at
its newest patch (CI 6.12.1) until the next LTS, 6.16, with no non-LTS minor; Node.js 26 (Active LTS since 2026-10) at its
newest patch (26.13.1); Java 25; Ubuntu 26.04 for the pinned CI runners (`scaas-ci` pqz, `scaas-sdk-bindings`, the
`pqz-gate` gate and summary) and the Docker bases outside `pqz-core/nethermind`, Debian its current stable (trixie);
the Android NDK r30 (30.0.16248370, the 2026 LTS) for `ua-rs-targets`. Python has no LTS line: the newest stable 3.x every
Python dependency supports (3.15). `scripts/deps_current.py` takes the newest LTS as the target for .NET, Node.js, Java,
Ubuntu and the Android NDK (`LTS_KEYS`) and fails a pin on a line that is not LTS (`non-LTS`); an LTS line needs no row in
`scripts/deps_exceptions.toml`. Qt is outside the check (Qt publishes no machine-readable LTS flag and the check reads no Qt
pin); its rule stands here and in that file's header.

Change (owner: yes, 2026-11-29; status: a dated exception, beside `BASE` in `pqz-core/nethermind/Dockerfile`): **the PQZ
plugin's base image stays `nethermind/nethermind:2.2.0` (runtime .NET 10.0.13), below the 10.0.15 floor of the Change
above.** No stable Nethermind image ships .NET >= 10.0.15: 2.2.0 and 2.2.1 run 10.0.13, 2.2.2 (the newest stable, 2026-10-26)
runs 10.0.14, and 2.3.0-rc (a pre-release, 2026-11-23) runs .NET 11.0.0 (each image's
`/usr/share/dotnet/shared/Microsoft.NETCore.App/` read by digest). Ends with the first stable Nethermind image on the 10 line
whose runtime is >= 10.0.15 (`ref.sh`, `harness.sh`, `leak/run.sh` and `NOTICE-pqz.txt` move with it); review 2026-12-31.

Change (owner: yes, 2026-11-29; status: BUILT on branch `deps-rest`, merged into `deps-bump`): **library crates that other
code depends on declare semver ranges, never `=x.y.z`; exact versions live in `Cargo.lock`.** This covers `scaas-sdk`,
`ua-rs` (`scaas-ua`), `scaas-rpc`, `pqvault-core`, `pqchat-core`, `scaas-profile`, `scaas-matrix`, `zether-prover`,
`pqchat-transport` and every other library crate. `=` stays only (a) in binaries and test tools: `scaas-node`, `scaas-cli`,
`scaas-tui`, `scaas-pqz-verifier`, `ua-rs/fuzz`, `ua-rs/tests/fndsa/wasm`, `smartcontracts/evm/script/pqz/wallet`; or (b) in
a library with its reason written beside it: a pre-release (`slh-dsa`, NET-SOR-0017; the stark-backup `p3-*`), a generator and
runtime pair that must match (`uniffi` with every uniffi-bindgen, `wasm-bindgen`, `flutter_rust_bridge`, `cxx` / `cxx-build`
/ `cxx-gen`, `cxx-qt` / `cxx-qt-lib` / `cxx-qt-build`, `cbindgen` as the dev-only generator of the checked header), or a
ruling (`wasm-streams`, CLI-SDK-0033). `rust-version` stays equal to the repository toolchain (ARCH-POS-0012), as the minimum,
not an exact pin.

Change (owner: yes, 2026-11-29; status: BUILT, ARCH-POS-0012): **the Rust toolchain is pinned to an exact patch (1.100.1), never
a floating minor channel; Docker Rust bases are pinned by digest; the weekly check warns on a newer patch.** The toolchain
row of `scripts/deps_exceptions.toml` (1.97, cargo-near cap) is removed with the move.

Change (owner: yes, 2026-11-29; status: BUILT in `AGENTS.md` "Machine", commit 10c4995ad): **cargo commands that compile
nothing (`cargo update`, `metadata`, `tree`, `fetch`, `deny`, `audit`) may run outside `scripts/capped`, inside
`systemd-run --user --scope -p MemoryMax=1G`.** Every command that compiles still goes through `capped`, in the foreground.

Change (owner: yes, 2026-11-29; status: an exception, NET-SOR-0024 names the pin): **`stellar-cli` stays 30.0.0**, although
30.0.1 (2026-11-03) exists; it is used locally by `smartcontracts/scripts/build.sh soroban` and by NET-SOR-0024's Stellar
testnet run, not in CI. Ends with an owner ruling after that run.

Change (owner: yes, 2026-11-29; status: BUILT on branch `deps-evm-toolchain`, f30839615; the contract round of the Change of
2026-11-28 item (2)): **Foundry 1.9.0 test gas.** Foundry 1.9.0 charges `vm.deployCode` to the calling test and does not
honour an inline `gas_limit`, so the every-kind suites `test/merge/ScaasExactMoves.t.sol`,
`test/liquidity/DexLiquidityKinds.t.sol` and `test/metatx/ServicePullKinds.t.sol` run one rig per test (every assertion
kept; they ran out at `n2816-kmax65536`), and `test/governance/HolderChainWord.t.sol` deploys one kind per snapshot; the
test `gas_limit` stays 2^33. `test/zether/ZetherGasLimit.t.sol` `test_isolated` asserts isolation from the charge (the whole
limit is charged), since Foundry 1.9.0 no longer fails an isolated call below its floor. Gas pins moved old → new in the
commits: `RegulatedGas` +2,900 each (Foundry 1.9.0 charges the test's CALL to the cooled token cold, 3,000 gas under
EIP-8038, where 1.8.5 charged it warm, 100; the token's own frames are equal on both), the rest codegen of solc 0.8.38 and
OpenZeppelin 5.7.0 (`WrapLimitsGas`, `PqChatGas`, `PqVaultGas`, 451 of 5,387 `sdk_gas.json` keys, the size baseline lowered
for eight contracts). No storage layout, typehash or selector moved. `test/account/SmartKeyAccount.t.sol`
`test_passkeyOwnerCallWithoutPrecompile` mocks the absent 0x100 precompile as what it is (a successful call without return
data), since OpenZeppelin 5.7.0's `P256` runs `invalid()` on a failing call.

Change (controller, owner: no, owner may override, 2026-11-29; status: a dated exception, beside the pin in `ci.yml`'s
header): **cargo-deny stays 0.22.1, not 0.22.2** (cargo-audit 0.22.2 → 0.23.0, cargo-deny 0.20.2 → 0.22.1 moved). Held by
`taiki-e/install-action` v2.90.11 (2026-11-26, its newest release), whose manifest ends at 0.22.1; a version outside the
manifest falls back to cargo-binstall without the manifest's sha256 pin. 0.22.2 only turns a PackageSpec panic into an
error; its verdicts on all 13 locks equal 0.22.1's. Every policy sets `advisories.unmaintained = "all"`, because 0.22.0
changed its default to `workspace` and the unmaintained ignores stopped matching. Ends with an install-action release whose
manifest has 0.22.2; review 2026-12-13.

Change (controller, owner: no, owner may override, 2026-11-29; status: BUILT on branch `deps-alloy`, UNAUDITED): **reqwest
0.12 → 0.13.5 keeps today's TLS: rustls with *ring* and the bundled *webpki-roots* (option (a)).** reqwest is built
`rustls-no-provider`; one `scaas-rpc` builder (`clients/scaas-rpc/src/tls.rs`) passes the TLS configuration in with
`tls_backend_preconfigured` (webpki over `webpki_roots::TLS_SERVER_ROOTS`, with ring), and each binary and test helper
installs ring as the process provider (`install_default_provider`, a no-op the second time). No aws-lc-rs (a CI step in five
jobs checks `cargo tree -i aws-lc-rs` is empty), no OS trust store, no Android JNI initialisation; the deny allow lists are
unchanged; `tests/tls.rs` runs a local CA and TLS server (ring only). Rejected, option (b): aws-lc-rs with the platform
verifier (a C build, OpenSSL / ISC licences, Android JNI). With it: `wasm-streams` `=0.4.2` → `=0.5.0`, the line reqwest
0.13.5 takes (^0.5), restated as CLI-SDK-0033's exact pin; alloy 1.6.3 → 2.6.1 (`~2.6`, ARCH-POS-0012).

Change (controller, owner: no, owner may override, 2026-11-29; status: BUILT on branch `deps-rust-toolchain`, cfe15e93f):
**the Nethermind plugin's Rust build image moves with the toolchain**, `rust:1.97.1-bookworm` → `rust:1.100.0-trixie` by
digest plus rustup 1.100.1 (no 1.100.1 image was published yet), clang Debian 12 14.0.6 → Debian 13 19.1.7; one re-pin of
`SelfTest.ExpectedLibrarySha256` per set, old → new: `n2048-kmax1024` 16b4b0cb… → b1db2606…, `n2304-kmax4096` f397d9c1… →
8383d69e…, `n2560-kmax16384` a5c1a706… → 820b5280…, `n2816-kmax65536` 911818ec… → 89f17244…; two builds per set, the second
with the apt, rustup and cargo layers rebuilt, are identical. When `rust:1.100.1-trixie` is published the image moves to it by
digest (same toolchain; a rebuild confirms the library). The values were made on the lane's tree; they are rebuilt on the
integrated tree and reviewed before an image rolls out (the open item below).

Change (controller, owner: no, owner may override, 2026-11-29; status: a dated exception in `scaas-tui`'s `deny.toml`, on
branch `scaas-tui` after its merge of `deps-bump`, 5c3e090e6):
**`scaas-tui` skips the duplicate `curve25519-dalek@4`** in cargo-deny's bans: schnorrkel 0.11.5 (through ua-rs) holds 4,
matrix-sdk 0.20.0 brings 5. ua-rs's own one-version rule is unchanged. Review 2027-02-28.

Change (controller, owner: no, owner may override, 2026-11-29; status: BUILT on branch `deps-crypto`, 600931636 and d44a281f2,
UNAUDITED; security-relevant): **arkworks 0.5 → 0.6 keeps every point decode's all-zero verdict.** ark 0.6 gives bn254 and
BLS12-381 `ZeroFlag = ()`, so `Affine::new_unchecked(0, 0)` is the identity and passes `is_on_curve()`; under 0.5 it was an
off-curve point and refused. Unguarded, `ua-rs` `verify::g1` (BLS signatures, Schnorr `R` and keys of 0x0104, 0x0105 and
0x0141, group-kind points, bls12381-multi G1) would have read an all-zero input as the identity, so a zero BLS key with a zero
signature pairs 1 = 1 and verifies: a forgery. Guarded: `verify::g1` refuses `is_zero()`, and a new helper `verify::g2_key`
refuses a zero public key for both BLS min-sig verifiers (0x0107 bn254 G2, 0x0106 BLS12-381 G2); the identity checks already
in `keydata` (bn_g1, bls_g1, bn_g2, bls_g2), `musig2::bn_parse` and FROST-BN254 `deserialize` keep their verdicts; two decodes
read the all-zero encoding as the identity on purpose, unchanged since 0.5 by an explicit branch: `bls_multi::g2_decode`
(EIP-2537's encoding, as the precompile reads it) and zether-prover `curve::decode_point` (ZetherCurves' encoding). Only
scaas-ua, zether-prover and scaas-ct name arkworks; none decodes a compressed arkworks point or uses `CanonicalDeserialize`.
Tests: `verify::tests::all_zero_points_refused`, `verify::tests::every_point_decode_keeps_its_all_zero_verdict` (every site,
generators as positive controls), zether-prover `curve::tests::identity_verdicts_{bls,bn254}`. Mutants, one guard removed at
a time: `verify::g1`, the four `keydata` checks, `musig2::bn_parse`, FROST-BN254 and `verify::g2_key` are killed by the new
tests (the `verify::g1` mutant by nothing older: no earlier test covered the zero-point forgery); zether-prover's
`decode_point` branch is equivalent under 0.6. `Affine::infinity` is private in 0.6: four reads became `AffineRepr::is_zero`,
identity encodings unchanged. No vector moved.

Change (2026-11-29, the owner's Changes of 2026-11-28 on Falcon, items (2) and (3); status: BUILT on branch `deps-crypto`,
141a2beec, UNAUDITED; the audit read is still owed): **falcon-rs 0.4.0 `round3` replaces the PQClean C on native too**, so
ua-rs has one Falcon implementation, pure Rust, for wasm32 and native. The vendored 0.4.0 package's `round3` dependency
points at the vendored 0.3.1 by one named `scripts/vendor.sh` step (`round3_path`); `falcon::round3` is the published 0.3.1
crate unchanged, the tree the Fable read on wasm32 covers. Before the switch, `tests/fndsa_vrfy.rs` ran falcon-rs beside the
live PQClean C: 844 FN-DSA rows (48 accept, 796 refuse) equal, 48 wallet cases (four mnemonics × two kinds × three paths × two
messages) with key pairs and fixed-randomness signatures byte-equal (digest `aad3af3e…`), the key pairs of 1,000 seeds per
degree equal (`02513c7b…`); after it the same gate passes natively and in wasm32 under Node with the same digests; no vector
changed. The PQClean seeded glue moved to `clients/ua-rs/legacy/pqclean-falcon-seeded/` (its sources are not committed; the
legacy README names the `scripts/vendor.sh` revision that rebuilds them); ua-rs's `cc` build dependency is gone; CLI-UAL-0066
matches. Kept on PQClean on purpose: the dev-dependencies `pqcrypto-falcon` =0.4.1 / `pqcrypto-traits` =0.3.5 of
`scaas-node` and `scaas-pqz-verifier`, an independent cross-check that signs with fresh random keys every run against the
node's relayer pre-check and the Solidity Falcon verifier (moving them would make falcon-rs check itself); their
RUSTSEC-2026-0162 / -0163 / -0165 are unmaintained notices, dev-only, ignored with reasons; ends when a second audited
pure-Rust Falcon signer exists; review 2027-02-28. Owed: the audit read of falcon-rs 0.4.0 `round3` on native
(ARCH-POS-0014); until then UNAUDITED.

Change (controller, owner: no, owner may override, 2026-11-29; status: every hold beside its pin and, where the check reads the
pin, a row of `scripts/deps_exceptions.toml`): **the round's other holds.** Each names its holder at its version, the release
that ends it and its review date.
- `curve25519-dalek` 4.1.3 (ua-rs, pqz-ffi) and `ed25519-dalek` 2.2.0 (ua-rs, scaas-node): schnorrkel 0.11.5 (newest,
  curve25519-dalek ^4.1.3) and one curve25519-dalek per lock (ARCH-POS-0025); pqz-ffi is in scaas-ua's graph and its sealed
  opening's X25519 is ua-rs `wallet/kem.rs`'s ladder. Ends with a schnorrkel release on curve25519-dalek 5, ua-rs and pqz-ffi
  together; review 2027-02-28.
- `rand_core` 0.6, `rand_chacha` 0.3, `getrandom` 0.2 (ua-rs, zether-prover, scaas-ct; getrandom 0.2 also in scaas-rpc,
  scaas-sdk and pqchat-core, whose wasm32 `js` backend it sets): frost-core 3.0.0 (rand_core ^0.6), ark-std 0.6.0 (rand
  ^0.8) and alloy 2.6.1 (k256 0.13), each its newest. Ends with their releases on rand_core >= 0.9; review 2027-02-28.
- `rand` 0.8 (scaas-node) and `rand_core` 0.6 (scaas-pqz-verifier dev): eth-keystore 0.5.0 (newest, rand ^0.8), also
  alloy-signer-local's rand ^0.8. Ends with an eth-keystore release on rand_core >= 0.9; review 2027-02-28.
- `sha2` 0.10.9 as `sha2-for-ark` (ua-rs, zether-prover): ark-ff 0.6.0 (newest), whose `DefaultFieldHasher` takes digest
  ^0.10. Ends with an ark-ff release on digest 0.11; review 2027-02-28.
- `uniffi` 0.31 at 0.31.2 (scaas-sdk, scaas-sdk/ffi, the CI uniffi-bindgen, uniffi-bindgen-cs v0.11.1+v0.31.0,
  uniffi-bindgen-java 0.4.2): uniffi-bindgen-go v0.7.1+v0.31.0 and uniffi-bindgen-cpp v0.10.0+v0.31.0, each its newest
  release. Ends when both release on uniffi >= 0.32; then the crate, the CLI and all four generators move together; review
  2027-02-28.
- Solana test types `solana-keypair` 3, `solana-signer` 3, `solana-transaction` 4, `solana-message` 4, `solana-account` 4,
  `solana-clock` 3: litesvm 0.18.2 (newest) requires them. Ends with a LiteSVM release on the newer majors; review 2027-02-28.
- TON `typescript` 6.0.3: ts-jest 29.4.15 (newest, peer `typescript >=4.3 <7`). Ends with a ts-jest that accepts 7; review
  2027-02-28. TON `@tact-lang/compiler` 1.6.13 (newest, npm-deprecated for Tolk): ends with the Tolk port (NET-TON-0001's
  Change of 2026-11-29).
- Algorand `attrs` 25.4.0, `cattrs` 25.3.0, `mypy` 2.1.0, `packaging` 24.2, `structlog` 25.5.0: puyapy 5.10.1 (newest) pins
  `attrs<26`, `cattrs<26`, `mypy==2.1.0`, `packaging~=24.0`, `structlog<26`. Ends with a puyapy release that lifts the pin;
  review 2027-02-28.
- `pqz-core/artifact` base `ubuntu:24.04` and node 26.8.1 (LTS targets Ubuntu 26.04, Node 26.13.1): the measured toolchain of
  `expected-results.json` (clang-18 / lld-18 18.1.3, gcc-13 13.3.0, cmake 3.28.3 from the 24.04 snapshot). Ends with an owner
  re-measure that rewrites `expected-results.json`; review 2027-01-31.
- clang 18 in the pqz CI jobs (18.1.8 from Ubuntu 26.04's archive, `/usr/lib/llvm-18/bin` first on PATH) and the artifact
  image: the C core's compiler of record (KATs, constant-time results, fuzz corpora, the artifact's measurements); LLVM
  publishes no LTS. Moving it is a pqz-core change with a full gate at the four sets; ends with an owner or controller call on
  the C core's compiler; review 2027-02-28.
- `buf_redux` 0.8.4 and `multipart` 0.18.0 (a future-incompatibility warning on rustc 1.100): not a repository dependency;
  the CI tool `wasm-bindgen-cli` 0.2.130 (newest, job `ua-rs-fndsa-wasm`) pulls them through `rouille` 3.6.2 (newest).
  Ends with a wasm-bindgen-cli release without rouille, or the rustc release that turns the warning into an error (then pin
  that install's toolchain or replace the runner); review 2027-02-28.
- Residues under a host SDK, no direct dependency held: crypto-bigint 0.5.5 (RUSTSEC-2026-0387) in every contract-family lock
  through the host's k256 / p256 0.13 (soroban-env-host 30.0.1; agave-precompiles / solana-secp256k1-program 3.0.1 under
  LiteSVM; near-vm-runner 0.38.0, near-sdk's `unit-testing` host, in no contract wasm; cosmwasm-crypto 3.0.11, with sha2 0.10
  through cosmwasm-std): ends with host releases on elliptic-curve 0.14, review 2027-02-28; Solana's agave-precompiles up to
  4.4.2 pin `ed25519-dalek =1.0.1`, so RUSTSEC-2022-0093, RUSTSEC-2024-0344 and RUSTSEC-2026-0097 stay through LiteSVM,
  dev-only, under the Dependabot dismissal of 2026-11-08 (litesvm 0.18 ended only RUSTSEC-2026-0385, ctutils).
- Ended in the round: `sha2` =0.11.1 in scaas-ua (pqz-ffi's pin moved); the Dart binding packages and SDK floor of
  `clients/scaas-sdk/bindings/dart` (freezed 4 with the generator move, 906796649).

Change (controller, owner: no, owner may override, 2026-11-29; status: BUILT in the policy files of each lane): **advisory
accepts removed or re-dated.** Removed, because the advisory left the graph: RUSTSEC-2026-0253 (lru 0.16.4; alloy-provider
2.6.1 takes lru ^0.18.2) and RUSTSEC-2026-0441 (pin-utils, unmaintained; wasmtimer 0.4.5 dropped it) from the deny files of
scaas-node, scaas-pqz-verifier, scaas-rpc, scaas-sdk and pqchat-core; RUSTSEC-2026-0459 (libsqlite3-sys) from scaas-node
(sqlx 0.8.6 → 0.9.1, libsqlite3-sys 0.40.0) and from scaas-matrix (matrix-sdk 0.20.0, libsqlite3-sys 0.39.1, patched from
0.39.0); RUSTSEC-2023-0071 (rsa 0.9.10) from scaas-node's `audit.toml` (rsa left the lock with sqlx 0.9.1); RUSTSEC-2026-0319
(anymap2, unmaintained) from scaas-matrix (matrix-sdk 0.20.0 uses anymap3 1.1.0); RUSTSEC-2024-0436 (paste, unmaintained) from
ua-rs's `deny.toml` (ark 0.6 dropped paste). Re-dated: RUSTSEC-2026-0543 (chrono, unmaintained, no vulnerability) stays in
scaas-matrix, held by oauth2 5.0.0, a hard dependency of matrix-sdk 0.20.0; ends with a matrix-sdk release whose oauth2 drops
chrono; review 2027-02-28. **RUSTSEC-2026-0387 (crypto-bigint 0.5.5) stays accepted** in scaas-node, scaas-pqz-verifier,
scaas-rpc, scaas-sdk and pqchat-core (`deny.toml` and `.cargo/audit.toml`) with a new exit text: alloy 2.6.1 (the newest) and
alloy-primitives 1.7.3 still require k256 ^0.13 (alloy-signer / alloy-signer-local / alloy-primitives → k256 0.13.4 →
elliptic-curve 0.13.8; alloy-signer-local 2.6's own coins-bip32 0.14 is on k256 0.14); ends with alloy on k256 >= 0.14;
review 2027-02-28; checked 2026-11-29. ua-rs's FROST accept of RUSTSEC-2026-0387 (the owner's Change of 2026-11-28 under
[CLI-UAL-0051](CLI-UAL-0051.md)) is unchanged.

Change (open, for the owner, 2026-11-29): **the PQZ plugin's `SelfTest` library-hash pins on `dev` were already stale.** On the
same tree, dev's Dockerfile (`rust:1.97.1-bookworm`) builds the `n2304-kmax4096` `libpqz_ffi.so` as `b6ff9c8c…`, not the
pinned `f397d9c1…`: pqz-core moved after the 3zh-core pins, which came from the reviewed commit (`FFI_REV`), not from the
tree. The four new pins of the controller Change above are rebuilt on the integrated tree (`ffi-hashes.sh`, and again with
the build cache off) and need the library review step before any image rolls out; the owner decides that review.

Change (owner: yes, 2026-11-29, closes the open Change above, as proposed): the four new pins are reviewed as libraries (the
W-G step of the 2026-10-19 plugin review fixes: the library built from the reviewed tree, reproducible with and without the
build cache) in the joint Fable review of user-profiles W7–W8 and round `ton-tolk`, on dev; no PQZ image built from these pins
rolls out (reset 8b-6 included) before that review passes.

Change (2026-11-30, controller calls on the wave-2 review S-1 … S-4, F-2 … F-4, F-10, owner may override; status: BUILT on
branch `ton-pins-fixes`, the library UNAUDITED; whether the pins pass is still the owner's): (1) the hash script is in the
repo, `pqz-core/nethermind/ffi-hashes.sh`, and builds from a commit's archive (`git archive`, as `build-image.sh`'s
`FFI_REV`), printing the commit; the `ffi-hashes.sh` named above was the lane's scratch script, whose build context was its
work tree. (2) The Dockerfile's `rust` stage installs no clang (the node's library has no C backend; the hash follows the base
image's digest and the toolchain), pins the rustup-installed 1.100.1 by the digest of its sysroot files
(`RUST_TOOLCHAIN_SHA256`, until `rust:1.100.1-trixie` is published), and the BuildKit frontend is pinned by digest. (3) Rebuilt
on the review-fix tree with that Dockerfile: the four values unchanged; the plugin's whole suite (corpus replay included) passes
against each pinned file; evidence `pqz-core/nethermind/runs/2026-11-30-pins-review-fixes.txt`. (4) The plugin hashes and
loads the same bytes (`PqzNative.Image`, loaded from a sealed memfd), never the path twice.

Change (2026-11-30, controller calls on the wave-2 second-pass review S2-1 … S2-4, owner may override; status: BUILT on
branch `pins-s2-fixes`, the library UNAUDITED): (1) `RUST_TOOLCHAIN_SHA256` leaves `lib/rustlib/components` out of the
sysroot digest (the file lists rustup's install order, which varies with the download order): new value `11b2fb3f…`, one
value over twelve fresh installs. (2) The plugin keeps each library's memfd open for the life of the process, so its
`/proc/self/fd/<n>` name is never reused for another library, and `Image` / `LoadImage` take one lock. (3) The suite's
library check compares with the set's `ExpectedLibrarySha256`; `PQZ_EXPECT_PINNED=1` (pins runs) requires it equal, and
the suite rows record the loaded hash. (4) Rebuilt from commit `d0efc1d5e` with and without the build cache: the four
library pins unchanged; evidence section 4 of `pqz-core/nethermind/runs/2026-11-30-pins-review-fixes.txt`.
Review result (2026-11-30): the SelfTest library pins pass the wave-2 review (Fable areas S, S2, S3: no P0, P1 or P2
open; the reviewer rebuilt all four pins byte for byte at `35a66dcfc` without the cache). Open P3 only: S3-1 (the
`LibraryDirectory` setter outside the lock), S3-2 (`PQZ_EXPECT_PINNED` enforced in one test, not the fixture), S3-3 (the
script's "from the build cache" line). The owner's condition (no PQZ image from these pins before the review passes) is
met; a roll-out stays the owner's word; the library stays UNAUDITED.

Change (owner: yes, 2026-11-29, on the 2026-11-28 Changes above, item (2) and the native replacement): **no audit round for
`falcon-rs` 0.4.0.** Its `round3` is a re-export of the published 0.3.1 crate, unchanged, the tree unit 32 `vendor-falcon-rs`
read (2026-11-26); the 0.4.0 wrapper, the `vendor.sh` `round3_path` step and the `ua-rs` glue of `141a2beec` (native now on
falcon-rs, the PQClean glue in `clients/ua-rs/legacy/`) are accepted without a separate read. The 0.3.1 tree keeps its unit-32
record; the wrapper and the glue stay UNAUDITED until a later round covers them.

Change (controller, owner: no, owner may override, 2026-11-30): **RUSTSEC-2026-0620 is accepted with a review date.** The
advisory (published 2026-11-29: wrong scalar multiplication on the AVX-512 backend of `curve25519-dalek`; patched only in 5.1.0
of the same day) reached every Rust graph: 4.1.3 through `ed25519-dalek` 2 / `x25519-dalek` 2, which require `^4`, and 5.0.0
in `scaas-matrix`. Neither selects the backend here: 4.1.3 picks AVX-512 at run time only when built with a nightly
compiler, and every build is on the stable toolchain of `rust-toolchain.toml`; 5.0.0 needs `--cfg curve25519_dalek_backend` or
the `avx512ifma` / `avx512vl` target features, which nothing in the repository sets. The id is ignored, with that reason, in
every `deny.toml` and `.cargo/audit.toml` that runs in CI (scaas-profile gets its first `.cargo/audit.toml`). Review
2026-12-13 (looked at again on 2026-12-27, next 2027-01-15: the Change of that day below): `scaas-matrix` moves to
5.1.0 once 14 days old; the 4.x graphs leave the ignore when the dalek 2 crates
move to 5.x.

Change (owner: yes, 2026-12-07; status: BUILT on branch `id-pad4`): **a release that fixes a RustSec advisory is exempt from
the 14-day line.** When an advisory fails `cargo deny` or `cargo audit` on a committed lock and a patched release exists, that
release is taken at once, whatever its age. First use: `serde_json` 1.0.154 → 1.0.157 (released 2026-12-07, the newest) for
RUSTSEC-2026-0649 (a `RawValue` deserialised from a `Map` skips JSON validation) and RUSTSEC-2026-0650 (parsing a `Value` from
untrusted input can overflow the stack; patched from 1.0.157), in every tracked lock outside `legacy/` that a CI job or
`deps-weekly.yml` reads (30 locks; only `serde_json` moves in each), and the exact pins of `clients/ua-rs/fuzz`,
`clients/ua-rs/tests/fndsa/wasm` and `smartcontracts/evm/script/pqz/wallet` (`=1.0.154` → `=1.0.157`). The run-record and
spike locks under `runs/`, `smartcontracts/soroban/spike` and `smartcontracts/soroban/research/pqz-measure` stay: no CI job
reads them. Where no patched release exists the advisory is accepted with its reason and a review date: RUSTSEC-2026-0651
(`pqcrypto-falcon` 0.4.1: with feature `serialization`, `DetachedSignature` derives `Deserialize` with an unbounded length
field, and `verify_detached_signature` then reads out of bounds; no patched release, the crate is unmaintained and its
repository archived) is ignored in `deny.toml` and `.cargo/audit.toml` of `scaas-pqz-verifier` and `scaas-node`. There
`pqcrypto-falcon` is a dev-dependency only, kept on PQClean as an independent cross-check of the contracts' Falcon verifiers
beside the clients' `falcon-rs`; `serialization` is off (no `serde` in its lock entry); the tests only sign (`detached_sign`,
then `as_bytes`) and never deserialise or verify a `DetachedSignature`. Review 2027-02-28, with the crate's other entries.

Change (controller, owner: no, owner may override, 2026-12-13; status: BUILT on branch `pqz-anonymity-build`): **the
Nethermind plugin's Rust build image is `rust:1.100.1-trixie`**, by digest
(`sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2`, published 2026-12-04). This ends the
exception of 2026-11-29 above (the `rust:1.100.0-trixie` image plus a rustup-installed 1.100.1, pinned by the
`RUST_TOOLCHAIN_SHA256` sysroot digest): the rustup step and the sysroot digest are gone, the image digest pins the
toolchain, and the `rust` stage still refuses any `rustc --version` other than `rustc 1.100.1 (20ddd0171 2026-11-25)`
before it compiles anything, with `RUSTUP_AUTO_INSTALL=0` so that rustup cannot fetch an unpinned 1.100.1 into another
image (a control on the 1.100.0 image: refused, "toolchain '1.100.1-x86_64-unknown-linux-gnu' is not installed"). The `SelfTest.ExpectedLibrarySha256` pins are rebuilt on it (`ffi-hashes.sh`).

Change (controller, owner: no, owner may override, 2026-12-14; status: BUILT on branch `fndsa-multi-build`; spec
[2026-12-13-fndsa-multi-l01](../superpowers/specs/2026-12-13-fndsa-multi-l01.md), its vendoring rule): **the pinned Aerie lock.**
`vendor/aerie-49b6c21` and `vendor/akita-e023b6a` stay at the commits the spec pins, and every crates.io and git package
that an Aerie or Akita crate reaches stays at the version of Aerie's own `Cargo.lock` at that commit, in that tree's
lock and in every lock that builds `pqz-core/fndsa-multi`, whatever the 14-day line says. Reason: upstream constraint,
the pinned Aerie lock. It ends with the next Aerie pin (a new directory and a full rerun of the spec's §8 and §9);
review 2027-03-14 (rows `aerie-49b6c21`, `akita-e023b6a` of `scripts/deps_exceptions.toml`). The releases this
decision takes at once still move: `serde_json` 1.0.157 and `ctutils` 0.4.8 (RUSTSEC-2026-0649, -0650, -0385) and
`serde` 1.0.228 (the yanked 1.0.229), listed in `vendor/aerie-49b6c21.VENDORED.md` and checked by
`scripts/aerie_lock_check.py`.

Change (controller, owner: no, owner may override, 2026-12-14; status: BUILT on branch `fndsa-multi-build`, plan
2026-12-13-fndsa-multi-l01 Task 10): **the fuzz workspace's lock follows the pinned Aerie lock.** `pqz-core/fuzz` builds
`pqz-core/fndsa-multi` (its target `fndsa_multi`), so the Change above holds its lock to Aerie's versions; the packages
it shares with `pqz-ffi`'s side move down with them in that lock only: `cc` 1.8.0 to 1.4.4, `cfg-if` 1.0.5 to 1.0.4,
`cpufeatures` 0.3.1 to 0.3.0, `find-msvc-tools` 0.1.14 to 0.1.11, `proc-macro2` 1.0.107 to 1.0.106, `quote` 1.0.47 to
1.0.46, `syn` 2.0.119 to 2.0.118, `unicode-ident` 1.0.27 to 1.0.24. Reason: lock parity with the vendored Aerie, checked
by `scripts/aerie_lock_check.py lock pqz-core/fuzz/Cargo.lock` (Task 1's check, in `backends.sh locks`). Scope:
`pqz-core/fuzz/Cargo.lock` only; `pqz-core/ffi/Cargo.lock` and every other lock are unchanged. Ends with the next Aerie
pin bump; review 2027-03-14. The packages are transitive (none is a direct dependency of `pqz-fuzz`), so
`scripts/deps_current.py` reads none of them and `scripts/deps_exceptions.toml` has no row (it would print STALE); the
note beside the pin is in `pqz-core/fuzz/Cargo.toml`.

Change (controller, owner: no, owner may override, 2026-12-14; status: BUILT on branch `fndsa-multi-build`, plan
2026-12-13-fndsa-multi-l01 Task 11): **`pqz-ffi`'s lock follows the pinned Aerie lock too.** `pqz-ffi` takes
`pqz-core/fndsa-multi` behind its feature `fndsa-multi` (the spec's FFI boundary), so its lock holds Aerie and the Change above
holds it to Aerie's versions: in `pqz-core/ffi/Cargo.lock`, `cc` 1.12.0 to 1.4.4, `sha2` 0.11.1 to 0.11.0, `zeroize`
1.9.1 to 1.9.0, `const-oid` 0.10.3 to 0.10.2, `cpufeatures` 0.3.1 to 0.3.0, `cfg-if` 1.0.5 to 1.0.4, `find-msvc-tools`
0.1.16 to 0.1.11, `proc-macro2` 1.0.107 to 1.0.106, `quote` 1.0.47 to 1.0.46, `syn` 2.0.119 to 2.0.118, `unicode-ident`
1.0.27 to 1.0.24. Same reason, check (`aerie_lock_check.py lock pqz-core/ffi/Cargo.lock`, in `backends.sh locks`),
end and review date as the fuzz lock's. Every lock that takes `pqz-ffi` without the feature is unchanged. Two are
direct dependencies of `pqz-ffi`: `cc` (feature `pqzl-c`, a minor behind: row `cc` 1.4 of `scripts/deps_exceptions.toml`,
path `pqz-core/ffi/`) and `sha2` (feature `prove`, a patch behind: a warning only); the note beside each pin names
this Change.

Change (owner: yes, 2026-12-14; status: BUILT on branch `fndsa-multi-build`; review row B-5 of the `fndsa512-multi` L0
and L1 review): **`pqz-ffi`'s lock at Aerie's lower versions is confirmed for the test chains.** The Change above
(`pqz-ffi`'s lock follows the pinned Aerie lock) stands with the owner's confirmation, under three conditions:

1. `cargo audit` on `pqz-core/ffi/Cargo.lock` reports no vulnerability in a package that the Aerie downgrade or the
   Aerie and Akita dependencies brought into that lock.
2. It ends at the next Aerie pin. A new pin re-decides every version in the lock.
3. `sha2`, `zeroize` and `cc`, the three lowered packages that are relevant to cryptography (a hash, the wiping of
   secrets, the compiler driver of the C core), are named in the mainnet bar of `fndsa512-multi`
   ([CTR-UA-0076](CTR-UA-0076.md)).

The confirmation covers the test chains only; it says nothing for a chain with value. Not taken: a second library
for `FNDSA_MULTI` with a lock of its own (a second reviewed hash per set and a second load path). Record of condition
1: `runs/2026-12-14-fndsa-multi-t15-audit-summary.txt` (the four locks that build `pqz-core/fndsa-multi`; advisory
database of 2026-12-14): no vulnerability in such a package; two warnings on packages that came with Aerie, `paste`
1.0.15 (unmaintained, RUSTSEC-2024-0436) and `pin-project-lite` 0.2.17 (yanked), which are not vulnerabilities. The
run was made once by hand: no scheduled `cargo audit` reads `pqz-core/ffi/Cargo.lock` yet, so a later advisory on a
lowered package is seen only when the run is repeated. Row `cc` 1.4 of `scripts/deps_exceptions.toml` carries the
ruling.

Change (controller, owner: no, owner may override, 2026-12-14; call 15-A of the same review): **the scope of
condition 1 above is the packages Aerie and Akita brought.** The same run reports one vulnerability on
`pqz-core/ffi/Cargo.lock`: RUSTSEC-2026-0620 on `curve25519-dalek` 4.1.3. It is outside the condition, for two reasons.
It predates the branch: 4.1.3 is a direct dependency of `pqz-ffi` (the X25519 of the sealed opening) and was in that
lock at the merge base, so neither the Aerie downgrade nor an Aerie or Akita dependency brought it; it has its own
row in `scripts/deps_exceptions.toml`, which ends at a `schnorrkel` release on `curve25519-dalek` 5. And it is not
reachable: the advisory is in the AVX-512 IFMA backend, which 4.1.3 compiles only under `cfg(nightly)`, and its build
script sets that only when the compiler is a nightly `rustc`. So it is not reachable in any build on the pinned stable
1.100.1 toolchain that `rust-toolchain.toml` pins (the Change of 2026-11-30 above): every shipped build and every CI
default. A manual CI run with a nightly toolchain (the `rust_toolchain` input of `ci.yml`) is not a shipped build
(call 15-B, controller, owner: no, 2026-12-15, on a review finding that the input can select a nightly).
`RUSTC_BOOTSTRAP`, which one sanitizer script sets, does not change the channel the build script reads.

Change (controller, owner: no, owner may override, 2026-12-16; status: BUILT on branch `zether-pool-l3-fix-vectors`, the
zether-pool L3 round-end review D-5): **the arkworks 0.5 advisories carry the `ark-*` exception's exit.** RUSTSEC-2024-0436
(paste), RUSTSEC-2024-0388 (derivative) and RUSTSEC-2025-0055 (tracing-subscriber 0.2.25) reach ua-rs's default graph again
through arkworks 0.5, held by Jellyfish for the Zether pool (feature `zether`, the pool crate), so the removal of
RUSTSEC-2024-0436 from ua-rs's `deny.toml` recorded above no longer holds. Each of their rows in the `deny.toml` of ua-rs,
scaas-sdk and zether-prover/pool and in the `audit.toml` of scaas-sdk and pqchat-core names the exit "a Jellyfish release
on arkworks 0.6" and "review by 2027-02-28", the `ark-*` exception's (`scripts/deps_exceptions.toml`), which
`scripts/check_advisory_exits.py` reads.

Change (owner: yes, 2026-12-17; status: BUILT on branch `docker-bundle`; owner ruling 9 of the node and verifier-service
Docker bundle, its re-review row F-5, [ARCH-POS-0045](ARCH-POS-0045.md)): **the verifier's lock is exempt from the
pinned Aerie lock until the service binary's own hash is pinned.** `scaas-pqz-verifier` builds `pqz-core/fndsa-multi`
through `pqz-ffi`'s feature `fndsa-multi` (the bundle's owner ruling 6), so the Change "the pinned Aerie lock" of
2026-12-14 above would hold `scaas-pqz-verifier/Cargo.lock` to Aerie's versions. It does not, until then: that lock
resolves the packages below Aerie and Akita as the service's other dependencies require. On 2026-12-17
`scripts/aerie_lock_check.py lock` reports 27 differences in it, among them `sha2` 0.11.1, `zeroize` 1.9.2, `smallvec`
1.16.2 and `cc` 1.6.0 against Aerie's 0.11.0, 1.9.0, 1.15.2 and 1.4.4 (`zeroize` 1.9.0 cannot resolve there:
`clients/ua-rs` requires 1.9.2), and its `sources` check passes; `pqz-core/fndsa-multi/backends.sh locks` does not
read the lock. Consequence: the library that the verifier image's `lib` stage builds and checks against
`Nethermind.Pqz/SelfTest.cs` is a sibling build of the same sources under `pqz-ffi`'s lock, and the service binary links
those sources resolved under its own lock, so the reviewed library hash covers the sources and the toolchain, not the
binary's dependency graph (`docker/README.md`, plan 2026-12-16-node-verifier-docker). Scope: `scaas-pqz-verifier/Cargo.lock`
only; every other lock that builds the crate stays under the Change of 2026-12-14. Ends when the service binary's own
hash is pinned (D5 of that plan, PLANNED; a TODO.md row), or earlier with the next Aerie pin, which re-decides every
lock. Not taken: parity in the verifier's lock (eighteen packages lowered, `ua-rs`'s `zeroize` floor lowered, seven
packages that only feature unification brings listed) and linking the `lib` stage's artefact through the C ABI.

Change (controller's review, owner: no, 2026-12-27; the word on library bumps is the owner's, 2026-12-25; status: a
review, no code): **RUSTSEC-2026-0620 was looked at again: its reason holds in every lock, next review 2027-01-15.** Of
the committed locks outside `legacy/`, 35 hold `curve25519-dalek`: each holds 4.1.3, and five hold 5.0.0 beside it
(`clients/scaas-matrix`, `smartcontracts/solana`, `smartcontracts/soroban` with its `spike` and
`research/pqz-measure`); none holds 5.1.0. Every build is still on the stable toolchain of `rust-toolchain.toml`
(1.100.1), so 4.1.3 does not compile its AVX-512 backend; and nothing tracked sets `--cfg curve25519_dalek_backend` or
the `avx512ifma` / `avx512vl` target features for a Rust build, so 5.0.0 does not select it (the only
`target-cpu` the tree names is `x86-64-v3`, in research notes and scripts, which has no AVX-512). By a search of the tracked files; nothing was
built. The move of 5.0.0 to 5.1.0 that the Change of 2026-11-30 set for 2026-12-13 was not made and is not made by
this review: **no library is bumped without the owner's word** (owner 2026-12-25). The ignores stay, with their
reasons. Not judged here: the 3.2.0 that the Solana lock also holds, which the Change of 2026-11-30 does not name.

Change (owner: yes, 2026-12-28; status: a rule of work from that day, the check needs no change; the approved moves are
not made yet): **no dependency moves without the owner's approval, at any level.** A major, a minor, a
patch, a lock-only move, a toolchain or a tool: each is proposed with its reason and what it moves (suites, vectors, pins,
bytes), and is made only after the owner approves that move. Nothing in this entry is leave to bump by itself any more,
and no agent, controller call or scheduled job bumps.
- **What is proposed.** A major behind the line is proposed as nearly mandatory: it is kept back only where the move is
  impossible, and then with its blocker written as an exception (the release or event that ends it, a review date). A
  minor behind is weighed one by one, on what it brings and what it moves. A patch is proposed only for a severe
  security fault that the code in use can reach; any other patch waits for the next minor or major of that dependency.
- **The check is unchanged.** `scripts/deps_current.py` and `deps-weekly.yml` keep their exit rules: red on a major or a
  minor behind without a written exception, a warning on a patch behind. A red run is a report for the owner, the
  list from which moves are proposed; it is not leave to bump, and it is not closed by a bump nobody approved. An
  approved hold is an exception row as before.
- **What this replaces.** (1) The automatic lock move for an advisory: the third exception to the 14-day line
  (controller, 2026-12-22: "the lock moves to that patch release at once") and the same words of the Change of
  2026-12-07 ("that release is taken at once, whatever its age"). An advisory is now a report: the move is proposed
  when the fault is severe and reachable, else the advisory is accepted with its reason and a review date, as that
  Change already has it for an advisory without a patched release. What stays of both: an approved security patch is
  not held back by the 14-day line. The moves made under them (`serde_json` 1.0.157, `matrix-sdk` 0.20.1) stand.
  (2) The Rule's first point and the Change of 2026-11-28 "major bumps are not deferred" as orders that carry
  themselves out: they stay as the target a proposal is measured against (the newest major and minor at least 14
  days old, not yanked), and no longer move anything alone. (3) The second exception (2026-12-13, yanked releases)
  as a standing rule: its two dates have passed, and a move off a yanked release is proposed like any other.
  Unchanged: the 14-day line as the age a proposed target has, the LTS rule, the pinned Aerie lock, every written
  exception and its review date.
- **Approved on 2026-12-28.** (a) One PR, moving together: `slh-dsa` 0.2.0 (the code's move ends the exception of
  [NET-SOR-0017](NET-SOR-0017.md) and its row in `scripts/deps_exceptions.toml`), the small majors behind the line,
  and alloy 2.8.0 with the alloy crates of the same release. (b) A round of its own, the next contract-toolchain
  round, before the freeze: solc 0.9.0 with Foundry 1.10.1; bytecode, gas pins, the size baseline and every KAT
  made with forge move with it, old → new in its commits, and the `solc` and `foundry` rows of
  `scripts/deps_exceptions.toml` end with it.

Change (2026-12-29; status: made, pull request 218, in `dev`): **the moves approved on 2026-12-28 under (a) are made.** alloy 2.6.1 -> 2.8.0 with the alloy crates of that release, `slh-dsa` 0.2.0-rc.5 -> 0.2.0 (which ends the exception of [NET-SOR-0017](NET-SOR-0017.md)), `wasmparser` and `wasm-encoder` 0.245.1 -> 0.264.0, `@noble/post-quantum` 0.7.1 -> 0.8.0 in `clientkeys`, `near-crypto` and `near-primitives` 0.38.1 -> 0.39.1 in the NEAR tests, `@ton/crypto` 3.3.0 -> 4.0.0, `@aptos-labs/ts-sdk` 7.5.0 -> 8.0.2, `cryptography` 50.0.2 -> 51.0.1 and `pygls` 2.1.1 -> 3.0.0 in the Algorand toolchain, `golang.org/x/crypto` 0.59.0 -> 0.61.0 in `ua-go`. The version figures in the dated lines above (alloy 2.6.1 among them) are the record of their day. (b), solc 0.9.0 with Foundry 1.10.1, is not made.
