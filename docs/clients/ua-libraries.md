# UA identity libraries

The Universal Account identity layer ([accounts.md](../contracts/accounts.md) §1.3–§1.6) — kind table, ids, keyHash,
purpose tags, `ua_msg`, the portable registration digests (UA-8), the registry's `UAAuth` digest, member digests, canonical ids, the closed kind sets
and key-data validation — is implemented once on chain and in five client libraries, with bindings for C, C++, QML and Dart and a pure-Dart port. All of them must reproduce
`smartcontracts/vectors/ua/kinds.json`, `structures.json` and (UA-8) `portable.json`. UNAUDITED: no library is published as a package before an
audit.

| Library | Path | Runs in | Curve code | Test |
|---|---|---|---|---|
| Solidity `UAKinds` | `smartcontracts/evm/src/ua/UAKinds.sol` | the registry and tokens (on chain) | EIP-2537 MSM, the bn254 pairing precompile, modular arithmetic | `forge test --match-path test/ua/UAKinds.t.sol` |
| JS `ua.js` | `clients/clientkeys/src/ua.js` | browsers, the app, wallets | `@noble/curves` 2.4.0 | `npm test` in `clients/clientkeys` |
| Rust `scaas-ua` | `clients/ua-rs` | Rust services and the C, C++, QML and Dart bindings; planned for the node and zether-prover | `k256`, `p256`, `curve25519-dalek`, arkworks 0.5 | `cargo test` in `clients/ua-rs` |
| Python `scaas_ua` | `clients/ua-py` | client systems (ERP) | integers, `py_ecc` 6.0.0 | `python3 -m unittest -v tests.test_vectors` in `clients/ua-py` |
| Go `ua` | `clients/ua-go` | client systems | `gnark-crypto` v0.16.0, `filippo.io/edwards25519`, `math/big` | `go test ./...` in `clients/ua-go` |
| C# `Scaas.Ua` | `clients/ua-cs` | client systems (.NET) | `System.Numerics.BigInteger`, BouncyCastle (keccak) | `dotnet test` in `Scaas.Ua.Tests` |
| C++ `scaas::ua` | `clients/ua-cxx` | C++17 code without Qt (`#include "scaas_ua.hpp"`, CMake target `ScaasUa::scaas_ua`) | `scaas-ua` via `cxx` 1.0.205 | `ctest` in `clients/ua-cxx/build` |
| C `scaas_ua.h` | `clients/ua-c` | any language with a C FFI: C, Swift, Kotlin/JNI, Go cgo, Python ctypes, Zig, C# (`#include "scaas_ua.h"`, `libscaas_ua_c.a` / `.so`) | `scaas-ua`, header by cbindgen 0.28.0 | `cargo test` (header drift), the C smoke test and `python3 -m unittest -v tests.test_vectors` in `clients/ua-c`, after `cargo build` (the suite loads `target/debug/libscaas_ua_c.so`; override with `SCAAS_UA_C_LIB`) |
| QML `Scaas.Ua` / `UaKinds` | `clients/ua-qt` | Qt 6 QML apps (singleton `UaKinds`, defined in Rust with CXX-Qt 0.10.0) | `scaas-ua` | `QT_QPA_PLATFORM=offscreen ctest` in `clients/ua-qt/build` |
| Dart `scaas_ua_frb` | `clients/ua-dart-frb` | Dart / Flutter on Linux today (flutter_rust_bridge 2.13.0); Android, iOS, desktop planned; not the web: wallet secrets are Rust-owned `SecretBytes` written and read in place through `dart:ffi`, never through the bridge's codec (owner 2026-11-06) | `scaas-ua` | `dart test` in `clients/ua-dart-frb`, after `cargo build --manifest-path rust/Cargo.toml` (the test loads `rust/target/debug/libscaas_ua_frb.so`; override with `SCAAS_UA_LIB`) |
| Dart `scaas_ua` | `clients/ua-dart` | every Dart target incl. the web (pure Dart, no native code) | `BigInt`, in-package Keccak | `dart test` (and `-p node`) in `clients/ua-dart` |

**Directories.** Every UA client library lives in `clients/ua-<lang>`. Bindings over the Rust crate (`ua-rs`): `ua-c`,
`ua-cxx`, `ua-qt`, `ua-dart-frb`; independent ports with their own curve code: `ua-py`, `ua-go`, `ua-cs`, `ua-dart`. Package names
did not change with the 2026-10-12 directory rename (`scaas-ua` crate, `scaas::ua`, `Scaas.Ua`, `scaas_ua`, `scaas_ua_frb`).

**Vectors.** `node scripts/ua-vectors.mjs` in `clients/clientkeys` writes both files from `ua.js` on deterministic keys;
every valid row is accepted and every invalid row refused before it is written, and a clientkeys test regenerates them
byte for byte. The Rust crate's curve code is independent of noble: a row is accepted only when both agree. The other four
read the same files. Never edit them by hand.

**One API.** Each library has the same functions in its own case (`uaOf` / `ua_of` / `UAOf`): the table and closed sets
(`kindInfo`, `isNativeKind`, `isZetherKind`, `isSigningKind`, `isMemberKind(kind, hederaNative)`; JS names shown, the set predicates drop `Kind` elsewhere: `is_native` / `IsNative`), tags (`TAG`, `GROUP`,
`MSG_TAG`, `purposeTag`), ids (`uaOf`, `deriveUA`, `nativeId`, `inNativeSpace`, `canonicalId`), `keyHashOf`,
`validateKeyData`, digests (`uaMessage`, `chainKeyHash`, `uaAuthDomainSeparator`, `uaAuthDigest`,
`memberDigest`) and `encodeMsig`. UA-6 adds the PQZ key attribute ([accounts.md](../contracts/accounts.md) CTR-UA-0016): `isPqzHolder(kind)` (`mldsa44`, `mldsa65`, `fndsa512`, and `mldsa87`, `fndsa1024` since owner 2026-11-04) and `msigPqzEligible` (an `msig` whose non-PQ weight is below the threshold; PQ weight is kinds `0x0130`–`0x0135`). `mldsa87` (0x0134, [CTR-UA-0039](../contracts/accounts.md#CTR-UA-0039)): every library's kind table, key length 2,592 and group, BUILT on branch `mldsa87`; `ua-rs` (feature `pq`, `ml-dsa`'s `MlDsa87`) verifies it, the vectors (`kinds.json`, `structures.json`, `pq_kat.json`, `pq_external.json`, `pq_signatures.json`) carry its rows. `fndsa1024`
(0x0135, [CTR-UA-0040](../contracts/accounts.md#CTR-UA-0040)) the same way: every library's kind table, key length 1,793 with the header `0x0A`
and every `h_i < q` checked, group, holder; `ua-rs` (feature `pq`, `falcon-padded-1024` through falcon-rs, CLI-UAL-0066) verifies it; the vectors carry its
rows and `pq_external.json` the NIST round-3 Falcon-1024 KATs (`falcon1024_kat`). BUILT on branch `mldsa87`.

**Id display** (ua-mtx-merge spec §6, MD-9; BUILT on branch `ua-mtx-merge`, task T13). How a client shows a `bytes32` id before the
user signs: `idDisplay(id, kind)` (`id_display` / `IDDisplay` / `IdDisplay`; ua-c `scaas_ua_id_display`) takes `0x` + 64 hex
digits. An id with the top 96 bits zero (the native space, [CTR-UA-0003](../contracts/accounts.md#CTR-UA-0003)) is shown as its
EIP-55 address, as the contract reads it, whatever `kind` says; any other id is derived and shown only as
`urn:scaas:ua:v1:<kind name>:<hex32>` ([NET-ALL-0021](../networks/README.md#NET-ALL-0021)) under `kind`, the id's kind from its
registry record (0 = none known: `UAKindUnknown`, a native kind `UAKindNotDerived`, never an address). A malformed id is
`UAIdFormat`. clientkeys (`ua.js`) and ua-rs return the kind with the text (`{kind: "native", address}` /
`{kind: "derived", urn}`, `IdDisplay::Native` / `Derived`); the wrappers and the ports return the text, an address or a URN.
`smartcontracts/vectors/ua/id_display.json` (`node scripts/id-display-vectors.mjs` in `clients/clientkeys`) pins every library.

**UA-8: portable registrations** ([accounts.md](../contracts/accounts.md) CTR-UA-0007, CTR-UA-0031, CTR-UA-0032, plan `superpowers/plans/2026-10-30-ua8-portable-registrations.md`, tasks A1–A10). The chain-bound `popDigest` is **removed from the live API** of clientkeys, ua-py, ua-go, ua-cs, ua-dart and the four Rust wrappers (ua-c, ua-cxx, ua-dart-frb, ua-qt); their old files are in each package's `legacy/ua8/` (the Rust-wrapper copies there build only against `ref/pre-ua8`). ua-rs and zether-prover keep the old functions public in source under a `_v1` name (`pop_digest_v1`, `holder_pop_message_v1`, `pqz_reg_message_v1`, `zether_pop_v1`) for the legacy vectors, with no `legacy/ua8/` source copy. `chainKeyHash` / `chain_key_hash` stays in every library: `keccak256("evm:" ‖ decimal chainId)`, the mesh `chain_key` that the registry's `chainKeyHash()` view returns (it is not part of the `UAAuth` domain, which is `(name, version = generation, chainId, registry, salt = chainUid)`). New in every library unless noted (language case: `portableRecordDigest` / `portable_record_digest` / `PortableRecordDigest`); the records are typed EIP-712 structs since `typed-signing` (domain `("SCaaS UA Portable", "1")`, CTR-UA-0007): `portableDomainSeparator` (the Rust side `PORTABLE_DOMAIN_SEPARATOR`), the portable domain and type constants, `kemRecordHash` (`hashStruct(UAKemRecord)`; no key = the zero record), `portableRecordDigest(ua, kind, pqzKeyHash, kemRecordHash)`, `registrationDigest(ua, kind, pqzKeyHash, kemRecordHash, pqzPopHash)`, `kemRecordDigest(ua, version, kemPk)` (`setKemKey`: version 0 refused) and `kemRecordMessage`, the PQZ key record (`pqzKeyDigest(ua, pqzKeyHash)`, `pqzKeyRecordDigest(ua, pqzKeyHash, pqzPopHash)`, `pqzKeyRecordMessage` with its write-once `alreadySet`), `holderPopMessage(kind, {ua, keyData, pqzKey, pqzPop | pqzPopHash, kemPk})` (what a holder signs to register: the hashes, both digests and the `uaMessage(kind, PURPOSE_POP_V2, registrationDigest)` message, the KEM key always version 0; an `msig` also returns the `memberDigest` its derived members sign), `pqzRegMessage` (the message `R_REG` proves over: `uaMessage(0x0142, PURPOSE_POP_V2, portableRecordDigest)`; the registering kind comes first, clientkeys takes `{ua, kind, pqzKey, kemPk}`), `isPortablePurpose` (`pop` v2, `kem` and `pqz-key`: a code-less or EIP-7702-designator native `msig` member signs the record's typed digest itself for these), the versioned `purposeTag(p, version)` (`pop` v2), `PURPOSES` += `kem`, `pqz-key`, and the scheme table with the four PQZ key lengths (clientkeys, ua-rs, ua-py, ua-go, ua-cs, ua-dart; the Rust wrappers do not expose the lengths). clientkeys adds the wallet JSON `portableTypedData` ([CLI-SGN-0041](signers-clientkeys.md#CLI-SGN-0041)). The raw digests, `personalSignDigest` and the two record tags are in each package's `legacy/typed-signing/`. Errors added everywhere: `UAKemHolder`, `UAKemVersion`, `UAKemKeyLength`, `UAKemScheme`, `UAPqzPopHash`, `UAPqzKeySet`. A zero-length proof hash means "absent", a hash of another length is `UAPqzPopHash`, and so is `keccak256("")`. **Client rules:** one PQZ key per UA, ever (per PQZ parameter set: a copied unproven key of another set's length may be replaced by `setPqzKey`, owner ruling R-cross-set; read the current key with `pqzKeyOf`); a registration to copy to another chain is rebuilt from `registrationOf` (or the logs) and sent unchanged.

**Registry arguments (`typed-signing`, [CTR-UA-0036](../contracts/accounts.md#CTR-UA-0036)).** Every library builds the explicit call of a registration: entry choice (`register`, `registerMsig`, `registerWebAuthn`, `registerMuSig2`, `registerFrost`), `UAAttrs` with `KemKey`, the KEM hash commit plus the `setKemKey(ua, 0, kem, UASig())` fill when the calldata is over `REGISTER_CALLDATA_LIMIT` (261,909 B) or forced, the `setKemKey` / `setPqzKey` arguments, and the ABI calldata length (arithmetic, no ABI encoder). A malformed KEM key is refused before a form is chosen (`kemKeyOf` runs the record check), and a `setKemKey` builder refuses no key. **Client rule (owner 2026-11-01):** a front-runner can land the commit form of a full `register`, so after `register`, or on `UAAlreadyRegistered`, read `registrationOf`; when `attrs.kemPkHash != 0` and `kemKeyAt(ua, 0)` is empty, send `setKemKey(ua, 0, key, UASig())` ([CTR-UA-0032](../contracts/accounts.md#CTR-UA-0032)); clientkeys `kemRepair` and ua-rs `kem_repair` return that call or null from the read values, the other libraries build it with their `setKemKey` builder. clientkeys `registrationArgs` is the reference ([CLI-SGN-0041](signers-clientkeys.md#CLI-SGN-0041)); `scaas_ua::ua_portable::registration_args` in ua-rs; `registration_args` in ua-py and `registrationArgs` in ua-dart (named JSON maps), `RegistrationArgs` in ua-go and ua-cs (typed structs / records that marshal to the same JSON). The four wrappers take JSON in and out, one shim in ua-rs (feature `json`), because a nested typed struct over a C ABI is not thin: `scaas_ua_registration_args`, `scaas_ua_set_kem_key_args`, `scaas_ua_set_pqz_key_args` in ua-c, `registrationArgs` / `setKemKeyArgs` / `setPqzKeyArgs` in ua-cxx, ua-qt and ua-dart-frb, the object shapes of `portable.json`'s `args`. Bad JSON, a field of the wrong type or bad hex is `UAArgument`; the UA errors pass through.

<a id="CLI-UAL-0067"></a>**CLI-UAL-0067** — **Every exact `serde_json` pin is `=1.0.154`.** The test tools that pin `serde_json` exactly (`ua-rs/fuzz`, `ua-rs/tests/fndsa/wasm`, `smartcontracts/evm/script/pqz/wallet`) take `=1.0.154`, and the library crates `ua-rs` (the shim of feature `json`) and `ua-qt` require `1.0.154` as a range, its exact version in each lock (owner 2026-11-29: no exact pins in library manifests), the highest release at least 14 days old and at least 1.0.151, so a build linking `scaas-sdk` can also link `scaas-matrix` (matrix-sdk `=0.19.1` needs `^1.0.151`); every lock file that resolved 1.0.145 resolves 1.0.154, whose float formatter is `zmij` in place of `ryu`. Its output equals 1.0.145's byte for byte except a float written with a positive exponent: `1e+20` where 1.0.145 wrote `1e20` (parsing unchanged); no library, vector or canonical form here writes a float. Controller call 2026-11-28 (its record in [decisions.md](../decisions.md)). BUILT.

**Registration target ([CTR-UA-0065](../contracts/accounts.md#CTR-UA-0065) "Clients"; [registry verify-only kinds spec §12](../superpowers/specs/2026-11-19-registry-verify-only-kinds.md)).** A
later registry generation may carry a kind verify-only; a registration of that kind belongs at the generation where it is
registrable, `kindHome(kind)`. Before sending a registration of `kind` to `registry`, the caller reads `registry.kindHome(kind)`
on chain and passes it to the pure check (no RPC in the libraries, owner C6): ua-rs `registration_target_ok(kind, &registry,
&kind_home) -> Result<(), TargetError>`, clientkeys and ua-dart `registrationTargetOk`, ua-py `registration_target_ok`, ua-go
`RegistrationTargetOk` (returns `error`), ua-cs `UA.RegistrationTargetOk`. The 20-byte addresses compare as bytes (clientkeys and
ua-dart also take hex, any case). `kindHome == registry` passes; a different non-zero `kindHome` is `UAVerifyOnly` and a zero
`kindHome` (no generation of the line enables the kind) `UAKindNotOnLine`, both as `TargetError` (ua-cs `TargetException`; a
`UAError` / `UAException` subclass where the language has one) carrying `kind` and `kindHome`, the address to register at for
`UAVerifyOnly`. A wrong address length is the language's argument error. Tests `target_equal_ok`, `target_other_verify_only`,
`target_zero_home_not_on_line` in each library. No byte format changes, no vectors. BUILT in ua-rs, clientkeys, ua-py, ua-go,
ua-cs and ua-dart; the four Rust wrappers (ua-c, ua-cxx, ua-qt, ua-dart-frb) do not export it yet (PLANNED; a caller there
compares the two addresses itself).

Language notes: Dart's KEM version is a `BigInt` (2^64 − 1 does not fit an `int`); ua-dart-frb's package entry point refuses a version below 0 or at or above 2^64 (`UAKemVersion`) before the bridge, which would otherwise wrap it to 64 bits; the wallet surface's other integers (kind, account, index, coin type, `change`, SS58 prefix, lengths) cross the bridge as `i64` and are `UAArgument` outside their Rust type, and ua-py refuses an integer outside its C type before the `ctypes` call, which would wrap it (ua-rs-native T13 C4); ua-qt's numbers (chain id, KEM version) are JS numbers, exact up to 2^53, and a larger or fractional value is `UAArgument`; ua-qt exposes `holderPopMessage(kind, ua, keyData, pqzKey, pqzPop, kemPk)` (+ `holderPopMessageH` for a hash-only proof, `purposeTagV(purpose, version)`) and returns JSON. **ua-c ABI version 5, the identity surface** (the wallet surface is ABI 7, [CLI-UAL-0005](#CLI-UAL-0005); 1 → 2: the proof-hash argument takes `(ptr, len)`, len 0 = absent, len ≠ 32 = `UAPqzPopHash`; 2 → 3: the typed digests, `scaas_ua_portable_domain_separator`, `scaas_ua_kem_record_hash`, `scaas_ua_portable_record_digest`, the `kem_record_tag`, `pqz_key_record_tag`, `portable_pop_digest` and `personal_sign_digest` exports gone; then `scaas_ua_registration_args`, `scaas_ua_set_kem_key_args`, `scaas_ua_set_pqz_key_args`): statuses **12–17** (`UAKemHolder`, `UAKemVersion`, `UAKemKeyLength`, `UAPqzPopHash`, `UAPqzKeySet`, `UAKemScheme`), structs `ScaasUaHolderPop` and `ScaasUaPqzKeyRecord` (225 bytes, align 1), `scaas_ua_purpose_tag_v`; ua-cxx and ua-dart-frb follow through the Rust wrapper. Tests in every package read `portable.json` (27 registrations, 15 KEM records, 16 PQZ key records, 68 negatives; `mldsa87` and `fndsa1024` with `fndsa512`'s rows each: a KEM register key, KEM records v1-v3, PQZ key records at the four sets) and pin two known answers as literals: `chainKeyHash(1099511627783)` = `keccak256("evm:1099511627783")` = `0x6e45d591…`, and the KEM record digest at version 2^64 − 1 `0xa17c0532…30123` (ua-qt pins it at 2^53 = `0xf4451fd1…14ae4f`, the largest version a QML number carries exactly). Errors carry one code everywhere: `UAKeyData`, `UAIdInNativeSpace`, `UAKindUnknown`,
`UAKindNotDerived`, `UAKindNotNative`, `UAIdFormat`, `UAPurposeUnknown`. The Solidity library has the on-chain subset.

**Nested `msig` (`msig-nested`, [CTR-UA-0038](../contracts/accounts.md#CTR-UA-0038)).** Key data alone does not show an `msig` member's PQ eligibility, so
`msigPqzEligible`, `holderPopMessage` and `pqzKeyRecordMessage` refuse a record that needs it `UAMemberUnknown`. ua-rs has the `_with` forms with an
`inner` lookup (`msig_pqz_eligible_with`, `ua_portable::holder_pop_message_with`, `ua_portable::pqz_key_record_message_with`); the four wrappers take `inner` in
the form the JSON calls take it, `{id: keyData}` as JSON text, no callback across the ABI: `scaas_ua_msig_pqz_eligible_with`,
`scaas_ua_holder_pop_message_with`, `scaas_ua_pqz_key_record_message_with` in ua-c (NULL = none; additive, `SCAAS_UA_ABI_VERSION` stays 5), and
`msigPqzEligibleWith`, `holderPopMessageWith`, `pqzKeyRecordMessageWith` in ua-cxx, ua-qt and ua-dart-frb ("" = none). An `inner` over 65,536 bytes,
with more than 16 entries or key data over 580 bytes is `UAArgument` (ua-rs `json::inner_json`); with `inner`, `UAMemberUnknown` means a member
missing from it or an entry that holds an `msig` (a third level). `scaas_ua_replayed_member_sig` / `replayedMemberSig` turn the bytes of a slot's
`UAMemberSig` event (they hash to `memberSigHashOf(ua, index)`, owner 2026-11-03) into the slot JSON `{index, members: [{index, sig}], sig}` a copy sends to `acceptMembership` (CTR-UA-0037), `UAUnauthorized`
(ua-c `SCAAS_UA_ERR_UNAUTHORIZED` = 20, new) for bytes that are not that slot's. Tests: `nested.json`'s `msig-nested-pq`, its eligibility rows,
nested PQZ key records and every `memberships` row in each wrapper (`test_nested_inner`, `nested_inner`, `nested inner`). ua-cxx, ua-qt and
ua-dart-frb export `keccak256(data)` (ua-rs `keccak256`; ua-qt hex in and out, `UAArgument` on bad hex), and their `member_sig_hashes`,
`test_member_sig_hashes`, `member sig hashes` tests check every `msig` registration row's `memberSigHashes` in `portable.json` and `nested.json`
(keccak256 of the slot's `sig`, or of an `msig` member's `abi.encode(InnerSig[])`, encoded in the test) and every `memberships` row's
`storedHash` = keccak256(`stored`). BUILT.

**Metatx hashes (metatx split T18; pay-meta-tax T41 / T83).** The Rust crate and QML also carry the hashes a wallet needs
for [CTR-MTX-0026](../contracts/metatx.md#CTR-MTX-0026) / [CTR-MTX-0027](../contracts/metatx.md#CTR-MTX-0027). EVM pay entries:
`pay::meta_pay_id_v3(PayMeta {salt, pay_no, save, schema, body})` (`keccak256("scaas.pay.meta.v3" ‖ salt ‖
keccak256(abi.encode(bytes32 payNo, bool save, uint16 schema, bytes body)))`, after the contract's shape checks), as JSON
`json::meta_pay_id_json` `{salt, payNo, save, schema, body}` → `{payId, payNo, payNoUuid, save}` (below), exported by ua-c `scaas_ua_meta_pay_id`, ua-cxx and
ua-dart-frb `metaPayId`, QML `UaKinds.metaPayIdV3`; vectors `smartcontracts/vectors/metatx/paymeta.json` (written by forge).
The v2 form (`string payNo`, `scaas.pay.meta.v2`) is kept under each client's `legacy/ua-mtx-merge/` and in
`clients/ua-rs/legacy/ua-rs-sign/pay_meta_v2.rs`, not built. The non-EVM
families keep the v1 form until their own round: `meta_pay_id(salt, meta)` (`keccak256("scaas.pay.meta" ‖ salt ‖
keccak256(meta))`), QML `UaKinds.metaPayId(saltHex, metaHex)`, vectors `smartcontracts/vectors/metatx/legacy/ua-mtx-merge/paymeta.json`.
Both: `pay_lane(p)` (`keccak256("scaas.pay.lane" ‖ p)`, 32 bytes) and `relay_ref(chain_id, target, call_data)` (the EVM
router's `ref`; other families' forms differ, see [CLI-SGN-0039](signers-clientkeys.md#CLI-SGN-0039)); QML `payLane(hex)`,
`relayRef(chainId, targetHex, callDataHex)` (chain id exact to 2^53); vectors `relayref.json`. The JS twins are in
`clientkeys` `evm.js`. The C, C++ and Dart bindings carry `metaPayId` (v3) and `payDigest` only; the independent ports
(ua-py, ua-go, ua-cs, ua-dart) carry none of them. BUILT.

**`PayMeta` v3 (`ua-mtx-merge` T83; ua-rs-sign T20e1).** `scaas_ua::pay`: `PayMeta {salt, pay_no: [u8; 32], save, schema, body}`
and `meta_pay_id_v3` (tag `scaas.pay.meta.v3` over `abi.encode(bytes32 payNo, bool save, uint16 schema, bytes body)`; `save`
with `payNo` 0 refused as a shape error); `pay_no_from_uuid` / `pay_no_to_uuid` (a UUIDv7 right-aligned in 32 bytes, clientkeys
`payNoFromUuid` / `payNoToUuid`); the pay records an ERP reads by `eth_call` (`payment_count_call`, `payments_of_call`,
`decode_pay_records`, canonical return data only). `meta_pay_id_json` (C `scaas_ua_meta_pay_id`, C++ `metaPayId`, Dart
`metaPayId`, QML `UaKinds.metaPayIdV3`) answers `{payId, payNo, payNoUuid, save}`: what a sign screen shows, the UUID text when
`payNo` is a right-aligned UUIDv7, else `null` and the hex. The wallet policy's `PayMeta` check takes `save`, and a pay entry in
any `PayMeta` form is never signed as a call (CLI-SGN-0034). The v2 text form is in `clients/ua-rs/legacy/ua-rs-sign/pay_meta_v2.rs`.
Vectors `metatx/paymeta.json`, `metatx/payrecords.json`. No `ua-*` library decodes the `PaymentMeta` log or the
`PayRecordAmount` revert (the node's indexer reads the log). **BUILT.** UNAUDITED.

**Bindings (the identity calls; the wallet surface: [below](#the-wallet-surface-of-ua-rs-built)).** C: the caller owns every buffer and nothing is freed; a fixed-size argument points to 32 bytes (20 for
`registry20`), a variable output takes `(out, size_t *out_len)` and returns `SCAAS_UA_ERR_BUFFER` with the size needed
in `*out_len` when it is too small (strings NUL-terminated, the NUL counted); every fallible call returns an `int32_t`
`ScaasUaStatus` whose `scaas_ua_status_name` is the code above, or `UAArgument` (a NULL pointer, a table index out of
range), `UABuffer` or `UAInternal`, and sets the per-thread `scaas_ua_last_error()` detail (`""` after a success);
`keyHashOf` of a structure kind and an unknown group return `*present = false`, not an error; non-UTF-8 text maps as in
C++; every function is thread-safe; `scaas_ua_abi_version()` guards the layout.
C++: `std::vector<uint8_t>` in and out, `std::optional` for `keyHashOf`, errors as `scaas::ua::Error` with
`code()` and `reason()`; a wrong-length digest, id or registry is reported as `UAKeyData: length`, and non-UTF-8 text maps
to `UAPurposeUnknown` (purpose), `UAIdFormat` (canonical id) or "unknown" (`std::nullopt`, groups). QML: byte values as
`"0x…"` hex strings, `kindInfo` as a JSON string, `encodeMsig` from a JSON array; a failing call returns `""` / `false` and
sets `UaKinds.lastError` (readable from QML) to the code (cleared by the next call; undecodable key data is `UAKeyData`,
other undecodable arguments, wrong lengths included, `UAArgument`); `keyHashOf` of a structure kind returns `""` with an
empty `lastError` (not an error); chain ids are exact to 2^53; a kind outside 0..0xFFFF is `UAArgument`, but QML numbers
beyond int32 wrap (ToInt32) before they reach the binding, so range-check them in QML. FRB Dart: `Uint8List`, `U8Array32` /
`U8Array20` for fixed sizes (a wrong length throws `AssertionError` with asserts on and a `PanicException` with asserts
off, not a coded error), `UAError` with `code` and `reason` (the label after `UAKeyData: `, as in C++ and pure Dart);
integers are `int` (i64) so nothing wraps: a kind outside 0..0xFFFF is `UAKindUnknown`, a negative chain id or an
out-of-range generation, threshold or weight is `UAArgument`. Pure Dart: `Uint8List` or hex strings, `UAError`; chain ids
are exact to 2^53 when compiled to JavaScript. No Rust panic crosses a binding.

**Test overrides.** Each suite finds the vectors at `smartcontracts/vectors/ua` by default: the cxx and Qt suites take the
CMake cache variables `-DSCAAS_UA_VECTORS_DIR` and `-DUA_VECTORS_DIR`, FRB Dart the environment variable
`SCAAS_UA_VECTORS` (and `SCAAS_UA_LIB` for the native library), the C ctypes suite `SCAAS_UA_VECTORS` (and
`SCAAS_UA_C_LIB`), pure Dart `UA_VECTORS`.

**Kinds and schemes (UA-6).** The kind `0x0140` is gone and `0x0142` `pqz-mlwe` is a **scheme**, not a kind: it keeps its
tag, keyHash group and key-data length (16,384 B) in a separate schemes table (`SCHEMES`), `kindInfo` / `deriveUA` / `uaOf`
refuse to derive an id from it (`UAKindNotDerived`), and `keyHashOf(0x0142, pk)` still works. The Zether kind `0x0141`
(`zether-bls12381`) is in SIGNING (and in ZETHER, the closed set `{0x0141}`); `zether-bn254` is a legacy line
(`smartcontracts/evm/legacy/ua6/`).

**Definitions this layer fixes** (controller rulings, pending the owner): `GROUP(g) = keccak256("scaas.ua.group." ‖ g ‖
".v1")` and `keyHash = keccak256(GROUP(g) ‖ canonical pubkey)` (secp256k1 `x`, P-256 `x`, the full point or key otherwise;
`x(Q)` / `x(Y)` and `Q` / `Y` for MuSig2 / FROST); `slhdsa128s` is in SIGNING and MEMBER; an `msig` has 1–16 members,
every weight ≥ 1, native members with ids in the native space and derived members outside it.

**What validation checks.** Lengths; P-256 and secp256k1 on the curve with coordinates `< p` and compressed prefix
`02`/`03`; ed25519 canonical (`y < p`, no negative zero), not small order; bn254 G1 on the curve, not the identity; bn254 G2
(EIP-197, imaginary part first) and BLS12-381 G1/G2 (EIP-2537, 16 zero bytes of padding, `c0` first) on the curve and in
the prime-order subgroup; MuSig2 / FROST layouts of valid points with sorted members and scalars below the order; `msig`
layout and member rules; FN-DSA header and coefficients `< 12289`; ML-DSA, SLH-DSA and `pqz-mlwe` by length. Precompile calls (EIP-2537 G1MSM / G2MSM, the bn254 pairing) are capped at 2× their EIP price; a gas
shortage reverts `UAVerifyGas`, never `UAKeyData`; on a chain that prices those precompiles above 2× the EIP price, valid keys fail with `UAVerifyGas` (check the prices before enabling the kinds). Registration status, KeyAgg, the FROST DKG check, PoP and the structure gas bound are the registry's.

## The wallet surface of `ua-rs`: BUILT

Built on branch `ua-rs-sign` (plan tasks T0 to T18, each commit in the
[register](../decisions.md#39-clients--ua-libraries)). No contract, node or signed-record byte format changed. Design and the
review mapping: the [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md). UNAUDITED: reviewed by AI (Fable, Codex,
Claude), no external audit.

| Area | Module (`clients/ua-rs/src/`) | Calls |
|---|---|---|
| Wallet and keys | `wallet/mod.rs`, `derive.rs`, `store.rs` | `Wallet::{generate, from_mnemonic, open_vault, seal_vault, lock, unlock, manifest, memory_protection, ua_key, native_key}`; derivation as [signers-clientkeys §9](signers-clientkeys.md#9-derivation-and-role-keys) |
| Single-key signing | `sign.rs`, `pqsign.rs`, `pairing.rs`, `signer.rs` | `UaKey::{sign_ua, sign_member}`, `NativeKey::{sign_typed, sign_transaction, sign_key_proof, sign_digest}`, the `Signer` trait |
| Native networks (ua-rs-native) | `wallet/mod.rs`, `derive.rs`, `sign.rs`, `substrate.rs` | `Wallet::{bitcoin_key, polkadot_key}`, `NativeKey::{sign_message, sign_near_transaction, sign_sui_transaction, sign_stellar_transaction, sign_hedera_transaction, witness_program, ss58_address}`, `sign_message_by`, `Network::{scheme, all}` ([below](#native-networks-of-the-apps-backend-built)) |
| `UASig` and groups | `uasig.rs`, `pairing.rs` | `ua_sig`, `msig_sig`, `membership_sig` (`msig` sets minimal at both levels, `UAPoP` otherwise); an updated `msig` (CTR-UA-0044): `msig_sig_current`, `membership_sig_current` (the id from the first structure, slots, weights, threshold and minimality from the current one, a disabled slot `Argument`; an `msig` at version ≥ 1 signs with its 8-byte version tag in `UASig.signature`, each `msig` member slot's `sig` that member's, empty at version 0 ([CTR-UA-0074](../contracts/accounts.md#CTR-UA-0074): a signature built the old way after an `updateMsig` is `UAUnauthorized` on every path); the JSON request's `current`, each row with its `version`, required: a request without it is refused, never defaulted), `msig_update_typed_data` (a native member signs the `UAMsigUpdate` digest itself under `msig-update`); `pqz-scoped-key` signs with role Pop and an empty `keyData`, as the other portable record purposes; MuSig2 sessions (`UaKey::musig2_session`) and FROST sessions (`Wallet::frost_session`): store handles, a secret nonce in the arena used once, revoked by `lock()`; the FROST share stays the caller's `KeyPackage` until the real DKG work ([CLI-UAL-0009](#CLI-UAL-0009)) |
| EIP-712, policy, transactions | `eip712.rs`, `policy.rs`, `tx.rs` | `TypedData`, `scaas_typed_data`, `pqz_verdict_typed_data` (the `PqzVerdict` a PQZ verifier UA signs under `pqz-verdict`, group 3f), `Expect`; `EvmTx` types 0 to 3 (`alloy-rlp`; type 4 has no variant, chain id 0 refused) |
| WebAuthn | `webauthn.rs` | `webauthn_challenge`, `webauthn_assertion` |
| Factory addresses | `factory.rs` | `create3_salt`, `create3_address`: a creation's chain-neutral CREATE3 address (chain-neutral spec §4, `vectors/factory/create3_kat.json`), shown before a router create op |
| KEM, seal, containers | `kem.rs`, `seal.rs`, `aead.rs` | `UaKey::kem_key`, `kem_encaps`, `KemKeyPair`, `seal`, `open_container`, `LinkSession`, `from_link`; AEAD, HKDF, HMAC ([§9.1](signers-clientkeys.md#91-the-ua-kem-key-seal-and-containers)) |
| Vault, manifest, backup | `vault.rs`, `manifest.rs` | clientkeys vault v2 byte for byte, `discover_candidates`, `import_native_key`, `imported_ua_key` (an imported key's own derived kind, [CLI-SGN-0029](signers-clientkeys.md#CLI-SGN-0029)), `SeedBackup`, `backup_seal`, `link_seal`, `restore_backup`, label vaults |
| Facades | `facade/zether.rs`, `pqz.rs`, `pqz_pack.rs`, `pqz_backup.rs`, `decoys.rs` | `ZetherKey`, `PqzKey`, each one JSON `call` ([below](#confidential-token-facades-no-decryption-oracle)); `pqz_set`, `export_pqz_leaf_raw` |
| Bounded readers | `wallet/bounded.rs` | [CLI-UAL-0003](#CLI-UAL-0003) |

**Features** (`clients/ua-rs/Cargo.toml`). `--no-default-features` keeps the verify-only identity layer, a CI cell of its own.

| Feature | Gives | Default |
|---|---|---|
| `wallet` | `pq`, `signers`, `json` and everything in the table above but the facades | yes |
| `zether` | `wallet` and the Zether facade (`zether-prover`, BLS12-381 only) | yes |
| `pqz` | `wallet` and the PQZ facade (`pqz-ffi` with `prove`; the Rust PQZL backend, PQZH where the set has it) | yes |
| `pqz-set-<set>` | exactly one with `pqz` (a const assert): `n2048-kmax1024`, `n2304-kmax4096`, `n2560-kmax16384`, `n2816-kmax65536`; a wallet serving two sets ships two builds; another set is `PqzSetMismatch` | `n2304-kmax4096` |
| `mlock` | arena protection ([CLI-UAL-0010](#CLI-UAL-0010)) of the arena `wallet` or `key-handles` holds; compiled out off Unix; enables neither (owner 2026-11-27: was `wallet`'s) | yes (owner 2026-11-06) |
| `key-handles` | the key handles with no signing code, no seed and no UA kind (owner 2026-11-27, [CLI-UPR-0032](scaas-sdk.md#CLI-UPR-0032)): the arena (`SecretStore`, `MemoryProtection`), `KeyHandle`, `KeyUsage`, `AppKeys` over an arena of its own, AEAD / HKDF / HMAC, Argon2id, `seal_key`, the OS RNG, `passphrase_bytes`, `Nonce`, `ProfileKeys`, `ExportKey`; no `wallet`, `pq`, `signers`, `fam-*`, `zether`, `pqz` | no |
| `app-core` | `key-handles` and `wallet`: what needs a seed or a UA kind (`Wallet::app_keys`, the app root key, the KEM wrap, the PqChat keys, the tree, the file seal) | no |
| `user-profile` | `key-handles` only: the profile arena of `scaas-profile` (owner 2026-11-27: was `app-core`); `clients/ua-rs/runs/2026-11-27-key-handles-nm.py` checks that its rlib holds no signing symbol | no |
| `test-hooks` | `user-profile` and the test KDF set, the forced out-of-memory hook, the Argon2id run counter; `compile_error!` without `debug_assertions` ([CLI-UAL-0025](#CLI-UAL-0025)'s rule for test features) | no |
| `pq`, `signers`, `json` | the identity layer's own: PQ verifiers, group signers, JSON shims | through `wallet` |
| `vectors` | test-only entry points; never in a production artifact ([CLI-UAL-0025](#CLI-UAL-0025)) | no |
| `fam-<row>` | one per row of chain-support, only that chain's transaction format (decisions CLI-SDK-0033 (31), (37); plan T42): `fam-evm` (RLP, `EvmTx`, `evm`, `hedera_ecdsa`), `fam-hedera` (`hedera_ed25519`), `fam-near`, `fam-algorand`, `fam-cosmos`, `fam-aptos`, `fam-solana`, `fam-soroban` (`stellar`), `fam-sui`, `fam-ton`, `fam-dot` (sr25519, SS58, `polkadot`), `fam-btc` (the two Bitcoin networks), `fam-arweave`; a network whose row is off is `FeatureMissing`; the core (`wallet`) keeps every UA kind and the seed standards | yes (all) |
| `xcheck-<family>` | a chain's own crate as a third cross-check of its vector rows; tests and CI only ([CLI-UAL-0025](#CLI-UAL-0025)'s rule for test features) | no |

**C ABI 9** (`clients/ua-c`, `include/scaas_ua.h` by cbindgen; the v5 header is kept at `legacy/ua-rs-sign/scaas_ua.v5.h`, the
v6 header at `legacy/t26-a2-1/scaas_ua.v6.h`, the v7 header at `legacy/icp-t1/scaas_ua.v7.h`, the v8 header at
`legacy/pqz-opening-debits/scaas_ua.v8.h`). 8 → 9 ([MOK-0014](../superpowers/specs/2026-12-23-pqz-msig-opening-keys.md#MOK-0014)):
`scaas_ua_wallet_pqz_scoped_key` takes the holder's `kind` after `ua32` (an `msig`'s is refused); every binding's ABI check moves
to 9. In the same version `scaas_ua_pqz_share_reseal` and `scaas_ua_wallet_pqz_reconstruct` always refuse
(`SCAAS_UA_ERR_KIND_UNAVAILABLE`, detail `PQZ_BACKUP_NEEDS_READS`): they take no agreed read
([MOK-0005](../superpowers/specs/2026-12-23-pqz-msig-opening-keys.md#MOK-0005)); a rebuild and a reseal are calls of the Rust crate.
7 → 8 (ICP T1,
[NET-ICP-0005](../networks/icp.md#NET-ICP-0005)): `ScaasUaKind.lengths` holds `SCAAS_UA_KIND_LENGTHS_MAX` (29) lengths, not two, for
`icp-principal`'s 1 to 29 bytes. 6 → 7 (T26 A2-1, [CTR-UA-0044](../contracts/accounts.md#CTR-UA-0044)): the
container openers (`scaas_ua_wallet_restore_backup`, `_restore_backup_rollback`, `scaas_ua_wallet_from_link`,
`scaas_ua_open_container`, `scaas_ua_pqz_share_reseal`, `scaas_ua_wallet_pqz_reconstruct`) take `current_json`
(`{"<msig id>": {msig, enabled}}`, the current structures of updated `msig`s; NULL = none) after `accepted_json`, and the bindings
an optional current argument after their accepted one. Every v5 declaration is unchanged. New: the opaque handles `ScaasUaWallet`, `ScaasUaKey` (UA or native), `ScaasUaKemKey`,
`ScaasUaLinkSession`, `ScaasUaSeedBackup`, `ScaasUaZetherKey`, `ScaasUaPqzKey`; a call per row of the table above;
`scaas_ua_zether_call` and `scaas_ua_pqz_call` for the facades' JSON; statuses 21 to 43 (`SealOpen`, `SealVersion`, `KemCheck`,
`Aead`, `VaultOpen`, `VaultParams`, `VaultVersion`, `RawDigestRefused`, `PolicyRefused`, `ExternalSignature`, `WalletLocked`,
`KeyRevoked`, `ContainerSender`, `ContainerReplay`, `BackupRollback`, `WebAuthnAssertion`, `KindUnavailable`, `WalletMismatch`,
`Rng`, `PqzSetMismatch`, then group 3g's `PqzKeyVersion` 41 and `KeyInUse` 42, and `WebAuthnTooLong` 43 (G3), appended). The pools' statuses,
appended with ABI 8 kept:

- 44 `PoolTranscript`: a Zether pool transcript that is not the release's, or a key built from it whose digest is not its row's;
- 45 `PoolCircuit`: a Zether pool circuit that is not built, or that the call does not take;
- 46 `PoolKeyMismatch`: a Zether pool key not made for the circuit named;
- 47 `PoolProof`: a Zether pool proof the strict entry refused;
- 48 `KemHashMismatch`: a payment KEM key whose hash is not the one registered or named;
- 49 `AnonRequestForeign`: a payment request for another recipient, chain or token;
- 50 `LeafMismatch`: a Zether pool leaf that is not the one the opening rebuilds;
- 51 `AnonRequestUnverified`: a payment request whose published-request check failed;
- 52 `PqzSeedReused`: a PQZ pool payout whose seed this process already sealed for another credit;
- 53 `PqzSealerUnusable`: the process's PQZ opening sealer is full or was left broken by a panic; restart the process;
- 54 `PqzOpeningUnsupported`: a member's part of a taxed payment on a PQZ token that carries openings, which the member call does not
  check yet;
- 55 `PqzScopedKeyUnsupported`: no call answers it ([PQP-0142](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0142)); the
  number is kept;
- 56 `PqzSinkCreditNeeded`: a proving call on a token that carries openings, over a received note, without its line's deposit
  record or, of a hidden deposit, its step-1 credit; hand them; nothing proved;
- 57 `HandoffMismatch` (appended with ABI 9 kept, as 58): a PQZ verifier request whose statement is not the one its entry and the
  records rebuild, or a step 2 of another deposit or leaf
  ([PQP-0104](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0104)); nothing signed;
- 58 `ProofNotValid`: a PQZ verifier request whose proof is empty, longer than its relation's bound, or does not verify; nothing
  signed;
- 59 `UAPaymentKemFamily`, 60 `UAPaymentRequestToken`, 61 `UAPaymentRequestLength` (BUILT `7e67d7683`, appended with ABI
  9 kept; Codex catch-up row S2-06; before it the three reached both pools' doors and answered `Internal`): 59, a
  payment family the registry does not list; 60, a payment request for the zero token; 61, an `aK` not of its family's
  length.
- 62 `PqzFeeUnmatched` (appended with ABI 9 kept): a debit of an `OFFCHAIN` token whose statement, rebuilt under each verifier
  fee given, never has the statement hash of its call's verdict
  ([PFS-0016](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0016)); nothing guessed.
- 63 `PqzKeyMismatch`, 64 `TokenKeyExposureNotAccepted` (appended with ABI 9 kept;
  [PQP-0142](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0142)): 63, a PQZ key that is not the one the token reads, of another
  class, token or chain, or not the account's registered one; 64, a call that decrypts under a token's own key without the opening and
  was not given the holder's acceptance for that chain and token; each before any use of the key.

A fault of the library itself (a caught panic, a worker or memory fault) is `Internal` (10) in every binding.
`scaas_ua_features()` returns the build's bits: 0 `wallet`, 1 `pq`, 2 `falcon`, 3 `zether`, 4 `pqz`,
5 to 8 the four sets, 9 `external` (clear in this round), 10 `mlock`, 11 `vectors` (a binding refuses it), 12 `native_networks`
(ua-rs-native: networks 9 to 12, `scaas_ua_sign_message_raw`, the four envelope calls, `scaas_ua_wallet_bitcoin_key`,
`scaas_ua_wallet_polkadot_key`, `scaas_ua_key_address`, `scaas_ua_key_ss58_address`, `scaas_ua_key_witness_program`; the C-ABI
bindings refuse a v6 library without it). A size query of a
proving call runs it again and a proof's length varies, so callers use `SCAAS_UA_PQZ_OUT_MAX` (1,052,672 B) as the buffer.

**Bindings of the wallet surface.** Each checks the ABI version and the features at load and refuses a mismatch. Identity calls
stay as above: `ua-py`, `ua-go`, `ua-cs` and `ua-dart` keep their own ports as the independent cross-check.

| Binding | Reaches `ua-rs` by | Handles and load check | Secrets |
|---|---|---|---|
| `ua-c` | the C ABI; the feature `vectors` builds only the test runner's library (debug builds: a release build refuses it at compile time), apart in `target/vectors`, exporting `scaas_ua_vectors_pool_call` (not in the header; zether-pool L3 controller call 25d) | caller frees each handle once; `scaas_ua_abi_version`, `scaas_ua_features`; `ua-py`, `ua-go`, `ua-cs` and `ua-cxx` refuse a library built with `vectors` by its feature bit (`tests/refuse_vectors.rs`) | caller memory, the caller zeroizes |
| `ua-cxx` | a second `cxx` bridge over the Rust API | move-only classes, `scaas::ua::load()`, `UAAbiMismatch` | `Secret`, zeroized in Rust before the call returns |
| `ua-qt` | singleton `UaWallet` over `ua-cxx` | QML holds an id, never a handle | public data, seal to a public key, sign by id; no decaps, open, raw digest, typed `Any` or export in QML; no Zether or PQZ facade handle in QML; the Zether pool's free door only (controller call 25n), its spend and view doors through `ua-cxx`'s C++ API |
| `ua-dart-frb` | `flutter_rust_bridge`, a hand Dart facade `lib/src/wallet.dart` | opaque handles, `UAAbiMismatch` | Rust-owned `SecretBytes`, never the bridge's codec ([CLI-UAL-0005](#CLI-UAL-0005)); no web build |
| `ua-py` | `scaas_ua.wallet`, ctypes over `libscaas_ua_c` | one class per handle, close waits for calls in flight | bytes-like in (a `str` is refused), `bytearray` out, `wipe()` |
| `ua-go` | subpackage `clients/ua-go/wallet`, cgo (the identity port stays cgo-free) | `Close` under a write lock, a finalizer | `[]byte`, `Wipe`; each call on a locked OS thread |
| `ua-cs` | `Scaas.Ua/Wallet.cs`, P/Invoke with `SafeHandle` | `IDisposable`, freed once | pinned arrays, `CryptographicOperations.ZeroMemory` |
| `ua-dart` | identity; the Zether pool's builders, digests and display check (ZAP-0076's Change of 2026-12-14); no signing | — | no secret on the Dart heap |
| wasm-bindgen browser binding (PLANNED) | `ua-rs` compiled to wasm32; from JS directly, from Dart compiled to the web through `dart:js_interop` | opaque handles | a secret stays in the wasm linear memory behind its handle; only public data crosses the JS or Dart boundary (owner 2026-12-14) |

Stated gaps: no binding wraps the C calls of the PQZ seed backup, of which the reseal and the reconstruct always refuse ([CLI-SGN-0047](signers-clientkeys.md#CLI-SGN-0047): `scaas_ua_pqz_seed_backup`, `scaas_ua_pqz_share_reseal`, `scaas_ua_wallet_pqz_reconstruct`,
`scaas_ua_pqz_seed_backup_warning`, `scaas_ua_wallet_pqz_held_key`), and none marshals an external signer's callback (each passes NULL
and expects `KindUnavailable`). <a id="wasm-browser-binding"></a>The wasm-bindgen browser binding is PLANNED (next, after the size and device numbers).
**What it carries on the web** (owner 2026-12-14; PLANNED, no code and no test): for a JS client and for Dart compiled to the
web alike, the Zether pool and the PQZ pool run through `ua-rs` compiled to wasm behind this binding, which Dart reaches
through `dart:js_interop` (`ua-dart-frb` has no web build, and `ua-dart` neither proves nor reads a pool: the pool specs'
ZAP-0076 and PQP-0115, Change of 2026-12-14); there is no pure-Dart cryptography or prover for a pool. A secret stays in
the wasm linear memory behind an opaque handle and only public data crosses the JS or Dart boundary, in line with
`ua-dart-frb`'s Rust-owned `SecretBytes` rule of 2026-11-06 ([CLI-UAL-0005](#CLI-UAL-0005)).
Apps do not wrap these: they reach SCaaS through `scaas-sdk` and the bindings generated from it
([CLI-SDK-0012](scaas-sdk.md#CLI-SDK-0012); BUILT for the Dart binding, the others PLANNED); the wrappers above stay for clients
that use the signer without the SDK. BUILT in `ua-rs` for the SDK (SDK plan T2a, T4, T5, T8; each with clientkeys rows first;
UNAUDITED): `SecretBytes` (one implementation), the master fingerprint, the keystore's index MAC
([CLI-SDK-0003](scaas-sdk.md#CLI-SDK-0003)), a re-seal of a vault's data under its same data key, BIP-85 children with a sealed
high-water mark ([CLI-SDK-0004](scaas-sdk.md#CLI-SDK-0004)), and the named-entry JSON and calldata of every typed operation
(`wallet/entries/`).

**Targets.** CI (`.github/workflows/ci.yml`; its header lists the commands): `ua-rs` runs ten cells, each with clippy and tests;
`ua-rs-targets` compiles for the other targets; `ua-deps` runs `cargo tree --locked`, `cargo deny`, `cargo audit`;
`test-features` runs [CLI-UAL-0025](#CLI-UAL-0025)'s check. The jobs have not yet run on GitHub (no push on this branch).

| Target | Core | Zether, PQZ | Status |
|---|---|---|---|
| x86-64 Linux | every cell | every cell (PQZ at two sets) | built and tested locally, every binding's suite |
| `wasm32-unknown-unknown` | compiles; Falcon keys, signs and verifies through falcon-rs ([CLI-UAL-0066](#CLI-UAL-0066)); `mlock` compiled out; `getrandom`'s JS backend per generation | compiles | nine cells built locally; the Falcon gate runs in Node (`tests/fndsa/wasm/run.sh`); nothing runs through a browser binding yet |
| `aarch64-linux-android` | compiles (NDK clang, API 24) | compile cells | `ua-c`'s cells built for the size ratchet, `ua-rs`'s verify-only cell locally, its other cells CI's first run; no device run |
| `aarch64-apple-ios` | CI compile only (iOS 13 or later: `IPHONEOS_DEPLOYMENT_TARGET=13.0`, for the stack probe `___chkstk_darwin`) | CI compile only | not built here (no Xcode) |

Sizes per target and cell, and the timing still to come: [CLI-UAL-0043](#CLI-UAL-0043).

<a id="CLI-UAL-0066"></a>**CLI-UAL-0066** — **The Falcon kinds key, sign and verify through falcon-rs on every target: falcon-rs 0.4.0
with feature `round3`, the re-export of falcon-rs 0.3.1.** It began on wasm32 (owner 2026-11-26), where PQClean's C lacks a
libc and a missing primitive never disables a kind ([ARCH-POS-0018](../decisions/ARCH-POS-0018.md)); since 2026-11-29 native builds
take it too and the vendored PQClean C left (owner 2026-11-28, [ARCH-POS-0030](../decisions/ARCH-POS-0030.md): one pure-Rust Falcon;
the code kept in `clients/ua-rs/legacy/pqclean-falcon-seeded/`). With feature `pq`, `src/falcon.rs` checks every length, then
`src/falcon/soft.rs` keys, signs and verifies through falcon-rs 0.4.0's `falcon::round3`, which is `pub use` of the published
falcon-rs 0.3.1 (MIT, a port of the round-3 reference), unchanged. Both are vendored in the repository's `vendor/` (installed and
checked by `scripts/vendor.sh`, not committed; their records `vendor/falcon-rs-0.4.0.VENDORED.md` and
`vendor/falcon-rs-0.3.1.VENDORED.md`: sha256, tree id, upstream commit; one script step points 0.4.0's `round3` dependency at
the vendored 0.3.1), a `path` dependency with `default-features = false` (no `std`, no getrandom), `round3` and `fpemu`. `fpemu` is the crate's integer IEEE-754 emulation (PQClean clean's approach) in place of its default
backend, hardware `f64` and `libm::sqrt`, whose timing may depend on values; that `fpemu` runs in constant time is the crate's
claim, not measured here (libm stays in the graph, a fixed dependency of the package, unused under `fpemu`). The key pair of the
48-byte HKDF seed takes SHAKE256 of the seed as keygen's stream; a signature takes `rnd` = the 40-byte nonce, then the 48-byte
seed of the sampler's stream, `HashToPoint(SHAKE256(nonce ‖ ua_msg))`, padded to 666 / 1,280 bytes with zero bytes; verify takes
the padded form only (the format of [CTR-UA-0023](../contracts/accounts.md#CTR-UA-0023), EIP-8052). The crate's FIPS 206 API is not
used: it hashes `nonce ‖ 0x00 ‖ len(ctx) ‖ ctx ‖ m`. `build::FALCON` is true with `pq`. Key pairs equal PQClean's (the same seeds gave the same key pairs, live beside the C before it left: `runs/2026-11-29-deps-crypto-summary.txt`); a
signature equals PQClean's for the same `(sk, ua_msg, rnd)` except with probability about 2^-39 per signature, where falcon-rs's
`fpr_expm_p63` (emulated binary64; PQClean clean: 64-bit fixed point) tips one sampler decision, and both signatures are then valid:
nothing relies on Falcon signature bytes being equal across platforms. Signed zero differs in `fpr_floor`, `fpr_half`, `fpr_sqrt`
and `fpr_lt`, which a hashed target does not reach (Fable audit FR-1, FR-2). The padded signer hashes to a point in variable time,
so never a secret message on this path: the message is the public `ua_msg` (FR-7). `src/falcon/soft.rs` calls falcon-rs's
round-3 API `falcon::round3::falcon::*` only: the crate's other public modules check buffer sizes in debug builds only (FR-8). Every
Falcon signature is verified under its own key data before `ua-rs` returns it, else `FalconSelfCheck` and
nothing (FR-12); falcon-rs giving up key generation after 1,000 attempts, where PQClean loops on, is `FalconKeygenCap`; its
sampler's panic after 1,000 rejections stays a panic, an abort on wasm32 (probability below 2^-1000, FR-9). The gate, in CI (job
`ua-rs-fndsa-wasm`) and before every change of this path: `tests/fndsa_vrfy.rs` natively (every FN-DSA row of the vectors and
the encoding edges of each accept row, 844: 48 accept, 796 refuse, each verdict the vectors' (PQClean's); 48 wallet cases over the four
`keys.json` mnemonics, the digest of falcon-rs's key pairs and fixed-randomness signatures equal to PQClean's; the key pairs of 1,000 seeds
per degree against PQClean's digest, in release; soft.rs's sign-side refusals and its API guard) and `tests/fndsa/wasm/run.sh` in
wasm32 under Node (the same rows, the same cases' digest over `pk ‖ sk ‖ sig`, the same key pairs' digest). fn-dsa-vrfy 0.4.0 failed that gate (FIPS 206 `mu` hashing and its key packing):
`clients/runs/2026-11-26-ua-rs-wasm-fndsa-summary.txt`. Size (stripped wasm32 `libscaas_ua_c`, [CLI-UAL-0043](#CLI-UAL-0043)): default 5,933,798 → 6,117,173 B (+183,375 B, +3.1 %), +179,226 to +184,321 B in the other four cells. BUILT; UNAUDITED: the Fable audit's
[record](../audit/audited/vendor-falcon-rs.md) covers the 0.3.1 tree on wasm32 and lists what stays open before `AI-AUDITED (Fable)`;
falcon-rs 0.4.0's own code and the native use wait for the audit read the owner ordered (ARCH-POS-0014).

<a id="CLI-UAL-0001"></a>**CLI-UAL-0001** — **`ua-rs` is the only signer, and a secret leaves it only through a named export.**
Every client signs through `scaas-ua`: a client core or wallet module over it never signs on its own, and apps reach it through
the bindings above. It derives every key exactly as clientkeys, signs for every kind, holds the UA KEM key, seals and opens,
wraps AEAD, HKDF and HMAC from RustCrypto crates (never its own AES), and keeps the vault, the manifest and backups. clientkeys
stays the JS reference and writes every vector row first. The only exits of a secret: `seal_vault` and `seal_label_vault`
(encrypted), `SeedBackup` (shown once, three-word check, `take()` forgets), `backup_seal` and `link_seal` (sealed containers), and
`export_pqz_leaf_raw` with the marker `AllowSecretExport`, the one call that returns a secret in the clear. `decaps` returns `ss`, a
per-encapsulation secret ([CLI-SGN-0043](signers-clientkeys.md#CLI-SGN-0043)). Key types are neither `Clone` nor `Debug`-printing and
have no accessor for secret bytes (compile-fail doc tests). BUILT.

**Scope (owner 2026-11-17).** The rule holds from `scaas-sdk` down: every SCaaS kind (UA keys, `mtx*`, PQZ and Zether,
PqChat) and everything `scaas-sdk` or `pqchat-core` signs goes through `ua-rs`. An app above `scaas-sdk` may sign the native
transactions of other chains with its own library (for example Trust Wallet Core) and keep its own vault; such an app links
`ua-rs` and `scaas-sdk` only in a build that offers SCaaS features. SPECIFIED.

<a id="CLI-UAL-0002"></a>**CLI-UAL-0002** — **No release signature takes randomness.** Every randomized call (ML-DSA `rnd`, SLH-DSA
`opt_rand`, Falcon, BIP-340 and scaas Schnorr `aux`, the KEM's `m` and `e`, PQZ `rnd32`, link codes) draws from the OS RNG inside
`ua-rs`; deterministic entry points exist only under `vectors`, and a compile-fail doc test shows a release build has none. BUILT.

<a id="CLI-UAL-0003"></a>**CLI-UAL-0003** — **Every outside input is bounded by length and depth before it allocates or recurses.**
Over a cap: `Argument`, nothing parsed. A fuzz target per decoder (`clients/ua-rs/fuzz/`: `build.sh`, `run.sh <target> <seconds>`,
`seeds.py`; stable Rust, clang sanitizers). `fuzz_caps` reads the over-cap inputs in `regress/` in the `vectors` CI cell; the
campaigns stay local. BUILT.

| Input | Cap | Fuzz target |
|---|---|---|
| typed data JSON | 1,310,720 characters, the node's `POST /v1/op` figure ([NODE-GW-0008](../node/gateway.md#NODE-GW-0008)): a PQZ proof is up to 327,680 B, 655,362 characters in hex, and the ordinary `n2304-kmax4096` debit is already past the first cap of 65,536 (controller call 2026-12-26; owner: no, the owner may override; BUILT, UNAUDITED; a PqChat record keeps 64 KiB as a bound of its own, [CLI-PQC-0003](../decisions/CLI-PQC-0003.md)); depth 8, 32 struct types, 64 fields each, type references acyclic and 8 deep, arrays 1,024, all unchanged | `typed_data` |
| <a id="entry-argument-bounds"></a>a named entry's arguments | a `proof` at most 524,288 B, `pqz-stmt`'s `MAX_INPUT` and the node's own bound; every other `bytes` at most 65,536 B (BUILT, UNAUDITED). Stated here once | test `entries_proof_has_its_own_bound` |
| `Expect`, transaction JSON | 16 KiB, depth 4 | `expect`, `tx` |
| vault JSON | 2 MiB, depth 2; the scrypt bounds of [CLI-SGN-0021](signers-clientkeys.md#CLI-SGN-0021) | `vault` |
| manifest JSON; backup and link payload | 1 MiB, depth 3; payload depth 4 | `manifest` |
| `Sealed`; container JSON | `pt` ≤ 1 MiB, fixed field lengths; 4 MiB, depth 7, `sender.auth` two levels, lists of 16 | `sealed`, `container` |
| `ContainerExpect`, accepted JSON | 16 KiB, depth 4; an approved set of 64 UAs, indices `u16` | `container_expect`, `accepted` |
| members JSON | 512 KiB, depth 4, 64 UAs (owner 2026-11-06) | `members` |
| `UASig` request JSON | 64 KiB, depth 6, 16 slots | `uasig` |
| `kemPk` | exactly 1,601 B | `kem_pk` |
| mnemonic text | 1 KiB, 24 words | `mnemonic` |
| Zether command JSON | 1 MiB, depth 8 | `zether_cmd` |
| PQZ command JSON | 4 MiB, depth 8 (16 pending 8-leg audited blobs, `acc` and the key in hex reach about 2.3 MiB at `n2816-kmax65536`) | `pqz_cmd` |
| balance-cache box; `pickDecoys` | 2 MiB, depth 1; 4 MiB, depth 2 | through the two above |

<a id="CLI-UAL-0004"></a>**CLI-UAL-0004** — **Errors carry no input and no panic crosses the ABI.** `Display` of an error and
`scaas_ua_last_error` never echo an argument (not a BIP-39 word, a vault label's plaintext or a typed-data value); `ua-rs` has no
`log` or `tracing`; bindings print no argument on an error path; a test runs secret inputs through the error paths. `catch_unwind` does nothing on
`wasm32-unknown-unknown` or under `panic = "abort"`, so `clippy::{unwrap_used, expect_used, panic, indexing_slicing}` are denied in
`ua-rs`'s wallet and facades, `scaas-ct` and `ua-c`; every C export also runs in one `catch_unwind` (`SCAAS_UA_ERR_INTERNAL`) and the shared
library keeps `panic = "unwind"`. BUILT.

<a id="CLI-UAL-0005"></a>**CLI-UAL-0005** — **Header rules of ABI 6: handles, and whose memory holds a secret.** `_free(NULL)` is a
no-op; the caller frees each handle it received exactly once; use after free, a double free of one handle, or freeing a handle
while a call on it runs is undefined; `_free` zeroizes; a handle may be used from any thread concurrently; the last-error detail
stays per thread. A child handle refers to its wallet's secret store, not into the wallet handle, so freeing the wallet before
its children is defined ([CLI-UAL-0009](#CLI-UAL-0009)). Exactly one of `vault_passphrase` and `prf32` is non-NULL (both: PRF first,
as clientkeys); `bip39_passphrase` NULL means empty. A call that changes state or reveals once checks its capacity before it
runs. The mnemonic, both passphrases, `ss32`, an opened plaintext and the exported PQZ leaf sit in **caller** memory: the header
says the caller zeroizes them and each binding does. `ua-dart-frb` passes no secret through flutter_rust_bridge's codec, whose transfer
buffers are freed unzeroed: every secret in or out is a Rust-owned `SecretBytes` (whole 16 KiB page-aligned blocks, never moved,
`mlock` and no-dump best effort, zeroed on dispose) that Dart writes and reads in place through `dart:ffi`; `SecretBytes.take`
zeroes the source, so the package has no web build (owner 2026-11-06). Residual: a caller's copies, and a Dart `String` from a
text field, stay the caller's. BUILT.

<a id="CLI-UAL-0006"></a>**CLI-UAL-0006** — **A facade adds key custody and the ABI, no cryptography, and no request field can carry a
key.** Every proof, transcript, statement and encryption stays in `zether-prover` and `pqz-core`; verifiers, the precompile, the
self-test and the PQZL C core are not exposed. `Wallet::zether_key` and `Wallet::pqz_key` give `ZetherKey` and `PqzKey`, separate
handles under separate features: the Zether `x` and the PQZ `seed32` sit in the wallet's arena under the store guard, PQZ's `s` and
`e` are rebuilt per call and wiped. `call` reads a bounded request, keeps an allow-list of fields per command and a shape per
nested object, and hands the key itself to the prover: `key`, `revealSecret` and `includeWitness` cannot arrive by request.
`pqz_set()` names the build's set; a token's `proofSystemId` of another set is `PqzSetMismatch` before anything is parsed. BUILT.

<a id="CLI-UAL-0007"></a>**CLI-UAL-0007** — **The external-key interface is fixed and tested; device implementations are phase 2.**
Every signing path goes through `trait Signer { key_ref, sign_request, wallet_store }`; `wallet_store` names the wallet store the
key's secret lives in (an identity only), has no default, and is `None` for an external device's key: a wrapper answers for the
key it wraps, and a call that builds from one wallet's seed refuses a wallet key of another (`Argument`), while an external key's
binding to that wallet is its caller's. `UaKey` and `NativeKey` implement it, the `UASig`, typed,
transaction, key-proof and raw-digest builders take `&dyn Signer` (`sign_typed_by`, `sign_transaction_by`, `sign_key_proof_by`,
`sign_digest_by`). `SignRequest` has no public constructor. `ua-rs` normalises a device's answer (low-s, `v`) and verifies it
against the `KeyRef` under the request's role before returning it, else `ExternalSignature`. `ExternalKey` (every build; owner
2026-11-19, S1) is that implementation: its device closure returns the answer the caller obtained from the device (the caller
computes the challenge or `ua_msg` first, by `scaas_purpose(td)` for a SCaaS struct, P1), and `ua-rs` verifies it before use;
`TestExternalKey` (under `vectors`) is its alias, and runs the `sign.json` rows through the interface. BUILT. The C header declares `ScaasUaExternalSigner` and
`scaas_ua_external_key_new`, which returns `KIND_UNAVAILABLE` in every build with the feature bit `external` clear. Secure Enclave,
StrongBox, Android Keystore, Ledger and passkey implementations: PLANNED; an external key has no KEM key.

<a id="CLI-UAL-0008"></a>**CLI-UAL-0008** — **Every multiplication by a secret on an arkworks curve goes through
`scaas_ct::secret_mul`.** A blinded scalar cannot be an arkworks field element (it reduces back), G1's GLV path reduces it again,
and the unreduced paths skip leading zeros and branch per bit. So `clients/scaas-ct` (a small crate `ua-rs` and `zether-prover` share,
owner 2026-11-05) forms `k' = k + ρ·r` as a 384-bit integer (`ρ` 128 bits from the OS RNG), runs a Montgomery ladder of exactly 384
iterations with a masked swap, and wipes `ρ`, `k'` and the swap state. Covered: the public keys of `0x0104`–`0x0107` and `0x0112`, the
scaas Schnorr nonce point, the BLS signature, the MuSig2-bn254 nonces, FROST-BN254 through an element newtype, and in zether-prover
every `x` times a supplied point and the proofs' nonces over `x` on supplied points. `mul_bigint` and friends are refused by
`clippy.toml`; a structural test under `vectors` shows, per path, one point, two integers, each `≥ r` and `≡ k`, 384 iterations.
Residual: arkworks field arithmetic, point-addition cases, the scalar arithmetic of a signature, and Zether's fixed-base
multiplications: `[x]G`, the nonces over `x` on the fixed base (`[k_x]G`: `A_y = g * k_x` in `zether.rs`, `A1 = G * k` of the
disclosure opening in `schnorr.rs`) and the per-transfer secrets. A timing leak of a per-transfer secret reveals that transfer's
amounts; a timing leak of a nonce over `x` can reveal `x` itself, since `z_x = k_x + c·x` is public (partial leaks over many
proofs form a hidden-number problem). The risk stays accepted with this wording (owner 2026-12-02). Blinding narrows; it does not
make them constant time. BUILT.

<a id="CLI-UAL-0009"></a>**CLI-UAL-0009** — **One secret store per wallet; `lock()` revokes every handle for good.** The store is a
read-write lock over `{generation, arena}`, shared by `Arc`. Every handle (`UaKey`, `NativeKey`, a derived `KemKeyPair`, a group
session, `ZetherKey`, `PqzKey`, the three-key `pqz3k::PqzKeyHandle`) holds the `Arc`, its generation and its slot, and no secret bytes. Every secret operation takes the
read lock, refuses `KeyRevoked` when the generation is old, and runs under the guard. An operation that copies a secret out under
the guard and uses the copy after it (a vault's scrypt and AEAD, a seal's KDF and AEAD after decapsulation, a backup's or a k-of-n
split's seals, a MuSig2 or FROST partial signature, a PQZ migration's re-encryption, the three-key handle's check, debit and
registration) holds a **read lease** of the store for the copy's whole
use: leases never wait for each other, so signers stay concurrent, and the store guard inside still refuses once locked. `lock()`
waits until no lease is in flight, then takes the write lock (so it waits for calls in flight), wipes the arena and raises the
generation; no lease begins between the two. Lock order: a lease before any guard of its store, never while one is held (owner
2026-11-16, T21 L82). No lease is held across caller-provided code (a `Signer`, a hook, a closure): that code may call `lock()`, which
would wait on its own caller's lease forever (re-review RR2-1). An export (`export_pqz_leaf_raw`, `decaps`) hands its copy to the caller and holds no lease. `unlock` reopens the vault into a new arena at the raised generation and
never revives an old handle; a vault of another wallet is `WalletMismatch`. A wallet call that needs secrets while locked is
`WalletLocked`; the public manifest stays. Freeing the wallet is `lock()` plus the release of its reference: a child returns
`KeyRevoked` until its own `_free`. An imported or rebuilt key is listed after `unlock` and held only once its label vault is opened
(`backup_seal` refuses until then). An ephemeral `KemKeyPair` and a `LinkSession` have a store of their own. A FROST session is such a handle (its nonces in the arena); its share is not yet: the caller's `KeyPackage` until share custody comes with the real DKG work (owner 2026-11-16). BUILT.

What a handle's release wipes before `lock()` (BUILT):

| Handle | Its secret | On release |
|---|---|---|
| a MuSig2 or FROST session, an app-core `KeyHandle` | an entry of the wallet's store, this handle's alone | wiped |
| an imported PQZ pool view key | an entry of the wallet's store, this handle's alone, and the payment KEM keys made from it | wiped, each `KeyRevoked` |
| an imported Zether pool view key, an ephemeral `KemKeyPair`, a `LinkSession`, a PQZ leaf opened alone, `MlDsaSigner` | a store of its own | wiped with its store |
| every key of the wallet's seed, a pool's own view handles among them | an entry derived from the seed | kept until `lock()`: the seed is in the same store and gives it again |
| an imported native key, a rebuilt or drawn PQZ key | an entry the manifest lists, which a backup needs | kept until `lock()`; a native import also by `forget_import` |

An export of a pool's view key keeps no entry.

<a id="CLI-UAL-0010"></a>**CLI-UAL-0010** — **Memory protection covers the arena, not the object graph.** The arena is page-aligned 16 KiB
chunks that never move or grow, each `mlock`ed and `MADV_DONTDUMP` (Linux, Android) at allocation, wiped, unmarked and unlocked at
release. Every long-lived secret lives in it as bytes: the entropy, the seed, each handle's key bytes, imported keys, group secret
nonces, the Zether `x`, the PQZ `seed32`. Best effort: a failed lock is reported by `Wallet::memory_protection()` (`{chunks, locked,
no_dump}`) and never fails the wallet. **The dead stack** is cleared, best effort: 64 KiB of it as each use of a store secret ends
(`store.rs`'s `cleared`), at a lease's end, after each way into a wallet, refused or not (the words and PBKDF2, a new wallet's backup
screens, a vault sealed, opened or rewrapped, a restore, a link), and at `lock()`, which clears 512 KiB on wasm32, one stack for every
call. A crate's dead frame would keep a secret there (`hkdf` keeps a 32-byte output whole), and a larger value boxed over it would take
the secret to the heap. Measured on x86-64 in a release build, 64 KiB covers opening a wallet or a vault, the classical keys and
signatures (`0x0101` to `0x0105`), a PQZ pool scan (60 KiB), a payment KEM key (55), SLH-DSA-128s (key 56, signature 47) and FN-DSA-512
(key 51). **ML-DSA-65 is not covered**: its key goes 195 KiB down, its signature 152; what they leave below 64 KiB stays until other calls
overwrite it, on wasm32 until `lock()`. On wasm32 a clear that would not fit the stack left takes less, or nothing; elsewhere 64 KiB is
an eighth of the smallest thread shipped to (512 KiB on iOS). **Outside, stated:** registers, a frame deeper than the clear, a hole in the
frame it starts from, a copy moved to the heap before it; a secret used in none of these (an app-core or user profile key once `AppKeys`
copied it out; a sender's KEM shared secret, a TreeKEM path secret, the SDK's classical roots, a FROST share, anything exported to the
caller); a crate's key type rebuilt for one operation and its heap temporaries, the
scrypt work buffer (128 MiB at `N = 2^17`, the crate offers no caller buffer), caller buffers, Windows (no `VirtualLock`, reports 0),
a kernel page that does not divide 16 KiB (nothing locked), everything on wasm32. `ua-rs` never sets `PR_SET_DUMPABLE`; a host app
may. BUILT.

<a id="CLI-UAL-0011"></a>**CLI-UAL-0011** — **A container's sender is expected, never self-declared.** A valid signature proves only that some
registered UA sealed it, so the one opening call is `open_container(kem_key, container, expect, members, current, accepted)` and no call
opens without a `ContainerExpect {purpose, sender (a UA or an approved set), recipient}`. Before any decapsulation, each a refusal
with nothing imported: the purpose; the recipient, which is the opening key's own; `sender.ua` expected; `sender.auth.keyData`
derives `sender.ua` (an `msig`, or exactly one single-key kind: the container names no kind, the opener tries the derived kinds
that may sign, each under its own tag); `sender.auth` verifies over the rebuilt `aad` and wire form. An `msig` sender: no signature of
its own, the minimal set at both levels, its signers accepted at both levels through the caller's `accepted(id, index)` (a missing
lookup refuses, [CTR-UA-0037](../contracts/accounts.md#CTR-UA-0037)). An updated `msig` (the sender or an `msig` member) is judged on its current structure from the caller's `current(id)`
(`msigOf` bytes and `msigStateOf` bitmap; none: never updated): minimality, threshold, weights and slot keys, a slot counting only
when accepted and enabled ([CTR-UA-0044](../contracts/accounts.md#CTR-UA-0044), T26 A2-1, decision (134)). A mismatch, or a signer not accepted: `ContainerSender`; a bad signature,
the wrong `UASig` form or a bad tag: `SealOpen`. **Trust anchors.** Restore: the wallet's identity UA, known before the container
is read (the UA a backup holder approved, kept in its manifest as `backup_senders`, or the account the user confirms); after
decryption the payload's entropy must derive `sender.ua`, else `ContainerSender`. Link: the UA the user confirms on the new device
from the old device's screen, never from the container. BUILT, clientkeys and `ua-rs`.

<a id="CLI-UAL-0012"></a>**CLI-UAL-0012** — **`open` gives no replay protection; link and restore carry their own.** Link:
`LinkSession::new()` makes the ephemeral key, an 8-digit short code from the OS RNG and a window; the window is measured on the
opener's clock (owner 2026-11-16): an open after session start + 10 minutes on the opener's clock, or a `created` (the sender's clock)
outside `[start − 120 s, start + 10 minutes + 120 s]`, is `ContainerReplay` (`LINK_WINDOW` 600, `LINK_SKEW` 120); `from_link` takes the
session by value and consumes it, so a second install cannot be expressed (C: the handle stays allocated, later calls `KEY_REVOKED`; a
malformed JSON does not consume it). The short code's hash is in the link `aad`. **The short code does not protect the payload
against a swapped key** (owner 2026-11-16): the AEAD key depends on the session's `kemPk`, not on the `aad`, so whoever substitutes
its own `kemPk` reads the seed whatever code the user types. The session's `kemPk` must reach the existing device over an
authenticated channel: a direct QR scan of the new device's screen, or a screen of the same user; never a relay, a deep link or a
pasted string. Restore: the payload's `generation` (raised by each `backup_seal`; a link raises none) lower than the recorded one over a wallet
already held is `BackupRollback`, unless the caller passes the marker `AllowRollback` (JS `allowRollback: true`; C its own name,
`scaas_ua_wallet_restore_backup_rollback`) after the user confirmed; an equal generation is treated as the same backup and installs
nothing (owner 2026-11-16): generations order the backups of one device only, so after a link two devices can seal different backups
at one generation and the second one restored over the other is skipped. Reading an old backup is not refused; installing it over
newer state is. BUILT, clientkeys and `ua-rs`.

<a id="CLI-UAL-0013"></a>**CLI-UAL-0013** — **The EIP-712 hasher is faithful; the canonical step belongs to checked SCaaS records.** The
generic hasher hashes the values supplied and never rewrites a field. `scaas_typed_data` (the SCaaS builders) writes an unbound
`relayer` / `feeRecipient` as zero, recursively, within a SCaaS domain and operation only. `sign_typed` with a checked `Expect` (one variant per
clientkeys check: `Payment`, `PayeeFee` (`ReceiverFee` before [CTR-MTX-0086](../contracts/metatx.md#CTR-MTX-0086)), `PayMeta`, `Op`, `Call`, `OwnerCall`, `Cancel`, `TradeOrder`, `WrapOrder`) **refuses** a
non-zero unbound field (`PolicyRefused`), so what the user confirmed is what is hashed (owner 2026-11-05). `Expect::Any(AllowAnyTypedData)`, with its
own C name `scaas_ua_sign_typed_any`, signs the standard digest of the values as supplied. An unrelated domain's struct with the
same field names is untouched. Since the merge of `ua-mtx-merge` `aa898cf6` (T20b) the op table and the checks follow its merged-entry rows (`typed/typed_ops.json`, 80 structs; 83 since `4f6d8605`, with the router's `UACreateToken`, `UACreateDex`, `UACreateInstance`; 86 since
`7558a364`, with 3f's `UAPqzSetVerifier`, `UAPqzCancelVerifier`, `UAPqzRevokeVerifier`, [CLI-UAL-0059](../decisions/CLI-UAL-0059.md)): a payment, a payee fee, a SCaaS sell token's order, a wrap order and their cancels are the `UA` structs between 32-byte ids, `PayMeta` is v2 (`{salt, payNo, schema, body}`), the PQZ debits name `keyVersion` and the PQZ `UARollOver` is its own row (`UAPqzRollOver`). BUILT.

<a id="CLI-UAL-0014"></a>**CLI-UAL-0014** — **The KEM key comes through the UA key's own store.** `UaKey::kem_key(version)` has no wallet
argument, so a handle cannot be combined with another wallet's seed and two wallets cannot make a second `(ek, pk_X)` for one
`(ua, version)`. It refuses a kind that is not a KEM holder (`KemHolder`) and a revoked handle (`KeyRevoked`). The FIPS 203 §7.3
self-test of a derived key runs once per store per `(ua, version)`, its record in the store. BUILT.
The pool's payment KEM key comes the same way: `Wallet::payment_kem_key(ua, family, version)` derives from this wallet's own seed only (no seed argument), for its own UA or the `msig` / group UA its member builds; `KeyRevoked` after `lock()`, `WalletLocked` while locked; no `KemHolder` refusal (CLI-SGN-0043's Change). BUILT (zether-pool L3 Task 9, `d71740420`; family 2, both families at registration: pqz-pool L3 Task 4, `e6f6d2d56`), UNAUDITED.

<a id="CLI-UAL-0015"></a>**CLI-UAL-0015** — **EIP-2333 UA kinds have index 0 only.** Their paths have no index level (`0x0104`–`0x0107`,
`0x0112`), so `index ≠ 0` is `Argument` and two indices can never alias one key; the manifest records 0, `discover_candidates`
returns index 0 alone, and several keys of such a kind come from several `account` values. `account`, `index` and `coinType` are
`< 2^31` for every kind. BUILT, clientkeys and `ua-rs`.

<a id="CLI-UAL-0016"></a>**CLI-UAL-0016** — **A WebAuthn assertion is built against the challenge the caller asked for, and verified before it
is returned.** `webauthn_assertion(key_data, expected_challenge, authData, clientDataJSON, r, s)`, in order: `0 < r, s < n`; `s` to
low-s; `clientDataJSON` kept as the exact signed bytes, UTF-8, accepted only by the chains' rule (`client_data_ok`) against
`expected_challenge`, never the JSON's own; the whole encoding through `verify(0x0100, …)`. Any failure: `WebAuthnAssertion`, nothing
returned. First, `authData` and `clientDataJSON` above 1,024 bytes together (`WEBAUTHN_MAX_ASSERTION`): `WebAuthnTooLong`, nothing
returned, for the builder and for an external device's answer alike (owner 2026-11-19, G3), and in every `UASig` builder (`ua_sig`,
`ua_sig_app`, an `msig` member slot, a sealed container's sender) on any `Signer`'s answer to a `WebAuthn` request, a non-canonical
answer `WebAuthnAssertion` (Q3; clientkeys `msigMemberSigs` alike; its `encodeAssertion` and `metaop.js` `passkeyAssertion`, the
`SmartKeyAccount` and NEAR / Algorand passkey paths, take the same cap, Q4; the basis in `webauthn.rs`: real
assertions reach about 770 bytes; the chains take any length; `sign.json` rows at the cap and one above). BUILT, clientkeys and `ua-rs`.

<a id="CLI-UAL-0017"></a>**CLI-UAL-0017** — **The signature role is set inside `ua-rs`.** `SigRole::{Authorization, Pop}` picks the BLS domain
(SIG or POP) and every kind's post-verification: `sign_ua` maps a portable purpose (`pop` v2, `kem`, `pqz-key`) to `Pop` and every
other to `Authorization`, as the registry's `_sigOk`; `sign_member` is always `Authorization`. No public call takes a role; an
external signer reads it. BUILT.

<a id="CLI-UAL-0018"></a>**CLI-UAL-0018** — **A `seed` vault holds the BIP-39 entropy at its own length.** Exactly 16, 20, 24, 28 or 32 bytes
(12 to 24 words; a new wallet 32), never the 64-byte seed, never padded. Another length is `VaultOpen` before a `Wallet` is built;
`open_vault` needs the label `seed` (`Argument`). The BIP-39 passphrase is never stored: it is asked at every unlock. The format is
clientkeys vault v2 ([CLI-SGN-0002](signers-clientkeys.md#CLI-SGN-0002)) byte for byte, both ways (owner 2026-11-19, scaas-sdk T13b
ruling 3: the vault's `id`, a wallet's, bound into every AAD; a label vault of another id `WalletMismatch`); vault v1 and the
tombstone `{v: 2, moved}` are `VaultVersion` by name. BUILT.

<a id="CLI-UAL-0019"></a>**CLI-UAL-0019** — **`rewrap_pin` is not a DEK rotation.** It replaces the passphrase envelope and keeps the DEK, so it
revokes nothing from someone who learnt the DEK. Recovery from a DEK compromise is `seal_vault` anew: a fresh DEK, every envelope rebuilt. A
wallet UI does not call a PIN change a key rotation. BUILT.

<a id="CLI-UAL-0043"></a>**CLI-UAL-0043** — **A size ratchet per target and feature cell; timing only on an idle machine or on real
devices.** `clients/ua-c/size-baseline.json` (34 cells) and `clients/ua-c/sizes.py` (`measure`, `check`, `selftest`; gate step `ua-sizes`):
stripped release `libscaas_ua_c` per target and feature cell, the bindings' own artifacts and the wasm32 modules; `pqzh` per set recorded,
not checked. A cell fails on growth past 1 %, on a cell missing from the baseline, on a failed build or when nothing was measured; the
baseline moves only by hand, with its old → new figure and a reason in the commit. The 1 % departs from MD-12's plain text (any growth):
another host's C compiler and checkout path move the bytes with no change of code. Default `libscaas_ua_c` cdylib: x86-64 5,685,272 B,
aarch64-android 4,972,880 B, wasm32 5,362,876 B; the table per cell is in the run record `clients/ua-rs/runs/2026-11-07-ua-rs-sign-t17.md`.
BUILT for x86-64, aarch64-android and wasm32. The aarch64-ios cells: PLANNED, not measurable on this host (no Xcode or
iPhoneOS SDK), no figure; the first macOS run adds them (controller call 2026-12-16).
**Reference timing** on a desktop through `clients/ua-rs/examples/ua_bench.rs` (release, default features, no test feature, the public API:
PQZ `R_TX` prove with PQZL and PQZH, scrypt at `N = 2^17` opening a seed vault, Falcon-1024 and SLH-DSA keygen per handle; p50 and p95):
pending, run alone once the machine is idle (owner 2026-11-07); a desktop reference, not CTR-PQZ-0018's proof.
**Device timing:** pending, the owner has no devices yet (2026-11-07): PQZ `R_TX` prove and heap peak on Android and iOS against
[CTR-PQZ-0018](../contracts/pq-zero-knowledge.md#CTR-PQZ-0018) (≤ 15 s, ≤ 128 MiB), wasm32 scrypt at `N = 2^17` on a phone browser, Falcon-1024
and SLH-DSA keygen per handle. No figure is quoted without its device and commit; until then CTR-PQZ-0018 is unmeasured on a device.

**Notes, not rules.** No key rotation exists for a UA's signing key: a UA id is the hash of its key, so "rotation" is a new UA or an
`msig` membership move; KEM keys rotate by version, FROST by a new DKG. Consumer recovery beyond the phrase (SLIP-39 shares, a
threshold of recovery UAs) is later work; `backup_seal` to an organisation UA and `msig` cover institutional recovery.
Reproducible builds are for the apps' own stores (`--locked`, `SOURCE_DATE_EPOCH`, `cargo auditable`); no binary goes to GitHub.
`no_std` is not needed: no listed target asks for it.

## Native networks of the app's backend: BUILT

`ua-rs` as an end-user app's native signing backend ([CLI-UAL-0001](#CLI-UAL-0001) Scope; owner 2026-11-17, TODO 8c): the networks
of [CLI-SGN-0052](signers-clientkeys.md#CLI-SGN-0052) and [CLI-SGN-0053](signers-clientkeys.md#CLI-SGN-0053), raw messages on Ed25519 and
sr25519 keys. Encoding stays with the app's backends: `ua-rs` derives, gives addresses and witness programs and signs the digest or
message it is handed. Spec and plan: [`2026-11-17-ua-rs-native.md`](../superpowers/specs/2026-11-17-ua-rs-native.md),
[plan](../superpowers/plans/2026-11-17-ua-rs-native.md) (branch `ua-rs-native`); controller calls in
[CLI-UAL-0063](../decisions/CLI-UAL-0063.md). Built on branch `ua-rs-native` (plan T0 `55f5377af` to T11c `17df72db0`; the gates:
`smartcontracts/evm/runs/2026-11-17-ua-rs-native-summary.txt`). UNAUDITED.

<a id="CLI-UAL-0044"></a>**CLI-UAL-0044** — **Raw native signing: the marker, native keys only, the scheme's form, a bound.**
`NativeKey::sign_message(msg, AllowRawDigest)` (C `scaas_ua_sign_message_raw`) signs 1 to 131,072 bytes as the scheme's message, on
Ed25519 and sr25519 native keys only; `sign_digest` serves every native scheme (secp256k1 ECDSA, BIP-340 Taproot, ed25519, sr25519).
`ua-rs` enforces: the marker value (no call without it, compile-fail doc tests); the key class (a `UaKey` has no raw call,
`sign_message_by` over a `UaKey` is `Argument`, C refuses it `RawDigestRefused`, [CLI-SGN-0029](signers-clientkeys.md#CLI-SGN-0029)); the
scheme (no message on a secp256k1 or Taproot key, no EIP-712 or EVM transaction on a Bitcoin key, no key proof on the four new
networks); the bound; a message starting with an off-chain envelope a SCaaS family verifies (`0xff ‖ "solana offchain"`,
`"APTOS\n"`) refused, so the families' payloads stay with their checked builders; no other first-byte rule (a message may start
`0x05` or `0x19 0x01`: chain data on these keys, CLI-UAL-0063 (11) withdrawn); no coin-type override on NEAR or Polkadot; errors
without input. Envelope calls, additive, own network only, behind the marker: `sign_near_transaction` (`sha256(tx)`;
a NEP-461 tagged payload, first u32 at or above 2^30, refused), `sign_sui_transaction` (`blake2b-256(0x000000 ‖ tx)`),
`sign_stellar_transaction` (`sha256(network_id ‖ 0x00000002 ‖ tx)`), `sign_hedera_transaction` (the body bytes); none for GRAM / TON.
Which keys and digests reach the raw path beyond this (EVM-address keys, a bare digest) is `scaas-sdk`'s raw entry's rule
([CLI-UAL-0063](../decisions/CLI-UAL-0063.md) (11) to (15)). The caller's half is [CLI-SGN-0054](signers-clientkeys.md#CLI-SGN-0054). BUILT (T5
`dc359c317`, T6b `f93f7f762`; C T10 `4624ff61d`; the bindings T11a–f).

<a id="CLI-UAL-0045"></a>**CLI-UAL-0045** — **Bitcoin: `ua-rs` signs the sighash it is given and computes none.** The BIP-143 / BIP-341
sighash needs the whole transaction (outpoints, every spent amount and script, sighash type), which is the app's encoder's; the app
compares sighashes across its encoders and the signatures over them. P2WPKH: ECDSA, RFC 6979 with no extra data, low-s, no low-R
grinding, `r ‖ s ‖ v`; the app DER-encodes and appends the hash type. P2TR: BIP-340 with the BIP-86-tweaked key computed inside
`ua-rs` from the stored BIP-32 key by one pure tweak function (also the address's), `aux` from the OS RNG
([CLI-UAL-0002](#CLI-UAL-0002)), the negated and tweaked scalars wiped before return, verified against `x(Q)` before return.
`Wallet::bitcoin_key` takes the chain (0 receive, 1 change); `witness_program()` gives `(0, HASH160(pk))` or `(1, x(Q))`. BUILT (T7 `cebe014f1`).

<a id="CLI-UAL-0046"></a>**CLI-UAL-0046** — **The sr25519 signer.** schnorrkel 0.11 (`default-features = false`, feature `getrandom`
only), signing context `substrate`. Every signature and soft derivation draws its 32 random bytes first through `os_aux()` (`Error::Rng`
on failure, never a panic) and hands schnorrkel a one-shot RNG that yields exactly those bytes; a second read discards the result
(`Error::Rng`). The witness mixes the key's nonce, the transcript and those bytes (hedged); the signature is verified before return.
The `substrate-bip39` mini-secret is computed when the store opens (from the entropy and the passphrase, which the store does not
keep) and lives in the arena beside the seed; Polkadot keys are 64-byte schnorrkel secrets in the arena, revoked by `lock()`
([CLI-UAL-0009](#CLI-UAL-0009)). A junction key is listed in the manifest's `polkadotPaths` (written only when not empty, at most 64, each
re-parsed on read). Controller clauses: the one-shot RNG, the mini-secret at open, `polkadotPaths`. BUILT (T8a `1fd30d957`, T8b `940e9b876`).

<a id="CLI-UAL-0047"></a>**CLI-UAL-0047** — **Native vectors.** `smartcontracts/vectors/native/native.json` is written by clientkeys first
(`scripts/native-vectors.mjs`) and read by `ua-rs` and every binding; `ua-rs` writes `rs_native.json` (OS-random Taproot and sr25519
signatures) that clientkeys verifies, so randomized rows are checked both ways. The `ua/` files do not move. Rows are byte-equal for
deterministic schemes; BIP-340 with a fixed `aux` and sr25519 with fixed bytes are byte-equal **test-only** rows (feature `vectors`;
sr25519 only if both libraries read the bytes alike, else verify-only, and then no row pins sr25519's nonce derivation byte for byte,
an accepted residual); soft-junction signatures verify-only. Published known answers (BIP-84, BIP-86, BIP-143, BIP-340, BIP-341,
BIP-350, `substrate-bip39`, `subkey` keys, and one polkadot.js signature: `@polkadot/keyring` 14.0.3, verify-only) carry their
source (the downloads also their sha256). BUILT (T4 `7e752faa2`, appended T6a `290021791`, both ways T9 `5e4aa392c`).

## Confidential-token facades: no decryption oracle

[ARCH-POS-0013](../decisions/ARCH-POS-0013.md) (owner 2026-11-06: no part of SCaaS decrypts, opens or test-decrypts a ciphertext
chosen by anyone other than the key holder and lets that party learn anything about the result) splits one duty
in two: the library makes a bare ciphertext impossible to hand over, and the layer that reads the chain guarantees the words
it hands over are real chain state. Design, findings and the owner's decisions: the
[no-decryption-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md). Zether and PQZ are separate modules,
handles and features; each rule names the one it is about or says both. UNAUDITED.

***Library duties (`ua-rs` facades and every binding): BUILT*** (ua-rs-sign T15c, T15c2, T15e, T14b,
T15g, T15i, T15l):

1. <a id="CLI-UAL-0020"></a>**CLI-UAL-0020 — No bare ciphertext in a production artifact (both).** No release command takes a ciphertext, a statement, `T`, `p` or a
   parsed state field. The raw forms (table below) and their request types compile only under the test feature `vectors`;
   zether-prover's raw commands and its decrypt and opening helpers are `pub` only under its feature `hazmat`.
2. <a id="CLI-UAL-0021"></a>**CLI-UAL-0021 — Location and raw words (both).** A decrypting command takes a named location (`chainUid`, `token`, `block`, `psid`, the
   reader's `ua`; an old entry by its sender's `fromUA` and `sendCounter`, `entryRef` recomputed as the contract derives it)
   and the raw storage words the reading layer read at that block, each in a named field. The facade alone parses them by the
   pinned storage layout (`scaas.pqz`, `scaas.zether` in `smartcontracts/evm/test/v2/layout/namespaces.json`, compared through
   the forge state rows), checks them, rebuilds every ciphertext exactly as the contract does, and only then uses the key.
   PQZ: `p` is chosen by the facade (the inline window and `K_MAX`), the pending words are exactly `[rolled, p)`, a TRIVIAL
   entry is `vOff == 0`, the materialised `acc` is `not()` of its slots and must hash to `accHash`, and the stored form is
   unpacked by `facade::pqz_pack`. Zether: `family` names the layout parser (EVM only; another family is refused until its
   parser exists), the account slots are those of the reader's own `acct[UA(Y)]`.
3. <a id="CLI-UAL-0022"></a>**CLI-UAL-0022 — Leg and role bound to the handle (both).** Before the key is used: the handle's key equals the registered key the words
   carry (PQZ: the registry's `pqzKey[ua][v]` record of the key version read, `proven`, its SSTORE2 code; Zether: the leg's `Y_t` or the token's auditor
   key); the selected leg's owner is the reader; an auditor read needs the token's auditor mode not NONE and an auditor copy
   on that leg. These checks stop a careless caller; they never make words authentic. On a taxed payment's
   entry (op 16) `auditRead`, `proveDisclose` and `openMemo` are not built: its legs are found by its record
   ([PTX-0034](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0034)), and the `Argument` they answer does not say that the entry is damaged.
4. <a id="CLI-UAL-0023"></a>**CLI-UAL-0023 — One refusal before the key (both).** Every refusal before the key is used is `Argument` (C: `SCAAS_UA_ERR_ARGUMENT`)
   with no detail; PQZ's `psid` of another set is `PqzSetMismatch` (a fact of the build, compared before anything is parsed).
   After the key only `KeyRevoked` (the wallet locked or freed), `Aead` (the standalone balance-cache box calls
   `open_balance_cache`) and these refusals, **all `Argument`**, each to the caller only (T15l, Fable P3-8): PQZ, digits that
   are not a balance (a decryption above `u64`); a debit's balance below amount and fee; an opened memo that does not name
   the entry's legs (`auditorOn` and the leg UAs, compared in constant time); `proveDiscloseSender`'s leg that is not the
   sender's re-derivation (another key as the leg owner's, another sender's entry); Zether, `DecryptBound` (the balance above
   the BSGS bound), a `cacheBox` that does not open under the key or holds no entry for the UA and token, a debit below its
   amount; and a prover refusal on either.
5. <a id="CLI-UAL-0024"></a>**CLI-UAL-0024 — A Zether balance hint is the sealed box (Zether).** `checkBalance` and a debit's hint take the holder's own sealed
   balance-cache box `{iv, ct}` (`cacheBox`, a balance above the device's BSGS bound), never a number (T15l, Fable P3-1): the
   facade opens it under the handle's key, uses its entry `<UA>:<token>` only at the words' `accSeq` (a stale entry: BSGS of
   the rebuilt `acc`) and checks it against the rebuilt `acc` (`[b]G == C − [x]D`). Every multiplication of the key `x` by a
   supplied point runs through `scaas_ct::secret_mul`; the per-transfer secrets stay on arkworks (a leak reveals that
   transfer's amounts, never `x`).
6. <a id="CLI-UAL-0025"></a>**CLI-UAL-0025 — No test feature in a production artifact (both).** `scaas_ua::VECTORS` and the feature bit `SCAAS_UA_FEATURE_VECTORS`
   (`1 << 11`): `ua-c` does not compile with it, every binding refuses to load a library that has it, and a `vectors` build
   makes key handles only after a test-only marker. `scripts/check_test_features.py` (CI and the gates) fails when a manifest
   enables `vectors` or `hazmat` of `scaas-ua`, `zether-prover` or `pqz-ffi`, or `vectors` of `scaas-ct`, outside
   `[dev-dependencies]` or a test-only crate, or when `cargo tree -e features` of `ua-c` (the library `ua-py`, `ua-go` and
   `ua-cs` load), `ua-cxx`, `ua-qt`, `ua-dart-frb`'s crate, `zether-prover` (`zether-read-balance`), `scaas-node`,
   `pqz-core/ffi/wasm` or `ua-rs` itself (`pqz-read`) shows one, transitive defaults included; each check has a positive control. The name `hazmat` follows the RustCrypto convention and is not a security boundary: the command set is.
7. <a id="CLI-UAL-0026"></a>**CLI-UAL-0026 — Tests that can fail (both).** `clients/ua-rs/tests/no_oracle.rs`: the 8·K crafted PQZ queries recover `s` through the
   `vectors`-only raw `dec` (positive control) and are refused by every production command in every bare shape with the key
   unused; consistent fabricated words are decrypted (the residual control: authenticity is the reading layer's). `ua-py`
   runs the same refusals through the C ABI. `facade_pqz_state.rs` and `facade_zether_state.rs` reproduce the contract's
   ciphertexts from the forge state rows (PQZ at two sets) and refuse every word and role negative with the key unused. Every
   binding over the facades (all but `ua-qt`, which wraps neither) decrypts the PQZ rows `smartcontracts/vectors/pqz/n2304-kmax4096/wallet_state.json` (wallet keys, written by
   `gen_wallet_state.sh`) and the Zether forge rows through its own call path. Path (B)'s share: `no_oracle.rs` `proof_path_*`
   and ua-py's `test_no_oracle_proof_path` (below). Each guard has a killed mutant
   (`smartcontracts/evm/runs/2026-11-0[679]-ua-rs-sign-*-mutants.txt`).

<a id="CLI-UAL-0027"></a>**CLI-UAL-0027** — **`ua-rs` contains no light client and no chain-state verifier** (owner 2026-11-06). It reads no
chain and holds no anchors table, no Merkle-Patricia proof and no factory or registry proof; it stays I/O-free and holds no chain
trust. The check that words are chain state is [CLI-UAL-0030](#CLI-UAL-0030)'s. BUILT (the library has none). The client-side **proof path**,
where the library verifies each credit's proof itself over raw words it already takes, is BUILT for release 3h (below: path (B)); it
checks parts, never that words are chain state, so CLI-UAL-0030 still binds every debit's words.

| Facade (`COMMANDS`) | Decrypts nothing | Location and raw words | `vectors` only (raw) |
|---|---|---|---|
| PQZ (`facade::pqz`) | `enc`, `proveRegister`, `proveKeyRecord`; `checkProven` (no handle: `facade::pqz::check_proven`, C `scaas_ua_pqz_check`; not in `COMMANDS`) | `balance` (with `forOp7`), `proveTransfer`, `proveBurn`, `proveRefresh`, `proveTransferMulti` (with `mode`), `auditRead` (the auditor's handle), `proveDisclose` (`RECEIVER_X` or `AUDITOR`), `proveDiscloseSender` and `openMemo` (the sender's handle); path (B): `provenOpen`, `provenAdd`, `provenCancel`, `balanceProven`, `proveTransferProven`, `proveTransferMultiProven`, `proveBurnProven`, `proveRefreshProven` | `dec`, `rawProveTransfer`, `rawProveBurn`, `rawProveRefresh`, `rawProveTransferMulti`, `rawProveDisclose`, `rawOpenMemo`, `rawProveDiscloseSender` |
| Zether (`facade::zether`) | `encrypt`, `pop`, `ownerAuth`, `uaSig`, `shieldCalldata`, `envelope`, `uaEnvelope`, `typedDigest`, `namedCall` | `balance`, `pendingBalance`, `checkBalance`, `proveTransfer`, `proveTransferMulti`, `proveBurn`, `openMemo`, `recoverTransfer`, `openDisclosure`, `auditorRead` (the auditor's handle: every leg's amount and a taxed payment's public parts, no opening) | `decrypt`, `decryptPending`, `rawCheckBalance`, `rawProveTransfer`, `rawProveTransferMulti`, `rawProveBurn`, `rawOpenMemo`, `rawRecoverTransfer`, `rawOpenDisclosure` |
| Zether pool (`facade::zether_pool`, `POOL_COMMANDS`, 55; doors free, spend, full and incoming view) | the builders `poolTypeString`, `poolTyped{DepositHidden,DepositPublic,Withdraw,WithdrawHidden,Ragequit,AspRoot,Exclude,Custody,CustodyDeposit}`, `poolPaymentKemRecord`, `poolPaymentRequestRecord`; the tree calls `poolNoteTree`, `poolAssociationTree`, `poolAspTree`, `poolAssociationLeaf`, `poolPathRoot`, `poolDepositLeaf` (a public deposit's label and leaf from its public fields); the checks `poolRequestCheck`, `poolResendCheck`, `poolPublishedRequestCheck`, `poolCustodyCheck`, `poolKeyDigest`, `poolVerifyRagequit`; the signatures `poolCosignDepositPublic`, `poolSignRagequit`, `poolSignAspRoot`, `poolSignExclude`, `poolSignGroupKemRecord`, `poolSignGroupRequest`, `poolCosignPaymentRequest`, `poolSignPaymentKemRecord`, `poolSignPaymentRequest`, `poolCustodyAttest`; `poolAddress`, `poolIssueRequest`, `poolSealDelivery`, `poolDummyDelivery`, `poolSealRecord`, `poolOutgoingName`, `poolResend`, `poolViewKeyExport`, `poolViewKeyImport`, `poolDepositPublic`, `poolWithdraw`, `poolRagequit` | `poolOpenDelivery`, `poolKeptRead`, `poolOpenRecord`, `poolScan`, `poolImport`, `poolRecover` (pages and the zether-prover `state` words of the UA's own transfers and credits), `poolDepositHidden` (`checkBalance`'s words), `zetherPoolLinkRead` (the auditor's handle; the spend's position and slot words), `zetherPoolDepositRead` (the auditor's handle; the deposit's position, its record's and its transfer's words) | the test door `cmd::vectors_pool_call` (C: `scaas_ua_vectors_pool_call` in ua-c's test-only build): the derivation, sealing and per-entry proving rows at fixed randomness |
| PQZ pool (`facade::pqz_pool`, `PQZ_POOL_COMMANDS`, 57; doors free, spend, full and incoming view) | the builders `poolTyped{Data,Exclude,Custody,CustodyDeposit,VerifyRequest}`, `poolRequestId`, `poolPaymentKemRecord`, `poolPaymentRequestRecord`; the tree calls `poolLabel`, `poolAssociationLeaf`, `poolLeafTree`, `poolAssociationTree`, `poolWriteLeaves`, `poolAspTree`, `poolPathRoot`, `poolExclusionPath`; the checks `poolRequestRead`, `poolResendRead`, `poolPayerCheck`, `poolPublishedRequest`, `poolCustodyCheck`, `poolCustodyDecode`; the signatures `poolCosignPublicDeposit`, `poolSignRagequit`, `poolSignRagequitHandoff`, `poolSignAspRoot`, `poolSignExclude`, `poolSignEnvelope`, `poolSignGroupKemRecord`, `poolSignGroupRequest`, `poolCosignPaymentRequest`, `poolSignPaymentKemRecord`, `poolSignPaymentRequest`, `poolCustodyAttest`; `poolAssembleVerdict`, `poolAddress`, `poolIssueRequest`, `poolSealRecord`, `poolViewKeyExport`, `poolViewKeyImport`, `poolDepositPublic` | `poolScan`, `poolImport`, `poolOpenRecord`, `poolRecover`, `poolHiddenDepositAmount`, `poolCosignHiddenDeposit`, `poolDepositHidden`, `poolDepositComplete`, `poolWithdraw`, `poolWithdrawStepA`, `poolWithdrawHidden`, `poolWithdrawStepB`, `poolRagequit`, `poolLink`, `poolSignVerifyRequest`, `poolLinkRead` (the auditor's three-key or registry key handle, after the link's proof where the key is `OFFCHAIN`) | the test door (C: `scaas_ua_vectors_pqz_pool_call` in ua-c's test-only build): the derivation, seal and open rows, the key-use counters |

The words each command reads are in its rustdoc (`facade::pqz::COMMANDS` and `STATE_LAYOUT`; zether-prover `state`). The C ABI
carries them through `scaas_ua_pqz_call` and `scaas_ua_zether_call` (no new call or status). A binding test asserts that a
command is in `COMMANDS`, never that the list equals one, so a later proof path can add commands without breaking them.

***The Zether pool's signer layer: BUILT*** (plan [2026-12-09-zether-anonymity-l3](../superpowers/plans/2026-12-09-zether-anonymity-l3.md)
Tasks 1-26, branch `zether-pool-l3-build`, 2026-12-14 to 2026-12-16; the rules are the
[L3 spec](../superpowers/specs/2026-11-30-zether-anonymity-ua-rs.md)'s, cited here, not restated). **UNAUDITED**; the round's
review (plan Task 28 Step 5) is pending. Zether ≠ PQZ: nothing here is the PQZ pool's.

- **Seed derivations, the spend handle and the view tiers** ([ZAP-0053](../superpowers/specs/2026-11-30-zether-anonymity-ua-rs.md#ZAP-0053),
  [ZAP-0087](../superpowers/specs/2026-11-30-zether-anonymity-ua-rs.md#ZAP-0087)): `Wallet::zether_pool_spend(ua, chainUid, token)`
  (`src/wallet/pool.rs`, T8 `46830fbd7`), `ZetherPoolView<ViewFull>` / `<ViewIncoming>` (`pool/view.rs`, T14 `36e16ca91`);
  a view handle's refusals are its type's (no proving, signing or `poolRecover` on an incoming handle; compile-fail doc tests).
  Rows `derivations.json` (clientkeys, T5 `effdffbc5`, `129bcb3fe`).
- **The payment KEM key** ([ZAP-0054](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0054)'s seed path):
  `Wallet::payment_kem_key(ua, family, version)`; the `KemHolder` restriction lifted for this key only
  ([CLI-SGN-0043](signers-clientkeys.md#CLI-SGN-0043)); the registration entries `attrs.paymentKems` (T9 `d71740420`,
  `b993e06be`, `ec4db438f`).
- **Delivery, wire forms and the payer's checks** ([ZAP-0055](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0055),
  ZAP-0076 "Wire forms"): seal and open, the creator memo, the kept box (`pool/{delivery,kept}.rs`, T10 `0198f5038`); the
  request and resend checks and the published-request check over the registry's words (`facade/zether_pool/{wire,published}.rs`,
  T11 `059a5b877`, `d10e91f65`); issuance (T12 `d89ced930`); custody attestation and the cosigner's check (T13 `11bce4f56`).
- **Proving and signing** ([ZAP-0074](../superpowers/specs/2026-11-30-zether-anonymity-ua-rs.md#ZAP-0074),
  [ZAP-0075](../superpowers/specs/2026-11-30-zether-anonymity-ua-rs.md#ZAP-0075)): the proving keys from the checked transcript
  (T15 `bfcb7a5f2`), `poolVerifyRagequit` (T3 `c1a4a44df`), the deposits (T16 `4899f5a97`, `0487df9a3`, `c19f1f970`; the
  routes of `PURPOSE_ZETHER_POOL` closed to every generic signer), the withdraws (T17 `386120412`, `480976501`), the ragequit
  (T18 `f1451984d`), the remaining signatures with their shown terms (T19 `fe9a26fa0`, `6095293ca`, `bcae4c300`). No nonce
  from a caller; each signature refused when a shown term differs from the struct. `sign_group_kem_record` and
  `sign_group_request` (a group UA's payment KEM version and published request) check the shown terms, the record's key
  hash, the signer's group and, for a request, its `seq` against the token's current `paymentRequestCount` the caller read
  (`cosign_payment_request` too). The custody check of an `msig`'s signer is the signer's own (BUILT `ce93dc85a`,
  UNAUDITED; controller call 2026-12-27, the owner may override;
  [ZAP-0053](../superpowers/specs/2026-11-30-zether-anonymity-ua-rs.md#ZAP-0053)'s Change of that day): for an `msig`
  each of the three signs only once `custody_check` has verified, in the signer, the building member's attestation for
  that record, of its role (2 a KEM record, 3 a request, which keeps the role-2 check), its `msig` and its digest, as a
  deposit's cosign does; without it `Argument`, nothing signed. A group-key UA (MuSig2, FROST, `bls12381-multi`), which
  has no member key on chain, signs as before. Role 1's
  record (the deposit's payee) is bound inside the deposit's custody attestation, built and checked by `ua-rs`; the
  building member attests only a deposit on its handle's own pool: chain word, depositor and the domain's contract the
  handle's token (review cx-F-5). `custody_check` takes the record asked, never its digest (role 1 the deposit's domain
  and signed struct with the payee shown, role 2 the `UAPaymentKemRecord`), rebuilds the digest and refuses a deposit of
  another depositor or a record of another UA. It (and `poolCustodyCheck`, whose fields add the `msig`'s `first` structure
  and its `structures` as read) takes the attesting member from the `msig`'s own structure, the `msig` derived from
  `first` and its current version read, enabled slots only: a member only of the caller's list is refused (review E-5,
  ZAP-0053). A door's `structures` are `msigAt`'s answers (CTR-UA-0074): `version` null is the current structure, `tag`
  its version; a number is that version's; an `msig` with a numbered structure and no current one, or two of one
  `(id, version)`, is `Argument`, never read as never updated (re-review RR1-4). A door `by` of an `msig`
  (`{msig: {first, structures, inner, slot, registry, attestation, members}}`) needs `attestation` and `members` only
  for a cosigned deposit; a ragequit or an ASP root may leave them out (no custody record; re-review FR1-3, FR2-4).
- **The reading calls** (ZAP-0074; [no-decryption-oracle](#CLI-UAL-0020)): `poolScan`, `poolImport`, `poolResend` (T21
  `5e9bb5ce9`), `poolRecover` (T22, hidden amounts only through zether-prover `state` words, `e9ab34139`), `zetherPoolLinkRead`
  (T23 `339b45090`), held to the forge-written storage rows `zether-pool/state.json` (T20); `poolScan`'s answer per page
  set and handle is the file's `expect`, from the notes the prover sealed, read whole by `ua-rs` and through the door page by
  page by every wrapper (review C-10). A note no given own version opens (a kept note under versions without its
  own) carries no `kemVersion`, never 0 (review A-8); a second `pool_keys_load` is checked as the first, `Ok` for the
  release transcript's bytes only (review A-8).
- **The commands, the closed surface and the wrappers** ([ZAP-0076](../superpowers/specs/2026-11-30-zether-anonymity-ua-rs.md#ZAP-0076)):
  the doors above through the bounded reader (T24 `3d933c26d`; `tests/zether_pool_surface.rs` pins the public items and every
  signing route); the pool links no I/O and runs in wasm32 (T24 `b3c67785e`); every wrapper offers every command (T25: ua-c
  `e55975936`, ua-py, ua-go, ua-cs, ua-cxx, ua-qt, ua-dart-frb). ua-qt's QML door is the free door (controller call 25n); the
  spend and view doors reach a Qt app through ua-cxx's C++ API compiled into ua-qt, and ua-qt's own build runs ua-cxx's
  readers of the pool lists the QML door does not reach (`tst_pool_cxx`, review D-2), so no pool list answers "no entry
  point" for it. ua-dart the builders, digests and display check only (T25b `972118fee`), the one wrapper whose pool lists
  name another reader (ua-dart-frb's). The display check exists twice and compares different inputs, so no one shared
  list feeds both (review C-5): ua-dart compares each shown term with the struct's decoded named field, as ZAP-0076's
  Change of 2026-12-14 defines it (rows: `ua-dart` `test/pool_test.dart` `display_rows`); `ua-rs` compares the terms its
  own signing call takes (amount, fee, auditor choice, the payee's five terms, the group terms, the attesting member;
  ZAP-0075's table) and builds the struct from them inside the call (rows: `tests/zether_pool_display.rs`); ua-dart-frb
  signs through `ua-rs`'s check. A view key's bytes never cross a JSON answer or field: `poolViewKeyExport` answers
  its terms, and the bytes leave by `pool_view_key_export` and enter by `pool_view_import`'s own argument, through each
  binding's secret route (ua-c `scaas_ua_pool_{spend,view}_view_key_export`, its capacity
  `SCAAS_UA_POOL_VIEW_KEY_MAX` checked before the export, and the key argument of `scaas_ua_pool_view_import`; ua-cxx
  `Secret`; ua-cs, ua-go and ua-py the arrays their callers wipe; ua-dart-frb `SecretBytes`;
  [CLI-UAL-0005](#CLI-UAL-0005); review cx-F-7).
- **Refusal parity** ([RFP-0008](../superpowers/specs/2026-12-08-refusal-parity.md#RFP-0008)): the eight pool lists with an
  outcome are lines of `scripts/vector_refusals.py`, each signer's reader named (T26 `c1ceb4455`, mutants `507b765e5`).

***The PQZ pool's signer layer: BUILT*** (plan [2026-12-09-pqz-anonymity-l3](../superpowers/plans/2026-12-09-pqz-anonymity-l3.md)
Tasks 1-25, branch `pqz-pool-l3-build`, 2026-12-22 to 2026-12-24, Tasks 0-13 merged by PR #152; the rules are the
[L3 spec](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md)'s, cited here, not restated; what is not built is the last
item). **UNAUDITED**; the review and the CI matrix of Tasks 14-26 are pending. PQZ ≠ Zether: nothing here is the Zether pool's
but the rules both share (the payment KEM record, the published request, a group's records), written once with the family named.

- **Seed derivations, the key tiers, the view keys** ([PQP-0090](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0090),
  [PQP-0126](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0126)): `facade/pqz_pool/{derive,keys,slot,viewkey}.rs`
  (T1 `459653c5f`, T2 `487b657c9`, T3 `545761961`); a tier's refusals are its type's and the door's; every use of a secret runs
  under the store's lease (`698804658`), a handle and its signing key are of one wallet store (`aed71c059`).
- **The payment KEM key of family 2, the entries at registration** (PQP-0115, ZAP-0054; T4 `e6f6d2d56`), **the wire forms, the
  issuance and payer's checks, the published request** (T5 `d32801353`, T6 `0441c4b16`, T7 `d583f71c1`), **the delivery and the
  creator memo** (PQP-0081; T8 `547212f59`), **the public tree calls** (T10 `33e71f554`).
- **The typed rows, the checked signatures, the custody attestation** ([PQP-0112](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0112),
  [PQP-0114](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0114)): T11 `0edb6be1d`, T9 `5c807ad44`, step 1's
  relayed envelope, the router's exclusion and a group's records T20 `62a849a34`. No generic route signs under a pool purpose;
  every signing route is in the table `tests/support/signing_routes.rs`. A group's KEM record and published request
  are signed by the calls of the Zether section (`sign_group_kem_record`, `sign_group_request`,
  `cosign_payment_request`, either family), which hold the custody check (BUILT `ce93dc85a`, UNAUDITED; controller call
  2026-12-27, the owner may override; [PQP-0090](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0090)'s
  Change of that day): for an `msig` each signs only once `custody_check` has verified, in the signer, the building
  member's attestation for that record, role and `msig` (role 3 keeps the role-2 check), else `Argument`, nothing
  signed; a group-key UA stays as it is.
- **Proving** (PQP-0112, [PQP-0064](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0064)): the salt and the payout's
  randomness (T12 `dbecdc4b1`, a step B's seed `f7b191869`), the deposits (T13 `6dff6fa2d`), the withdraws, the ragequit and the
  link (T14, T15 `b9c6ff601`), each from the seed and the words read; a value a record fixes is held to its commitment before
  any encryption.
- **The reading calls** (PQP-0112; [no-decryption-oracle](#CLI-UAL-0020)): `poolScan` and the kept entries (T16 `46903f5a1`),
  `poolRecover` (T17 `76982d36c`), `poolImport` (T18 `18357f43d`), `poolLinkRead` and a pool payout's location (T19 `b8fdfd6f1`):
  the auditor's `OFFCHAIN` key is used only after the link's proof is verified here over the words read, the record's five:
  the fourth holds the verifier's epoch above the key version, the fifth the hash of the proof, never 0 on an `OFFCHAIN` token; `pqz_pool_link_statement`, under
  a token's own key without the opening `pqz_pool_token_link_statement`, gives the hash of the statement a call's arguments make, with
  no use of the key ([PFS-0031](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0031)).
  The auditor's read of a hidden deposit's sink credit is `PqzKeyHandle::read_sink_credit`: digits only when the stored `O_a` opens and
  rebuilds the stored ciphertext (`check_auditor_sink`), one "unreadable" answer for everything else. The caller asks only for a
  credit of the auditor epoch its key belongs to: two epochs' auditors can hold equal versions, and the other's good credit
  reads "unreadable".
- **A received note on a token with openings** (Task 15b's reads; PQP-0020, PQP-0092, PQP-0112's A-2 and its Change of
  2026-12-24; `facade/pqz_pool/sink.rs`): it is accepted by a read, and used by a read or a proving call from its kept entry or
  its delivery record, only when its label's deposit record is public or its step-1 credit is the
  encryption the note's `seedLeg` makes, the auditor's copy and opening among it. The credits enter as `sinkCredits`
  (`{depositNo, word, code, auditor}`); a deposit whose record or credit was not given is answered in `needs` (`poolScan`,
  `poolImport`) or as a line waiting on `deposit` (`poolRecover`). A proving call (`poolWithdraw`, `poolWithdrawStepA`,
  `poolWithdrawHidden`, `poolRagequit`) takes the same rows as `line` (`{depositCount, deposit, sinkCredit}`, in `args.note` or, of
  the ragequit, beside `opening`): without them `PqzSinkCreditNeeded`, on a failed check `Argument`, no proof. `auditor` is the auditor of the entry's epoch, as above.
  The words of a deposit so named come from pages the caller already holds, never from a read this number chooses: a node asked
  for that one deposit learns which line pays this wallet. A deposit's own delivery handed without its deposit record has no
  words to open against: it is left out and not named.
- **The verifier request and the verdict** ([PQP-0113](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0113), PQP-0099):
  `poolRequestId`, `poolSignVerifyRequest`, `poolAssembleVerdict` (T21 `62a849a34`). `poolRequestId` answers every entry of
  [VS-0003](../superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0003)'s map but the taxed pool payout's: the debits, step 1 and
  the ragequit too, whose own `pqzAuth` / `poolAuth` authenticates the request, so there is nothing more to sign. In the Rust crate
  alone, `pqz_request_abi` encodes the whole request in VS-0007's binary form. Of `poolSignVerifyRequest`'s refusals, `HandoffMismatch`
  is a statement its entry and the records do not rebuild, `ProofNotValid` the proof; a term that is not the one shown (another
  deposit or leaf among them) is `PolicyRefused`, and a verifier that could not run is `Internal`, which says nothing of the proof.
  A link of a step A names its recipient by the step-A record (`of.link.stepA`, its four words): that nullifier's own record holds none.
- **The cooperative exit's handoff** ([PQP-0116](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0116),
  [OPL-0001](../superpowers/specs/2026-12-08-confidential-op-lifecycle.md#OPL-0001)): `poolSignRagequitHandoff` takes the owner's `op` and
  `proof` and the depositor's reads (`token`, `creator`, `leaf`, `readsAgreed`), no statement: it rebuilds op 12's, verifies the proof
  over it and signs. In the Rust crate alone, `check_ragequit_handoff` is that check without a signer, for the prepare, and returns the
  statement (`PqzPoolToken::read` makes its token from the commands' form). Both answer `Argument` for another statement and for a
  proof that fails, which the SDK's `pqz_anon_ragequit_sign` names `HandoffMismatch`.
- **The commands and the wrappers** ([PQP-0115](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0115)): the doors above
  through the bounded reader (T22), ua-c, ua-py, ua-go, ua-cs, ua-cxx, ua-qt and ua-dart-frb over them (T23), all in `3d87329c1`;
  wasm32 and the CI cells per pool set (T24 `cc5e1ce0b`). A build at `n2816-kmax65536` (no pool) answers every pool command
  `PqzSetMismatch`. A view key's bytes leave and enter by their own secret argument, never the JSON
  ([CLI-UAL-0005](#CLI-UAL-0005)).
- **ua-dart** (T23b `3d87329c1`; PQP-0115's Change of 2026-12-14) holds no secret and signs, proves and reads nothing. Its own
  readers, in `test/pqz_pool_test.dart`, at the three pool sets where a row has a set: every struct's typehash, `ctx` and both
  digests `pqz_typed_rows`; the router's exclusion and step 1's envelope with an unbound relayer `pqz_unbound_relayer_zeroed`;
  the custody records `pqz_custody_rows`; the two payment records `payment_record_digests_built_in_dart`; the builders' refusals
  `pqz_builders_refuse`; PQP-0114's display check `pqz_display_rows`. Every other pool operation has no entry point in it: the
  reader is ua-dart-frb's.
- **Refusal parity** ([RFP-0008](../superpowers/specs/2026-12-08-refusal-parity.md#RFP-0008)): the seven lists of this layer (the
  view keys, requests, resends, deliveries, memos, ASP lists and verifier requests, per pool set where a set has its own) and the
  published request's are lines of `scripts/vector_refusals.py`, each signer's reader named (T25). The wrappers' tests build the
  default pool set and read its rows; the CI jobs of ua-c, ua-cxx and ua-dart-frb read the other two sets' rows over a build of
  each, beside `ua-rs`, `clientkeys` and the wasm32 run.
- **One holder key** ([PQP-0142](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0142), first part, UNAUDITED): in `ua-rs` the
  pool's hidden deposit (both steps, a cosigner's check, the depositor's request of step 2, an own deposit's step-1 credit in
  `poolRecover`) takes `PqzHolderKey`, the key of whichever class the token reads: the registry's, the token's own (its call names the
  holder's acceptance of that key's exposure, `acceptTokenKeyExposure`) or a key with the opening. Another class's, token's or chain's
  is `PqzKeyMismatch` before a use. The wrappers hand the registry key alone.
- **Not built:** a reader of a verifier request's binary form (VS-0007): `ua-rs` encodes it, and decodes the JSON form alone.
- **Not built:** the payer's resend of an opening (PQP-0039). `poolResendRead` and `poolImport` read and import one; no
  call seals a replacement opening of an own payment. Planned: the
  [L6 plan](../superpowers/plans/2026-12-09-pqz-anonymity-l6.md)'s Task 21, the `ua-rs` call first. The Zether pool has
  its `poolResend`.
- **Not built, no command:** the auditor's read of a sink credit (`PqzKeyHandle::read_sink_credit`) is a Rust call only; no command of a
  binding reaches it.

***PQZ: the proof path (B), release 3h: BUILT*** (ua-rs-sign T20d, 2026-11-09; [CLI-UAL-0060](../decisions/CLI-UAL-0060.md); design in
the [no-decryption-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md) §4.14, the contract side in the
[proof-path spec](../superpowers/specs/2026-11-06-pqz-proof-path.md)). Beside path (A) above, `ua-rs` decrypts a PQZ balance over
parts it checked itself, before the key is used, so path (B)'s words may come from any source for viewing. UNAUDITED.

- **How each part is checked.** A credit by its sender's debit proof P, which the library verifies (`pqz_ffi::precompile`, the
  chain's own function) over the statement it rebuilds with **its own key** in the leg the credit names, the leg paired with
  its own group's `u` as the relation defines; the sender's `T` from the debit's record, its predecessor blob, its pending
  window and `Trivial(shieldIn)`; which debit that is, from the origin the credit's own blob ends with
  ([PFS-0003](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0003)), a blob without one refused; the header from the `PqzDebitProof` log (LOG) or from the call's named fields (NONE), as the
  record's `proofStore` says. The holder's own `v_f` by `ownTag` (a MAC keyed from the seed). A migration credit by
  re-encryption from the debited version's seed, or by its P when the handle's store holds no seed of that version. A TRIVIAL
  entry from its public amount. A crafted `(u, v)` has no valid P and no tag, so it is refused with the key unused.
- **Commands** (on the handle of the account's key version, `PqzKey::call`, `scaas_ua_pqz_call`; every refusal before the key
  is `Argument`). A session: `provenOpen` (path (A)'s `balance` words, `lastRecord`, the window `[p_last, p)`, the token's
  `auditorUA`, `chainId`, `registry`) answers `{session, p, sendCounter, need, unsealed}`; `provenAdd` (`session`, `blobs`,
  `credits`, each with its `record`, `senderPending`, `keyRecords`, `proof` and `header` or `call`) answers `{accepted, refused}`,
  a refused credit refused alone with the session kept. On an `OFFCHAIN` token a `call` gives `verifierFees`, every fee the
  token's rows hold with the one in force at the call's block first and 0 where no row precedes, and `statementHash`, its
  verdict's: one hash a fee, then one full verification of the statement that fits; the credits none fits are listed in
  `feeUnmatched` as well ([PFS-0016](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0016)), and nothing is tried on a
  `PRECOMPILE` token or for a logged debit; `provenCancel`; `balanceProven` answers `{value, p, sendCounter, parts,
  unsealed, sealAdvised}` only once every `need` index is accepted (`need` is the slot range `provenOpen` fixed). One session per
  handle, in its memory only: a second `provenOpen` replaces it, `lock()` drops it. The debits `proveTransferProven`,
  `proveTransferMultiProven`, `proveBurnProven`, `proveRefreshProven` are path (A)'s builders over the session's `T`. An MPC
  quorum member, which holds no handle, runs `checkProven` (`facade::pqz::check_proven`, C `scaas_ua_pqz_check`, every binding
  but `ua-qt`): the quorum's own last debit and every credit since, each by its P, against the member's own DKG record of the
  quorum's `pk`; it answers `{parts, sum}` and decrypts nothing (the partial decryption waits for the threshold protocol).
- **Release 3h only** (owner ruling 4 of CLI-UAL-0060): both paths parse 3h's layout; a reading layer refuses an earlier PQZ token
  by name; the pre-3h `memoHash` formulas are kept in `clients/ua-rs/legacy/ua-rs-sign/`.
- **`ownTag` in every debit** (both paths: op 1, op 7, burn, refresh, unwrap, a migration): the output carries `ownTag` and the
  statement `memoHash = keccak256(memo ‖ ownTag)` (`memo` empty except on HASH: `salt ‖ sealedMemo`). The caller puts `ownTag` in the payload; a node
  job names it as `args.ownTag`. On a LOG token the node refuses a debit job above its lane's per-transaction cap with the named
  status `PROOF_STORE_OVER_LANE_CAP` before sending, never `dead` while it may land (the proof-path spec's §10, where the node
  rule is proposed; built in `scaas-node/src/submit.rs`; the node docs take it when that rule gets its id).
- **Where the words come from.** Viewing: any source (the configured chain and "nothing back" of [CLI-UAL-0030](#CLI-UAL-0030) still
  bind). A debit: every word and code that fixes `T`'s bytes from one source under CLI-UAL-0030's requirements 1 to 5, as path
  (A); what only makes a part's check pass from any source. History: `eth_getLogs` by the `blob` topic (LOG) and the debit's
  transaction (NONE; a call through another contract needs a trace, else path (A)). The reference reader is
  `pqz-read --command balanceProven` ([CLI-UAL-0040](#CLI-UAL-0040)).
- **Residuals.** A check certifies a part, not the composition: a source can omit a credit, add a part it proved itself, or
  replay an older own debit (a tag proves authorship, not inclusion). The result is then wrong, never a key leak; an outward
  action on it gives the source a balance bit, hence a debit's words under CLI-UAL-0030's requirements 1 to 5. The argument is "encrypt, then prove
  knowledge of the plaintext" (Naor–Yung); its proof for PQZL and PQZH needs simulation-sound extractability of their
  Fiat–Shamir proofs, which nobody has written: an audit item, not a claim. The auditor's and the disclosure commands
  (`auditRead`, `proveDisclose`, `proveDiscloseSender`, `openMemo`) stay on path (A); a single holder whose P is gone from history
  takes path (A); a quorum's fallback is the proof-path spec §9.6's. Zether gets no path (B) (Zether ≠ PQZ).
- **Tests.** `tests/facade_pqz_proof.rs` (path (B) equals path (A) over the same state; every negative refused alone with the
  key unused; the quorum; the bounds), `tests/no_oracle.rs` `proof_path_*` (the residual control's fabricated words refused
  wherever a value enters path (B); the proof-path spec's negatives), ua-py `Pqz.test_no_oracle_proof_path` through the C ABI,
  `wallet_state.json`'s `proven` and `check` rows in every binding but `ua-qt`, `pqz-read`'s anvil test. Mutants:
  `smartcontracts/evm/runs/2026-11-09-ua-rs-sign-t20d{2,4,5,6,7,8,10}-mutants.txt`.

<a id="CLI-UAL-0030"></a>**CLI-UAL-0030** — ***Requirements on the wallet layer that reads the chain: SPECIFIED*** (normative for every layer
that hands words to `ua-rs`, in this repository or outside it; `ua-rs` contains no light client and no chain-state verifier,
owner 2026-11-06). Reading the words from an untrusted RPC or indexer and passing them on is the oracle, and the fault is that
layer's. Stated plainly (Fable review 2026-11-07, verdict 1): `ua-rs` decrypts **any internally consistent fabricated words**,
so the **full key-recovery oracle** (8·K crafted PQZ queries recover the key `s`) exists for any app that breaks these
requirements; the library's word checks stop a careless caller, never a forger. Zether has a reference reading layer
(`zether-read-balance --rpc`, below), and so has PQZ (`pqz-read`, below; owner 2026-11-07, plan task T15m). EVM assertions; another family states its own before its layout parser lands. Numbered as in the spec's §4.2, one rule id each; this doc writes "requirement 1" where the spec uses its short form, which is an old-id token here (`docs_check` C4).

| # (rule id) | Requirement | Checkable assertion |
|---|---|---|
| 1 (<a id="CLI-UAL-0031"></a>CLI-UAL-0031) | **Trusted sources, one or several** (owner 2026-11-06; Change owner 2026-11-08, ARCH-POS-0015): every source is an RPC endpoint the holder **named** (their own node or one they configured), a **default** in the release's own reviewed list (from public RPC information, trusted like a named one), a **discovered** endpoint (found at run time), or a verifying light client in the reading layer. A layer may take several (a wallet layer and the app may; the reference readers do, named only: `--rpc` repeated, `--rpc-agree`): by default **failover** in the order given, every word of a request from the one source that answered the whole read and the next source from scratch after a failure, never a mix; with the **agreement option** a **strict majority** of the sources (⌊n/2⌋ + 1) must return the same complete read at one block, counted per source over the whole read, else the read is refused. A discovered endpoint serves a read that feeds a decryption only under the agreement option with at least three sources | the request's words are one source's (failover) or the identical read of a strict majority (agreement); a discovered source alone, or under agreement with fewer than three sources, is refused |
| 2 (<a id="CLI-UAL-0032"></a>CLI-UAL-0032) | **Known chain**: `(chainId, chain_uid)` from the holder's configuration (as pinned in `smartcontracts/evm/chain-uids.json`, [NET-ALL-0022](../networks/README.md#NET-ALL-0022)) | `eth_chainId` equals the configured chain id and the word derived from it and `eth_getBlockByNumber("0x0").hash` equals the configured `chain_uid` (BUILT 2026-12-02; a block 0 hash that is not 32 bytes is refused) |
| 3 (<a id="CLI-UAL-0033"></a>CLI-UAL-0033) | **One final block**: all words from one block final by the chain's rule, or at the holder's confirmation depth where the chain has no finality ([NET-EVM-0004](../networks/evm.md#NET-EVM-0004)) | every read names the same block number and hash; `head − block ≥ depth`, or the block is at or below the `finalized` tag |
| 4 (<a id="CLI-UAL-0034"></a>CLI-UAL-0034) | **Real storage, not views**: storage words by `eth_getStorageAt` / `eth_getProof` at that block; blob and key code by `eth_getCode`, whose `keccak256` equals the account's `codeHash`; `eth_call` views only from requirement 1's own or configured node, never as the sole source of a word a light client verifies (where a record is held on the registry line, an address and no word, scaas-sdk reads `holderOf` / `kindHome` by `eth_call` at that block: [off-chain readers](../contracts/accounts.md#off-chain-readers)) | `keccak256(code) == codeHash` for each pointer; the method and block recorded per word |
| 5 (<a id="CLI-UAL-0035"></a>CLI-UAL-0035) | **Catalogued token**: catalogued by that chain's `OpenFactory` (its configured address) with a PQZ kind for the PQZ facade, a Zether kind for the Zether facade | the factory index's `_rec[token]` read as storage (slot and packing from ua-mtx-merge's pin `test/zether/ZetherStateVectors.t.sol`): `contractClass` TOKEN, `kind` among the facade's kinds; the token's code a clone of a chain-neutral release, its `ChainEnv` read at the fixed offsets (owner 2026-11-08) |
| 6 (<a id="CLI-UAL-0036"></a>CLI-UAL-0036) | **The selected leg belongs to the handle**: the leg's recipient UA's registered key equals the handle's (PQZ: `pqzKeyOf(ua)` `proven`, its key hash the handle's; Zether: the registered `Y`); an auditor read: the account is the token's `auditorUA`, `auditorMode` not NONE, an auditor copy on that leg; a disclosure kind allowed by the token's `disclosureMode` | the registry and token words read as storage at the same block; the comparisons above; the registry read is the one the token's `ChainEnv` names (owner 2026-11-08) |
| 7 (<a id="CLI-UAL-0037"></a>CLI-UAL-0037) | **Nothing back**: no result, failure, error code, result-dependent timing, follow-up read or log line that depends on a decryption goes back to the source; a result goes to the holder or a viewer the holder names | no request to the source after a decryption depends on its outcome (reviewable in the layer's code) |

A Rust reading layer outside the reference readers takes its endpoint list, failover, strict majority and the discovered-endpoint
rule from `scaas-rpc` ([CLI-RPC-0005](scaas-rpc.md#CLI-RPC-0005), [CLI-RPC-0006](scaas-rpc.md#CLI-RPC-0006); BUILT for EVM in the crate);
requirements 1 to 7 stay the reading layer's.

**Requirement 7 covers the next run too** (Change 2026-12-27; controller call; owner: no, the owner may override;
BUILT, UNAUDITED for the Zether pool's reads, `tests/zether_pool_recover.rs`
`change_index_not_above_the_spent_one_waits` and `root_entry_of_an_unlisted_version_refuses_no_run`; SPECIFIED for the
PQZ pool's, whose code is on its own branch; under [ARCH-POS-0013](../decisions/ARCH-POS-0013.md)): a refusal after a
key was used is final for that run and never the ground for a request, in that run or a later one; a flag, a list or a
checkpoint kept in the store that changes what is asked next counts as a request. In `ua-rs` the public checks are a
call that takes no key, whose failure may lead to a request, and after the key there is one refusal. The pools' rules:
[PQP-0117](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0117) and
[ZAP-0078](../superpowers/specs/2026-11-30-zether-anonymity-sdk.md#ZAP-0078), their Changes of that day.

Encryption to a public key is public: a debit's `pkT`, `pkA`, the op 7 legs' keys and the Zether `yTo` / `yAud` stay caller
fields, and a wrong key is refused on chain.

<a id="CLI-UAL-0038"></a>**CLI-UAL-0038** — **The source's residual is the holder's chosen trust** (owner 2026-11-06). The holder's own full node
trusts only the chain's rules; a light client trusts the chain's sealing keys (a sealer or a leaked sealing key can seal a header over a
fabricated `stateRoot`; one key on a single-signer chain); another operator's node trusts that operator. SPECIFIED.

<a id="CLI-UAL-0039"></a>**CLI-UAL-0039** — **Another family needs a trusted node and a layout parser, not a change of the rule** (owner 2026-11-06: the
question of chain adapters is moot for `ua-rs`). The library has no chain adapter, so nothing in it blocks Zether on another family; a
reading layer there meets requirement 1 with a trusted node of that family and states its own assertions, and the library refuses that
family's words until its parser exists. SPECIFIED.

<a id="CLI-UAL-0040"></a>**CLI-UAL-0040** — **Reference reading layers** (owner 2026-11-07 for PQZ). `zether-read-balance --rpc` (zether-prover) is a reading
layer under [CLI-UAL-0030](#CLI-UAL-0030) for the holder's own Zether account: requirements 1 to 3, 5 and 6 checked against the configured node, storage words by
block hash, every read before the key is used; it reads no entry, so the `codeHash` check of requirement 4 does not arise;
without `--rpc` it reads the holder's own sealed cache box; a typed-in ciphertext (`--ct`) exists only under `hazmat`. BUILT.

***The PQZ reference reading layer, `pqz-read`: BUILT*** (ua-rs-sign T15m, owner 2026-11-07; a binary of the `ua-rs` package,
`clients/ua-rs/src/bin/pqz-read.rs`, never in the library). It reads the words of `balance` (the holder's own account of key
version `--key-version`, with `--for-op7`) and `auditRead` (an audited leg, on the token's auditor's key of `--key-version`)
and feeds them to `ua-rs`; it never parses a
ciphertext or decrypts itself. Required: `--rpc` (requirement 1: a node the holder names, repeated for several, failover by default and a strict majority with `--rpc-agree`; named only),
`--chain-id` and `--chain-uid` (2), `--depth` or `--finalized` (3: every read by block hash, EIP-1898 with `requireCanonical`;
the node must answer the block asked for and the block must keep its hash until the last read), `--factory` (5: `_rec[token]`
class TOKEN with a PQZ kind), `--registry` and `--ua` (6: `pqzKey[ua][--key-version]`'s code must hold the handle's key; for
`auditRead`, `--ua` the token's `auditorUA` with `auditorMode` not NONE). Group 3g (ua-rs-sign T15o, spec
`2026-11-06-pqz-key-versions.md` on `ua-mtx-merge`): the account is `acct[ua][v]`, the counter `sendCounter[ua]`, the request
carries `keyVersion` and the registry's `pqzVersions[ua]` word; `ua-rs` refuses a version above `current`, and a debit of a
stale one other than the migration (op 1 to its own UA) or a refresh; a balance over every version is one call per version. Storage and code only (4), the token's slots by `STATE_LAYOUT` (the
`scaas.pqz` pin) under the namespace's ERC-7201 root, the pending window `[rolled, p)` by the facade's own rule; every read,
the block re-check included, before the key is used, nothing after it to the node (7). The key arrives as JSON on stdin, the
URL and body go to `curl` on its stdin; `--words` prints the request read without a key. `clients/ua-rs/tests/pqz_read.rs`:
against a local `anvil`, the words equal the forge rows byte for byte, the wallet rows and an audited op 1 decrypt with real
keys, and each refusal of requirements 2, 3, 5 and 6 is named (mutants:
`smartcontracts/evm/runs/2026-11-07-ua-rs-sign-t15m-mutants.txt`). Since T20b the factory record (`_rec[token]`, slot 8,
word 1 since the factory record lost `ownerUA`, word 2 before) and the registry's slots (`UAStore.Layout` 2, 4, 5, 17) are read where their pins put them, in both reference layers.
Since the owner's ruling of 2026-11-08 both reference layers refuse a token whose code is no clone with a `ChainEnv` and a
`--registry` other than the one that env names (CLI-UAL-0058). **Residuals:** requirement 4's `codeHash` check is not made (no `eth_getProof`); the
other words commands (`proveDisclose`, `proveDiscloseSender`, `openMemo`, the debits) are not wired; a debit request is not
built. UNAUDITED.

<a id="CLI-UAL-0041"></a>**CLI-UAL-0041** — ***Decoy selection for PQZ op 7 and classical Zether multi-recipient transfers: BUILT*** (ua-rs-sign T15n;
rule [CTR-UA-0029](../contracts/accounts.md#CTR-UA-0029), Change of 2026-11-07, owner). The candidates are the registry's per-kind list
of the token's family: `0x0142` (every holder with a proven PQZ key, one anonymity set across the signer kinds) for PQZ, `0x0141`
for classical Zether, up to the wallet's **last sync point**: a UA listed after it is never a candidate. **Default: uniform**
over the candidates. **Option, off by default:** the token-activity filter keeps only the candidates active in the token within
a look-back window and weights them by recency; with the stricter variant only holder-authorised activity (a `sendCounter` move)
counts. **The trade-off, stated to the holder:** registration is permissionless, so with the default an observer that registers
UAs of the kind can recognise its own decoys in a ring (threat S30; a PQZ holder costs one PQ registration); the filter raises
that to gas-level cost only (an observer keeps its UAs active), and it shrinks the anonymity set to the recently active.
- **The pick** (`ua-rs` `facade::decoys`, pure and I/O-free; command `pickDecoys` of both facades, on any key handle, the key
  unused): request `{candidates, exclude, count, weights?, recipient?}`, named fields: `count` = `M − 1`, `exclude` the sender
  and every real recipient, `weights` (the filter's, optional) one `u64` per candidate, `recipient` (optional) the real
  recipient, excluded implicitly; answer `{decoys}`: `count` distinct candidates, never an excluded one, drawn one at a time
  without replacement by the OS CSPRNG (rejection sampling, no modulo bias), uniform without `weights`; with `recipient`
  `{decoys, legs}`. Too few eligible candidates (not excluded, weight above 0), a candidate given twice, `weights` of another length or
  any other field: `Argument`. One command, not a field of `proveTransferMulti`: the pick comes before the decoys' keys are read
  (only the chosen keys are), and op 7's legs and the Zether recipients already take explicit keys.
- **The recipient's position** (ua-rs-sign T15n follow-up): the legs of op 7 and of a Zether multi-recipient transfer are
  public in their order, so **a fixed position of the real recipient (always first, always last, always after the decoys)
  names it** to every observer, whatever the decoys. The safe choice is the default: with `recipient`, `legs` is the full leg
  order (the recipient and the decoys, `M` UAs) shuffled uniformly by the OS CSPRNG (Fisher–Yates, each index by rejection
  sampling). **Callers build the transfer's legs in the `legs` order**, or shuffle themselves with a uniform shuffle from a
  CSPRNG; without `recipient` the answer is `{decoys}` as before and the order is the caller's duty.
- **The recency weight** of the filter (2 for a candidate active in the newer half of the window, 1 for one active only in
  the older half) is a documented choice, kept as built: a simple two-step recency preference; another shape (more steps, a
  decay) is not a rule.
- **The reading layers** (storage only, the list's length read at the sync point by block hash and everything else at the read
  block, every block re-checked after the last read; no key, no stdin): `pqz-read --command decoys --count <M−1> [--exclude …]
  [--sync-block <n>] [--decoy-filter activity|holder --window <blocks>]` reads the `0x0142` list, excludes `--ua` and `--exclude`,
  calls the pick in process and reads each chosen decoy's proven `pqzKey` record and key code: `{decoys: [{ua, pk}]}`, each an
  op 7 leg with amount 0 (`--words` prints the pick's request); `--recipient <ua>` passes the real recipient to the pick and
  adds its shuffled `legs`. `zether-read-balance … --registry <address> --decoy-count <M−1> --exclude … [--recipient <ua>]`
  prints the pick's request from the `0x0141` list (zether-prover does not link `ua-rs`); after `pickDecoys`,
  `--decoy-keys <ua>,…` reads each chosen UA's record (kind `0x0141`, its list index below the sync point's count and the list
  entry at that index equal to it) and its `Y`, with `UA(Y)` equal to it: `{decoys: [{ua, yTo}]}`, each a recipient with amount
  0. The filter reads the account's counters at `block − window`, `block − window/2` and `block` (PQZ `pendingCount`, `rolled`,
  `sendCounter`; Zether the counters word): moved in the newer half weight 2, only in the older half weight 1, else dropped;
  `holder` compares `sendCounter` only. The node must hold those blocks' state.
- Tests: the pick's distribution by chi-square at a fixed seed (unit tests only), no duplicates, exclusions, too few, the
  facades and the C ABI; each tool against a local `anvil` (UAs listed after the sync point never chosen, the filter on and off,
  its weights, the keys, the refusals); mutants `smartcontracts/evm/runs/2026-11-07-ua-rs-sign-t15n-mutants.txt`.
- **Group 3g (T15o):** `pqz-read --command decoys` never draws a UA with a pending key version (its latest version has this
  set's key length and is not current: a credit to it would fail), and reads each chosen decoy's key at its current version
  (`pqzKey[ua][current]`).
- **Residuals:** the registry's slots (`records` 0, `pqzKey` 2, `uaCount` 4, `uaAt` 5, `pqzVersions` 17) are hand-copied: the
  registry layout pin (`ua-mtx-merge` group 3g, `UAStoreLayout.t.sol`) is not on this branch; `--registry` must be the generation
  that lists the kind (a predecessor's list is not followed, the forwarding is in code); clientkeys' preference for UAs without a
  recent `UAPqzKeyCurrent` is not applied (storage only, no event read); a list longer than 50,000 UAs is refused (one storage read per UA); the
  Zether steps are two reads at two read blocks, both bounded by the same sync point; the order of the legs is the caller's
  only when it omits `recipient` (it must then shuffle itself). UNAUDITED.

<a id="CLI-UAL-0042"></a>**CLI-UAL-0042** — **pqz-core `hazmat`, defence in depth: BUILT** (owner 2026-11-06, plan task T15h; built on branch `core-l0-spec`, core
L0 review M7, UNAUDITED). A feature over `pqzl` `decrypt_raw`, `decrypt_raw_win`, `dec`, `dec_win`, pqz-ffi's `dec`, `dec_win` and `try_dec_win` (`pub`
only under `hazmat`, `pub(crate)` otherwise) and the C `pqz_dec` family (`pqz.h` declares `pqz_decrypt_raw*` and `pqz_dec*` only after
`#define PQZ_HAZMAT`), which then only pqz-ffi's self-test (pqz-ffi enables `pqzl/hazmat` for its own backend), its vectors and tests, and
`ua-rs`'s private decrypt path enable; `scripts/check_test_features.py` names that one production enabler. `compile_fail` doctests show
the entries unnameable without it. The four-set full gate is waived for this `cfg`-only change and replaced by a build at all four sets plus
`kat`. Since `ua-rs` enables it, it is in every `ua-rs` + `pqz` binary; the command set is the boundary.

**PQZ verifier mode and key versions** (groups 3f, 3g). A PQZ verifier is a UA like any other: `ua-rs` signs `PqzVerdict` under
the `pqz-verdict` purpose, and the libraries carry the versioned PQZ key records (`UAPqzKeyVersionRecord`, `pqzKeyAt`,
[CTR-UA-0042](../contracts/accounts.md#CTR-UA-0042)): **BUILT** on branch `ua-rs-sign` (T15o, T20b; the
[wallet surface](#the-wallet-surface-of-ua-rs-built) table). The JS reference is `clientkeys`
([CLI-SGN-0049](signers-clientkeys.md#CLI-SGN-0049), [verdict](signers-clientkeys.md#pqz-verdict-clients)). **The per-key ML-DSA signer**
(`scaas_ua::wallet::MlDsaSigner`, feature `wallet`; [VS-0014](../superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0014);
**BUILT** on branch `verifier-pq-sign`, UNAUDITED, `tests/mldsa_signer.rs`): one `mldsa44`, `mldsa65` or `mldsa87` key from its
32-byte seed ξ or derived from a BIP-39 mnemonic at (kind, account, index) by the UA PQ rule, the source wallet wiped before it
returns; it signs `uaMessage(kind, purpose, digest)` for the purposes it was built for only. `stored_kind(kind)` names the
single-key kinds whose key the registry stores (their `UASig` carries no key data); `bls12381-multi` (`0x0121`), whose
`vkLength` only flags its stored record, signs on its own path and is not one of them.

<a id="pqchat-clients"></a>**PqChat** (SPECIFIED; the contract is [pqchat.md](../contracts/pqchat.md), BUILT on EVM). Every
client builds and signs the thirteen typed records exactly as [CTR-CHAT-0003](../contracts/pqchat.md#CTR-CHAT-0003) states (domain
`"SCaaS PqChat"` without chain or contract, `uaMessage(kind, PURPOSE_PQCHAT, typed(record))`, a portable `UASig`, an `msig` in
minimal form), fills `homeChain` / `homeChatContract` from an instance the factory lists as class 3, makes device ids by
[CTR-CHAT-0012](../contracts/pqchat.md#CTR-CHAT-0012) (a restored device a new one), recovers from the views alone by
[CTR-CHAT-0014](../contracts/pqchat.md#CTR-CHAT-0014), runs the key schedule, wraps, sealed info, sender chains, envelope and
payload of the UA-7 spec ([§6](../superpowers/specs/2026-10-25-ua7-pq-e2e-sessions.md#6-key-schedule),
[§7](../superpowers/specs/2026-10-25-ua7-pq-e2e-sessions.md#7-transports)), checks every record it reads (signature, membership
by the home's order, nonce scope, dedupe by `messageId`, drop on failure), renders topic Markdown with raw HTML off and resolves a
`ref` on its chain before showing it as verified, relays with named-field `call` jobs ([job-api.md](../node/job-api.md#pqchat-calls)),
and reproduces every row of `smartcontracts/vectors/pqchat/` (`records.json`, `topics.json`, `keys.json`, `messages.json`). Test
with every unbound field non-zero in some row (`via`, `device`, `parents`, `ref`). Built today: the JS vector generator
`clientkeys/src/pqchat.js` (**BUILT**, 3c T84, `test/pqchat.test.js`); `ua-rs` first, then every `ua-*` (PLANNED, UA-7
T11–T14, T17–T20). Which device-id version a client defaults to is open (a controller proposal: v4 for a device that posts on
chain, since v7 puts its creation time on chain). The Rust client core that does all of this above `scaas-sdk`, with key handles only, is
[`pqchat-core`](pqchat-core.md) (SPECIFIED).

<a id="arweave-clients"></a>**Arweave data items and file objects** (BUILT in clientkeys and `ua-rs`, UNAUDITED: chains-arweave plan T16
and T17 as T41.arweave on branch `sdk-arweave`; the network and SDK parts, CLI-RPC-0013, CLI-RPC-0014 and CLI-SDK-0021, as their rules say; owner 2026-11-21,
[ARCH-POS-0019](../decisions/ARCH-POS-0019.md) (2), Q4; the rules below controller calls of
[ARCH-POS-0020](../decisions/ARCH-POS-0020.md); design in the [spec](../superpowers/specs/2026-11-21-avax-polkadot-arweave.md) part D; UNAUDITED):

<a id="CLI-UAL-0064"></a>**CLI-UAL-0064** — **`ua-rs` builds, signs and parses ANS-104 data items as `arbundles` builds them, with a
per-file upload key that is never a UA, wallet or funded key and signs exactly one item; no RSA wallet.** Layout: signature
type (2 B, little-endian), signature, owner, target and anchor (each a presence byte 0 or 1, then 32 B), tag count and tag
bytes length (8 B each), the Avro tags, data; tags ≤ 128, name ≤ 1,024 B, value ≤ 3,072 B, both non-empty, ≤ 4,096 tag bytes; an
item at least 80 B; a negative Avro block count, trailing tag bytes and a header tag count other than the Avro count refused.
The signed message is the 48-byte SHA-384 deep hash of `["dataitem", "1", <type as decimal text>, owner, target, anchor, <raw
Avro tag bytes>, data]` (an absent target or anchor an empty blob, an empty tag list 0 bytes); the id is base64url, unpadded,
of SHA-256 of the signature. Types: 2 or 4 (ed25519, raw signature over the 48 bytes; which one Turbo takes is set by a probe)
by default, 3 (secp256k1, EIP-191 `personal_sign` over the 48 bytes, 65-byte uncompressed owner, signature `r ‖ s ‖ v` with
`v ∈ {27, 28}` and low `s`, both produced and checked) for a bundler that takes only EVM signers; no type 1. Items carry no
target, no anchor and no tags (one fixed `Content-Type: application/octet-stream` tag only if the probe shows one is needed).
**The upload key** is derived inside one `ua-rs` call that also seals the file (CLI-UAL-0065), so no caller passes the hash it
binds: `HKDF-SHA-256(ikm = the app root key ‖ the file key (32 B each), salt = empty, info = "scaas/arweave/v1/upload" ‖ type
(1 B) ‖ ctSha256, L = 32)`, where `ctSha256` is SHA-256 of the object `ua-rs` has just encrypted under the file key handle; the
ed25519 seed, or a big-endian secp256k1 scalar (0 or ≥ n: a counter byte `0x01`, `0x02`, … appended to `info`). It lives
behind a handle of the single usage `UploadSign`, created in that call and bound to one type and one `ctSha256`; its only
operation signs an item `ua-rs` built (a type with no public constructor), after recomputing SHA-256 of the item's data and
refusing (`AppKeyUsage`) unless it equals the bound hash; it takes no digest and no message. Invariant: one upload key signs
exactly one byte string. The signature is verified before the item is returned. Vectors: `smartcontracts/vectors/arweave/`,
written by clientkeys first and cross-checked both ways against a pinned `arbundles` (each item byte-identical to the one
`arbundles` builds from the same key and data, and accepted by `arbundles`' own verification), with tags, a target and an
anchor in some rows; reproduced by `ua-rs`. **As built** (BUILT, UNAUDITED; controller calls CLI-SDK-0033 (60)–(63)): clientkeys
`src/arweave.js`, `scripts/arweave-vectors.mjs`, `test/arweave.test.js`; the cross-check `clients/clientkeys/xcheck/arbundles/`
(`@dha-team/arbundles` 1.2.0 under its own lock file, 72 checks, both ways); `ua-rs` `src/arweave.rs` (feature `fam-arweave`: the
deep hash, the Avro tags, `DataItem` and its verifying parser, `ar://`) and `src/wallet/arweave.rs` (with `app-core`:
`AppKeys::seal_for_arweave`, the upload key, `UploadSign`), tests `tests/arweave.rs`, `tests/arweave_rows.rs`. **Type 4 signs
the deep hash's lowercase hex text** (96 ASCII bytes), as `arbundles`' Solana signers sign and verify it; types 2 and 3 sign the 48
bytes (the cross-check found this; the spec's "the same bytes" for type 4 is corrected by CLI-SDK-0033 (60)). The strict tag
reader also refuses any tag bytes other than the one-block encoding a builder writes (`TagNonCanonical`), since the signature
covers the raw bytes. `UploadSign` lives for the one `seal_for_arweave` call and is no `KeyUsage` (CLI-SDK-0033 (61)).

<a id="CLI-UAL-0065"></a>**CLI-UAL-0065** — **A file on Arweave is encrypted with its padding inside the AEAD: the plaintext is
framed as `len ‖ file ‖ zero pad` up to a power-of-two bucket, so the public object is exactly bucket + 16 B; it is named by
`ar://<id>` in the `file` content's `url`, checked before decryption by length and `ctSha256`, and after decryption by the frame,
the zero pad, `size` and `sha256`.** `frame = size (8 B, big-endian) ‖ file ‖ 0x00…` of length `bucket(size)`, where
`bucket(size)` is the smallest power of two that is at least `max(2^16, size + 8)`, computed in integers (never floating point);
the object is `AES-256-GCM(key, 0^96, frame)`, `bucket(size) + 16` B, and `ctSha256` is SHA-256 of the whole object. This
replaces UA-7's `ct = AES-256-GCM(key, 0^96, file)` for a `file` content whose `url` is `ar://` (a `store` copy of such a file
holds the same object); a content without an `ar://` `url` keeps UA-7's form. The largest bucket is the smaller of the bundler
profile's largest single request and the platform's in-memory cap, 2^30 B on 64-bit targets and 2^27 B on wasm32; above it
the writer refuses (`FileTooLarge`), and a reader refuses a signed `size` whose bucket is above its own cap before any request.
`url` accepts `ar://<id>` beside `https://` and `ipfs://`: `<id>` exactly 43 characters of canonical base64url (no padding, the
last character one of `AEIMQUYcgkosw048`), nothing after it, the scheme in lower case. A reader accepts the object only when its
length is exactly `bucket(size) + 16` (an announced other length refused unread, no `Range` request) and its SHA-256 equals
`ctSha256`; after the tag verifies, `open_file` requires the frame's `len` to equal the signed `size`, every pad byte zero, and
SHA-256 of the file to equal the signed `sha256`, before any plaintext byte leaves `ua-rs`; a cache is keyed by the plaintext
`sha256`, never by the id or `ctSha256` alone. Since the file key is random and arrives in a signed message, that check binds
one message to one file without a separate key commitment. A failure is shown on the device only. PqVault's `file` item takes
the same rules. Vectors: new rows in `smartcontracts/vectors/pqchat/` (an `ar://` `file` content and its refusals) and the
frames, buckets (`size = 0`, and `size + 8 = 2^k − 1, 2^k, 2^k + 1` for every `k` from 16 to 31) and objects in
`smartcontracts/vectors/arweave/`, written by clientkeys first and read by every client that reads those directories. **As
built** (BUILT, UNAUDITED; CLI-SDK-0033 (62)): the generic seal is the core's (`app-core`, without `fam-arweave`): `scaas_ua::file`
(`bucket`, the caps, `check_object`, the reader's check before decryption) and `AppKeys::seal_file` / `open_file` with the new
usage `KeyUsage::File` (4), a fresh file key per seal, wrapped like any other key (`seal_key`, `kem_wrap`); tests
`tests/file_seal.rs` (a build without `fam-arweave` seals and opens a file) and the rows of `tests/arweave_rows.rs`; the vectors
`smartcontracts/vectors/arweave/objects.json` and `smartcontracts/vectors/pqchat/ar-urls.json`.

<a id="pqvault-clients"></a>**PqVault**: the rules every PqVault client follows ([CLI-PQV-0001](pqvault-core.md#CLI-PQV-0001) to CLI-PQV-0012, the PqVault UI of [CLI-PQV-0016](../decisions/CLI-PQV-0016.md)) and the crate `pqvault-core` are on their own page, [pqvault-core.md](pqvault-core.md).

**Not here.** Per-kind derivation and clientkeys' API ([signers-clientkeys](signers-clientkeys.md)), group vectors, the registry contract, the UA ledger.
Not built yet: the FRB layer as a Flutter plugin and its Android and iOS builds (no web build: `SecretBytes` needs `dart:ffi`), the wasm-bindgen browser binding of `ua-rs` (the library compiles for wasm32), and Qt packaging for Windows and macOS.
