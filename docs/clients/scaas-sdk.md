# `scaas-sdk`: the one API apps call

`scaas-sdk` is the one Rust crate through which an app (scaas-app's `scaas` build, `scaas-tui`, the CLI `scaas`, an integrator's
service) reaches every SCaaS feature: seeds and keys, Universal Accounts, tokens and payments, Zether and PQZ, the DEX, governance,
and the generic surface that app cores above it use (`pqchat-core`, `pqvault-core`, a third party's). Every signature comes from `ua-rs` ([CLI-UAL-0001](ua-libraries.md#CLI-UAL-0001)), every chain read and send goes through
`scaas-rpc` ([CLI-RPC-0001](scaas-rpc.md#CLI-RPC-0001)), and the bindings are generated from its one API. Status: **BUILT** in
`clients/scaas-sdk` and `clients/scaas-cli` (plan T0–T24, T38, T40, T41.evm, T41.soroban, T41.arweave; each rule below states its
own status and what stays PLANNED): `vault`, `account`, `wallet`, `confidential`, `dex`, `admin`, `app_core`, the EVM and Soroban
operations with self-relay, the non-EVM families' reads, Arweave files, the CLI and the Dart binding (`flutter_rust_bridge`, plan
T20). PLANNED: the other bindings (plan T20b–T20h), the other families' operations, self-relay and native sends (after the freeze,
owner 2026-11-22), the native DOT and BTC sends (spec `docs/superpowers/specs/2026-11-17-scaas-sdk.md`, reviewed
by Fable on 2026-11-17 with every finding applied; plan `docs/superpowers/plans/2026-11-17-scaas-sdk.md`). UNAUDITED.

**Contents**

1. [Scope](#1-scope)
2. [Secrets and references](#2-secrets-and-references)
3. [The vault](#3-the-vault)
4. [Accounts](#4-accounts)
5. [Operations](#5-operations)
6. [Confidential tokens](#6-confidential-tokens)
7. [App cores above the SDK](#7-app-cores-above-the-sdk)
8. [Runtime, events, errors](#8-runtime-events-errors)
9. [Bindings](#9-bindings)
10. [Chain profiles and native chains](#10-chain-profiles-and-native-chains)
11. [The CLI](#11-the-cli)
12. [User profiles](#12-user-profiles)

## 1. Scope

<a id="CLI-SDK-0001"></a>**CLI-SDK-0001** — **One crate is the only API apps call; it signs through `ua-rs`, talks through `scaas-rpc`,
and holds no cryptography of its own** (owner 2026-11-11, 2026-11-17; BUILT: plan T1, T21, T41.evm step 0, T42,
`tests/feature_tree.rs`, `evm_feature.rs`). Modules: `vault` (several seeds), `account` (UA,
key references, `msig`, passkey and `SmartKeyAccount`, recovery), `wallet` (balances, tokens, history, the token and mandate-wallet
`mtx*` entries, native keys), `confidential` (Zether and PQZ provers, verdicts, disclosure), `dex`, `admin`, and `app_core`, the
generic surface for app cores above it ([CLI-SDK-0019](#CLI-SDK-0019)); each module and each guarded entry a compile-time feature,
so a build without it has none of its calls. Key
derivation, AEAD, KDFs, MACs, signatures and every hash a byte format fixes stay in `ua-rs`; HTTP, RPC, retries and node calls stay in
`scaas-rpc`. `scaas-ua` is taken without its default features, so one build carries one PQZ parameter set. No module is
named after an app: `pqchat-core` and `pqvault-core` depend on the SDK, not the reverse (owner 2026-11-17). The research's and earlier rulings' name "scaas-wallet" means
this crate (the library) and its `wallet` module; the end-user app is scaas-app.

## 2. Secrets and references

<a id="CLI-SDK-0002"></a>**CLI-SDK-0002** — **Secrets never leave the SDK; apps hold references** (owner 2026-11-11, 2026-11-17;
BUILT: plan T2a, T4, T9, T20, `tests/vault.rs`, `tests/config.rs` `credentials_never_in_debug`, the Dart `binding_test.dart`;
UNAUDITED). An app names keys by plain records with string ids (a seed id and a kind, account and index; a network and index; a
passkey's credential and key data; a watch-only id), never by key objects; each resolves inside the SDK to a `ua-rs` handle of an
unlocked seed (`WalletLocked` otherwise, `KeyRevoked` after a lock). A hidden set has its own session id, so no reference names both
sets. A secret crosses the API only as an explicit input (a vault, BIP-39 or derivation passphrase, an imported mnemonic or private
key, root (c)'s two signatures, a PRF output or platform secret written by the app's `Authenticator`) or as the one reveal of a new
seed's words (`SeedBackup`: shown once, three-word check, [CLI-SGN-0011](signers-clientkeys.md#CLI-SGN-0011),
[CLI-SGN-0020](signers-clientkeys.md#CLI-SGN-0020)), and always as `SecretBytes`: one implementation in `ua-rs`, Rust-owned, zeroed on
drop, neither `Clone` nor `Debug`, which a binding reaches by an id and two copy calls under a lock with an explicit dispose, never
through its generator's codec and never by a pointer handed to a garbage-collected language ([CLI-UAL-0005](ua-libraries.md#CLI-UAL-0005)'s
rule). Outside the view-key exception below, the only sealed exits are the backup and the device link
([CLI-UAL-0012](ua-libraries.md#CLI-UAL-0012)). No call exports
a raw key, with one exception (BUILT, UNAUDITED; owner 2026-12-02, the pool designs' three key tiers): a pool view key, an
incoming or full viewing key that opens and reads but never signs or proves, leaves as `SecretBytes` from the view-key
export call only after the user confirmed its disclosure row (the Zether pool's
[ZAP-0087](../superpowers/specs/2026-11-30-zether-anonymity-ua-rs.md#ZAP-0087), the PQZ pool's
[PQP-0126](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0126)).
On the web the [pool custody rule](#pool-web-custody) below limits that exception.
No error, event, log line or `Debug` output carries a secret, an input, a URL, a request body, a ciphertext, a formatted
`ua-rs` vault, or an address of a hidden set; a request record prints only what its caller put in it that is public (ids, UAs,
chains, tokens), and its amounts, references and keys never ([CLI-UAL-0004](ua-libraries.md#CLI-UAL-0004), [CLI-RPC-0011](scaas-rpc.md#CLI-RPC-0011)).

<a id="pool-web-custody"></a>**Pool secrets in the browser** (BUILT for both pools, UNAUDITED: `src/wasm/custody.rs` and the
package entry `bindings/js/web/index.js`; [owner 2026-12-14](ua-libraries.md#wasm-browser-binding)). A
released handle, an export's or an import's, leaves no copy of its view key in wasm memory; what the exporting wallet derives it
from stays until `lock`, and after that neither the view key nor the wallet's seed is there
([CLI-UAL-0009](ua-libraries.md#CLI-UAL-0009)). `test/pool.test.mjs` reads the whole linear memory of both devices for these.
Before enabling a pool in the SDK's JS binding, verify that its secrets stay in wasm linear memory. JS and Dart
through `dart:js_interop` receive only public data, sealed data and opaque handles. A pool handle identifies
its issuing wasm instance, pool family and use. A table index alone cannot identify it.
Confirmed export returns only a local pool key handle for the view key's `SecretBytes`. Import accepts only
a local pool key handle for those bytes. Raw bytes, foreign handles and ordinary `SecretBytes` handles on
import, and both `secret_read` and `secret_write` on pool handles, fail with `Argument`. No copyable alias may
expose the same secret. The production binding must pass an automated check for memory aliases, including
through initialization results, and a transfer test between two fresh instances before enablement.

**Transfer to a watching device** (2026-12-15; BUILT for both pools: `pool_receive_start`, `pool_export_approve`,
`pool_seal`, `pool_receive_open`, `pool_receive_end`). The SDK uses the following procedure inside wasm.

1. The watching device starts a single-use receive session for the chosen pool family. `ua-rs` generates a
   fresh ephemeral KEM pair and keeps the secret behind the session handle. The exporter obtains the public
   `kemPk` directly from the watching device's screen under [CLI-UAL-0012](ua-libraries.md#CLI-UAL-0012).
   The user confirms that recipient with the export disclosure. The SDK binds the approval to the exact
   export and recipient shown. A decline releases nothing. Changing either after approval or reusing the
   approval fails with `Argument` and releases nothing.
2. For that approval alone, `ua-rs` [seals](signers-clientkeys.md#CLI-SGN-0044) the exact confirmed view-key
   bytes to the approved `kemPk`, with empty associated data and a fixed purpose, `scaas/pqz/view-key/v1` for
   PQZ or `scaas/zether/view-key/v1` for Zether. The caller delivers only the `Sealed` fields
   (`version`, `scheme`, `mlkemCt`, `x25519Eph`, `ciphertext`) to the watcher, never to a node or log.
   The transfer preserves the pool's view-key format and requires neither a wallet seed nor a signature.
3. The receiver consumes the session on the first open attempt, including a failed attempt. Before copying
   any field into wasm memory, the generated binding glue's copy included, check the fixed field lengths and
   bound `ciphertext` by the pool's maximum export length plus the 16-byte tag. Each field crosses into wasm as a
   byte-slice parameter the glue copies, never as a JS value the Rust code copies inside wasm. Open in `ua-rs` under the
   session's purpose and place
   the plaintext in a fresh local pool key handle usable only for import. A failed transfer yields no handle
   and makes no registry read. A spent session or oversized input fails with `Argument`. Seal errors retain
   their [original codes](#CLI-SDK-0013). Wipe the session secret and temporary plaintext on every exit.
4. Run the ordinary import with the watched-UA notice before any registry read and all checks of
   [PQP-0126](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0126) or
   [ZAP-0087](../superpowers/specs/2026-11-30-zether-anonymity-ua-rs.md#ZAP-0087). The seal authenticates
   no sender. Each device computes and displays its own `check` over the view-key bytes. Only the user's
   confirmation of equality on the watching device lifts `ViewKeyCheckUnconfirmed` for issuance and re-export.

## 3. The vault

<a id="CLI-SDK-0003"></a>**CLI-SDK-0003** — **The keystore holds several seeds, each as clientkeys / `ua-rs` vault v2 objects byte for
byte, in one authenticated `scaas.keystore` container** (owner 2026-11-11, 2026-11-17; container and integrity controller calls;
BUILT: plan T2a, T2b, T2c, T4, `tests/vault.rs`, `tests/keystore_vectors.rs`, `src/vault/tests.rs`; UNAUDITED; vault v2 and
container v 2 BUILT, owner 2026-11-19, T13b ruling 3: every vault's AAD binds its seed's id, the index MAC
covers the vault texts, v 1 refused by name, no migration; the entry checked again on every read that trusts its rows and before
every write that signs it again, review T26 A-1, A-2, `an_entry_changed_after_unlock_is_never_trusted_nor_signed_again`: its rows
read `verified` only when the entry as read verifies under the open wallet, a key row signs only from such an entry
(`KeystoreMismatch`), and a write of an entry that does not verify is `KeystoreMismatch` and locks the seed; PLANNED: the
`AccountUnverified` refusal, which no call returns yet, while the rows' unverified mark is built). The container is one item `{format: "scaas.keystore", v: 2, rev, seeds:
[...]}`. Each seed entry has a UUID `id`, the
user's `label` (1 to 64 scalar values, NFC, unique), `words`, the main set's BIP-32 master `fingerprint`, `origin`, `class` (`full` or
`classical-rooted`), `warnings` (`short_seed`, `imported_key`), `backup` (`pending` or `verified`), `vaults` (label → the exact vault
v2 JSON text, its `id` the seed's of [CLI-SGN-0002](signers-clientkeys.md#CLI-SGN-0002): `seed`, and `manifest`, `native-import:…`, `pqz-held:…` as `ua-rs`
seals them; [CLI-UAL-0018](ua-libraries.md#CLI-UAL-0018)), the `accounts` the user named, and `indexMac`. It records no parent seed, no
child index, no origin address and no hidden set. Bounds: 16 MiB, depth 5, 64 seeds, 64 vaults and 1,024 accounts per seed; an unknown
field or a broken rule is `VaultFormat`, another `format` or `v` `VaultVersion`, and a reader that refuses a container never writes
one. **Integrity:** `indexMac` is an HMAC-SHA256 over the entry's public fields under a key derived from the seed's entropy, computed
and checked in `ua-rs` at every unlock (`KeystoreMismatch`, the seed then stays locked for signing) and rewritten on every change of
those fields (so they change only while the seed is unlocked); it binds `id`, `label` and `words` to the vault the entropy came from.
Rows of a locked seed are **unverified**: shown with that mark, never used as a receive address or a destination
(`AccountUnverified`). **Writers:** every read-modify-write runs under the store's lock and replaces the item only at the expected
`rev` (`StoreConflict` after three tries); the replaced container is kept as `keystore.prev`; where a keychain exists a small anchor
`{rev, sha256}` detects an older container put back (`KeystoreRollback`, shown, not fatal; while it holds every keystore write is `KeystoreRollback` and writes nothing, until the user accepts the copy with `Vault::accept_rollback`, which rewrites the anchor over it: review T26 A-6, BUILT, UNAUDITED). The container is a file (or IndexedDB)
through the app's `SecureStore`, whose small keychain items hold only the anchor and the platform unlock secret; it receives vault
ciphertext and public fields only, and a failed write keeps the old item (`VaultIo`). clientkeys writes the container's vectors first
(`smartcontracts/vectors/keystore/`); scaas-app's default build, which has no `ua-rs`, reads and writes the same container.

<a id="CLI-SDK-0004"></a>**CLI-SDK-0004** — **Seeds are made with 24 words; shorter imports carry a warning; passphrases are the
user's** (owner 2026-11-11; the child index and hidden-set rules controller calls; BUILT: plan T4, T5, T23, `tests/vault.rs`,
`children.rs`, `confidential.rs` `short_seed_zether_key_is_the_provers`; UNAUDITED). Every seed the SDK makes is 24 words
from 32 bytes of the OS generator inside `ua-rs`, written with `backup: pending` until the three-word check passes. BIP-85 children
(`m/83696968'/39'/0'/24'/i'`, 24 words only) come from the parent's main set at its high-water mark `bip85Next`, kept in the parent's
sealed manifest and never lowered, so a removed child's words never return. An imported phrase of 12 to 24 valid English words is
accepted (NFKD, lower case, single spaces, checksum checked; otherwise `MnemonicInvalid`); 12 to 21 words carries `short_seed`, shown
wherever the seed is listed, with the advice to move funds to a 24-word seed, and every child inherits it. No passphrase is ever
generated: the vault passphrase follows vault v1's rule for a new envelope ([CLI-SGN-0021](signers-clientkeys.md#CLI-SGN-0021);
`VaultPassphraseWeak`), and the BIP-39 passphrase is never stored and reaches `ua-rs` as entered. A non-empty BIP-39 passphrase opens a
session-only hidden set: nothing about it is written, emitted or logged; its operations still in flight, its Zether pool withdraws included, are listed when it is locked.
Removing a seed whose backup is `pending` needs a second confirmation. A seed import may check one word at a time against the BIP-39 list inside `ua-rs` (`word_in_list`, the word as `SecretBytes`); no list leaves the SDK (owner 2026-11-17).

<a id="CLI-SDK-0005"></a>**CLI-SDK-0005** — **A seed set derived from a classical key is marked classical-rooted and may carry every
kind** (owner 2026-11-11; BUILT in plan T6). Root (c), an external EVM wallet's EIP-712 signature over typed data `ua-rs` builds: signed twice
and required byte-equal, 65 bytes (a 64-byte compact form converted explicitly), `r` and `s` in range, recovering to the named account,
low-s, `r ‖ s` only, with a user-chosen derivation passphrase of at least 10 code points after NFKC, mandatory; no RPC call names the
origin. Root (d), a secp256k1 EVM private key: `KDF(privkey, passphrase, label, index)`, the passphrase empty or at least 10 code
points, `index` the seed-set number. Both are built in `ua-rs`; a failed check is `OriginSignature`, a short passphrase
`DerivationPassphraseShort`. The new seed is 24 words shown once, `class: classical-rooted` (authenticated by the index MAC and
inherited by its children); it may hold PQ, PQZ and KEM keys (the owner accepted the risk that they are only as strong as the
passphrase against a quantum attacker), and the UI says so when such a key is made. The mark is advisory across devices: the same
words imported elsewhere carry none. The exact constructions follow the owner's answers of 2026-11-17 (spec §25 Q-K4: Argon2id `0x13`,
`m = 128 MiB`, `t = 3`, `p = 4`; Q-K5; Q-K18), with the labels `scaas.sdk.root.eoa-sig.v1` / `scaas.sdk.root.raw-key.v1`, root (d)'s
empty-passphrase HKDF salt SHA-256 of its label and the numbers as 4-byte big-endian (plan T6, pinned by
`smartcontracts/vectors/keys/roots.json`); both calls are in the feature `classical-roots` (bit 24, off by default; BUILT, UNAUDITED).

<a id="CLI-SDK-0006"></a>**CLI-SDK-0006** — **Seeds unlock and lock one by one; changes are re-sealed under the same data key;
biometrics only gate** (BUILT: plan T4, T7, `tests/vault.rs`, `passkey.rs`; UNAUDITED). A seed unlocks with its vault passphrase, its passkey's PRF output or a platform secret (the
HMAC of a Keychain or Android Keystore key under a biometric access policy), the last two through vault v1's `prf` envelope. At unlock
no public key of the unlock credential exists, so user verification is enforced by the authenticator (separate secrets with and
without it) and by the AEAD (a wrong output is `VaultOpen`); an answer without an output, or with the 32 zero bytes the SDK lent
(an output the app never wrote: a forgotten write, a copy call's refused write whose status was dropped; review T26 C-1,
`an_output_never_written_is_refused`), is `AuthenticatorRefused`, nothing is sealed under it, and the passphrase remains. Signing keys' assertions are checked in full by `ua-rs` ([CLI-UAL-0016](ua-libraries.md#CLI-UAL-0016)); the app's `Authenticator`
and `SecureStore` are never trusted for policy. The passkey RP ID is the deployment's, never a SCaaS constant
([CLI-APP-0014](#CLI-APP-0014)): `SdkConfig.rp_id`, which `create_passkey_key(seed, name)` and every passkey signing read, never a
parameter (owner 2026-11-19, T4; none configured: `AuthenticatorRefused`). Every change of a sealed record after unlock (the manifest, a backup generation) is re-sealed by
`ua-rs` under the vault's same data key, both envelopes kept, so a passkey session persists its changes; a new vault (an imported
key) takes the vault passphrase and, with a passkey set, its PRF output. A biometric is a platform gate; nothing is derived from it. A
passphrase change keeps the data key and removing the passkey unlock revokes nothing from an earlier copy of the container: the UI
says to move the funds if the old passphrase may have leaked. A passkey or platform unlock keeps the PRF key-encryption key, derived once, in `ua-rs`'s locked memory until lock (zeroed at lock, drop and `disable_prf_unlock`; never written, never across the FFI) and opens the seed's other vaults with it on first use, the unlock not asked again (owner 2026-11-18): the kept key opens every vault of the seed, so a memory read in the session exposes as much as opening them all, with fewer plaintext secrets resident. The exception (owner 2026-11-18): a passphrase unlock opens every vault at unlock and never keeps the passphrase, since
vault v1 derives a key per vault salt (no single key to keep) and keeping the passphrase would be worse. Scrypt, Argon2id and proofs run one at a time by default. `lock` calls
`ua-rs` `lock()`, which revokes every handle of that seed for good ([CLI-UAL-0009](ua-libraries.md#CLI-UAL-0009)), refusing new calls at
once and waiting at most for the calls in flight. Export between devices is the sealed backup or the device link only; the container
is not an export and the words are never shown again.

## 4. Accounts

<a id="CLI-SDK-0007"></a>**CLI-SDK-0007** — **Every account names its seed; keys are derived as clientkeys derives them; passkeys sit
beside seeds** (owner 2026-11-11; the index rule a controller call; BUILT: plan T9, T13, T13b, T19, `tests/account.rs`,
`account_ops.rs`, the parts named PLANNED below excepted; UNAUDITED). A UA key is `(seed, kind, account, index)`, a native
key `(seed, network, index)` (plus Bitcoin's change chain and Polkadot's path and SS58 prefix, BUILT in plan T19), derived byte for
byte as clientkeys `seed.js` and the vectors fix ([signers-clientkeys §9](signers-clientkeys.md#9-derivation-and-role-keys)). A passkey
(`webauthn-p256`) or a secure-element P-256 key is not derived: it is held by the platform and signs through the app's
`Authenticator`, the SDK building every message and verifying every answer ([CLI-UAL-0007](ua-libraries.md#CLI-UAL-0007)). An imported
classical key is a leaf of a seed, tagged with its network, never exported. Every attribute a wallet registers (signing kinds, PQZ
key, KEM key, Zether key) uses that wallet's own account index, so no two wallets share one. An EVM account whose code is an EIP-7702
designator carries a delegation mark and a warning; the SDK builds no type-4 transaction, so it cannot offer to clear the delegation
([CLI-SGN-0040](signers-clientkeys.md#CLI-SGN-0040) rule 3's offer: a recorded exception). A derived UA has no recovery
([CTR-ACC-0009](../contracts/accounts.md#CTR-ACC-0009)); guardian recovery is `SmartKeyAccount`'s ([CTR-ACC-0003](../contracts/accounts.md#CTR-ACC-0003)). Registration of a seed's UA key is BUILT (plan T13, `clients/scaas-sdk/src/account/register.rs`, `tests/account_ops.rs`, the `sdk-e2e` PQ registration): the arguments and the PoP by `ua-rs` (`registration_args`, `pop` v2), the calldata by `ua-rs` `registry_call` (the node's registry rows, both ways), each registry write an opaque value quoted and self-relayed by the user's payer, landed by its record (`isRegistered`, `pqzPopOf(…)` non-empty: the proof stored, proven or not (owner 2026-11-19, S2), `kemKeyAt`), a registration carrying its PQZ key's proof in one transaction or two (owner 2026-11-20; BUILT, `account::register::tests` `pq_registration_*`): quoted in one transaction first, in two steps (without `pqzPop`, then `storePqzPop`) when its whole gas is above half the chain's block gas limit or its regular gas above `tx_gas_cap`, each step quoted on its own and held to the same, else `GasAboveTxCap` / `GasAboveBlockShare`, nothing sent; `RegistryWrite::registration_gas` states the transactions, each step's gas and the total; the split keeps its `pqzPop` in `sdk.state` until `storePqzPop` lands, and a later prepare gives the second part only with the proof whose hash the registration committed, else `RegistrationPopInvalid` (merged-tree review M1); each registry write's gas from the gas table's rows where it has them (controller call, owner auto-run 2026-11-19; spec §13.3 "Registry writes": the regular bound the rows', the gas limit max(the estimate, the rows'); a form without a row the estimate, whole), the KEM commit's fill and repair, an ML-DSA key's expanded-key cache first where the registry caches it (owner 2026-11-19, T1: `cacheExpandedKey(kind, pk, 0)` simulated tells the cache path; each part `expandedKeyOf(ua)` shows missing its own write, landed by its pointer; `tests/account_ops.rs` `mldsa_cache_then_register`, the `sdk-e2e` `e2e_register_mldsa_cached_on_anvil`), the PQZ key attribute (feature `pqz`: the wallet's PQZ key of the same account and index, its `R_REG` proof by `ua-rs` `proveRegister` under the build set's PQZL `proofSystemId`, the PoP over both; without `pqz` `FeatureMissing`), and the payment KEM keys of both pools at registration ([ZAP-0077](../superpowers/specs/2026-11-30-zether-anonymity-sdk.md#ZAP-0077), owner 2026-12-13; BUILT in part, `clients/scaas-sdk/src/account/review.rs`, `src/account/review_tests.rs`): `review_register` returns the registration unsigned (`UnsignedRegistration`: every write in order with its review rows, its gas table quote, how many signatures it takes, and the families the registry does not list), nothing signed or sent; `prepare_register` takes that value alone, signs what its writes carry, once, and reads no chain state; `RegisterAttrs.payment_kem` switches each family, both on by default, `FeatureMissing` for one whose pool's signer the build lacks; the split's signed entries and proof are kept in `sdk.state` by chain uid and UA and taken as they are after a stop; `setPaymentKemKey` goes to the UA's holder; still SPECIFIED: the refusal check on random placeholders before a write's confirmation, the landed states of [CLI-SDK-0030](../decisions/CLI-SDK-0030.md)'s Change of 2026-12-13 and its `OpStack` fee bound; `SmartKeyAccount` and guardian recovery are BUILT (plan T13 part 2; `clients/scaas-sdk/src/account/smart.rs`, `tests/wallet_ops.rs` `smart_execute_decoded_only`, the `sdk-e2e` `smart_account_add_key_self_relay` and `guardian_recovery_via_execute`): the counterfactual address by `ua-rs` (`smart_account_address`), one prepare per entry (`AddKey`, `RemoveKey`, `RotateKey`, `SetGuardian`, `CancelRecovery`, `CancelNonce`, `Execute`), `from` the account, signed as `AccountSig{keyIndex, …}` with the signing key's index given by the caller or read from the account (`nextKeyIndex()`, `keyAt(i)`), a signer the account does not hold `SignerNotAccountKey` (owner 2026-11-19, S3, P2); `Execute` with a decoded call only (`transfer`, `initiateRecovery`), signed under `ua-rs` `Expect::Execute`; the guardian's `initiateRecovery` is its own account's `Execute` (`prepare_initiate_recovery`); `completeRecovery` (anyone, after two days; `prepare_complete_recovery`) and the deploy (`factory.deploy`; `prepare_smart_deploy`) are native sends of the caller's EVM key (spec §8.5), quoted for review and sent by `submit_native_send` (the `sdk-e2e` tests above deploy and recover through them). Passkey and secure-element keys are BUILT (owner 2026-11-19, S1, P1; `clients/scaas-sdk/src/op/external.rs`, `src/op/tests.rs` `passkey_signs_through_the_authenticator`, `se_key_message_mode`): `create_passkey_key` and `create_se_key` store a key row (`AccountRow::Key`) beside the seed and return `KeyRef::Key{seed, id}`; an operation it signs first runs `ua-rs` `sign_scaas` through an `ExternalKey` that only refuses (the policy check passes before the user is asked; a refusal asks no device, owner 2026-11-19, T3: `src/op/tests.rs` `policy_refusal_asks_no_device`), then the SDK computes the passkey's challenge (`webauthn_challenge`) or the secure element's `ua_msg` (`ua_message`, MESSAGE mode) from `scaas_purpose(td)` and the digest, asks the `Authenticator`, and signs through an `ExternalKey` whose answer `ua-rs` verifies (`ExternalSignature` otherwise); a passkey's assertion is built and verified by `webauthn_assertion` first (`AuthenticatorRefused` for another key or UV clear). Such a row registers through `prepare_register` (owner 2026-11-19, T2): a passkey as `registerWebAuthn`, a secure element as `register` (`p256`), the PoP answered by the `Authenticator` and verified by `ua-rs` (`src/op/tests.rs` `key_rows_register`, the `sdk-e2e` `e2e_register_passkey_row_on_anvil`); it holds no KEM or PQZ key and never pays (a payer is a native key, spec §13.3). `msig` is BUILT (plan T13 part 4; `clients/scaas-sdk/src/account/msig.rs`, its tests `msig_minimal_sets` (`ua/nested.json`), `update_msig_current` (`ua/portable.json` `msigUpdates`, `msigUpdated`) and `msig_writes_landed_by_record`, the `sdk-e2e` `e2e_msig_register_accept_transfer_update_on_anvil`): `msig_structure` (members sorted by id, threshold and weights checked) and `MsigStructureArgs::ua`; `msig_state` reads the first structure (`registrationOf`), the current one (`msigOf`), `msigStateOf` and each accepted slot's `memberSigHashOf`, and shows listed, enabled and accepted apart and whether the accepted weight reaches the threshold ([CTR-UA-0037](../contracts/accounts.md#CTR-UA-0037)); `prepare_msig_register` (`registerMsig`, the `pop` by the named slots or empty, landed by `isRegistered`), `prepare_accept_membership` (landed by the slot's bit in `msigStateOf(ua).accepted`; nothing when set) and `prepare_update_msig` (`ua-rs` `plan_msig_update`, signed by slots of the stored structure, landed when `msigStateOf(ua).version` reaches the update's, [CTR-UA-0044](../contracts/accounts.md#CTR-UA-0044)) are `RegistryWrite`s; an operation signs as an `msig` through `KeyRef::Msig{ua, slots}`: the entry's check first, then every record read ahead (the `msig`'s and its `msig` members' first and current structures and bits), then `ua-rs` `msig_sig_current` (a set not minimal at either level `UAPoP`, a disabled slot refused); a slot or inner leaf not enabled and accepted on the registry is refused before anything is signed (`MsigSlotInactive`). The owner's M1–M5 of 2026-11-19 are BUILT (`ua-rs` `msig_slot_sig_current`, `msig_combine`, `registration_typed_data`; SDK `Op::member_sign`, `MsigSlot::Signed`, `msig_members_apart`): one slot signed on its own device and combined on the submitting one, a native member's `pop` slot at registration over the registration's typed data, an update landed only with its own structure, `holds_pqz_key` read, and a passkey or secure-element row as a slot through the external flow. A slot signed on another device names the operation it signed (`ua`, `purpose`, `digest`), and the submitting device combines
it only over its own preparation (`PreparedStale` otherwise; review 2026-11-20, F1). Not built: a native member on a gen-2
registry, collecting a `registerMsig` PoP slot from another device, and the local check of a slot's signatures (the registry
checks them; PLANNED). PLANNED (review 2026-11-20, F26): SDK calls for the registry entries `setPqzKey` (a new PQZ key version),
`setPqzScopedKey`, `storePqzScopedPop`, `registerMuSig2` and `registerFrost`; their rows exist in `ua-rs`
(`wallet/entries/registry.rs`). F2, registry records on a line of generations: BUILT (owner 2026-11-23; controller call (120) of CLI-SDK-0033's T26 area A entry, UNAUDITED): every SDK registry read that chooses a domain, a signer set or a write target goes through one line reader (`line::read_line`: the bound registry's line walked and checked, every call by one endpoint at one block; a holder off the line, a broken line or a revert is an error, never a fallback): a record is read at the generation that holds it (`holderOf`), its PQZ attachment at its home; a native member of an `msig` signs `UAAuth` in the holder's domain, a native signer in the chain profile's registry's own, each at its generation; on the generic app-record entries, PqVault's and PqChat's paths, `msig` signing and writes, the write targets and `registration_of`; tested on a two-generation anvil (`clients/pqvault-core/tests/e2e.rs` `pqvault_records_on_a_two_generation_line`; one SDK per bound generation there, since one SDK holds one chain profile per `chain_uid`, [CLI-SDK-0015](#CLI-SDK-0015)). A chain with `pinnedReads` false (Moonbeam, Moonbase) reads them by the sticky read (owner 2026-11-23, decisions CLI-SDK-0033 (160), [scaas-rpc CLI-RPC-0004](scaas-rpc.md#CLI-RPC-0004); BUILT, `line::read_one`): every call of one read by one endpoint at its latest block, its head read before and after, a moved head retried at most 3 times, then `HeadMoving`; so signing and the `msig` writes work there, while a read that feeds a decryption (app-record verification) stays `PinnedReadsUntrusted`. **Sponsored registration** (owner 2026-11-17): a payment to an unregistered derived UA is `ReceiverUnregistered`; the receiver's app makes its portable registration blob (the `register` arguments with the PoP, which binds no caller, and the KEM record when set), the sender's app checks it (the UA equals the intended receiver and its key data, the kind is enabled on the chain, the PoP verifies locally, the KEM record is present and verifies when `kemPkHash` is set) before anything is sent, submits it paying the gas, adds the KEM key by `setKemKey`, and pays only after the registration lands. BUILT (plan T13b; `clients/scaas-sdk/src/account/sponsor.rs`, clientkeys `registrationBlob` and `smartcontracts/vectors/ua/registration_blobs.json`, `tests/account_ops.rs`, the `sdk-e2e` sponsored registration then pay): `registration_blob` and `prepare_submit_registration` for the single-key entries (`register`, `registerWebAuthn`); a blob is the typed `RegistrationBlob` (`from_json` / `to_json`, the named-field JSON text), at most 768 KiB, the largest registration any parameter set allows with headroom (spec §7.1 gives the derivation), depth 4, so a registration carrying a PQZ key's proof fits one and is split by the sender as §7's; `prepare_submit_registration` takes the payer and returns `RegistryWrite` values; `wallet`'s `prepare_pay` answers `ReceiverUnregistered` for a derived UA the chain profile's registry does not hold, and for any derived UA on a chain profile naming no registry (fail closed); a registered payee whose kind does not sign is `ReceiverKindNotAccepted` in every payment `prepare` of `wallet`, a relay fee's among them, and, before the balance is read and before the proof, in both pools' public payouts and in the PQZ and Zether unshields and unshield-unwraps (the entries refuse the same recipients, a leg by its own `transferToUA`; BUILT, `tests/account_ops.rs` `payment_to_a_kind_that_does_not_sign`, `tests/wallet_ops.rs` `relay_fee_to_a_derived_payee`, `tests/confidential.rs` `zether_unshield_to_a_derived_recipient`, `tests/confidential_pqz.rs` `pqz_unshield_to_a_derived_recipient`); a registration whose PQZ key another UA holds in any generation of the line is `RegistrationPqzKeyInUse`, naming that UA, before the key's proof is made and before the first write, a submitted blob's too (BUILT, `src/account/review_sends_tests.rs` `a_pqz_key_of_another_ua_is_not_registered_again`); a registry write whose payer transaction fails to sign stays submittable (owner 2026-11-19, the four rulings recorded under CLI-SDK-0030 in decisions.md).

## 5. Operations

<a id="CLI-SDK-0008"></a>**CLI-SDK-0008** — **One entry point per signed struct and domain; the user reviews every field before it is
signed; calls are decoded** (explicit parameters, every `mtx*` relayable, no EIP-7702: owner rules; the rest controller calls;
BUILT: plan T10, T12, T13, T17, T18, `tests/completeness.rs`, `wallet_ops.rs`, `src/op/tests.rs`; PLANNED (review 2026-11-20, F20):
`sign_rescue_vault`, the two auditor consents and `cancel_all` sign without a prepared value and its review). Each `(struct, domain kind)` pair of `smartcontracts/vectors/typed/typed_ops.json` (and the transfer on ids, `PayMeta`
pays, trade and liquidity orders, registry writes) has exactly one SDK entry point whose request carries the struct's named fields; an
entry point's pairs lie in one module and one feature (`PqzAuth`, attached by the PQZ facade, is the one exclusion). A call prepares
first and returns an opaque prepared value kept by the SDK (a value rebuilt outside it is `PreparedUnknown`) whose review lists every
field with its source: signed (decoded: `payNo` as UUID text, `save`, the fee, the relayer), request (for a confidential operation the
plaintext amount and recipient the SDK encrypted), derived. Submitting signs exactly that value under the matching `ua-rs` check, which
refuses a non-zero unbound `relayer` or `feeRecipient` ([CLI-UAL-0013](ua-libraries.md#CLI-UAL-0013)); a value past its time or whose nonce
moved is `PreparedStale`. `Execute` and `UAExecute` take a decoded call, built by `ua-rs` from named fields and signed under its
allow-list; an undecoded call exists only behind its own feature and marker, flagged opaque in the review, and is otherwise
`OpaqueCallRefused`. A fee of 0 is accepted everywhere and never replaced. No call signs a caller's digest with a UA key
([CLI-SGN-0029](signers-clientkeys.md#CLI-SGN-0029)); no EIP-7702 authorization or type-4 transaction is built
([CLI-SGN-0040](signers-clientkeys.md#CLI-SGN-0040); `TxTypeRefused`). The review lists every token or market the operation touches, with its address and its listed or unlisted mark (owner 2026-11-17).

**The `SignReview` model** (owner 2026-11-27; SPECIFIED, nothing built): the review above becomes the raw section (rows still
`ReviewField`) of one `SignReview` the
SDK emits for every operation, record and app call, built from descriptors compiled into the SDK (one per `(struct, domain kind)`,
keyed by the pinned typehash, none fetched at run time), with typed rows, steps, the payer, warnings by severity and stable code, a
third party's descriptor only as hash-pinned release data under a Caution, and a pre-sign simulation of opaque and app calls as
supporting evidence with its basis shown; every front-end renders it and passes one review vector set:
[CLI-SDK-0035](../decisions/CLI-SDK-0035.md).

<a id="CLI-SDK-0009"></a>**CLI-SDK-0009** — **An operation is quoted and confirmed, written ahead, then sent to a gateway that takes it
or relayed by the holder** (BUILT on EVM: plan T10, T10b, T12, T13, T38, T41.evm, `src/op/tests.rs`, `tests/wallet_ops.rs`,
`handoff.rs`, `l1_fee.rs`, the `sdk-e2e` tests; on Soroban: plan T41.soroban, `tests/soroban_ops.rs`; the other families after the
freeze, owner 2026-11-22). Paths: a scaas-node gateway, for the entries the gateway takes
([NODE-GW-0003](../node/gateway.md#NODE-GW-0003): a registered token's `mtx*` entries, the transfer on ids, the DEX routes, and UA
registration once served), with the same body to the gateways chosen ([CLI-RPC-0008](scaas-rpc.md#CLI-RPC-0008)): those that announce the
chain profile's `chain_uid`, one that cannot be read or announces another left out and none left refused (review T26 B-7,
`a_gateway_down_or_of_another_chain_is_left_out`); or self-relay, for any
entry, as a transaction (type 2 where the chain has a base fee, else 0) from the holder's own native account, which pays the gas, with the
entry's calldata from `ua-rs`. A signed operation handed off to its payee is self-relayed by the payee's key after the import's checks (`Op::hand_off`,
`Op::import_signed`; spec §27.5 (c), decisions CLI-SDK-0033 (49); BUILT on EVM, plan T41.evm); an import is `ImportConsumed` where the
final block has the lane's nonce passed, and `PreparedStale` where only the pool or a later block has: what passed it, the
operation itself perhaps, may still be undone (`tests/handoff.rs` `import_refusals_in_order`). The quote never makes or sends a signature (owner 2026-11-18, ruling 1); its gas comes from the gas table (execution gas: regular plus EIP-8037 state gas,
so the gas limit covers both; owner 2026-11-19; measured with the registry, the router and the release envs as a real deploy configures
them, G4): a base row for (entry, domain kind, fresh lane), with an optional per-byte part for an input that grows (ruling B), a saved record's `save`, a fee's `fee_extra` (owner 2026-11-19, rulings 1 and 3; a wrap-in entry's measured against a signer who already holds units, A6) and, once when either party the entry debits is a derived UA (the signer, or the attached signature's owner: `mtxPayWithPayeeFee`'s payer), the row's `ua_extra` (A1, G1; measured on every variant a derived signer can sign, else the largest measured for the entry, G2), plus a verify row for the signer kind with 64 gas a byte of its `sig_bytes` (ruling 2; every verify row carries it, a row without it is refused as `GasSigBytesMissing`, A4; a variable-length kind's longest or worst case, A5; every kind's verify gas at its worst case, or where that cannot be determined the most expensive of many measurements plus its `margin`, added), for an `msig` its row at the count of the slots that sign (never the structure's), each of those slots' own rows (an inner `msig`'s row again, at its own slots), 192 bytes beside each signature and the square of all of them over 32,768 for the memory the check holds them in (forge's pins `verify_0x0120_*`; BUILT, `src/op/gas.rs` `msig_part`, `msig_row_adds_its_slots`, `src/account/msig_tests.rs` `msig_quote_counts_its_signing_slots`; a slot whose kind has no row, a contract wallet's, and a group's leave it `GasUnquoted`) and, for `mtxPayWithPayeeFee`'s attached signature (the payer's, A2), its kind's verify gas without its bytes (they are in the unsigned calldata already, A3), and an `msig`'s by the slots it carries, as a signer's (their kinds read from the registry's current structures; an auditor's consent attached to `mtxSetAuditorUA` the same; BUILT, `an_attached_msig_signature_counts_the_slots_it_carries`), or the dearest accepted kind's where it cannot be told (ruling 4), each rounded up to 1,000 and each looked up on its
own in the order the chain's measured rows, the module tables and the SCaaS reference table the chain profile opts in to; without
both, the app's own figure, one total (at most `max_gas`); then a margin on the gas limit alone (half the whole figure, its regular
and its state part alike: a forge-measured state figure is below what a node charges, owner 2026-12-01, [ARCH-POS-0033](../decisions/ARCH-POS-0033.md),
which reverts B-4; "Two gas caps" below); the quote carries the figure and names both
sources on every path (owner 2026-11-19, ruling B, the gas-table rulings and part 3b; BUILT in the SDK; the forge measurement, the generator and
the reference table BUILT for the entries and signer kinds spec §13.3 lists (the confidential, order, `account`, `dex` and
router entries since item 8), the entries it names unmeasured PLANNED;
EVM only today, the same principle per family PLANNED; spec §13.3). `mtxExecute`'s figure is the wallet's rows plus the app's figure for the inner call (`quote_with_gas`; ruling 5). After signing and before anything is written, a self-relay's gas is recomputed from the signed calldata, for every signer kind: the signature's bytes beyond what the quote counted, each side of the regular figure counted again at the signed length, never below the quote's figure; the whole figure above `max_gas` `SignedGasAboveCap`, nothing written or sent (owner 2026-11-19, G3; `ua-rs` caps a WebAuthn assertion at 1,024 bytes of `authData` and `clientDataJSON`, `WebAuthnTooLong`, in every `UASig` builder too, Q3; clientkeys the same on `SmartKeyAccount` and NEAR / Algorand passkey assertions, Q4); a gateway operation's self-relay `resend` recomputes its gas the same way from the row's stored signed calldata (Q5), from the larger of the payer's quote and the row's own figure (its entry, kind, signer kind, lane state, stored message and arguments: PR A review, finding 2); the signed gas is held to the chain's per-transaction cap and block gas limit, `GasAboveTxCap` (finding 3). FN-DSA's verify `margin` of 1,000 is the owner's figure (G5). A row whose cost grows with a count names it (`item`: `legs`, `accounts`, `entries`, `members`, `env_items`, `orders`) with its `per_item` gas (1 to 2^24); the row's figure is at a count of 0 (`base_count` 0, any other refused), the quote adds `per_item × count`, the count read from the operation and at most 65,536 (a PQZ rollover's `entries` = min(`n`, the set's `ROLL_MAX`) + its `skip` marks, K1, P1; `env_items` the four `Env` arrays' elements together, P1; `legs` of `mtxCreateToken` its `extra.config.legs`, K2; `orders` the DEX cancel's one order, K2); a count the SDK cannot read refuses the operation, `GasCountUnknown`, on every path; the parse refuses `GasItemUnpaired` and `GasItemUnknown` by name (owner 2026-11-19, I1), and a key outside the format, at the top, on a row or in a row's part, `GasFieldUnknown` (PR A review, finding 1). A base row's optional `variant` is a part of its key: the Zether pool's entries have one row a measured variant, named by [ZAP-0080](../superpowers/specs/2026-11-30-zether-anonymity.md#ZAP-0080)'s columns in that table's order (`src/confidential/pool_gas.rs`; ZAP-0078 "The row's key"; BUILT as the lookup and the quote, carried by the pool's deposits, withdraws and ragequit, `src/op/tests.rs` `a_pool_entry_is_quoted_at_the_row_of_its_variant`); a column that is a state of the recipient's account is not read, the dearest row stands; a variant with no row has the app's figure or none. A third party the entry debits counts for `ua_extra` like the signer (`mtxOperatorTransfer`'s `account`; `mtxForceTransfer`'s record holder, counted as derived: finding 4). The counted rows are measured at several counts, at the entry's bound where feasible (I1 part 2, P3; BUILT: the router's lists, wrap limits, env publishes and Wrapped creation, the DEX cancel, Zether's multi transfers to 16 legs and `mtxRollOverBatch`, PQZ's to 8 legs and `mtxRollOver` to `ROLL_MAX`); the figure is the line's intercept and `per_item` its slope: the chord from the first to the last measured point where that chord is at or above every point (P4), else the worst slope between two points; the line is at or above every measured point, and where it overshoots the largest count (P1, P2, P4) the table's assumptions state by how much. Where the cost steps with the count, the key has a row a band of it, the first whose `measured_max` reaches the count read, a count between two bands (3 legs, which the token refuses) priced at the upper one's first point: PQZ's two multi transfers, 1 to 2 and 4 to 8 legs, each at its measurement (one line over the four would refuse two legs of a holder of kind `0x0135` that fit). PQZ `mtxRollOverSigned` has no row yet (U1, owner 2026-11-19: its fixture needs an opening token and the holder's ML-DSA authorization): it is `GasUnquoted` on self-relay. The PQZ pool's `mtxPoolWithdraw` from the own account is `GasUnquoted` too without a figure, in every shape but the eighteen measured, all with an empty delivery: with `C=0`, each value of `A`, `L`, the matrix and the verify path; with `C=1`, on the precompile, `A=0,L=0,hashMatrix=mds` and `A=1,L=1,hashMatrix=p2`. An app's figure (`quote_with_gas`) does not open the others on a chain whose cap is 2^24: its regular part is not told apart, so all of it is held to the cap with the proof's calldata at the floor (187,620 bytes and more), and the quote is `GasAboveTxCap`. A measured row is held to that cap without its margin. `mtxSetAuditorUA`'s new auditor's consent is an attached signature like the payee fee's (I3): its row has no consent verify, the quote adds the consent's verify row by the auditor's kind (read from `extra.consent` and `newAuditor`; a stored kind's: the worst accepted kind). The PQZ single debits are measured with stand-ins for the PQZ precompile (the set's calibrated row) and the holder's ML-DSA-65, their rows marked `stand_in` (I2). Without a figure a self-relay is `GasUnquoted`; a gateway
quote reports the gas as unquoted and is not refused, the figure is for the user and the app only, never sent to the gateway,
and the SDK never converts a token fee to or from gas. `submit` signs once, writes the row, then simulates the signed calldata
(owner 2026-11-19, ruling A). A send nothing accepted leaves the row `signed` for the next `resume` (review T26 B-6: an error
before any post, a simulation that failed in transport, every gateway unreachable; only a revert or more gas than the quote is
`SimRefused`, every gateway refusing is `GivenUpByEveryNode`); `resume` sends EVM rows only (B-8); a row's path decides how it is
sent, so a self-relayed row `resend` to the gateways is posted to them (B-5). Once the chain decided it at a final block (landed,
its nonce spent, or expired) a row is kept its 90 days without its proof, ciphertexts, calldata and verdict: texts of a word or less
stay, and no relay fee is prepared for it any more (`Argument`); one that may land, or that reverted, keeps every byte
([CLI-SDK-0030](../decisions/CLI-SDK-0030.md), Change of 2026-12-27). Before
`submit` a quote shows the payer, the gas limit, the maximum fee per gas and the maximum cost; the user confirms it; above the chain profile's
caps it is `FeeAboveCap` (the maximum cost is the gas limit as sent, regular + EIP-8037 state gas, times the maximum fee per gas), and
the caps come from the SDK's configuration, never from the answering endpoint. **Two gas caps** (owner 2026-11-30, the EIP-8037 gas ruling, its decisions entry on branch `gas-8037`;
BUILT in the SDK, `src/op/tests.rs` `default_limits_hold_the_whole_to_the_block_only`, `limits_lower_the_regular_and_the_total_cap`,
`src/account/register_tests.rs` `pq_registration_held_to_the_app_limits`): a transaction's regular gas above the regular cap
(`Limits::max_regular_gas`, default `None`: the chain profile's `tx_gas_cap`, none where it names none; a value lowers it) or its
whole figure (regular + state) above the total cap (`Limits::max_gas`, default `None`: the block gas limit; a value lowers it) is
`GasAboveTxCap`; nothing else is held to the per-transaction cap (a `prepare` that proves holds its gas row to both
before the proof: [CLI-SDK-0042](#CLI-SDK-0042)). **The figures** ([CLI-SDK-0009](../decisions/CLI-SDK-0009.md)'s
Change of 2026-12-27; BUILT, `src/op/figure_tests.rs`, `src/op/gas.rs` `TxGas::regular`, UNAUDITED): the regular figure is what the
chain counts, the intrinsic cost and the larger of the calldata at the floor's price and the calldata at the standard price with
the execution's regular gas (EIP-7976; the standard price from the row `transaction.standard`, without it the floor's); the whole
figure is that and the state gas. Neither carries a margin where a cap decides. The gas limit is the whole figure and half of it,
cut to the total cap and never below the whole figure; the quote's `gas` keeps the uncut one, from which a later quote reads the
whole figure back. An app's figure has no split: with its calldata at the floor's price it is held whole to both caps. The fit of
a taxed payment and a pool's continuation are decided on the same figures. **Every signature an entry has checked is counted once**
(the decision's second Change of 2026-12-27; BUILT, `src/op/gas.rs` `statement`, UNAUDITED): a hidden deposit into the PQZ pool and the
PQZ debits have the holder's statement checked beside the envelope's signature, by the same key, so the check of its kind on this
chain's path (the precompile, or in Solidity) is in both figures twice; a debit's bytes too, its statement being put in after the
quote. The base rows of the PQZ token hold no check: the pinned measurement less the pinned check it contained, both named in the
row's source (`gas/generate.py` `without_check`). A PQZ taxed payment, from the balance or from the pool, has a row a form (`pqz.<S><F><A>`:
the opening, the hidden fee, the auditor's copy) and a row a part a payment may have besides; the fit before the proof and the
quote read one sum of them (`src/tax/fit.rs` `execution`; BUILT for both, UNAUDITED; from the pool it is
the taxed step B's). A row of a form with openings holds the off-chain verdict of one native signature; a verifier of
another kind adds its own kind's verify row. A kind with no row on the chain's path is `GasUnquoted`; for a hidden deposit both
checks are held to the caps before step 1's proof. **On an `OFFCHAIN` token** (the decision's Change of 2026-12-29; BUILT for the
pool's entries, the plain debits and the taxed payment, `src/op/gas.rs` `Check`, `src/confidential/pqz_pool/availability.rs`
`a_debit_is_its_paths_row_and_its_verifiers_check`, UNAUDITED) the figure is the entry's own row on the path `offchain` and the check of
the verdict: the verify row of the verifier's kind, of an `msig` its row at the slots that sign with each slot's, the dearest
verdict the verifier's signers may give; the `PRECOMPILE` row never answers. No row of the path, or none of the check, is
`GasUnquoted`, and a roll-over adds no check, since it asks no verdict. A debit's row is named by its token and by what it carries,
and none stands in for another: `path=offchain` with the proof, `path=offchain,carry=hash` without it (a `HASH` token's alone; no debit of
this SDK leaves it out), and each with `,opening=1` on a token with the sealed opening (`an_opening_debit_is_priced_by_its_own_row`).
**The reference table has the path's rows** for the pool's measured entries, the plain debits and the taxed payment from the balance, a
token that carries the proof's hash its own (the landing plan's Task 15), each with the one native verdict check in it. By default the total cap is the block gas limit as the
answering endpoint reports it (the `latest` header, under the chain profile's read policy): `strict_majority` or a
`Limits::max_gas` pins it (wave-2 review E-3; the money bound, `max_cost`, is the configuration's). `max_fee_per_gas` and
`max_cost` are 1 to 78 ASCII digits, else `Argument` where the `Sdk` and a user profile's settings open (review E-1: a user profile's cap
compared with them as text then only lowers). A quote handed back to `submit_native_send` or `submit_registry_write` is held to
both caps again (review B-5; a `regular_gas` of 0 read as the gas limit, re-review E-2), a registration's to 66 % of the block too
(re-review B-4); a tree plan's limits are the same two caps (`pqchat_tree_limits`, review B-6). A self-relay whose
simulation is refused (`SimRefused`, never broadcast) gives its payer nonce back, so the payer's next quote takes it (EXTRA
(l) of the wave-2 round; a `sent` row whose transaction an endpoint knows, in the pool or mined, skips the simulation alone at its `resend`, `a_known_transaction_is_not_simulated_again`: the same signed bytes still go to every endpoint of the list, and the row stays `sent` whatever they answer (review row A-2 of 2026-12-27; a transaction that one endpoint's node alone holds would never reach the others, while OPL-0005's hold keeps the account until the deadline; the broadcast BUILT, `a_known_transaction_still_goes_to_every_endpoint`; a `signed` row is looked up too, on purpose: the process may have stopped between the broadcast and the write of `sent`, and a simulation over the state that holds the transaction would refuse it. An endpoint that says falsely that it knows the hash then makes the SDK broadcast a transaction that was not simulated: if it reverts, the payer pays its gas, at most the signed gas limit, and nothing else moves; under failover the endpoint asked first could lie in the simulation as well); one refused at a resend's simulation gives nothing back, re-review X-1; a broadcast holds its
nonce again, and a refused row whose nonce was given back in this session and a later write took is not sent again, `PreparedStale`, re-review B-1; a refused row whose nonce was never given back, a later write signed before its refusal came, is sent again: its transaction is the only one that fills the gap, third re-review B-1), and keeps why: `Op::refusal(op)` answers the endpoint's revert text (the contract's error as the
node decodes it, e.g. `MissingRole(1, …)`, else its data) or the gas it needed above the signed limit, at most 512
characters, shown, never parsed, cut and stripped of control and format characters on read too (scaas-rpc's `shown_char`, third re-review E-1), and dropped from an import's
rows (re-reviews E-1, F-1) (EXTRA (i); BUILT, `src/op/tests.rs` `sim_refused_is_written_and_followed`). The quote's `regular_gas` comes from the rows' `regular` figures;
without a measured row (a native send's estimate, the app's figure, a registry write without its row) the whole estimate is the
regular figure, the safe side, and the quote's `gas_from` names the estimate or the app's figure as its base. A registration
carrying its PQZ key's proof goes in two steps when one does not fit, each step also held to 66 % of the block gas limit (the total
cap's default where a rule names the block share), `GasAboveBlockShare` (owner 2026-11-20; 66 %, was 50 %, owner 2026-12-02,
[ARCH-POS-0033](../decisions/ARCH-POS-0033.md)). A registration carrying
payment KEM entries (`attrs.paymentKems`, owner 2026-12-02; SPECIFIED, the anonymity designs' ZAP-0054) splits the same way:
the entries are taken out first, then the proof; sent as `register`, `storePqzPop`, then one `setPaymentKemKey` per
entry, each step held to the same share. `ProfileSdkConfig::limits` sets an
`Sdk`'s limits on a user profile (`None`: the user profiles'), and the user profile's settings only lower them
(`tests/user_profile.rs` `profile_sdk_config_limits_lowered_by_the_settings_only`). A payer that is an
EIP-7702 designator is `PayerDelegated`; the payer's address is linked on chain to the subject, and a holder without a native key has no
self-relay path. The job API is server-side only, never in an end-user build ([NODE-ADM-0006](../node/admin-auth.md#NODE-ADM-0006)). With no
gateway for the entry and no payer: `SubmitPathNone`. **Write ahead:** sign, write the operation with its signed body (public data) to
the SDK's state, then simulate and send (a refused simulation is tracked as `SimRefused`, never an error; that simulation carries the signed calldata, and it runs after the user's confirmation, before which no signed calldata leaves the device: SPECIFIED for a registration's writes, [CLI-SDK-0030](../decisions/CLI-SDK-0030.md)'s Changes of 2026-12-13); from the signature on the send completes whatever happens to the caller; a row written but not sent is sent
at restart, a row sent is never sent again automatically, only by the user's `resend` of the same bytes. **`submit` returns the operation's id once its row is written; every send result after that is an event, never an error of `submit`** (owner 2026-11-17), so no caller reads a send error as "not paid".

**Bounds of the SDK's parse.** A gas table given as text from outside (`GasTable::parse`: an opt-in data file, one an app or a module
hands in) is refused above 4,096 rows over both arrays or above 4 MiB (owner 2027-01-02, [CLI-SDK-0030](../decisions/CLI-SDK-0030.md); BUILT,
UNAUDITED; 1,024 rows and 1 MiB before): a chain's own table with every form measured, 1,858 rows, is taken. The table compiled into
the SDK goes through the same checks, every one of them, without these two bounds (`GasTable::parse_own`; controller call 2027-01-02,
owner: no, the owner may override; BUILT, UNAUDITED): it is the release's own data, generated, compared with the measurement in CI,
and no input. The generator prints the compiled table's rows and bytes.

<a id="sdk-bls-multi"></a>**`bls12381-multi` groups (`0x0121`; BUILT `6e16ea8d3`, `ed0b3ab37`; UNAUDITED).** A group is a signer
`KeyRef::BlsMulti {seed, account, index, key_data}`: one member key of an open seed (`ua_key(0x0121, account, 0)`,
[CTR-UA-0055](../contracts/accounts.md#CTR-UA-0055)) and the group's key data `d`; an operation prepared with it has `from` = the group's
UA. Each member signs its partial of the prepared operation under the operation's check (`Op::bls_multi_part`; a member on
another device prepares the same request, the same named fields and `validUntil`, and gets the same digest; for a further payment of a `pay-request` the
same lane too, a named input the coordinator gives every member, [CTR-MTX-0010](../contracts/metatx.md#per-payment-lane)); the coordinator
checks each partial on receipt and names a bad one (`bls_multi_part_ok`), then `submit_bls_multi(prepared, quote, parts,
surplus)` aggregates (invalid partials dropped, a minimal set unless `surplus`; below the threshold `BlsMultiBelowThreshold`,
nothing written) and submits as `submit` does, the job's `UASig` by name `{signature, signers}` ([job-api](../node/job-api.md#bls-multi-sig-shape)).
Plain `submit` refuses a group signer, and so do the calls that sign with one key: a DEX order, `cancel_all`, an auditor's consent and an `msig` slot refuse a group at prepare (`Argument`; merged-tree review M16, 2026-11-20); an `msig` signs an order, a liquidity order and their cancels in the forms a token itself verifies ([CLI-SDK-0041](../decisions/CLI-SDK-0041.md); BUILT, UNAUDITED: `sign_order` / `place` / `cancel_all`, a member on another device `member_sign_order` / `member_sign_cancel_all`, nothing sent), and the forms the DEX checks (an outside sell token, an outside input, an input position, a cancel in the DEX's domain) are `MsigDexFormRefused` before a member is asked; an aggregate never carries an owner statement (`ownerSig`, `pqzAuth`: `Argument`, M15). PLANNED: a group as an order's signer, as an auditor and as an `msig` slot. The quote reads the group's n as the `members` count of signer 289's verify row (`gas +
per_item × n`). Registration: every member's PoP part (`bls_multi_pop_part`, checked by `bls_multi_pop_part_ok`); the cost by n
before the parts exist (`quote_register_bls_multi`: the reference table's `registerBlsMulti` row, `gas + per_item × n`,
regular and state gas, no verify part); `register_bls_multi` aggregates the PoP (`RegistrationPopInvalid` for a bad or missing
part), simulates, raises the gas to the simulation's with the margin where it needs more (G3's rule; the PoP check's gas
pre-check asks the verifier's whole `POP_GAS` up front), and self-relays (no operation row: a registration holds no lane). An
attached signature of unknown kind counts a group's `members` at the cap 64. Rules: [CTR-UA-0050](../contracts/accounts.md#CTR-UA-0050),
[CTR-UA-0052](../contracts/accounts.md#CTR-UA-0052), [CTR-UA-0056](../contracts/accounts.md#CTR-UA-0056). The per-transaction cap holds the
registration's regular gas only (EIP-8037; the row's `regular` and `per_item.regular`, controller call, owner auto-run
2026-11-19): a group of 64 members quotes a gas limit above 2^24 (about 30 M, regular about 9.5 M: a registry write's fixed-cost
row takes no margin, owner 2026-11-20; it was about 45 M with the margin), so it needs
a block gas limit above that (an app's `Limits::max_gas`, where set, above it too). Measured (merged-tree review M20,
2026-11-20, `clients/scaas-sdk/runs/2026-11-20-m20-nethermind-summary.txt`, before the margin was lowered): on a local Nethermind copy with Amsterdam
(EIP-8037, EIP-7825 enforced) the SDK's 64-member registration, quoted 44,983,452 gas with a regular bound of 14,240,076,
was included (`gasUsed` 28,600,373), and a call whose regular gas has no bound stopped at exactly 2^24 under a 30 M gas
limit; a PQZ debit (`mtxConfidentialTransferSingle`, quoted 46,445,076 with a regular bound of
13,733,076) was included (`gasUsed` 27,049,355) after two ML-DSA-65 + PQZ-key registrations sent in two steps each (the
one-transaction form quoted above half the block and above 2^24 regular).
**The group limit on a chain capping the regular gas at 2^24** (owner 2026-11-22, kept as it is, decisions CLI-SDK-0032's
Change of that date; BUILT, `tests/e2e.rs` `e2e_bls_multi_group_limit_on_a_node`): `register_bls_multi` counts the whole raise
of the gas limit above the table's quote (to the node's estimate with the margin) as regular gas, so on such a chain a group
of at most **45 members** registers in one transaction (an unweighted group, threshold n / 2 + 1, measured on the local
Nethermind copy, `runs/2026-11-20-m20-nethermind-summary.txt`: 45 landed in every run, 46 on the edge, landed in one run and
refused in another as the node's estimate moved with the chain's state, 47, 48 and 64 refused). A larger group is refused
`GasAboveTxCap` before anything is signed or sent, and the app splits it into smaller groups (a group is one UA; there is no
two-step `registerBlsMulti`). The contract's cap stays 64 ([CTR-UA-0052](../contracts/accounts.md#CTR-UA-0052)); a chain without
that per-transaction cap holds the registration to 66 % of its block gas limit (was half, owner 2026-12-02) and `Limits::max_gas` only, up to the 64.

<a id="CLI-SDK-0018"></a>**CLI-SDK-0018** — **An operation ends only on a chain fact** (follows [CLI-RPC-0009](scaas-rpc.md#CLI-RPC-0009);
BUILT: plan T10, T11b, `src/op/follow.rs`, `src/op/tests.rs`, `tests/wallet.rs`, `soroban_ops.rs`; PLANNED (review 2026-11-20,
F12): DEX order and cancel rows ending without their event). Terminal, from a decisive read at the chain profile's final block only: `Landed` (the executed event of the operation's digest,
`UAMetaTransactionExecuted` on tokens, mandate wallets and the governance router, `MetaTransactionExecuted` on `SmartKeyAccount`; for a
registry write, its record present), `Consumed` (the lane nonce spent without that event; a `GovernanceRouter` op of a derived id reads
the map the router checks it on, `mtxNonceFor(target, …)`, as prepare and submit do: review D-1, BUILT on branch `router-cancel`,
`a_router_ops_follow_reads_the_target_keyed_nonce`), `Expired` (`validUntil` passed with the nonce
unspent), each with its `basis` (`Majority`: the strict majority's agreed read at `finalized`; `OneEndpoint`: endpoint 0's alone
under `failover`; CLI-RPC-0009's "their text says they rest on one endpoint", review T26 B-14), and for an EVM native send `Reverted` (final and reverted; owner 2026-11-18, ruling 4). Everything else is `InFlight` with its detail: queued or sent, the gateways' merged state (never terminal, every node `dead`
included), a self-relay transaction that failed or was replaced (not a failed operation: the signed operation is public and may still
land). While in flight the user may wait, resend the same bytes, or cancel the lane's nonce, which makes the operation `Consumed`; a
router op of a derived id on a target of another registry generation is cancelled in that target's keyed map by
`admin_ua_cancel_nonce_for` (`UACancelNonceFor`, [CTR-GOV-0033](../contracts/token-wrappers.md#CTR-GOV-0033); the router's `mtxCancelNonce`
reaches only its own map). `mtxNonceFor` answers for the target as it is: a client reads it for an op on a new instance only once
the instance exists (review G-6).
After a restart every operation resumes from the chain. On Soroban (review T26 B-1 to B-3, `soroban_follow`) one endpoint answers
every fact of a step, the op's spent entries before its transaction's status, and decides only when the read is decisive (agreed;
under `failover` endpoint 0, not `discovered`); every bound is the chain's: a transfer's or burn's auth entry ends only past its
expiry ledger (it signs no time), a pay also when the read ledger's close time is past its `valid_until`, a native send's
transaction when the close time its status names is past its `max_time` and that endpoint still keeps the ledger it was sent at;
never the SDK's clock (`a_transfer_ends_on_its_expiry_ledger_not_on_the_clock`, `a_pay_expires_on_the_chains_time`,
`a_native_send_expires_on_the_chains_time_within_its_history`, `a_discovered_endpoint_decides_nothing`,
`an_own_landing_between_the_reads_is_never_consumed`). A pay ending `landed` on its spent entries alone is BUILT; matching the token's emitted op digest, which a payment verdict keys on ([CLI-QR-0002](../decisions/CLI-QR-0002.md)), is PLANNED with the `ua-soroban` round (re-review 12, F12-3).

## 6. Confidential tokens

<a id="gas-bytes-kept"></a>**Change (controller call 2026-12-30; owner: no, the owner may override; BUILT, `src/config.rs`,
`src/op/gas.rs`, `gas/generate.py`, `gas/inputs.json` `kept_bytes`; UNAUDITED): a row whose bytes are kept in state.** One rule for every base row with a per-byte part whose input is
written to state. `storeMessage`'s envelope is the only such row today. A saved record's body is not one: the pins
show no state part that moves with it (a token's `mtxPay` saved with a body of 0, 256 and 1,024 B: 489,600 state each
time; the mandate wallet's, 685,440 each time), and its 9 to 10 gas a byte is regular alone, so the body rows stay as
they are, with no regular part and no measured range.

1. **The per-byte part holds its two parts apart**, as a counted row's `per_item` does: `gas`, whole gas a byte, and
   `regular`, the regular part of it (EIP-8037). Such a row carries its own `regular` figure too; a row with one and
   a per-byte part without one, or the other way round, is refused at the parse by the pairing's name
   (`GasItemUnpaired`), as a count's is. The generator (`gas/generate.py`) refuses the same before it writes. **It
   also checks, from the pins, that a row without a state part has none:** where a per-byte part carries no regular
   part, the state gas pinned at each of its lengths is one figure; if it moves with the length, the table is
   refused and nothing is written, so a kept input cannot pass as a regular one.
2. **Why apart, and not the bound raised.** A quote holds regular gas to the regular cap and the whole to the block
   ([ARCH-POS-0033](../decisions/ARCH-POS-0033.md)). A whole slope alone would count the state gas of the bytes
   against the regular cap and refuse a message that fits (`GasAboveTxCap`), or, counted as state alone, pass one
   that does not. `storeMessage` measures about 1.1 regular and 1,536.1 state a byte between its two points (rounded up a byte: 2
   and 1,537; the whole, 1,538).
3. **The bounds.** The regular part a byte stays within the per-byte bound of today (1,000): calldata, memory and
   hashing never pass it. The whole figure of a part that has a regular part is held to the bound of a counted item,
   no lower: what a state byte costs is the chain's own figure and moves with it, so no bound of ours stands for it.
   A per-byte part without a regular part keeps today's bound on its whole figure.
4. **The measured range.** The part names the largest length it was measured at; a longer input has no figure
   (`GasCountUnknown`), never a line drawn past its points. The inputs a per-byte part may name gain the app call's
   bytes argument.
5. **The row of `storeMessage`**: kind `app_3` (PqChat's class), not fresh, the `used` rows only, as `createSession`'s.
   From forge's pins (`test/pqchat/PqChatSdkGas.t.sol`): 46,744 regular and 674,730 state at a 64-B envelope, 52,144
   and 8,410,410 at 5,100 B. A third pinned point at the largest envelope a client sends to a chain store comes with
   the row, so that the range covers every message and the line is checked, not assumed. A forge pin is a computed
   figure, old to new in the commit; it is no timing run.

*Tests:* the reference table parses with the row and quotes a 64-B and a 5,100-B envelope to the pinned figures,
regular and state each; a length above the measured one is `GasCountUnknown`; a part with one of the two figures
alone is refused by name; a regular part of 1,001 a byte is refused (1,000 parses: the control); on a chain whose
regular cap is 2^24, the largest message is quoted and fits (control: the same row with its whole slope given as
regular is `GasAboveTxCap`); the generator's own tests: `storeMessage`'s row stripped of its regular part is refused;
a body row whose pinned state gas is made to differ between two lengths is refused with nothing written (control:
the pins as they are, 489,600 and 685,440 at every length, write the table with the body rows unchanged). *Mutants:* the whole slope counted as regular; the
state part dropped from the sum; the range not checked; the pairing accepted one-sided; the regular bound applied to
the whole; the generator's check of a constant state gas removed.

<a id="CLI-SDK-0010"></a>**CLI-SDK-0010** — **The SDK is a reading layer under the seven requirements; a decryption failure never reaches
a source; a verdict comes before a send** (ARCH-POS-0013 and ARCH-POS-0015 as stated; BUILT: plan T15, T16, as the two paragraphs
below state, with their PLANNED parts; UNAUDITED). Zether and PQZ operations run their proofs
inside the `ua-rs` facades, whose requests carry no key. Every read that feeds a decryption is marked so in `scaas-rpc`
([CLI-RPC-0006](scaas-rpc.md#CLI-RPC-0006)) and meets [CLI-UAL-0031](ua-libraries.md#CLI-UAL-0031) to [CLI-UAL-0037](ua-libraries.md#CLI-UAL-0037):
the chain profile's sources; the pinned chain pair; one block final by the chain profile's finality rule, by number and hash; storage words and code
hashes, never views; the token catalogued by the factory, read as storage with `ua-rs`'s layout constants; the leg's registered key
equal to the handle's. The read fetches a fixed set of words chosen by the operation, the token and the handle, and returns before any
secret-dependent parsing; decryption and word checks run after it, so a failure never triggers a read of another
source, in this run or a later one ([CLI-UAL-0037](ua-libraries.md#CLI-UAL-0037)'s Change of 2026-12-27), and the
result goes to the holder only. A watched confidential token is read on a fixed schedule. A proof is built against the same final
block's words; a state change after it makes the contract refuse the proof and the operation stays in flight.
**Order of a decrypting operation (owner 2026-12-03 for the order and the verdict at submit; the review field
`commitment` and the rule that no other operation is prepared on a committed nonce are controller calls, the owner
may override; BUILT by core-l0 T5a with `tests/confidential_pqz.rs` and `tests/confidential.rs` for the order,
the verdict at submit and `commitment` `at-send`, the rest SPECIFIED; UNAUDITED).** `prepare` makes every pool request
first: the fixed word set at the final block, the lane nonce, the head for `now`. Then it calls the facade, which decrypts and proves. Then it builds the
operation offline. **After the facade's prove call `prepare` sends nothing**: no pool request and no verifier request,
on success or on refusal, so the requests of a `prepare` are the same for every outcome of the decryption
([CLI-UAL-0037](ua-libraries.md#CLI-UAL-0037); checked by comparing the request traces of a covered and an uncovered
debit: PQZ op 1, op 7 and unshield on a `PRECOMPILE` and an `OFFCHAIN` token, Zether transfer and unshield; the
Zether multi-transfer and unshield-unwrap at `afb013dca`). A call of `PqzKeyHandle::check`, `open_debit` or a prove entry of the
handle counts as a facade call under this rule: an opening token's debit goes through the handle's gates only, its
slot words, blobs and own part are `FeedsDecryption` reads made before those calls, and the handle proves inside (no
seed leaves it); the SDK's layer over the handle (P-T16-7) keeps the same order.
**The review quote sends nothing either** (owner 2026-12-05, [decisions](../decisions/CLI-SDK-0010.md) Change of that
day; BUILT on `core-l0-spec`, UNAUDITED). The quote of a decrypting operation, shown to the holder before confirmation,
makes no request: `prepare` reads its public inputs (gas limit, fee model, fees, the signer's cache line, and on an
`OpStack` or `InEstimate` chain profile the L1 figure of two public probes) before the facade decrypts, the L1 figure of the
calldata is computed locally, and `submit` checks freshness, the gateways and the payer again after confirmation.
**The verdict of an `OFFCHAIN` token belongs to `submit`** ([CTR-PQZ-0081](../decisions/CTR-PQZ-0081.md), Change of
2026-12-03). After the holder confirmed, and the operation is signed and written ahead, `submit` reads the token's
verifier state (`pqzVerifyConfig`, the epoch, the shape, the verifier's record), asks a verifier the chain profile
lists through `scaas-rpc`'s verifier client, checks the answer (the signer and shape, the epoch, `statementHash` and
`proofHash` equal to its own statement and proof, `validUntil`), attaches it as `pqz_verdict`, and sends. A verifier of a
stored-key kind (`mldsa65` and the other kinds whose key the registry holds) answers with empty `keyData`: the SDK takes the key
from the verifier's registry record, requires the answer's `keyData` empty and attaches it empty
([VS-0014](../superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0014); **BUILT** on branch `verifier-pq-sign`, UNAUDITED,
`verdict_of_a_stored_key`). These reads
and the request are outward actions of the send's own standing: they happen only for an operation the holder
confirmed, and tell a source no more than the send that follows, that an operation exists. They are not reads that
feed a decryption. Refused or unreachable is `VerdictRefused`: nothing is sent to a node and the written-ahead
operation stays. The SDK runs no loop of its own: the verdict is asked again at the next `resume` or `resend` of that
written-ahead operation (a second `submit` of the prepared value is `PreparedUnknown`) while it is unexpired, and an expired or stale verdict is fetched again there with no new
holder signature.
**A job of a `HASH` token names its proof by its hash** ([CTR-PQZ-0082](../contracts/pq-zero-knowledge.md#CTR-PQZ-0082),
[the node's rule](../node/job-api.md#pqz-proof-carry); BUILT, UNAUDITED; `a_hash_tokens_debit_names_its_proof` and each pool
entry's own test). `pqzProofCarry` is the top byte of the token's slot 0, a word every debit and every pool entry reads
already, so no request is added. Where it is `HASH` the job's `args.proof_hash` is the keccak256 of the `proof` that
stands beside it, the verdict's `proofHash` too, in the forms with an envelope and in the pool's, and again when the
verdict is attached or renewed. On any other token the job has no such field: the node refuses it there.
**The rules of the operation's lifecycle for a verdict** (BUILT, UNAUDITED; `tests/confidential_pqz.rs`, `src/op/tests.rs`;
[spec](../superpowers/specs/2026-12-08-confidential-op-lifecycle.md)). A verdict holds while its `validUntil` is at least the chain
head's time plus `Limits::verdict_margin_secs` (180 s by default), never judged by the device's clock (OPL-0003). **A proof's last block
ends its row, by two thresholds** (OPL-0003's Change of 2026-12-29; `op/state.rs` `last_block`, read where each entry's own message keeps
it, an entry whose place is not known a fault by name): once the head is at the last block nothing is asked, signed for or sent
(`PreparedStale`), and the row stays in flight, since what was sent before may land up to that block; once a final block is past it and the
operation is not found landed, it is `Expired` and its lane is free, whatever its envelope's `validUntil`. After every attach
the row's payer transaction is the one over the row's calldata, and a row moved to the gateways keeps none (OPL-0004). A row waiting
for its verdict holds nothing: the write of another operation on its lane and nonce (`submit`, `hand_off`) removes it, as
`Op::drop_unsent` does, and a call that held it in memory neither writes nor sends it, nor does one that held it while another call
attached its verdict and sent it (OPL-0005 (a)). A lane is what the nonce view is read with: a `target` is part of it for a
router's operation of a derived id alone. A confidential operation past
its commitment point holds its lane and nonce until a chain fact ends it: another confidential prepare there, but its own retry, a
rebuild that names it or a cancel of the nonce, is `LaneCommitted`. **It holds its account too**, whatever the lane, where one of the
two would make the other's proof or signature stale (BUILT, UNAUDITED; `confidential/hold.rs`; the
[Change of 2026-12-27](../superpowers/specs/2026-12-08-confidential-op-lifecycle.md)): a proof is made over the final block, which
holds nothing of what waits in the pool or was just mined. The account is the chain, the contract and the sender's UA, or each UA a
roll-over rolls; `batch` does not divide it.

| In flight | keeps back a debit | the owner's signed roll-over | a roll-over that signs nothing of the account |
|---|---|---|---|
| a debit: a transfer, a taxed payment, an unshield, a pool's hidden deposit | yes | on another lane; on PQZ on its own too | on another lane |
| the owner's signed roll-over | yes | yes | on another lane |
| another roll-over | yes | yes | no |

A shield, a wrap into the token, `prepareAcc` and the pool's public deposit neither hold an account nor are held by it. The refusal
comes before the account's words are read, so before anything is decrypted or proved. `submit` asks the store once more, before the
signature: one of the account committed since the prepare makes it `PreparedStale`, nothing signed, written or sent (prepare again
once that one ended). Two submitted at the same moment, and what another wallet of the same key sent, are the contract's to refuse:
gas is lost, never funds. A hidden deposit is ended by what its own signature names: the PQZ pool's is on a lane of its UA, so by that
nonce (`tests/confidential_pqz_pool.rs` `a_hidden_deposit_holds_and_is_held`), the Zether pool's has none, so by the UA's `sendCounter`.
An `imported` operation holds until the final block has passed its nonce or its deadline, or until
`Op::follow_imported` and then `Op::state` read its end. The owner's roll-over sent directly has no lane: it holds until its own
transaction is final or replaced, or its last block passed; where the row keeps no transaction, until `accSeq` moved. Any other
operation without a lane, none of which the SDK prepares today, holds until one of the first two; one that names no last block, until its
transaction is. `Op::refusal` names why a verdict is missing, or why an expired one was not renewed, and
`Op::deadline` until when the operation may land (OPL-0008). A user profile's export carries no row waiting for its verdict (OPL-0009).
**What has left the client.** Built today: the request body of `POST /v1/pqz-verdict` (`{token, chainId, op,
statement, proof, pqzVerifierEpoch}`), which carries no `pqzAuth`; its receiver cannot land the operation.
SPECIFIED, not built: the authenticated request (the verifier service's VS-0001, carrying the operation's own
`pqzAuth`), sent direct or put on a store of the chain profile, the result read from that store, and handing the
signed operation to a transport and leaving. **An operation is a public commitment once what can land it has left**
(CTR-PQZ-0081): a direct form, once a request carrying its `pqzAuth` has left, whatever the answer; a signed form, once
its envelope signature has left too (a store row with `signedForm`, a node). From then on `VerdictRefused` does not
mean it cannot land: the written-ahead row stays in flight until the operation expired or its nonce is spent, and
(controller call,
the owner may override; BUILT, `LaneCommitted`) the SDK prepares no other operation on that nonce before that. Before then (the built
request, after which nothing that
lands has left) a written-ahead row that was never sent ends as any unsent row does; this text adds no rule for it.
**The review field `commitment`** (controller call, the owner may override) is present on every `OFFCHAIN` debit and
has two values, decided in `prepare` from
the configuration and the token's verifier, which is read from the chain with the other public reads and only where the chain
profile names a signer's path, with no request to a signer: `at-send` (the built
request: nothing that lands leaves before the send to a node) and `at-request` (the authenticated request or a store:
the operation is public from the verdict request on, whatever the answer). It is shown before the holder confirms.
**Where a verifier's signers are asked** (BUILT, UNAUDITED; [PQP-0097's Change](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#pqz-signers)):
the chain profile's `pqz_signers` names each signer's UA, its endpoints, its stores and the caps its operator tells. An authenticated request goes
there alone; `verifiers` stays the list asked `at-send`. **Its endpoints are asked first, in order with failover; a store takes the request
only where every one of them failed in the round, or the signer has none** ([PQP-0143](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0143)
points 2 and 3; BUILT, UNAUDITED): an endpoint that took a request and gave no result in 60 s of the head's time counts as failed, a renewal goes on
behind the paths that failed, and a store is read only where the row records a put on it, written before the put is made. A store is
`{name, adapter, place}`: `dir` is the one adapter built (`place`: a directory of this machine by its absolute path). It takes no credential,
so there is no field for one; a place with user information, a query, a fragment or a scheme is `Argument` at `Sdk::open`. A row keeps an
endpoint by its `label` (a hash of its URL without one) and a store by its `name`, so both stay as they are named. Whoever reads a store
sees the whole request, before the operation lands and also where it never does. Where it names no path for any signer of the token's verifier, a pool call
that needs a verdict is refused `SignerPathUnconfigured` before anything is built (`NoFittingPath` where those it reaches are below
the verifier's threshold, or the chain takes no verdict of theirs; a hidden deposit's step 1 is `AnonDepositUnavailable` then), and a plain debit that would have been `at-request`
stays `at-send`, its review carrying `commitment.reason` `signer-path-unconfigured`. A build that does not know the field refuses a chain
profile that carries it: ship it only with builds that do.
**Who signs a request** ([PQP-0104](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0104), PQP-0143 point 4; BUILT, UNAUDITED,
`src/confidential/pqz_pool/auth.rs`): a debit, step 1 and a
ragequit by their own `pqzAuth` / `poolAuth`; every other pool operation by a `requestSig` of the party VS-0003 names, the first request and
each renewal alike, over the same statement and proof. The SDK signs with the struct's `relayer` where that is the caller's own account, else
with the recipient's key where the caller holds it. A payout whose recipient is someone else waits: its state is Committed and its refusal
`RequestAuthDue`. `pqz_anon_payout_handoff` gives what the recipient signs. `pqz_anon_payout_review` is the recipient's read of it: it rebuilds
the statement from the chain, verifies the proof, sets the times, and answers the terms and what the verifier learns, with nothing signed.
`pqz_anon_payout_auth` signs only over that answer given back: a changed handoff or changed terms are `HandoffMismatch`, times that no longer
stand `VerdictRefused`. `pqz_anon_payout_attach` checks what came back at the sender's own head:
`RequestAuthRefused`, with nothing asked, where the times, the verifier, the last block or the signature do not hold. A request that expired with
no verdict is `RequestAuthDue` again, over the same proof. **What a restart asks** (PQP-0143 point 5; BUILT, UNAUDITED): the row holds each
request as sent, without its id, which is made again from it; a live request is read on, on the paths it was sent, and a new one is made only
where the row holds none that is live.
**A disclosure** (owner 2026-12-03, CTR-PQZ-0081; SPECIFIED on its own, not built by T5a: the SDK has no disclosure
call in this round): `verifyTransferAmount` is never put on a store by the SDK, its amount is a cleartext field; a
verdict for the view form on an `OFFCHAIN` token is asked from a verifier's direct endpoint only.
A PQZ token of another parameter set than the build's is `PqzSetMismatch`. The SDK builds no operation that drops a ciphertext from
contract state.
The Zether reading layer and part of the Zether operations are BUILT (plan T15; `clients/scaas-sdk/src/confidential/`,
`tests/confidential.rs`; UNAUDITED): one read at the chain profile's final block through `Purpose::FeedsDecryption` fetches a fixed set of
storage words and code (the factory's `_rec[token]`, the token's clone code and `ChainEnv`, `psid`, modes, auditor key, the account's
six slots and every point's four data words, each named UA's registry record and key pointer code) and checks it only after the pool
returned; `zether_balance` decrypts it in the facade; every Zether entry of spec §9.1 is a prepared operation, the Zether UA signing
through `sign_scaas`: the multi-recipient transfers draw their decoys uniformly from the registry's `0x0141` list read as a second
fixed word set (CTR-UA-0029: the list's length, then a uniform sample of decoys + excluded entries at indexes drawn before the
read, the whole list when it holds at most twice that; no upper bound on the list, review 2026-11-20 F19) and shuffle every leg; the owner statements sign under `zether-owner`, their relayed forms carrying that
signature as `ownerSig` (owner 2026-11-19, C3). A failed check is a named error (`TokenUncatalogued`, `LegKeyMismatch`, C4; `ReceiverUnregistered` for a recipient with no
registry record, P2, `ReceiverKindNotAccepted` for one of another kind). The Zether UA's verify gas of a multi-recipient proof is the gas table's `0x0141` verify row, else the
request's `ua_signer_gas` (P1). The
watch loop reads a watched Zether UA's words on its fixed schedule, nothing decrypted. The anvil e2e (shield → roll-over →
transfer → balances, the token made through the factory, the Zether UAs registered first) is BUILT (gate `sdk-e2e`).
**The auditor choice of a Zether transfer** (core-l0 audit CZT-7, ZP-CZT-2, CZT-8; controller call for the field's
name and default, the owner may override; BUILT by core-l0 T5b, UNAUDITED). `ZetherTransfer` and `ZetherTransferMulti`
each take one optional named field, `auditor: Option<ZetherAuditorChoice>`, `ZetherAuditorChoice` an enum of two
values, `Include` and `Omit` (in JSON `"auditor": "include"` or `"omit"`, or the field absent), the sender's choice
under [CTR-ZTH-0042](../contracts/zether.md#CTR-ZTH-0042). **Absent, the token's mode decides:** FULL includes, NONE
omits, OPTIONAL includes, which are today's bytes on every token, so a caller that names nothing needs no knowledge
of the mode. **Given:** on an OPTIONAL token it is followed, the statement's `Y_a` and every `C_aud` built for it
(`Omit`: `Y_a = O`, every `C_aud = O`); `Omit` on a FULL token and `Include` on a NONE token are `Argument`, before
any proof. The resolved choice is the review field `auditor` (`include` or `omit`), present on every transfer and
shown before the holder signs. A burn (`unshield`, `unshield-unwrap`) never carries the auditor key. When auditor
copies are carried, the auditor's UA is excluded from the decoy sample. Every binding and `scaas-cli` pass this one
field by this name; none adds a spelling of its own.

**The auditor a Zether transfer names** (BUILT, UNAUDITED; [CTR-GOV-0037](../decisions/CTR-GOV-0037.md), rules in the
[auditor-by-sender spec](../superpowers/specs/2026-12-24-auditor-by-sender.md), ABS-0007, ABS-0012, ABS-0015). The three
transfer requests also take `auditor_of` (`Sender`, the default; `Recipient`; `Listed { ua }`), `auditor_check` (the flag the
sender signs: 0, the default, 1 or 2) and `rebuilds`. The list, the assignments and the named auditor's key are storage words
of the build read, under the rule for a read that feeds a decryption. Refused by name before anything is proven:
`AuditorNotListed` (a UA named itself that is not on the list), `AuditorNotAssigned` (the flag would not pass, or the
recipients of one multi-recipient transfer resolve to several auditors). The review shows `auditor.ua`, `auditor.chosen`
(`sender:own`, `recipient:group`, `listed`, …) and `auditor.check`; `zether_payment_auditors` gives the same before a proof,
one row per transfer to build. The named auditor is never a decoy, and under flag 2 every decoy is of the same auditor.
A token without a list resolves to its shared auditor.

- **After a refusal** by a name that spends nothing the payment is prepared again with `rebuilds`, the refused operation's id
  ([OPL-0005](../superpowers/specs/2026-12-08-confidential-op-lifecycle.md#OPL-0005)): a new read and proof on the same nonce,
  `auditor.was` in the review when the auditor changed. The names are the auditor's three, the taxed payments' of ZTX-0005,
  `StaleAccSeq`, `StaleSendCounter`, `TransferExpired`, and the node's `TX_EXCEEDS_CHAIN_LIMIT`; `ProofRejected` for a taxed
  payment alone, where the wallet's own verifier accepts the proof. It is the same payment: the payees, what each is owed before
  tax and fee, and the payment id; the auditor's words, the tax, the fee, the relayer, the form and the deadlines may change and
  are in the review. Any other difference, an attempt in flight, unanswered or refused otherwise, and a second rebuild beside an
  open one are `LaneCommitted`, at the prepare and again at the `submit`.
- **Every attempt is followed** by its own id. Once the nonce is spent the SDK reads each attempt from the chain: one landed is
  `PaymentLanded`, none is `PaymentNonceSpent` (a cancel took the nonce), not final yet is `PreparedStale`, after a restart too.
  Nothing is built then: a build without `rebuilds` is a new payment on a fresh nonce. `submit` refuses a nonce spent in between
  as `PreparedStale`; prepare again with the same `rebuilds`. A row knows its payment by a tag keyed from the Zether key under a
  random prefix, so to anyone else `sdk.state` shows no amount, no payee and no tie between two tags.
- **A PQZ payment** (BUILT, UNAUDITED) is built again by the same two rules: `rebuilds` of `prepare_pqz_transfer`,
  `prepare_pqz_transfer_multi` and their compact forms, the tag keyed from the PQZ key under a label of its own. The auditor and
  its key version are the ones read then.
- **A rebuild with decoys** (BUILT, UNAUDITED; both families): it has the legs of the attempt it names in the same order, read from
  that attempt's signed message, since who saw two draws would read the payees as the legs both have. It reads no list of the
  token's accounts and draws nothing. A leg that can no longer stand, payee or decoy (it is the auditor now, or under flag 2 of a
  Zether token its auditor is another), is `PreparedStale` before any proof, after the same requests whichever leg it is, so that
  neither the answer nor what the nodes were asked tells the payees apart. **A new payment to the same payees then draws other
  decoys: whoever sees both can compare them, and reads the payees as the legs both have.** The app says so before it offers one.
  Another count of decoys is another payment: `LaneCommitted` while the earlier one holds the nonce.
- **The holder's calls** are in `admin` (`admin_ua_enrol_auditor_key`, `admin_ua_enable_auditor`, `admin_ua_disable_auditor`,
  `admin_ua_set_ua_auditor`, `admin_ua_set_ua_auditor_group`, `admin_ua_set_group_auditor`), with the auditor's consent
  `sign_zether_auditor_list_consent`. Each, and `zether_payment_auditors`, has its binding row and its command.

**The Zether payment with a hidden tax** (BUILT, UNAUDITED; [CTR-ZTH-0054](../decisions/CTR-ZTH-0054.md), rules ZTX-0003 to
ZTX-0005 and ZTX-0030 of the [spec](../superpowers/specs/2026-12-22-zether-taxed-payment.md); plan Tasks Z20 to Z22;
`src/confidential/zether_tax*.rs`, `src/tax/`), from the balance of a token of kind 10 or 11.

- **Two calls make a payment.** `zether_tax_review` answers everything the person is to see (the net, the tax, the class with
  its mode and bounds, the hidden fee, the tax account, the auditor, each envelope's reader and key version, `warning.paid`,
  `warning.taxAccount`) and one word, `confirm`, over all of it; nothing is encrypted there. `prepare_zether_tax_payment` takes
  that word and proves only what it names, else `TaxReadUnconfirmed`; it asks a node nothing about the seller.
- **The build read** is one answer of one block by a named or default node, or by a strict majority of at least three, else
  `TAX_READ_UNVERIFIED`; the nodes must agree on the whole of it, the sellers of `read_with` too. A key that is not its account's is
  `RECIPIENT_KEY_MISMATCH` where the payment credits it; a seller's of `read_with` is `TAX_READ_UNVERIFIED`, which does not say whose.
  It is made once for a payment, which is one payee and the caller's id `payment`, and kept with it in
  `sdk.state` (an import drops it), sealed by the account's spend handle as the pool's own records are (record type 2 under the
  UA's scope), since it holds the reference's salt and `payNo`; in clear are the payer's UA and the payment's name, keyed from the
  seed, which tells nothing of the id nor of the payee. It is made again only where a refusal shows a value changed (the operation's own, or `reported` by a
  relayer), where the record is lost, and for a fee payee the record lacks, whose key alone is read; `relayers` puts other relayers'
  accounts in the first read, and `read_with` other sellers, each asked the same in one order. A payee, or its tax account, that an
  envelope is for and that has published no payment key is `PAY_ENVELOPE_NO_KEY`, which carries that UA (`PayEnvelopeNoKey { ua }`).
  While the payment has no operation, each later review makes the first read's requests again and takes from the answer the missing
  key versions alone; beside an operation of it none is made, and a build, which asks nothing, is `TaxReadUnconfirmed` until then.
  What changed is in `changes` until it is confirmed; a verifier's refusal counts where the proof holds over the record's own statement.
- **One payment, once** ([OPL-0010](../superpowers/specs/2026-12-08-confidential-op-lifecycle.md#OPL-0010)): its operations' rows say
  what became of it, for both routes and every account of the seed, and the record never does. One landed is `PaymentLanded`. While
  one may land, a later build takes its nonce or its note, by the rule of `rebuilds` above; another nonce, another note, the other
  route, another token or chain, or another reference is `LaneCommitted`. A balance's nonce spent with no landing seen is `PaymentNonceSpent` on every route,
  since nobody can say that it was not paid; a note that another call spent, which its record on chain shows, frees the payment. A
  review of a reference that another payment of this wallet was sent under carries `warning.paid`, which names that one's operations,
  so that `confirm` is another word once there is one more; an earlier payment warns unless it is known to have spent nothing. Such
  a payment sent between the prepare and the `submit` makes the `submit` `PreparedStale`, a hidden set's payment beside a main one
  too, and what is confirmed is never asked again there. It warns also once that one's row is gone, then by the payment's own name,
  and for good: the reference's keyed name stays in `sdk.state` beside how the payment ended, whatever became of its record (the
  records are of at most 64 payments, fewer past 2 MiB; a note's is kept with the notes of its UA). A
  review whose record is lost carries `warning.record`; a record that does not open, or of another token or chain, is a lost one,
  which that review writes over and a prepare answers with `TaxReadUnconfirmed`. The warning is carried by the review that writes
  over the record: if a later check of that review fails, the next one does not repeat it. A review that follows a refusal with
  nothing changed, or that no gateway can take
  now, carries `warning.live`: the operations that may still land and until when. Values so refused are not built while one may land
  (`LaneCommitted`), nor after it before the next review reads them anew (`TaxRefusalStands`). A refusal a gateway or a relayer
  reports decides nothing by itself, and neither does a reverted transaction, which gives no reason and so asks for no new read;
  the review still names it. A prepare writes nothing, not even what it sees of an earlier operation: one that landed is
  `PaymentLanded`, a balance's spent nonce `PaymentNonceSpent`, and an expiry, or a note that another call spent, frees nothing
  until a review writes it (`LaneCommitted` until then). Of two prepared, the `submit` of the second is `PreparedStale`. A row goes
  only once the chain decided it, and leaves its name and how it ended; until then a decided one is kept without its proof,
  ciphertexts and calldata.
  `RollOverNeeded`: the received, not rolled-over amount covers what the balance does not.
- **Another store.** The rows are this store's. A seed imported by its words and wallet data imported from a file say so
  (`other_store_payments`, in the answer of `import_words` and in `ImportReview::warnings`), and the app tells the user: what another
  store sent is not known here, and a payment begun there is paid here only after it was seen, there or by the payee, not to have
  landed and to be past its deadline.
- **Its limits.** With the whole of `sdk.state` lost, a payment from the balance has nothing left and its id is a new payment (one from
  the pool still has its record in the pool's store). The same id under another seed is another payment. A hidden set writes nothing
  about itself, so after its lock nothing binds its ids. At 16 MiB of `sdk.state` a payment is `StateFull` before its proof, as
  any debit of a balance is, and nothing is dropped to make room.
- **Whether it fits** is decided in both calls from the block's gas limit and the chain profile's regular cap:
  `TX_EXCEEDS_CHAIN_LIMIT` with the figures and what fits. The figure is the gas table's row of the form (its `variant`),
  measured with first credits, less the rows `zether.point-held` and `zether.counters-held` for slots a credited account has
  written. Without the form's row nothing is refused there and a self-relay is `GasUnquoted`; with it and without the signer's or
  the transaction's row both calls are `GasUnquoted`, before the proof. **A PQZ taxed payment from a balance has the same rule for its own
  rows** (`pqz_tax_fit`, `prepare_pqz_tax_payment`), on an `OFFCHAIN` token too, whose verdict's check is one of the parts: without
  the form's row it is prepared and a gateway takes it, with it and without the row of the verifier's kind it is `GasUnquoted`. One from
  the PQZ pool is `GasUnquoted` without its form's row: after step A nothing takes the amount back. Of the Zether rows, the
  two saving ones are not measured yet, so every credit counts as a first one. The reference gas table has every form of a payment from the balance (78).
- **The seller.** `zether_tax_invoice` makes its invoice, signed with the account's Zether key where asked. The payment takes it as
  it was handed over, with the signature, and checks that itself before anything is read (`QrSignatureInvalid`; none: shown as not
  signed): no field says for the caller that it is valid. `zether_tax_invoice_check` gives the verdict alone, to show the invoice
  (`CheckedInvoice.signed`).
  `zether_tax_credits` lists an account's taxed credits by its own `pendingSeq`, with the reference out of its envelope: each
  credit's own word in state names its transfer or its pool payout, or it is a shield with its payer's record
  ([PFS-0007](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0007)); no log is read. A credit whose word has no record, or two, is in `refused` with its place;
  a table size there is none of (`Argument`) or a device out of memory (`InternalFault`) refuses the call, never a credit, and `handled` stays;
  `zether_tax_match` compares one with what the invoice meant. An envelope is sealed to the version published last: where that
  one is dedicated to a token, `ZetherAnonVersions::taxed_envelopes` and `ZetherAnonViewExport::taxed_envelopes` say so
  (ZTX-0004).
- **What an account paid** ([ZTX-0033](../superpowers/specs/2026-12-22-zether-taxed-payment.md#ZTX-0033)). `zether_tax_sent` lists
  its own taxed payments made from a balance by its `sendCounter`, at most 64 counters a call, all read at one final block before
  the key is used: for a holder restored from its seed, whose store holds no row of them. A counter whose words do not hold
  together is in `refused`; a payment with a second auditor is read from its own mappings and names it (`second_auditor`,
  [SAU-0038](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0038)); a fault ends the call. Up to 32 counters are asked for at once, then the keys that their references
  name, each once. The call after `next` starts on the app's own clock, not when the last one returns. It writes nothing.
- **An auditor's read** ([ABS-0016](../superpowers/specs/2026-12-24-auditor-by-sender.md#ABS-0016),
  [ZTX-0032](../superpowers/specs/2026-12-22-zether-taxed-payment.md#ZTX-0032); L6 Task 25). `zether_audit_read` opens one balance entry
  with the auditor's own Zether key, for that auditor alone: the caller names the entry by its `fromUA` and `sendCounter`, and the
  call finds what it is (`ZetherAuditEntry`), who each leg pays, each leg's amount and a taxed payment's class, parties and
  `payId`, with the final block it was read at. The entry's own record decides whose it is (`ZetherAuditLine`: the shared auditor
  of an epoch, or a listed one); another auditor's, or one without a copy, is `Argument` before the key is used. A leg above the
  caller's bound has no `amount`. A hidden deposit's leg pays `ZetherAuditPaid::Pool`. The public fee is in the entry's event
  alone, which the call does not read. It makes no opening for a third party and writes nothing.
- **A second auditor of one payment** ([SAU-0070](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0070), SAU-0004, SAU-0005, SAU-0040; BUILT, UNAUDITED).
  The payer may name one more reader C, by its UA, on four payments: `prepare_zether_transfer_multi` and `_compact`
  (`second_auditor`: the UA, an optional `pay_id`, the review's word), a taxed payment, `zether_anon_withdraw_hidden` and
  `zether_anon_tax_pay`. The SDK never fills it. `zether_transfer_second_auditor_review` and
  `zether_anon_withdraw_hidden_second_auditor_review` show who C is, where the token has its key, that its UA is public for good,
  what it reads, the reference (none: C cannot tell two equal payments apart) and, from the pool, what naming it costs the payer
  and the private way; a taxed payment's own review has the same lines. A payment without the word of what was shown is
  `ConfirmationMissing` (`TaxReadUnconfirmed` of a taxed one). `second_auditor` has two shapes: a record (UA, reference, word) on
  the transfer and the hidden withdraw, and the UA alone on the two taxed payments, whose own terms have the reference and whose
  call takes the word. The review of a transfer built again (`rebuilds`) looks at the payees alone: where the build then answers
  `PreparedStale` each time, the UA named now cannot be this payment's second auditor in the legs it was first made with, and the
  refusal does not say which leg. Name another one. The token's refusals come before anything is signed or proved:
  `SecondAuditorRequired`, `SecondAuditorKeyMissing`, `SecondAuditorAsParty`; every other payment asked for one is
  `SecondAuditorFormUnsupported` with nothing read.
  - **The fit.** A chain without a measured gas row of the form is `GasUnquoted` and no figure is guessed. A
    payment from a balance above a limit is `TX_EXCEEDS_CHAIN_LIMIT`, a pool payout the pool's own refusal. A hidden fee that does
    not fit where a public one does is `HiddenFeeUnfit` with both figures; the payment with the public fee, which the review says is
    visible, is built only when the caller asks for that one.
  - **Who sends it.** The user's own account, or for the two payments from a balance a gateway, whose job carries `cAud2` and the other
    fields of C by name ([the node's jobs](../node/job-api.md#second-auditor-jobs)). No gateway announces a minimum fee of the two pool
    payouts with C yet: their gateway path is `SubmitPathNone`.
  - **C's side** ([SAU-0042](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0042), [SAU-0050](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0050),
    [SAU-0077](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0077)). `zether_second_auditor_list` pages through the payments that name a UA, each reference once;
    `zether_second_auditor_read` opens one with C's own key; `zether_second_auditor_check` makes the same checks for a member of an
    `msig` and tells no amount; `zether_second_auditor_disclose` opens one copy for a third party. The caller names a chain, a token
    and a reference, never a word of the entry: all of it is one read of that token at one final block, and the answer says where it
    was read (`of_the_read`: a pool payout, whose entry names no token itself). Every check comes before the key, and nothing is
    asked of a node after it.
  - **The payee** sees which second auditor a credit names (`second_auditor` of `zether_received`, `zether_tax_credits` and the pool's
    credits) before it delivers.
- **A second auditor of one PQZ payment** ([SAU-0070](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0070), SAU-0004, SAU-0022,
  SAU-0027, SAU-0028, SAU-0033, SAU-0040; BUILT for the tokens whose proofs the chain checks itself, UNAUDITED;
  `src/confidential/{pqz_second.rs,pqz_second_read.rs,pqz_pool/paid_second.rs}`, `tests/confidential_second.rs`). The payer names C on
  `prepare_pqz_transfer_multi` and `_compact` (1, 2, 4 or 8 payees, the decoys among them), on a taxed payment from a balance, on
  `pqz_anon_withdraw` of a hidden payout and on `pqz_anon_tax_pay`; the SDK never fills it. Each is shown whole first and is built
  with the word of what was shown (`ConfirmationMissing`): `pqz_transfer_second_auditor_review`, `pqz_tax_fit` (`second`),
  `pqz_pool_withdraw_second_auditor_review`, and the pool's taxed review itself. A taxed payment's reference is its own: C's `pay_id`
  there is `Argument`.
  - **The word** is of the payment as it is built: the batch and the record mode (`payment.batch`, `payment.recordMode`: inline, or by the
    hash of its ciphertexts, as the call or the token has it) for a payment from a balance, taxed or not, so the word of the inline review
    does not build the compact payment; the note spent and the change with its payee for a payout of the pool, which has no record mode.
  - **The refusals**, all before the proof and by the token's own names: `OpUnsupported` first for several payees on a token with the
    sealed opening, and for a number of payees no proof is made for; `SecondAuditorRequired`; `SecondAuditorKeyMissing`, which says
    whose key and which registration is missing; `SecondAuditorAsParty`; `SecondAuditorPayeesOverCap` where the token's own
    `secondAuditorBothMaxPayees()` is below the payees of a payment that carries the copy of the token's auditor too (a larger payment is
    several payments; the SDK splits none); `SecondAuditorFormUnsupported` for a public payout of the pool. A payment from a balance to a
    payee, a tax account or a hidden fee's payee without a key the token reads is `ReceiverUnregistered`, in the review already.
  - **A token of an off-chain verifier** refuses each of them, and C's two calls with a key, as `PoolReleaseUnsupported`: one function,
    `verdict_form`, until the verifier's service takes these forms.
  - **The fit.** As for the Zether payments above. The reference table has measured rows of these forms at `n2304-kmax4096`; a form without
    one (eight payees with both auditors, the merged pool payout under Poseidon2) is `GasUnquoted`, as each is on a chain
    whose tables have no row of it, and no row of another form stands in. Before a pool's step A both ways out of its record are priced; where none fits, step A is refused
    (`AnonContinuationUnfit`), and where one fits the confirmation says that only that one finishes the payment. The reference is fixed and public from
    step A on, and a step A without one says that none can be added.
  - **Step B** takes C and the reference from the record on chain, never from the caller, and C's key at the head. Where this install
    made that step A, a record that names another C, another reference or none is the node's fault (`EndpointAllFailed`): C's key is not
    read and nothing is sealed.
  - **Who sends it.** The user's own account, or a gateway for a payment from a balance, whose job carries C's fields in `args.second`
    ([the node's jobs](../node/job-api.md#second-auditor-jobs)). The job of a pool payout carries them in its entry's own structs, and the
    node's open gateway takes no pool entry yet ([NODE-GW-0003](../node/gateway.md#NODE-GW-0003)).
  - **C's side** (SAU-0042, SAU-0050): `pqz_second_auditor_list` on every token by public words; `pqz_second_auditor_read` and
    `pqz_second_auditor_disclose` with C's registry key. The caller names a chain, a token and a reference; the entry's words, its place in the
    list and the key's version are checked before the key is used, and nothing is asked of a node after it.
  - **The payee** reads from state alone which second auditor a payment names (`second_auditor` of `pqz_received`: its UA, whether the
    token's auditor has its copy too, the reference) before it delivers. A blob whose entry is missing or is another blob's is
    `Unresolved`. Not built: on a token with the sealed opening, the amount of such a credit (`NoReader`) and whether C's copy and
    opening are the seed's; the seller's list of taxed payments and the payer's list of sent ones leave these payments out.
- **The configuration.** The six setters (a rate, its recipient, a confidential class and its retirement, the token's tax account,
  a seller's own) are `admin`'s, with the PQZ payment's (`admin_ua_set_tax_rate` to `admin_ua_set_tax_account_of`; BUILT, UNAUDITED,
  `tax_setters_are_shown_and_quoted`).
- **On a chain:** `e2e_zether_tax_payment_on_anvil`, run locally (the gate `sdk-e2e`), not by CI. The same payment made from the pool
  is in [CLI-SDK-0039](#CLI-SDK-0039).

The PQZ reading layer, the balance, the verdicts and the PQZ rows without a proof are BUILT (plan T16 parts 1 and 2;
`clients/scaas-sdk/src/confidential/{pqz.rs,verdict.rs}`, `tests/confidential_pqz.rs`; UNAUDITED): the factory record, the clone's
code and `psid` first, a token of another set `PqzSetMismatch` with no account word read; then the account's slots, `sendCounter`,
`pqzKey` / `pqzVersions`, `accWords` or `accBlob`, the window and the blobs, `proofStore` a storage word (owner 2026-11-19, T16-b);
the registry's proven key the handle's. A verdict comes from `ChainProfile.verifiers` under its own policy (T16-a), its signer checked
against the verifier UA's registry record read at the same final block (T16-c). The six PQZ debits are BUILT (plan T16 part 3,
`src/confidential/pqz_debit.rs`, UNAUDITED; spec §9.2): the recipients' and the auditor's keys as a second fixed word set, the
envelope binding folded by the form, the facade's proof off the async workers, `PqzAuth` over the statement and the proof (`proofHash`, ARCH-POS-0033) signed by the holder under `zether-auth`
and attached, relayed by a gateway (its job submission cap, NODE-GW-0008) or self-relayed. The verdict path of an `OFFCHAIN`
debit (asked, checked, attached) is SPECIFIED for a real holder: its tests run on a fake chain state whose scoped record holds
the facade's registry key, and no real `OFFCHAIN` holder reaches it before P-T16-7 below (review 2026-11-20, F30). Under
`strict_majority` verifiers agree on the verdict apart from `validUntil` (each sets it from its own clock), and of the agreeing answers
the one with the median `validUntil` is taken, so no one replica decides (F14, M3). `pqz_balance_all` reads every key version at one final block (F3). An `msig`'s
shield to its own UA on an opening token is `PqzOpeningUnsupported` before a slot signs it
([MOK-0003](../superpowers/specs/2026-12-23-pqz-msig-opening-keys.md#MOK-0003)). A native-id verifier is checked (P-T16-3, `verdict_native_verifier`); `pqz_balance_all` sums the key
versions (P-T16-5, `pqz_balance_all_versions`).

**A token with the sealed opening** (P-T16-7; BUILT on `offchain-pool-landing`, UNAUDITED; `src/confidential/pqz_opening.rs`):
its holder, of the shared key or of the token's own, reads its balance and its received credits, transfers, unshields, unwraps,
refreshes and pays with a tax. The keys come from the registry's scoped records, the opening KEM key beside them, and must be the
ones the wallet derives (`LegKeyMismatch`). `ua-rs` checks every pending credit against its opening before its amount counts
([CLI-SGN-0051](signers-clientkeys.md#pqz-opening-debits)): the sum ends before the first credit that fails, and `pqz_received` lists that one as
`NotOpened`. The token must name the split relation, and a token without the opening must not (`PqzSetMismatch`). A window of
more than 256 credits is taken up to that many. `prepare_pqz_owner_roll_over` is the holder's own roll-over
(`mtxRollOverSigned`): it folds up to `n` checked credits and marks the failing ones, shown in the review. A mark is for good, so it is made
only on what a strict majority of at least three nodes said (`PolicyRefused` otherwise). The two public halves of a roll-over
(`mtxPrepareAcc`) and the age the contract asks are not checked beforehand; the simulation shows them. No payment to several
recipients exists on such a token (`PqzOpeningUnsupported`). A hidden deposit from it has gas
rows of its own (`op1=pqzl-split`); a chain without them is `GasUnquoted`.
The PQZ debit e2e (`tests/e2e.rs` `e2e_pqz_debit_on_a_node`, ignored by default) ran on a local Nethermind copy with the
precompile (review 2026-11-20, M20, `clients/scaas-sdk/runs/2026-11-20-m20-nethermind-summary.txt`); anvil has no precompile.

**The PQZ payment with a hidden tax** ([PTX-0015](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0015),
[PTX-0043](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0043),
[PTX-0044](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0044); BUILT for a holder of a registry key by plan tasks
E1 to E7, `src/confidential/{pqz_tax,tax_read,tax_seller}.rs`, `src/tax/`, `tests/confidential_tax*.rs`; UNAUDITED).
- **The read.** Every rule word, class, account and key a payment is built from is read at one block, by one node the user or
  the wallet named, or by the agreement of three nodes or more, which `read_agreed` asks and which is refused with fewer.
  `pqz_tax_fit` is the payment's review: it makes the first read and keeps it, sealed, under a name keyed from the seed over the
  payee and the caller's id; `prepare_pqz_tax_payment` takes that record alone and writes nothing (`TaxReadUnconfirmed` without
  one). A rebuild after a refusal that named a changed value or may stand for
  one (`AuthRejected`), by a simulation or a gateway, reads again only through `pqz_tax_reread`, which takes the signer, the id and
  the payee, asks what the payment asks now, names every change, and builds only after `pqz_tax_confirm`. Other sellers in the read (`read_with`) may reduce what the
  node learns and guarantee nothing.
- **The payment.** `prepare_pqz_tax_payment` shows the class with its mode and bounds, the tax, the fee, the payee, the tax
  account and the auditor with its key version ([CTR-GOV-0037](../decisions/CTR-GOV-0037.md); its assignment is not checked) before the signature; the signature is made by `ua-rs` over the proof it built. `pqz_tax_fit` says whether the operation fits the
  chain's transaction limits, from the chain's gas rows (none is measured for this entry yet).
- **One payment, once** ([OPL-0010](../superpowers/specs/2026-12-08-confidential-op-lifecycle.md#OPL-0010)). A payment that landed, and
  another one under the same reference that landed, may still land or whose nonce was spent, is `PayIdPaid` until the person confirms:
  the review's `paid` names the operations that say so (a payment of which none is left by its own name), the caller hands back in
  `paid_confirmed` those the person was shown, and the prepare is refused as long as one is missing. Another payment of the
  reference sent between the prepare and the `submit` makes the `submit` `PreparedStale`. A PQZ payment with an
  operation that may still land, one whose simulation was refused included, waits for that operation's deadline, or its nonce is
  cancelled and the payment is made under a new id: until then every prepare of it is `LaneCommitted`, confirmed or not, and the
  review's `warning.live` names the operation and the time after which the payment is free again. A nonce spent with no landing seen
  is `PaymentNonceSpent`, whatever was confirmed. An expiry frees nothing until a review writes it: a prepare that sees one is
  `LaneCommitted`. `warning.record` says that what an operation was built from was lost, or
  that the record kept does not open or is of another token or chain: the review writes over it, and a prepare before that review is
  `TaxReadUnconfirmed`. Of two
  prepared under one id the second `submit` is `PreparedStale`, and at 16 MiB of `sdk.state` a payment is `StateFull` before its
  proof.
- **An invoice.** `pqz_invoice_offer` compares a seller's invoice with the token's classes; it, the fit and the payment each check the
  signature themselves before anything is read: one that fails is refused, an invoice without one is shown as unsigned, and the buyer chooses between classes that both match.
- **The seller.** `pqz_tax_received` returns the taxed payments that landed for a seller, each with the class of its
  record, a payment from the pool among them (its payer is in no state, so `from` is `null`). It is the walk of
  `pqz_received` below, by its place and its bound of 64 credits a call, so no log is read. `pqz_tax_seller_match` compares one with the invoice, the amount in public
  base units.
- **What a UA received** ([PFS-0005](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0005); BUILT, UNAUDITED). `zether_received` and `pqz_received` list an account's credits
  oldest first, at most 64 a call, from contract state alone: each with the amount of the UA's own leg and where it came from: a
  shield's payer (on PQZ the payers of a slot, up to the caller's `payers`, and how many there are), a transfer's sender, counter
  and leg, a pool payout's nullifier; a taxed one's class too. The next call goes on from `handled` (on PQZ from
  `key_version` and `handled`). A word that names no record, or two, is `Unresolved`; a credit that does not open has no amount,
  never 0. Every page says the final block it was read at and the nodes that served it. A place past the credits of the node asked
  may only mean that this node is behind the one that gave it: the next node is asked. `Argument` says that every node of the list
  ends below the place at one block; where they do not all say so the refusal is `EndpointAllFailed`, its last failure of the kind
  `BehindHead`. With one node in the list `Argument` may therefore mean that it is behind. Every request is made before the key is used. On a PQZ token with the sealed opening or the shared key this
  SDK has no reader of a single credit: such a credit is listed with its origin and `unread` = `NoReader`.
- **The words a payment landed under** ([PFS-0012](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0012); BUILT, UNAUDITED), on both schemes: `landing` holds the
  class's terms, the least amount, the fee floors (with a fee leg alone) and the public fee charged, every amount in shielded units, from the token's own rows by
  the versions the payment's record keeps, so later changes and the class's retirement do not touch them. No transaction and
  no log is a source of them. `zether_tax_match` compares the rate, and the tax where the invoice says it, with these words.
- **What a holder paid** ([PTX-0045](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0045)). `pqz_tax_sent` is the
  same list on a PQZ token, under the same limits as `zether_tax_sent`. The token's creation words choose the key that reads:
  the registry's, or the scoped handle where it keeps sealed openings; a debit's record names the key version. A token with its own
  key and no opening is `PqzOpeningUnsupported`: only the holder accepts that key's exposure, and this call does not take the
  acceptance. The
  amounts are absent on a token without a memo; the reference is `Unavailable` where the key it was sealed to is another now.
- **An order record** ([PFS-0021](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0021); BUILT, UNAUDITED). `Admin::order_record` reads what a regulated token keeps of a
  recorded order: its parties, limits, `order_id`, `document_hash` and, once revoked, `reason_ref`; `null` is "none given",
  never a hash of zeros, and no record is `null` whole. The document hash of `mtxRecordOrder` may be left out: it is signed as 0
  and the review says "none given". Command `admin order-record`.
- **The latest reference of an administrative act** ([PFS-0023](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0023), [PFS-0024](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0024); BUILT, UNAUDITED), from
  state, never from an event: `freeze_record` and `pause_record` with the act it is of (`AdminAct`), `operator_ref` of an account
  debited by an operator transfer, `wrap_leg` with a disabled leg's reason, `Wallet::public_wraps`' `wrap_enabled` and
  `disable_reason`, and `exclude_ref` of an excluded deposit in both pools' audits. An earlier act's reference is in its event only.
- **Whether the other reader can read, in an auditor's read of a PQZ payment** (BUILT, UNAUDITED;
  `src/confidential/pqz_audit.rs`, `src/confidential/pqz_pool/audit.rs`). `PqzAuditLeg.recipient_reads`, of a payment with tax
  on a token with the opening, says whether the leg's recipient can read it: `false` when the payer gave the auditor a good
  copy and the recipient none. It is absent for another entry or token, and where the auditor's own opening does not open.
  `PqzAnonAuditSpend.second_reads`, of a hidden payout on a token with the opening, says by this auditor's own read whether
  the second auditor the payer named (`second_auditor`) can read the payment: `false` means that to it the payment did not
  happen. It is absent where it is not known here: at a first step, and where this auditor reads nothing. Both are checked
  with the other reader's keys at the version the entry names
  ([the rule of every reader](../superpowers/specs/2026-11-16-pqz3k-handle-store.md#versioned-keys)). An index or a scan
  over several tokens follows [the node's rule](../node/indexer-feeds.md#token-answer-never-stops) (SPECIFIED): a token's
  own odd answer never stops it for the other tokens, only a failed transport does.
- **The PQZ pool's auditor** ([PFS-0030](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0030), [PFS-0031](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0031); BUILT, UNAUDITED). On an `OFFCHAIN` token
  `pqz_anon_audit_scan` knows a link's landed proof by the hash its record keeps, compared at each read and never stored as a mark.
  A proof of the landing transaction with another hash is discarded unverified; one the caller imports is verified whole before
  the key is used and shown as a `replacement`, never kept over the landed one. Once a replacement is kept no later audit looks
  for the landed proof, so an invalid one is then not reported: that a node still serves its bytes is not a promise.
  `LandedProofRefused` is a report of the verifier's misconduct, made only when the landed proof does not verify and the
  statement rebuilt from the landing call is the one the landed verdict names in its receipt; it names the verifier of the
  link's epoch (`verifierAt`). Anything less is `Mismatched`
  or `HistoryUnavailable`, which blame nobody. An export of an older form is `AuditExportVersion`.
- **A landed link proved again** ([PFS-0030](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0030);
  `src/confidential/pqz_pool/link_again.rs`; BUILT, UNAUDITED). On an `OFFCHAIN` token `pqz_anon_link_proof` runs a scan, finds
  the landed link of an own spend by its nullifier and shows what the item is and what handing it over tells; the review's
  `prove` makes a new valid proof over the ciphertext in state, as an export of one item for `pqz_anon_audit_import`. It names no
  sender and its last block is 0, so the token refuses it as a transaction. A wallet restored from its seed needs the scan and
  nothing kept. `Waits`: the scan was not given the auditor's key at the recorded version yet. The SDK sends the item nowhere. Its
  command and binding row are BUILT with the pool's others.
- **The configuration.** Six calls of `admin` set a class, retire one, set the least amount, the fee floors, the token's tax
  account and one payee's; the warning on a least amount that hides too little comes before the signature.
- **A payment from the pool** ([PPX-0013, PPX-0050, PPX-0060](../superpowers/specs/2026-12-22-pqz-pool-taxed-payment.md#PPX-0060);
  `src/confidential/pqz_pool/tax_pay.rs`, its rules in `tax.rs`; BUILT, UNAUDITED). `pqz_anon_tax_review` reads the seller's side once
  a payment and keeps it sealed, holds step A, the link, the taxed and the untaxed step B to the chain's limits, and shows every value;
  `pqz_anon_tax_pay` proves step A after that one confirmation; `pqz_anon_tax_continue` builds the link and the taxed step B from
  what was kept, with no question and no read that names a party.
  - What is no longer what was confirmed (another split, a key the scan saw replaced, another auditor when step A landed) is shown
    again and waits: `pqz_anon_tax_reread`, `pqz_anon_tax_confirm`. The untaxed step B is built on the person's word alone.
  - An attempt of the payment from a balance binds it ([OPL-0010](../superpowers/specs/2026-12-08-confidential-op-lifecycle.md#OPL-0010),
    2): while one may land the review, and after step A the step B of either kind, are `LaneCommitted`; the link, which pays nobody,
    is not held. One whose nonce is spent with no landing seen is `PaymentNonceSpent` at the review; after step A
    it, or one that landed, is named in `warning.paid` before the step B of either kind, which is asked for anew.
  - `pqz_anon_withdraw_owed` refuses a payment that this wallet's row knows as a taxed one. Without a row of its step A (a restored
    wallet, a pruned one) it builds the plain step B and says so: `warning.origin_unknown`, it may pay the seller without tax.
  - It shows a raise of the least amount already announced with its time (`payment.minAmtAnnounced`, `payment.minAmtChangesAt`), as
    a change of the class, and the hidden fee also as millionths of the whole amount (`payment.hiddenFeePpm`). A record kept before
    the raise was in it knows of none.
  - The review counts the deposits that can have funded the payment, from the scanned pages; one, possibly one or unknown is
    confirmed on its own (`one_deposit`). The count of a step A is kept with it, and after a restore it is unknown.
  - An exit of a note that is the change of a hidden withdraw says that it shows which deposit that payment came from (`warning.change`).
  - Its step B is held to the caps and quoted over its form's rows of the reference gas table; a verifier of a kind without a row is
    `GasUnquoted`, before step A.
  - Its commands and binding rows are BUILT with the pool's others.
- **PLANNED:** the seller's opening of its own amount (the caller hands it in today: `ua-rs` reads no single taxed credit of
  a registry key); a payment by an `msig`.

**The PQZ pool's scans** (feature `pqz`; BUILT, UNAUDITED; the rule is
[PQP-0117](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0117)'s, its Change of 2026-12-27 included).
`pqz_anon_scan` reads the token's lists on from its checkpoint, `pqz_anon_notes` shows what is kept, and
`pqz_anon_view_scan` / `pqz_anon_view_notes` do the same for an imported view handle. No request, of this scan or a later
one, tells what a key read: a record, a credit or a kept note that does not read or check is its line's `waiting`, with no
amount, and no scan deletes it. `pqz_anon_replay` is the user's own reread from position 0, on the wallet's spend handle; an
imported view handle has none. It starts from an empty state and alone drops a received note that its whole read proves
to be none of the pool's; a replacement opening taken earlier is kept. The SDK never starts or offers it, an app offers it
from no line's state, and it is no remedy for a line that waits, which the majority option is. What a scan keeps names no
note and no key in clear: where the read stands and the payment KEM keys it follows are sealed records of at most 1 MiB each,
named from the sealed index; one that is lost or does not open is read again from position 0, whatever it held. An answer is
refused before it is decoded when it is longer than its records can be, the next endpoint asked. Tests:
`src/confidential/pqz_pool/scan_tests.rs` `no_request_tells_whether_a_record_reads`,
`a_kept_note_whose_check_fails_waits_and_is_kept`, `an_unreadable_payout_stops_its_own_line_alone`,
`the_followed_keys_fit_the_store`, `raw_store_names_no_note`.

**The PQZ pool's calls that receive and spend** (feature `pqz`; BUILT, UNAUDITED; the rules are
[PQP-0116](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0116)'s). A wallet that registers its UA with payment KEM
version 1, where no registry it uses listed one before, knows that version as shared and asks for no confirmation; any other
wallet confirms its dedications first (the Zether pool's list the same). An imported view key shows, per registered version,
its use and whether it is `outside` the key: made from another seed of the same UA. A withdraw names its note by `position` as
the note list showed it, compared at the first call too, before any proof. A proof handed over for a
hidden deposit's step 2 is verified once: `ua-rs` alone says that it held, and a renewal over the same proof makes every other
check again.

**The PQZ pool's pricing and its client of a token's verifier** (BUILT, UNAUDITED; internal, under the pool's calls).
`src/confidential/pqz_pool/gas.rs`: the measured row of a pool
entry by its `variant` ([PQP-0118](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0118)), a column the quote may
not read taking the dearest row (none where one of its values is not measured), an unmeasured variant
the app's figure by name, each part of a quote its own source.
`price.rs`: every transaction still to come priced before the first one is sent, at its relation's longest proof and at
the dearest list of signers the registry accepts, on both gas sides and against the block with the slots it may create;
only signers this configuration reaches count
([PQP-0098](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0098)). `verifier.rs`: the verifier read from the
chain at one block, a request's times and life, the action per answer, the verdict expected from the client's own request, a
result held only once its signature verifies (a part here, a single key's verdict by `requireAuthorized`), the assembly of an
`msig`'s parts, `requireAuthorized` asked before use
([PQP-0097](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0097) to
[PQP-0105](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0105)). A request holds the fields its
entry names beside its arguments (`binding`, a burn's `amount` and `recipient` or its `unwrap`), so every entry of
[VS-0003](../superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0003)'s map has its `requestId`. Not built: sending
a request in ABI (`ua-rs` encodes it, `pqz_request_abi`; a signer whose result fits no JSON answer is not counted), the
verdict of a taxed payment (its id is the token's tax
id, which the client does not read yet), the signers' configuration in the chain profile.

**Deposits into a wrap and the fee-on-top record** (BUILT on branch `public-wraps-build` by public wraps plan B2;
UNAUDITED): the requests of the wrap operations (`Wrap`, `WrapLeg`, `WrapToUa`, `AddReserve`, `ZetherWrapShield`,
`PqzWrapShield`, `WrapOrder`: `mtxWrap`, `mtxWrapLeg`, `mtxWrapToUA`, `mtxWrapShield`, `mtxWrapOrder`, `mtxAddReserve`)
take the client's record that the underlying charges the sender a fee on top, `underlying_fee_on_top`; set, the request
is refused `UnderlyingFeeOnTop` before anything is read, built or signed. An unwrap's request takes no such field. The
rule is stated once, in [PWR-0015](../superpowers/specs/2026-12-04-public-wraps.md#public-wraps-fee-on-top). Tests:
`tests/wallet_ops.rs` `deposit_rows_refuse_a_fee_on_top_underlying`, the wrap-shield rows of `tests/confidential.rs` and
`tests/confidential_pqz.rs`, `tests/dex.rs`; `op::prepared::deposit_tests` holds every entry the SDK prepares classified
as a deposit or not.

**The create-token request's pool** (public wraps spec §3; BUILT on branch `public-wraps-build` by public wraps plan B2,
`src/admin/pool.rs`; UNAUDITED): `UaCreateToken.pool` is `"default"`, `"custom"` or `"off"`; `None` is `"default"`,
written as `mode = 0` there and nowhere else. The SDK writes `mode` into the config's pool field of the kind's own design
(`zetherPool` for kinds 2, 3, 10, 11, `pqzPool` for kinds 4, 5, 12, 13), which names no `mode` of its own; `"custom"`
needs that field's other values, `"default"` and `"off"` fill an omitted one with zeros, and a kind of neither design
takes no `pool` (`Argument`). A request with `auditorMode` not 0, the default or omitted pool and kind 2, 3, 4 or 5
carries the review line `warning` = `AUDITOR_BLIND_TO_POOL` in the prepared operation, decided from the request alone.
`Wallet::pool_on(chain, token)` reads a token's pool (PWR-0002; owner 2026-12-20): the chain profile's factory's
`versionOf(token)` gives the kind, then, for kinds 2–5 and the regulated confidential kinds 10–13, `poolOn()` at the
same final block; `None` (no call) for a kind with no pool; an address the factory has no record of
(`infoOf(token).contractClass` 0) is `Argument` (review E-2, C-8, R1-1). The version decides nothing: a plain token
made by `createTokenUnregistered` (kinds 0 and 1) is the factory's record at version 0, and answers `None`. A failed read is its error, never "off" (`tests/public_wraps.rs` `pool_read_always_on_a_pool_kind`,
`pool_read_on_the_regulated_kinds_and_refused_for_a_foreign_token`).

**Public wraps** ([PWR-0015](../superpowers/specs/2026-12-04-public-wraps.md#PWR-0015); BUILT on branch
`public-wraps-build` by public wraps plan A8, `src/wallet/public_wraps.rs`, `tests/public_wraps.rs`, as this paragraph
states, with its SPECIFIED parts; UNAUDITED). `Wallet::public_wraps(chain, underlying)` reads the six places of the
chain profile's factory by name (Zether `d` = 0, 2, 6, then PQZ), each non-zero one checked against PWR-0004's
address (`scaas-ua`'s `public_wrap_address`): another answer is that endpoint's refusal and the list fails over. In
the same read, at one final block, it reads the underlying's `decimals()` (one word; the native coin, the zero address,
is 18 with no call), the deciding call `createPublicWraps(underlying, pqz)` with one gas limit (2^24, or `tx_gas_cap`
or the read block's own gas limit where lower, read from each endpoint's header inside the read) and the zero address
as sender, a success taken only as three address words, and the facts of each wrap there: the underlying, `admin()`
zero, `features()`, the leg's rate, `rescueTo()`, the version, whether its release is deprecated, whether the
confidential side is classical, and `poolOn()` (reviews C-1, F-1, F-3, Codex F-1, E-4).
Under `strict_majority` the whole read is one agreed read ([CLI-RPC-0005](scaas-rpc.md#CLI-RPC-0005)); a read with no
answer of the chain is its error (`EndpointAllFailed`, `EndpointNoMajority`) and names no default. The default `d` is
6, else 2 or 0 by the underlying's decimals; the default kind is `pqz` where the PQZ wrap of that `d` exists or the
deciding call ends in a creation, `zether` on every other answer of the chain, with its reason. A wrap is labelled
"public wrap" only when `infoOf(wrap).creatorId` is the public creator; the warnings are `RELEASE_DEPRECATED` and
`RATE_MISMATCH` (a leg other than `1 / 10^(D − d)` for today's `decimals()`). `Wallet::create_public_wraps` runs
PWR-0005's loop with the payer's own transactions (PWR-0013 rules 1 and 2), each written ahead as an operation row
and sent by the native send path, its id in the result's `ops` ([CLI-SDK-0009](#CLI-SDK-0009); review Codex C-3): its
first read at a final block, or the sticky read where the chain profile does not trust pinned reads (review C-3); each
round one logical read on one endpoint pinned to one block, never below the last receipt's block (review C-4) (the simulation from the payer at the direct-send limit, lowered to what the balance covers, never an
`eth_estimateGas` figure; at most three step-downs of the release's `publicWrapGas()` on out of gas or an empty revert;
the second `publicWraps` read), then the send, its receipt, and again, three sends at most. Each `d` comes back as
`exists`, `created`, `not_possible` (`decimals`, `no_release`, `no_hook`, `no_precompile` after op 6 at the limit does
not answer the build's set word, `no_pool`, `no_key_kind` after the release env's registry confirms it, one word per
read, review Codex F-2 / F-3, `not_pqzl`, `underlying_refused`, also for `UnderlyingInvalid`) or `not_now` (`not_yet`, `deprecated`, `kind_disabled`); any other revert is returned verbatim.
The request's `underlying_fee_on_top`, the client's own record, is refused `UnderlyingFeeOnTop` before any request,
as every deposit into a wrap under that record is (the paragraph above).
`PublicWrapsUnfinished` names a send that reverted with the next simulation not complete, three sends with something
left, or a receipt that did not come. Both calls are in the binding list (UniFFI, wasm, Dart) and the CLI
(`wallet public-wraps`, `wallet create-public-wraps`). Not built
([PWR-0015](../superpowers/specs/2026-12-04-public-wraps.md#public-wraps-sends)): the relay-fee send with its result
`not_now(relay_limit)` (SPECIFIED; the type carries the result and no path returns it; the SDK relay plan's); an SDK
send of the node's plain job (not specified: the direct row is a namespace's job and no door takes it; the plan's
open point 3 for the owner).

<a id="CLI-SDK-0039"></a>**CLI-SDK-0039** — **The Zether pool's calls: one entry point per operation, a scan that says nothing of the wallet,
a prepare that shows and binds what was confirmed** (feature `zether-anon`; BUILT as this
paragraph states, with its PLANNED parts; UNAUDITED). The rules are the pool's own:
[ZAP-0077](../superpowers/specs/2026-11-30-zether-anonymity-sdk.md#ZAP-0077) (calls and refusals),
[ZAP-0078](../superpowers/specs/2026-11-30-zether-anonymity-sdk.md#ZAP-0078) (scans, records, events). Built:
- **Scan, notes, openings:** `zether_anon_scan`, `zether_anon_notes`, `zether_anon_import_opening`, `zether_anon_resend_opening`.
  Whole pages at one final block, no request keyed by a note, a label or a nullifier of the wallet. A scan that has a hidden
  amount of the wallet's to read is refused whole where the device has no memory for the table (`InternalFault`), a payment's own
  scan too: give the notes request a smaller `table_bits`. A record or a blob of the wallet's that does not read leaves
  its line `waiting` with no amount, the scan commits, and nothing kept makes the next scan ask for more
  ([ZAP-0078](../superpowers/specs/2026-11-30-zether-anonymity-sdk.md#ZAP-0078)'s Change of 2026-12-27; BUILT:
  the spend record of a wallet's note that the recovery refuses, a taxed payment's records with it, and a kept head the
  read's leaf is not; what public words alone contradict, a kind the contract has none of or a change not above the one
  before it, fails the read for every reader alike). `zether_anon_replay` is the user's own
  call: an app offers it from no line's state, and it is no remedy for a line that waits, which the majority option
  is.
  On a group's UA a deposit for another owner is `Outgoing` where this seed sealed its record and `Unattributed` otherwise
  ([ZAP-0053](../superpowers/specs/2026-11-30-zether-anonymity-ua-rs.md#ZAP-0053)); a line an earlier build kept as `Unattributed` stays so until the pool is read again from
  position 0 (`zether_anon_replay`).
- **Taxed payments in a scan** ([ZPX-0012](../superpowers/specs/2026-12-22-zether-taxed-payment.md)): `ZetherAnonNotes::paid` is
  each taxed payment made from the wallet's notes (the split as the payer's own memo states it, so `Unverified`: the chain
  proves its total alone; the parties, `payId` and what each envelope holds), `taxed` each
  leg that credits the UA's Zether account, by its own key and with its own envelope's reference. The requests are the pages',
  every taxed payment's records and one `paymentKemAt` an envelope, whoever reads. A note found after its spend was read
  shows its payment without `detail`; `zether_anon_replay`, a whole read from position 0, recovers it. A payout with a
  second auditor (spend kinds 5 and 6) is one spend more, read with the words of its own form
  ([SAU-0039](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0039)); the credit it makes
  names the second auditor. The audit scan answers every leg. A token of a release this SDK does not list is refused before any page,
  `PoolReleaseUnsupported`.
- **A taxed payment from a note** (kinds 10 and 11; [ZPX-0003 to ZPX-0015](../superpowers/specs/2026-12-22-zether-pool-taxed-payment.md);
  `src/confidential/pool_tax.rs`): `zether_anon_tax_review`, then `zether_anon_tax_pay` with its word, the two calls of
  the payment from the balance over the same rules (the read made once for a payment, the refresh rule, the fit). It is a withdraw:
  a gateway by default, one group of attempts, an own account only on the confirmation that names the link. Reviewed with
  `own_account`, it is built for that account: no relayer, no fee, no hidden fee leg, no gateway asked.
  - A gateway takes it by its announce's `fee_min.pay_with_tax` (token base units), over the public fee and what the token's
    floor makes certain of a hidden fee paid to its `hidden_fee_ua`. One that announces no minimum of this entry is passed over.
  - The review adds the relayer and the public fee, the change and whom it pays, what the chain will show, and `deposits`: at most
    how many deposits can have funded the payment, from the scanned pages alone. `warning.deposits` says to wait where the wallet
    can be sure of one only, or of fewer than `least_deposits`; it refuses nothing.
  - The record is sealed with the pool's others and keeps the counts' data, so a retry through another gateway asks nothing about
    the seller and counts no deposit made since. A refusal `BadTaxSigma` or `BadAuditorLink` makes one new read. While an attempt may
    land no other note pays the same id, whether the record is lost or not.
  - The reference gas table has 78 of its forms: on two routes, the cheapest circuit (`all.lineage.no-link.no-delivery.bundle`) and
    the dearest (`derived.creator.link.delivery-memo.bundle`), each pair of legs and bounds (13) with 0, 1 and 2 envelopes, the
    auditor's copies on; a form without a row (another route, no copies) has no figure, and nothing of it is refused for a limit.
  - Its commands and binding rows are BUILT with the pool's others
    ([ZAP-0082, ZAP-0086](../superpowers/specs/2026-11-30-zether-anonymity-cli-bindings.md)).
- **Receiving:** the payment KEM publication, dedications, requests and the published request of a payee, step by step
  (`zether_anon_publish_kem`, `zether_anon_publish_request`, `zether_anon_request`, `zether_anon_receive_*`,
  `zether_anon_versions`, `zether_anon_dedications_confirm`, `zether_anon_published_request`). A later step holds no
  signature; after a restart it is confirmed again.
- **View keys:** export and import by tier and version, `zether_anon_view_*`; a view key issues and exports only once its
  check is confirmed.
- **Deposits:** `zether_anon_payee_terms`, `zether_anon_relayers`, `zether_anon_deposit_public`, `zether_anon_deposit_hidden`. A
  hidden deposit goes to the one gateway confirmed, its payee and fee compared at the build, at `submit` and at each post, or
  is built for the user's own account.
- **The user's own account** (BUILT; [ZAP-0059 "The own account"](../superpowers/specs/2026-11-30-zether-anonymity-sdk.md#own-account))
  sends any pool entry on the user's choice, never by default and never after a refusal: `own_account` in the request of an entry
  that is built for its path or reads the gateways in its prepare, `SubmitPath::SelfRelay` alone for the public deposit. The
  confirmation that names it (`own_link` before the build, else `Op::submit_linked`, `Op::submit_bls_multi_linked`,
  `Op::resend_linked`) is `ConfirmationMissing` where it is absent or names another account, and is not asked where the entry's signer
  is that account. The quote and the submit refuse a path the entry was not prepared for alike (`Argument`); with neither a gateway
  nor a choice, `SubmitPathNone`.
- **A group's public deposit** ([ZAP-0053](../superpowers/specs/2026-11-30-zether-anonymity-ua-rs.md#ZAP-0053);
  `KeyRef::Msig`, `KeyRef::BlsMulti`): one member's wallet builds it with `zether_anon_deposit_propose`, once told that its
  seed alone will hold the note, and seals what a payment needs later before the fields leave it. Its draws are random, so
  every signer, the builder too, prepares with `zether_anon_deposit_public` from those fields; each derives the label and
  the leaf again and refuses another stated one (`LeafMismatch`). An `msig`'s carries the builder's attestation, checked
  against the registry at a final block when it is prepared and again before a slot signs; a `bls12381-multi` group's
  review says that nothing verifies who built it or whom it pays. A MuSig2 or FROST group UA is refused by name
  (`KindUnavailable`): the SDK has no signer for those kinds in any operation.
- **Group custody:** `zether_anon_custody_attest` (a member shows and then attests the deposit, payment KEM version or
  request its own seed built) and `zether_anon_custody_check` (a cosigner's check, the `msig`'s structures and its members'
  keys read by the call itself at one final block; `approve` keeps a KEM version's attestation, sealed). The check runs on a
  view key, everything that signs, builds or keeps is `AnonTierRefused` there.
- **Withdraws:** `zether_anon_withdraw` (to a public balance or a Zether account) and `zether_anon_withdraw_hidden`, over
  `zether_anon_withdraw_relayers`. No key signs one: its proof binds the one gateway confirmed and its fee, and
  `validUntilBlock` is the head's block and one of the chain profile's or `Limits`' offsets. The request names the note's position
  as the note list showed it (`position`), compared at the first call too, before any proof: another one is refused as a spent
  note is, so the same request sent twice is never a second payment. One built for a gateway and sent by an own account goes by
  `Op::submit_linked` or `Op::resend_linked`, on the confirmation that names the paying account, its fee still that gateway's; the
  account that already sent it may resend it by the plain `Op::resend` too, asked nothing a second time.
  `zether_anon_withdraw_next` prepares the next attempt for a gateway that holds no job of the operation, from the
  confirmed choice kept sealed (an attempt sent from own accounts holds its gateway until the nonce of each account's last transaction is
  past at a final block, or the attempt's last block is; one refused before it was sent holds nothing; a further attempt through a gateway, after one that was sent, carries the same nullifier,
  so that gateway can tie its client to the own account and to the payment); `Op::revise` the same with another chosen change or
  payout, kept at its `submit` alone;
  `zether_anon_withdraw_state` tells the operation over its attempts. A job read `dead` ends the SDK's building for that
  operation, never an attempt.
- **Exits:** `zether_anon_ragequit`, at the value the person confirmed (another than the note's is `Argument`, nothing proved); the cooperative exit `zether_anon_ragequit_prove` and `zether_anon_ragequit_sign`, the
  handoff held to the chain and to a local verification before the depositor signs. An `msig`'s or a `bls12381-multi`
  group's deposit leaves by the same two: the builder's wallet proves (the payee's for a deposit that pays another), each
  signer runs `zether_anon_ragequit_sign` on the one handoff on its own device and signs the operation as any other of the
  group's (`Op::member_sign`, `Op::bls_multi_part`), shown the whole value, the label, where it goes and the blocks left
  until `validUntilBlock`. A MuSig2 or FROST group is `KindUnavailable` there.
- **Issuer and auditor:** `zether_anon_exclude`, `zether_anon_set_asp_root`, `zether_anon_audit_scan` (one auditor key's epochs:
  the hidden deposits' and hidden withdraws' amounts and the links; a copy left out is `Absent`, never 0; a table
  size there is none of refuses the scan before anything is read).
- **Events:** `ZetherAnonNoteChanged` (received, revoked, excluded) from a scan's final block, ids and public data
  alone, none for a hidden set; its `note` is the record's position, which Rust's `Debug` of an event of either pool leaves out
  (`a_note_event_names_no_position`), and that alone: a language binding's string form (Dart's `toString`, Python's `__str__`)
  prints every field, so an app never logs the event; the operations' own states are [CLI-SDK-0018](#CLI-SDK-0018)'s.
A Zether UA's own published request, a group kind's one-wallet `zether_anon_ragequit`, exclusion and ASP root, and an `msig`'s one-wallet
`zether_anon_ragequit` and ASP root, are refused (`Argument`); an `msig` that holds `FREEZE` excludes as a UA's key does (which holders the role takes is the token's level,
[CTR-GOV-0038](../decisions/CTR-GOV-0038.md)): its members sign the exclusion `ua-rs` has checked against the review, on one device or by `Op::member_sign` on several. A deposit that lands between the devices' preparations changes the path and so the digest: the set is `PreparedStale` until every member prepares and signs again (ZAP-0025; an issuer that needs the time excludes under `PAUSE`). A UA whose key is a passkey or a secure element makes no deposit, exit or ASP root either (`Argument`): the pool's
signing calls take a key `ua-rs` holds. After a restart the next attempt of a withdraw needs its pool scanned in the session first (`WalletLocked`). A hidden deposit has no next attempt: another relayer is a new
`zether_anon_deposit_hidden` call, an operation of its own at the same `sendCounter`, so at most one of the two lands and the other reads `consumed`. The recipient warning compares the depositor's UA alone. A hidden set's
withdraws stay in the session, its other pool entries are refused (`WalletLocked`) ([CLI-SDK-0004](#CLI-SDK-0004)). A cooperative exit, a ragequit and an ASP root are signed at `submit`, a deposit by its build; either signature leaves the process at `submit` alone.
PLANNED: the custody confirmation of the PQZ L3 round; the hidden deposit's next attempt.

<a id="CLI-SDK-0040"></a>**CLI-SDK-0040** — **A preview of a decrypting operation shows in no request and leaves nothing behind**
(OPL-0007 of [the operation lifecycle](../superpowers/specs/2026-12-08-confidential-op-lifecycle.md), BCF-0001, BCF-0003, BCF-0005
and BCF-0006 of [before the confirmation](../superpowers/specs/2026-12-08-before-confirmation.md) as far as they bind today; the wider rule is the
draft [CLI-SDK-0038](../decisions/CLI-SDK-0038.md); BUILT on branch `zether-pool-l4-build` for the Zether pool's hidden deposit, withdraws, ragequit and
exit proof, the pause for every Zether and PQZ debit; UNAUDITED).
- The requests of a `prepare` are the same whether the proof is made or refused, and its review quote makes none, an L1 fee
  included (`hidden_deposit_requests_equal_for_every_outcome`, `cooperative_exit_across_two_wallets`,
  `change_note_exits_at_its_own_position`, `l1_fee_of_a_ragequit_is_quoted_locally`).
- A preview that is not submitted leaves no row and no sealed record: what a payment to another owner needs later is
  sealed at `submit`, before anything is sent (`cancelled_pool_preview_leaves_nothing`).
- **The watch.** Natively the proof runs off the executor and a read due during a preview is made on time. On wasm32 the
  watch issues no read from the start of such a `prepare` until `submit` or `Op::end_preview`, whatever `prepare`
  answered. An application calls `end_preview` after each such `prepare` that it does not submit, an error included;
  neither the return of `prepare`, nor the expiry, nor a timer ends the pause (`src/watch_tests.rs`).

<a id="CLI-SDK-0042"></a>**CLI-SDK-0042** — **A `prepare` that proves refuses an operation above a gas cap before the
decryption and the proof, from the gas row of its shape** (controller call 2026-12-27; owner: no, the owner may
override; **BUILT**, UNAUDITED: `src/op/prepared.rs` `Reads::fits`, `tests/confidential_pqz.rs`
`pqz_multi_above_a_cap_refused_before_the_proof` and `pqz_multi_without_a_row_goes_on_to_its_quote`,
`tests/confidential.rs` `zether_multi_above_a_cap_refused_before_the_proof`, `src/confidential/pool_withdraw_tests.rs`
`entry_above_the_block_refused_before_the_scan`; [its entry](../decisions/CLI-SDK-0042.md) says what each holds).
Built for the PQZ debits, the Zether debits, the Zether pool's hidden deposit, its two withdraws and its ragequit. A pool
entry that scans is held to the caps before the scan opens anything; whether a ragequit's deposit was public or hidden is not
known then, so it is refused only where both of its rows are above a cap. The owner's proof handed to another depositor
(`zether_anon_ragequit_prove`) prepares no operation and is not held.
**The PQZ pool's entries whose `prepare` reads the pool's pages** are held too, before the pages, the notes and the credit
([the gas check before the pages](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#gas-before-pages), the entry's Change of
2026-12-28; BUILT, UNAUDITED: `src/confidential/pqz_pool/availability.rs` `Fit::takes`, `Fit::exits`): a
first spend and its next attempt, the ragequit, both halves of a cooperative exit, the link, step B, step 2.
- The shape is the request's, the signing key's kind and the token's own words, `poolWithdrawForm()` among them; of what a spend
  owes, the nullifier's public record in the last scan, or this wallet's own row while the first spend is not in it. The proof and
  the signature are taken at their longest.
- `GasAboveTxCap` is the name of an entry over by itself. On an `OFFCHAIN` token the check counts the verdict with the entry and
  keeps its names: `NoFittingPath`, `AnonContinuationUnfit`, `AnonExitUnfit`.
- The holder's half of a cooperative exit names no depositor before the pages, so it is refused only where no kind of key a
  depositor may have sends it; the depositor's half is held to its own kind.
- A step that landed says so and one whose first spend is still out waits, whatever its row. A link, a step B or a step 2 refused
  here stays owed: nothing kept is dropped, and the same call answers it once the chain takes it.
- Without a gas row for its form ([PQP-0116](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0116)'s Change of 2026-12-30, a controller call): an
  operation of one transaction, a step already owed among them, goes on to its quote and by a gateway, and only its self-relay is `GasUnquoted`; an operation that
  owes a further transaction (the hidden deposit, a hidden payout in two steps, any withdraw on a token with the auditor's link, a
  ragequit with a hidden payout, the taxed payment from the pool) is `GasUnquoted` here, before the proof, on every path and on a
  `PRECOMPILE` and an `OFFCHAIN` token alike. A chain gets these forms by its measured rows; `gas_opt_in` serves until then.
- **The check.** Before its first call that decrypts or proves, every `prepare` that makes a proof takes the gas row of
  the operation's shape from the gas table, by the quote's own lookup and order (the chain's rows, the module tables
  opted in, the reference table; no figure in code), and holds it to the two caps as the quote does
  ([ARCH-POS-0033](../decisions/ARCH-POS-0033.md)): regular gas above the regular cap (the lower of the chain
  profile's `tx_gas_cap` and `Limits::max_regular_gas`), or regular + state gas above the block gas limit, is
  `GasAboveTxCap`, the name this check gives (but for the compact entry's, below): the block share is held at the quote of the operation whose rule names it.
  Nothing is decrypted, proved, kept or sent.
- **The shape** is what the operation shows in public and `prepare` knows before the proof: its entry (the bundle or
  the compact form), the signer's kind, a lane used for the first time, the counts its row names (a multi transfer's
  legs as the operation carries them, decoys included), a fee above 0, a saved record, an attached signature, the state of the
  debited account and the auditor's copy ("The state a debit meets", below). Nothing
  of it comes from a decryption, so the refusal tells nothing of a balance
  ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md)).
- **The state a debit meets** (BUILT, UNAUDITED; [CLI-SDK-0009](../decisions/CLI-SDK-0009.md)'s Change of 2026-12-31; the check
  here, the quote and a `resend` alike). A PQZ debit's figure is its row and what the account's public words add, by the rows of the
  taxed payment's parts: `pqz.credit` for each entry of the window it folds (a received payment's figure, a shield costs less)
  and for the blob of the account's last debit, `pqz.materialised` for an `acc` in state words, `pqz.epoch` for the record of an auditor's
  copy on a token with an auditor list, `pqz.log` on a token that logs each proof (`proofStore` 1), `pqz.version` for a UA's first debit at
  another key version than 0; the hidden deposit into the PQZ pool takes all but the third, which its row has, and a taxed payment
  `pqz.memo` besides, on a token whose every payment is compact. On such a token an inline transfer, PQZ or Zether, is priced by
  its compact entry's row: it stores the same. A `decoyFee` above 0, which pays every leg's public balance, is counted (`paid_legs`: a
  credit a leg and the ledger's pool's); a row without its figure answers no such transfer (`GasCountUnknown`). A table with
  the debit's row and not a part's gives no figure (`GasUnquoted` at a self-relay's quote), and `prepare` builds the debit as without
  a row. A Zether transfer whose message names an auditor takes its entry's row of the variant `audited`, never the plain one, and one
  that names none the plain one. A payment with a second auditor is priced by the row of its own entry and form alone, a `decoyFee`
  counted in it, and is refused by name before the proof where a table has none (SAU-0070; `second_transfer_quoted_by_its_own_form`):
  no table has one yet. What the SDK cannot know when it quotes is in the row at its dearest: a roll-over's (its call names no
  state of the account) and a public payee's kind. A roll-over by anyone between the quote and the landing leaves the proof valid and
  moves `acc` into state words, about 0.9 M gas more than its blob: the half on the gas limit holds it, the figure at a cap does not
  (`pqz_debit_quote_counts_its_waiting_entries`, `a_step_one_counts_its_waiting_entries`, `a_quote_reads_the_tokens_settings`,
  `a_pqz_debit_is_quoted_by_the_state_of_its_account`, `an_audited_zether_transfer_has_a_row_of_its_own`,
  `a_fee_paid_to_every_leg_is_counted`).
- **The limits** are read with `prepare`'s other reads, before anything is decrypted (the read of
  [CLI-SDK-0010](#CLI-SDK-0010)'s Change of 2026-12-05, which the quote uses). The check makes no request of its own.
- **Only from a row the table has.** Without a row of the shape nothing is refused here and the operation goes on to its
  quote ([ARCH-POS-0018](../decisions/ARCH-POS-0018.md): a chain without measured rows loses no kind). What only the
  built bytes tell (the length of the proof and of the signature, an L1 part) is not estimated here. So the figure is
  never above the quote's: on a self-relay every operation refused here is one that the quote refuses by the same
  name, and the quote stays the authority for the rest.
- **The figure is the quote's, and neither carries a margin** ([CLI-SDK-0009](../decisions/CLI-SDK-0009.md)'s Change of
  2026-12-27, which took the margin off every figure that a cap decides; it stays on the gas limit asked). `prepare` and
  the quote hold one figure, so nothing passes here to be refused by its own quote for what was known here. With the
  reference rows and a block gas limit of 60,000,000, a Zether multi transfer is built up to the rows' largest measured
  count, 16 legs, in the compact form and, without an auditor's copy, as a bundle; as a bundle with the copy up to 13 legs.
- **The compact entry where the inline one does not fit** (BUILT, UNAUDITED; controller call 2026-12-31): a Zether multi transfer
  above a cap (`prepare_zether_transfer_multi`) whose compact entry is under both is `TX_EXCEEDS_CHAIN_LIMIT`, with the
  figures, the limits and `Compact` in `fits`; one neither form fits stays `GasAboveTxCap`. The SDK never changes the form the
  caller chose (`zether_audited_payees_above_the_block_are_offered_the_compact_entry`).
- **Every path**, a gateway's too, so that one operation is built or refused whichever path it takes. A relayer's
  transaction is under the same limits of the chain. The gateway quote reports the gas and refuses nothing for it
  ([CLI-SDK-0009](#CLI-SDK-0009)), so there this check is the SDK's only one, and the node holds the job to the limits by
  its own read.
- **A kind with a rule of its own keeps it** and is not refused a second time here: a taxed payment
  (PTX-0041, ZTX-0030: `TX_EXCEEDS_CHAIN_LIMIT` with the figures and what fits), a registration step (the block share,
  [CLI-SDK-0009](#CLI-SDK-0009)'s two caps), the hidden deposit's step 2 (PQP-0091: priced at the verifier's maximum
  proof length before step 1).

**An invoice of a taxed payment** (BUILT, UNAUDITED; Zether and PQZ each with their own calls; the text of each rule is its entry's):
- [CLI-SDK-0043](../decisions/CLI-SDK-0043.md): `tax_invoice_read` reads a scanned text, a `.scaasqr` file or a chat's parts,
  asks nothing, and answers a signature as there or not, never as good.
- [CLI-SDK-0044](../decisions/CLI-SDK-0044.md): its texts are bounded bytes that no call interprets or follows.
- [CLI-SDK-0045](../decisions/CLI-SDK-0045.md): `tax_invoice_carrier` and `tax_invoice_request` write only what was issued;
  `tax_invoice_sign` signs with the payee's own key.
- [CLI-SDK-0046](../decisions/CLI-SDK-0046.md): `pqz_tax_invoice_check` and `zether_tax_invoice_check` make no read;
  `pqz_invoice_offer` and `zether_invoice_offer` read the token once the user goes on, a retired class told apart.
- [CLI-SDK-0047](../decisions/CLI-SDK-0047.md): `pqz_tax_invoice` and `zether_tax_invoice` tell a node nothing of the sale.

**What the verifier of an `OFFCHAIN` PQZ token learns** (BUILT, UNAUDITED; PQP-0114's
[class by class](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0114)) is the review field `verifier.learns` of every
operation built by `Op::build` with a verdict request, and of no other (`src/confidential/pqz_pool/learns.rs`); an entry without a
sentence there is refused. A request signed for another party's operation has a review call of its own
([PQP-0172](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0172); BUILT, UNAUDITED, `src/confidential/pqz_pool/handoff.rs`):
`pqz_anon_request_review` before `pqz_anon_request_auth`, `pqz_anon_payout_review` before `pqz_anon_payout_auth`. It answers the terms and
the same sentence and signs nothing; the signing takes that answer back and signs only what it rebuilds equal to it.

**The Zether pool's reference string**: `zether_anon_reference` answers its size and how much a load has received (BUILT).

## 7. App cores above the SDK

## <a id="client-display-rules"></a>Rules moved here from the app's document (2026-12-30)

The end-user dApp left [app.md](app.md), which is the node console's document now. These rules bind every client
that shows a token or holds a passkey; they stand here unchanged, and "the app" in them reads "a client".

<a id="tx-bytes"></a>**Change (controller call 2026-12-31; owner: no, the owner may override; SPECIFIED, nothing built, UNAUDITED): the
largest transaction in bytes is a limit of the fit, beside the two gas limits.** Found with the transfer to eight
payees: 145,764 B, under every gas limit, and above the 131,072 B that the transaction pool of common node software
takes by default; no check of the SDK or the node read a transaction's size on an EVM chain.

1. **A chain profile may carry the largest transaction, in bytes, that the nodes it names accept.** It is a fact of
   those nodes (their pool's setting), not of a kind of chain, a family or a fork, and it is optional. The SCaaS
   testnet's is 2,097,152 (2 MiB), taken from its nodes' configuration ([evm.md](../networks/evm.md)). No figure is
   assumed for a chain that states none: not 131,072, not ours.
2. **Given, it is a limit of the fit decision** ([PTX-0041](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0041),
   the check above): an operation over it is refused before the decryption and the proof and before anything is
   signed, by a name of its own beside `GasAboveTxCap` (the name is the build's; the rule calls it the size
   refusal), with the size, the limit and, as the gas refusals do, which forms of the same payment fit: fewer
   payees in each of several payments, the compact form, two steps, a public fee. The SDK never changes the
   operation itself.
3. **The size counted is the serialised signed transaction as it is sent**: the relayed one where the operation is
   relayed (the relayer's envelope and signature around it), the payer's own where it is self-relayed, the proof and
   every signature at their longest, as the gas row's shape takes them. Calldata alone is not the figure.
4. **Not given, nothing is refused for size** ([ARCH-POS-0018](../decisions/ARCH-POS-0018.md)). Where the size is
   above 131,072 B the review says so in words, before the confirm: the size, and that a node's transaction pool
   may refuse a transaction of that size. 131,072 is here a threshold of a warning and of nothing else.
5. **A refusal met after the send**: a node that refuses the transaction for its size is a final, named refusal of
   that operation on that node list; the SDK does not send the same bytes again and does not read it as a timeout.
   Writes still go as the same signed bytes to the list ([ARCH-POS-0015](../decisions/ARCH-POS-0015.md)): the
   operation is refused for size only when no node of the list took it.
6. **One rule for every chain and family that has such a limit.** Where the network itself states it, the value is
   read from the network and needs no chain-profile field: Soroban's `tx_max_size_bytes` is that limit, read by the
   lane and held before signing as built ([job-api.md](../node/job-api.md#tx-bytes)); a client of that family
   holds its operations to the same read. A chain-profile value there may only lower it.

**Built forms above 131,072 B today** (read from `runs/2026-12-29-second-auditor-probes-summary.txt`, the twins'
side, and the measurement of 2026-12-31; not measured again for this rule): every PQZ pool payout form at the three
pool sets, the taxed one too (198,000 to 346,000 B); the PQZ taxed payment on an opening token with a hidden fee at
every set, and at `n2816-kmax65536` every taxed form but a registry key without a hidden fee; the relayed PQZ
transfer to eight payees with the state's auditor at `n2048-kmax1024` (160,196 B), `n2304-kmax4096` (145,060 B) and
`n2816-kmax65536` (133,668 B), under at `n2560-kmax16384` (123,108 B). With a second auditor: four payees with both
at `n2048-kmax1024` (157,188 B), eight with both at every set, eight with the second auditor alone at every set but
`n2560-kmax16384`. No Zether row is above it. Every one is under 2 MiB.

*Tests:* one operation against two chain profiles that differ only in this value: under it built, over it refused
by the size refusal with the prover and the signer never called (call counters), the answer naming the size, the
limit and a form that fits (control: the same with the value raised lands); the relayed form of an operation that
fits self-relayed is refused where only its envelope puts it over; a chain profile without the value builds the
same operation and its review holds the size and the words (control: an operation under 131,072 B has neither); a
node answering "too large" ends the operation by name with one send per node and no second round. *Mutants:*
calldata counted in place of the transaction; the self-relayed size used for a relayed operation; 131,072 used as
a limit where none is given; the check after the proof; the size refusal read as a timeout and sent again.

<a id="passkeys"></a><a id="CLI-APP-0014"></a>**CLI-APP-0014** — **Passkeys are origin-bound, and backup counting
de-duplicates credentials across origins.** The relying-party id is the deployment's (`SdkConfig.rp_id`, above); a
second deployment origin needs a key added for that origin; backup counting de-duplicates credentials by `(x, y)`
across origins: "1 passkey, 2 origins" counts as **one** key. Why: two deployments of one client are two origins.
**Change (owner 2026-12-30):** moved from the app's document with the dApp. Its find-my-account flow (one assertion,
the two recovered key candidates, the lookups by key id and by UA) is a flow of scaas-app, written there with the
other passkey flows; the text as it stood is in
[history](../history/specs/2026-12-30-app-console-and-dapp.md).

<a id="key-worker"></a><a id="CLI-APP-0024"></a>**CLI-APP-0024** — **Keys run in a dedicated key worker.** A module Worker that
imports clientkeys only. Its API is `unlock(pin | prf)`, `account(family, role, i)` (public data only), `sign(request)`
(bytes the main thread built and checked, plus the envelope name), `signUA(purpose, digest)` and `lock()`. Seed, entropy and
private keys never cross `postMessage`. The vault v2 store, the idle timer (5 min), the hide timer (5 min) and scrypt
allocation all live in the worker; the Zether worker follows the same rule.

Vault specifics: IndexedDB `scaas-clientkeys`,
store `kv`, keys `device-key:v1`, `vault:seed:<account label>`, `vault:zether-conf:<curve>:<coin>:<account>`; at creation
request `navigator.storage.persist()` and show a refusal if denied, show "clearing this site's data = losing this device"
before the first device-bound write, and on a scrypt `RangeError` stop with "this device cannot create a passphrase vault"
and write nothing; a v3 blob ([CLI-SGN-0017](signers-clientkeys.md#CLI-SGN-0017)) without its device key means "this vault belongs to a cleared browser profile" (phrase import only); seed words are
shown once and are never copyable, and the import field is cleared after parsing. Why: a compromised transitive dependency
in any SDK chunk could otherwise read an unlocked seed. Residual: a hostile main realm can still request signatures while
unlocked ([vault threat model](signers-clientkeys.md#vault)).
**Change (owner 2026-12-30):** moved from the app's document with the dApp; it binds every browser client that holds
keys through clientkeys or the SDK's wasm build. scaas-app keeps the secret in the worker that holds the SDK; the
Zether worker of the old text is that same worker there.

<a id="burn-and-caps"></a>**Burn button and supply caps** (BUILT, build 3zb + 3zc, branch `burner-wrap-caps`). **Burn:** the app shows a burn action when bit 2 `BURNABLE` is set; else when bit 30 `BURNER` is set and
`hasRole(30, id)` is true for the signing id; never on bit 2 alone, because a `BURNER` token whose bit 30 was disabled answers
`FeatureNotSet(2)` though it never had bit 2 ([CTR-GOV-0029](../decisions/CTR-GOV-0029.md)). A `LIMITED` burner sees its grant
(`grantOf(30, id)`) before signing. **Caps:** on a wrapped token the app reads `maxSupply()`, `maxWrapSupply()`,
`totalWrapped()`, `reserveValue()` and `pendingSupplyCaps()`; the disclosure sentences come from `governance_bits.json`, where
the wrap-cap sentence (`sentences.wrapCap`) is selected by `maxWrapSupply() != 0`, not by a bit, as the hybrid sentence is
selected by `maxSupply() != 0`; its bracket "fixed" or "the admin can change it: see bit 31" follows bit 31. A wrap above
`maxWrapSupply − totalWrapped` is refused before signing; a live pending cap change is shown with its value and `eta`
([supply caps](../contracts/token-wrappers.md#supply-caps)).
**Staging** (2026-11-15): the rows 30 and 31 and `sentences.wrapCap` are in `governance_bits.json` and every client's bit table
reads them (ua-rs and its wrappers, ua-py, ua-go, ua-cs, ua-dart, clientkeys: bits 0-31), but no client prints the governance
sentences yet, so the `wrapCap` selection (as the `hybrid` one) has no client home; the app that prints them implements both
selections with a vector case each (spec `2026-11-13-burner-wrap-caps.md` §4). SPECIFIED for the app.

<a id="pqz-verifier-display"></a>**PQZ tokens in `OFFCHAIN` mode** (SPECIFIED; contract rule
[CTR-PQZ-0027](../contracts/pq-zero-knowledge.md#CTR-PQZ-0027)). The app reads `pqzVerifyConfig()` and shows the mode, the
verifier UA, fixed or transferable, the epoch, a pending transfer with its `eta`, and a revocation; before a shield into an
`OFFCHAIN` token, and in the creation wizard, it shows the trust model with the maximum loss `min(totalShielded, maxShielded) ·
shieldScale` public units. A proposal is submitted only with a probe verdict signed by the proposed verifier.
**The verifier fee** (group 3t, [CTR-PQZ-0036](../contracts/pq-zero-knowledge.md#CTR-PQZ-0036); SPECIFIED in the app, the contract
and `clientkeys`' decoder BUILT): **`verifierFeeMax` is the headline price** (what a holder accepts at shield), with the current
`verifierFee` and a pending increase with its value and `eta` (a live pending past its `eta` is the fee of any op not yet
landed); before signing, the op's whole fee word split `txFee` / `verifierFee` / `M·d`; both figures at `shieldScale ≠ 1` (the
fee is in shielded units, paid as `verifierFee · shieldScale` public units). The wizard shows the cap, the stored notice period
("it helps only while the verifier answers") and the forced-refresh ratio (T33). **Warnings:** a hidden balance below the fee
(T30: a `shieldIn` top-up is a round amount, never the exact shortfall, which would publish it); a pending increase whose `eta`
precedes the op's deadline; on kinds 12, 13 with `verifierFee ≠ 0`, a verifier that fails the fee-recipient check (`isFrozen`,
`canReceive`, `listFlagsOf`; under a list a verifier not yet listed fails every debit from the first block) and admin 0 with a
fee ("no relief if the verifier is frozen or loses its KYC").

<a id="pqz-key-class-warnings"></a>**PQZ key classes: the two warnings** (owner 2026-11-13, SPECIFIED;
[CTR-PQZ-0037](../contracts/pq-zero-knowledge.md#CTR-PQZ-0037)). The app reads `pqzOwnKey` and `pqzOpening` from
`pqzVerifyConfig()`, names the class (`registry`, `offchain-shared`, `offchain-token` with or without the sealed opening) and
shows, before the holder registers a key or shields:
1. **`offchain-token` without the sealed opening**, before the key for that token is registered (registration is the holder's
   acceptance), [ARCH-POS-0013](../decisions/ARCH-POS-0013.md)'s Change's loss sentence word for word: "The loss is the
   confidentiality, past and future and across key versions, of every amount encrypted to that key in that token: the holder's
   balance and credits, hence what its counterparties paid it; for the token's auditor key, every audited amount of every holder
   of that token. Rotating the key does not end the exposure."
2. **Every opening token** (`offchain-shared`, `offchain-token` with the opening): incoming amounts are as private as the
   holder's opening KEM key of that chain (or token): whoever gets its secret reads, from state and for all time, every amount
   paid to that key version; rotating the key covers new credits only. The opening KEM key lives beside the PQZ seed, never in
   chat software.

<a id="CLI-SDK-0014"></a>**CLI-SDK-0014** — **The SDK has no `chat` module: `pqchat-core` is an app core above the SDK and takes
the app's live Matrix client itself** (owner 2026-11-17: one Matrix stack below both chat paths, then the dependency reversed for pqchat-core too; PLANNED until
`pqchat-core` exists; the SDK's side BUILT: no `chat` module and no Matrix SDK below it, `tests/app_core.rs`
`no_app_core_below_the_sdk`, the `PqChat` record and key entries of plan T21 and pqchat-core T1). The app's one Matrix
client (one matrix-rust-sdk stack, one login, one sync loop) lives in the app's one library and is `pqchat-core`'s to use; the
SDK starts no Matrix client, links no Matrix SDK, holds no Matrix store and requires no particular runtime. The attachment and
its release before logout, envelopes kept while a seed is locked, and the runtime shared with the Matrix client are
`pqchat-core`'s rules ([CTR-CHAT-0001](../contracts/pqchat.md#CTR-CHAT-0001)). `pqchat-core` reaches every signature, KEM operation,
container opening and chain read through the SDK under [CLI-SDK-0019](#CLI-SDK-0019) and [CLI-SDK-0020](#CLI-SDK-0020): it signs
`PqChat`'s records through the SDK's named `PqChat` record entries, never through the app signing call, and its ratchet
needs the HMAC, explicit-destroy, storage-root and ephemeral-wrap calls the spec's §12.2 lists, which the `pqchat-core`
spec confirms.

<a id="CLI-SDK-0019"></a>**CLI-SDK-0019** — **App cores sit above the SDK: they depend on it, it names none of them, and an app links
the SDK and its app cores in one Rust library** (owner 2026-11-17: the dependency reversed, then reversed for pqchat-core too; BUILT on the SDK's side: plan T21, features `app-core`
and `pqchat-records`, `tests/app_core.rs` `no_app_core_below_the_sdk`; `app-core-rust` is scaas-app's).
An app core (`pqchat-core`, `pqvault-core`, a third party's) depends on `scaas-sdk` with the feature `app-core` and on nothing
below it that touches a key or a node; the SDK names no app core and holds no app logic, while the record types of SCaaS
contracts (`PqChat`'s among them, behind the feature `pqchat-records`) are named, typed SDK entries as every SCaaS
contract's are under [CLI-SDK-0008](#CLI-SDK-0008); `PqVault`'s records have two signing calls, `prepare_pqvault_record` and
`verify_pqvault_record`, and no other PqVault logic (owner 2026-11-22, [CLI-PQV-0013](../decisions/CLI-PQV-0013.md)). scaas-app's one
library is `app-core-rust` (scaas-app's contract section 12), with the features `native-core` (on by default), `scaas`,
`pqchat` and `pqvault` (each implying `scaas`); the SDK defines no aggregating crate.
**`PqChat`'s tree mode** (BUILT, plan 2026-11-23-pqchat-treekem T5, `src/pqchat_tree.rs`, feature `pqchat-records`; spec
§8, §10, §13, §15; UNAUDITED): thin calls over `ua-rs`'s tree, each a function of the reads it is given (`PqTreeReads`: the
home's views by `ua-rs`'s names and the registry's records) that names every read it missed (`PqTreeStep::Need`):
`pqchat_tree_genesis` (creation in order, each member key authenticated by its registry record) with
`prepare_pqchat_tree_session`; `pqchat_tree_prepare_commit` (built, reviewed, then signed once: the record, its pieces and
`K_e`'s handle); `prepare_pqchat_tree_leave` / `_remove`; `pqchat_tree_replay` / `_resume` (the epochs' states, `K` handles,
rosters, warnings and the pin; the node keys held inside `ua-rs`); `pqchat_tree_registry` (the registry's records a call
missed, `kemKeyAt` with its kept signature, read at the final block as reads that feed a decryption; codex-1); the plan of a
commit in C37's order and of a creation in one transaction from the chain's gas rows (`plan_commit`, `next_send`,
`create_cap`, `pqchat_tree_limits`; rows as data, `gas/pqchat-tree.json` the forge reference; [CTR-CHAT-0027](../decisions/CTR-CHAT-0027.md)'s Change of 2026-11-26); the target list in pages of `PATH_PAGE` = 128
([ARCH-POS-0033](../decisions/ARCH-POS-0033.md), BUILT on branch `gas-8037`, UNAUDITED: one `addPathList` per page, `first` the
page and `count` its entries, priced by the list row at its entries, in order and each final before the next; landed pages
a count, `PqTreeLanded.list_pages`; a list longer than a page never inline in `commit`; `PqTreeCommitSigned::page_hashes`,
`ctListHash` the `keccak256` of the pages' `hashStruct(PathList)` by `ua-rs`'s `path_list_hash` / `path_page_hashes`).
No tree logic, no key byte and no "rejoin" call in the SDK.

<a id="CLI-SDK-0020"></a>**CLI-SDK-0020** — **The `app_core` surface gives an app core account handles, app record signing on
both paths, record verification, key handles, random bytes, reads and relayed submission, under two conditions: secrets
stay below the SDK, and nothing SCaaS is signed blind for an app; if either cannot be met for an app core, the task stops
and the owner decides** (coordinator conditions, controller calls, owner may override; BUILT: plan T21, `src/app_core.rs`,
`tests/app_core.rs`, the `sdk-e2e` `e2e_app_records_on_anvil`; PLANNED: `seal_to` / `open_sealed`, an `msig` or native signer of
the generic app records and of `PqChat` records (PqVault's `msig` signing BUILT, below, CLI-PQV-0015); UNAUDITED). (1) Key handles only: a
KEM-unwrapped key, a derived key, an Argon2id output stay in `ua-rs` behind handles of one usage each (`Derive`, `Data`,
`KeyWrap`, refused for any other use) without `Clone`, `Debug` or a byte accessor, scoped to their app core and released
by `destroy` or at the seed's lock; wrap, unwrap, HKDF, HMAC, Argon2id, AEAD and key sealing (under a key-wrap constant no
data seal produces) run in `ua-rs` on them; the only bytes that leave are plaintexts the app core asks to decrypt for the
user; the app root key and every key derived from it never leave, by any path: `seal_key` and every KEM wrap (`kem_wrap`,
`kem_wrap_to_key`, their vectors twins, `pqchat_wrap`) refuse them (`AppKeyRooted`; owner ruling A-3, 2026-11-23,
"Restrict (1) only", BUILT, review T26 A-3 (b), `the_app_root_and_its_derivations_are_never_sealed_out`,
`the_app_root_and_its_derivations_are_never_kem_wrapped`, `the_app_root_never_leaves_by_a_kem_wrap`): sealed under a key
the caller can compute, or wrapped to a KEM key it chose, the root would leave as bytes; the wraps a format pins
seal drawn keys and keys derived from them (PqVault's `keyWrap` of an earlier epoch key, [pqvault spec §6.x
`sealedInfo.prev`](../superpowers/specs/2026-11-17-pqvault.md), VC24; its `file` item's key under `kFile`, the same spec's
item types), so none is refused. The limit kept by the same ruling: `kem_wrap_to_key` wraps a **drawn** key (an epoch, vault or file
key, or a key derived from one) towards a KEM public key the app core chose (an offline recipient not yet on chain), so an
app core can export such a key to a key pair of its own; never the root or a key derived from it; labels stay under the core's own declared prefixes, no two cores' prefixes overlapping. Scoping avoids collisions; it
does not isolate: an app holding the user's unlocked seed set acts for that UA in every app namespace, so only reviewed app
cores are linked. (2) The app signing call takes typed data, never a digest, and signs only a portable record under
`appPurpose(appId)` whose domain is exactly `name, version, salt` with `salt = appId`, or a chain-bound record under the
app's own purpose with the chain profile's `chainId` and the app's `verifyingContract`; it refuses by name every `UAKinds`
purpose constant (the guard on the chain-bound path) and every domain of a SCaaS contract or of the registry (by name, by
address, by chain), each refusal tested with a positive control and a mutant. Reads of ciphertexts the app core decrypts are decryption reads under
[CLI-SDK-0010](#CLI-SDK-0010); writes are operations under [CLI-SDK-0008](#CLI-SDK-0008). Design: spec §12.

Built additions (pqchat-core T1, 2026-11-21; BUILT, UNAUDITED): `read_app(chain, contract, entry, args)` reads a
`view` or `pure` entry of any contract by its JSON ABI item and named arguments at the chain profile's final block and answers
named JSON (outputs and tuple components by name, integers as decimal strings, bytes and addresses as `0x` hex), bounded
(entry 64 KiB, arguments 128 KiB, answer 1 MiB, output types nesting at most 16 levels: `Argument`), as a read that feeds a
decryption by default (`read_app`; `read_app_plain` for a read that never feeds one, T26 B-17); `read_app_agreed`, the same
read as an agreed read (CLI-RPC-0005) whatever the chain's list policy, an app core's explicit option, also a read that feeds a
decryption (CTR-CHAT-0023 (d), owner 2026-11-23; `src/app_core/agreed.rs`, BUILT on `pqchat-sigs`). `code_hash_app(chain, contract, agreed)` is the keccak-256 of
a contract's runtime code at the chain profile's final block (scaas-rpc `code_at`, `eth_getCode`), a read that feeds a decryption,
agreed on the option as `read_app_agreed`: an app core's check of a contract its release data pins by code hash
(pqchat-core's `PqChatStore`, spec 2026-11-21-avax-polkadot-arweave §5.5 C4; controller call 2026-11-28; BUILT on
`pqchat-chainstore`, test `tests/app_core.rs` `code_hash_app_is_a_trusted_code_read`, which also holds the read to the final
block's hash with the head past it and refuses code above the app reads' 1 MiB answer bound, `Argument`). `chain_pair(chain)` is
the chain profile's `(chain id, chain_uid)` (from 2026-12-02, BUILT, `chain_uid` alone names the chain, [NET-ALL-0022](../networks/README.md#NET-ALL-0022); the pair stays the API's shape), the pair its node list checks every endpoint against (CLI-RPC-0003), read from the
chain profile alone (`ChainUnknown` for no such chain profile), so an app core names a chain by it without a copy of its own
(pqchat-core's `chain` and `chainstore` entries; review chainstore D-1, R-8, R-9, BUILT on `chainstore-fixes`, the same test). `read_app_agreed_named`
is that agreed read over the chain's named endpoints only (scaas-rpc `read_at_block_agreed_named`: at least 3 named, else
`AgreementNeedsThree`), the read the TreeKEM ruling 13 asks for; `read_app_latest` is `read_app` at the latest block instead of
the final one, for what a sender already landed (C37); both BUILT, UNAUDITED (the TreeKEM T4-T9 review's D-4, D-14). PqChat's key entries
(`pqchat_*`, feature `pqchat-records`) are thin calls of `ua-rs`
`pqchat_keys` on the scope's handles, only in a scope that declared `scaas/pqchat/v1/` (`AppLabelRefused`); the signing ones
take the sender, creator or author from the account and never a digest or a ciphertext of the caller's. PqChat's record
entries (`prepare_pqchat_*`, `prepare_pqchat_card`) also work only in that scope (T26 A-9); they take the record's signer field as
given, and the contract refuses a record whose signer is not that field. Every PqChat signature but S5's is prepared, then
signed (T26 A-5, decisions (125), (135)): `prepare_pqchat_*`, `prepare_pqchat_card`, `pqchat_prepare_session` / `_epoch`
return the review and the typed digest (`PqChatPrepared`, `PqCardPrepared`), and nothing is signed until their `sign()`;
`pqchat_seal_message` (S5) signs without a per-signature review (CLI-PQC-0004). The feature
`vectors` (bit 28) adds test-only entries (key bytes in and out, fixed randomness): a release build refuses it
(`compile_error!`), `scripts/check_test_features.py` keeps it out of every shipped artifact and the bind-gen check out of
every binding. It runs alone, in its own test (`--test pqchat_keys`): a `vectors` build of `ua-rs` refuses key handles until
a test unlocks them (no-decryption-oracle §4.8), so the whole suite runs without it and clippy builds it. Four
pure PqChat hashes join them (pqchat-core T3 to T5, 2026-11-22; BUILT, UNAUDITED): `pqchat_wrap_hash` (V2's `hashStruct(Wrap)` of a
wrap read from state, checked by the app core against `wrapHashes[i]` before it enters a decapsulation),
`pqchat_message_id` (a received message's `typed(PqChatMessage)`, its dedupe id), `pqchat_session_id` and
`pqchat_epoch_id` (S4: the ids the wraps' AAD binds, before signing); no key, no network. `SecretBytes` is re-exported so
an app core holds its plaintexts without a `scaas-ua` dependency of its own.
Three more `vectors` entries are pqchat-core T11's hostile harness (2026-11-23; BUILT, UNAUDITED), each sealing what an
honest client never seals: `pqchat_vectors_envelope` (the envelope of a record and a signature given apart, such as a
record signed through the generic `prepare_pqchat_message` by a UA other than its sender), `pqchat_vectors_seal_padded` (S5 from
a given padded plaintext: a non-zero fill stays) and `pqchat_vectors_seal_info_raw` (a `sealedInfo` of a given plaintext,
neither canonicalised nor padded); `tests/pqchat_keys.rs` `hostile_seals_for_the_e2e` reproduces the `envelope` and
`sealedInfo` rows through them and shows K5 and the content check refuse the hostile forms.
The signed contact card (UA-7 §14 O7, owner 2026-11-22; BUILT, UNAUDITED): `prepare_pqchat_card(account, kem_version,
matrix_id)`, then `sign()`, signs `PqChatCard(bytes32 ua, uint64 kemVersion, string matrixId)` in `DS_C` under `PURPOSE_PQCHAT`, the UA from
the account, the Matrix id empty or well formed (`Argument`); `verify_pqchat_card(chain, ua, card, sig)` is V1's check of a
card for `ua` (its `ua` that UA, its Matrix id well formed, the signature the UA's on the registry's records read at the final
block as a read that feeds a decryption), `false` with no detail. Rows: `smartcontracts/vectors/pqchat/cards.json`.
`prepare_app_record` and `verify_app_record` refuse a scope of PqChat's app id `keccak256("scaas.pqchat.v1")` on both paths
(`AppPurposeRefused`: its `appPurpose` is in `ua-rs`'s generated SCaaS list, owner 2026-11-23; BUILT, UNAUDITED); PqChat's
named entries, the card calls and `seal_for_arweave` under its scope still sign.
`argon2id_passphrase` (PqVault V9, 2026-11-21; BUILT, UNAUDITED) is `argon2id` of a typed passphrase after RFC 8265's
OpaqueString (every non-ASCII space to U+0020, then NFC; empty, a control character or bytes that are not UTF-8: `Argument`), so
a composed and a decomposed form of one passphrase give one key; the normalisation runs in `ua-rs`. PqVault's V1 vectors
(`smartcontracts/vectors/pqvault/`) run through this surface only (BUILT, UNAUDITED; `tests/app_core_vault_rows.rs` under
`vectors`, `tests/app_core_vault_records.rs` in the main suite: typed digests in both domains, both signing paths,
the verification); what they leave out: the 2026-11-21 Changes of [CLI-PQV-0012](pqvault-core.md#CLI-PQV-0012) in decisions.md.
PqVault's records are signed and verified by `prepare_pqvault_record` and `verify_pqvault_record` (owner 2026-11-22,
[CLI-PQV-0013](../decisions/CLI-PQV-0013.md); BUILT, UNAUDITED): thin calls of `ua-rs`'s `wallet::pqvault` with the generic
calls' chain profile checks, accepting PqVault's domains `DS_V` / `DS_B` and its seven structs only; `prepare_app_record` and
`verify_app_record` refuse every PqVault record (its domain name, its app id, its purpose `P_V`). `prepare_pqvault_record`
signs as an `msig` too (`KeyRef::Msig`; owner 2026-11-22, [CLI-PQV-0015](../decisions/CLI-PQV-0015.md); BUILT, UNAUDITED):
the `msig`'s records read as the generic `msig` path reads them, local key slots only, `ua-rs`'s `pqvault::sign_msig`;
`AppSigned.members` carries the slots; an `msig` signer's records chain is the explicit `records` argument (required on the
portable path). One key handle twice in one app-core call is `Argument`, before any lock (CLI-SDK-0033's Change of
2026-11-22). `AppCore::generate_passphrase` gives 6 BIP-39 words drawn in `ua-rs`; the generic
KEM key rotation is `Account::prepare_set_kem_key` (`setKemKey` at a version ≥ 1, checked by `ua-rs`'s `check_kem_record`
first). Same entry: BUILT, UNAUDITED.

**Sign after confirm** (owner 2026-11-27): an app core builds the typed record and its quote for the review and calls the
SDK's signing entry only on the user's confirm; a review left makes no signing call: [CLI-SDK-0036](../decisions/CLI-SDK-0036.md).
The quote before the signature is `AppCore::quote_app_call(chain, contract, entry, args, payer, signer)` (BUILT, UNAUDITED;
the payer checked first, an app row's `per_item` counting the one argument array of its name, the record's `sig` not
counted, [CLI-PQV-0017](../decisions/CLI-PQV-0017.md) (7)):
`prepare_app_call`'s review and contract checks over the arguments with the record's `UASig` empty, and the payer's quote from
the gas tables alone, never a simulation: the base row `(entry's name, "app_<class>", not fresh)`, `<class>` the contract's
factory class as the chain profile's factory records it (`infoOf`; wave-2 review B-3: an app row is keyed by the contract's
class, never by the entry's name alone; a contract of no recorded class has no row), and the signer kind's verify row (its
`sig_bytes` at the calldata price) on the chain's verify path (review X-1: for each ML-DSA kind the SDK reads the registry's
`verifierOf(kind)` and its `PRECOMPILE()`, cached when any one names none (re-review X-3); without a registry to read,
cached (re-review B-2); where none is named the check runs on the registry's cached path and only a `cache`
row answers from a module or the reference table, which has one for each of the three kinds (ARCH-POS-0018), its rows of no path
assuming the precompile; the chain profile's own row of the path
read answers first, then its row of no path, as measured, never its row of the other path; a failed read counts as the cached path), the transaction row with the unsigned calldata, in the lookup order
chain → module → reference, with the margin; `AppQuote.quote` none (unquoted) without the rows, or for a count above the rows'
measured counts (review C-1). `review_app_call(chain, contract, entry, args, payer)` is its review and contract checks with
no row read, `quote` none: for a call the rows do not describe (review B-3-open: a PqChat tree session's `createSession`,
whose flat rows would quote and refuse it; BUILT, `app_rows_follow_the_class_the_counts_and_the_verify_path` (4)). `prepare_app_call_measured(chain, contract, entry, args, payer, regular, state)` prepares the call as
`prepare_app_call` does, quoted from a measured figure the app holds instead of the table's rows (a PqChat tree session's
creation and its pieces, the release data's tree rows; owner 2026-12-01, [CLI-PQC-0032](../decisions/CLI-PQC-0032.md)'s Change):
the gas limit the larger of the estimate and (regular + state) × 1.05, the regular bound `regular` plus the estimate's excess
over that figure, the source `App` (BUILT, `prepare_app_call_takes_the_rows_regular_bound`). It is no transaction: the signed record's call is still
`prepare_app_call(chain, contract, entry, args, payer, signer)`'s, whose simulation follows the signature; with `signer` (the
record's key, where the caller holds it) and the same rows its gas limit is the larger of the estimate and the rows' figure
and its regular bound the rows' plus the estimate's excess over their figure, the base then named `Estimate` (review B-1:
gas the rows do not describe is of unknown kind; a registry write's quote and step take the same rule) (controller call
2026-11-30, owner: no; BUILT, `tests/app_core.rs` `prepare_app_call_takes_the_rows_regular_bound`,
`app_rows_follow_the_class_the_counts_and_the_verify_path`), else the estimate, whole. The reference table's app rows (kind
`app_3`, PqChat): `createSession` of a flat session counted by its members and, apart, by the wraps it carries (a base row's
second count `item_also` / `per_item_also`, item `wraps`; review B-2: a split creation sends fewer wraps than members),
measured at 2 to 64 members with one wrap and at 1 to 64 wraps with 64 members and never past them (a flat session on a chain
with a per-transaction cap holds at most 64 member keys: above them no row, the estimate held whole, `GasAboveTxCap`,
[CLI-PQC-0032](../decisions/CLI-PQC-0032.md)), its intercept over seven points of the
diagonal too ((2, 2), (8, 8), (16, 16), (24, 24), (32, 32), (48, 48), (64, 64), each with no member indexed yet; re-review B-5:
2,612,000, was 2,266,000; third re-review B-2: 3,608,000, the fresh diagonal steeper than the two lines from 32 on; fourth re-review X-1: 3,657,000,
re-measured after the merge of dev, whose PqChat changes moved every flat creation; then 2,259,000 and 439,023 a member, were 3,657,000
and 410,950, once the points of the two lines too were measured with no member indexed: with the members indexed the row was up to
318,949 gas under a first creation of 64 members with few wraps)
(`smartcontracts/evm/test/pqchat/PqChatSdkGas.t.sol`); `rekey` of a flat session counted the same way, derived from
forge's pinned rekey rows (`test/pqchat/PqChatGas.t.sol`, the input list's `derived`: no new measurement; owner 2026-12-01,
the fourth re-review's C-2, option (a)): all its regular on the member keys (146,000 + 129,087 a key; a wrap adds none, as a
rekey carrying fewer wraps costs no more regular than one carrying all; a plain rekey (the same UAs): an admin rekey that adds a UA also indexes it (up to two new slots, 195,840 state a UA), which no pinned point covers, so such a rekey may pass the row by that much; the 50 % margin and the estimate check (B-1) carry it, nothing lands under-funded (the fifth re-review's B-1)), a wrap's state the smallest per-wrap slope
measured (`addWraps`', 2,680,560), held to 64 member keys past the 20 measured (BUILT, `op::gas`
`rekey_quote_takes_the_rows_regular_part`); a tree creation has no row in the gas table (pqchat-core quotes it from the chain's tree rows, `prepare_app_call_measured`, else by its estimate);
`storeMessage` is priced by its envelope's bytes, their regular gas apart from the state they are kept in ([its row and the rule
for bytes kept in state](#gas-bytes-kept), BUILT), and every other PqChat entry comes with round `gas-8037`.
`AppCore::quote_app_class_calls(chain, entry, args, payer)` (BUILT, UNAUDITED; `tests/app_core.rs`
`a_class_call_is_quoted_without_its_contract`) prices calls of the scope's own class before there is a contract to name, the
SDK's half of [the cost of a message](pqchat-core.md#message-cost): each of `args` its quote from the class's rows, or
`GasUnquoted` (no row, or a chain whose `l1_fee` is `linea`, where a send's fees come from an estimate of the call itself),
`GasCountUnknown`, `GasAboveTxCap` or `FeeAboveCap` in its place; one read of the chain's block and fees for all of
them, none where no call has a figure, and no request that names a contract. A decrypting operation's local quote and the payer's
check of a hidden pool deposit's step 2 do give a figure on a chain whose `l1_fee` is `linea`,
[by the chain's own fee parameters](#linea-local-quote). `AppCore::seal` wipes the plaintext it is given.

<a id="linea-local-quote"></a>**A decrypting operation's quote on a chain whose `l1_fee` is `linea`: priced on the device
from the chain's own fee parameters, and never silently below what is sent** (controller call 2027-01-01; owner: no, the
owner may override; BUILT on branch `linea-quote`, UNAUDITED; [CLI-SDK-0030](../decisions/CLI-SDK-0030.md), Change of 2027-01-01).
Before it `with_l1_local` (`src/op/quote.rs`) took `L1Fee::Linea` as no raise, so the figure a person confirms for a Zether
or a PQZ balance debit, and the payer's check before a hidden deposit's own-account step 2
(`src/confidential/pqz_pool/hidden.rs`), were too low there; what was sent was right, since `submit` asks
`linea_estimateGas` over the signed call. `GasUnquoted` is no answer here: it would end the self-relay of these operations
on such a chain, and [CLI-SDK-0033](../decisions/CLI-SDK-0033.md) and
[ARCH-POS-0018](../decisions/ARCH-POS-0018.md) disable nothing. The rule is one for every decrypting operation of
Zether and of PQZ, and for that payer's check:

1. **What the chain says.** Linea's priority fee per gas is
   `MINIMUM_MARGIN × (variable_cost × compressed size of the transaction in bytes ÷ gas used + fixed_cost)`, with
   `variable_cost` and `fixed_cost` in the previous block's `extraData` and a margin of 1.2 in `linea_estimateGas`
   ([Linea, gas fees](https://docs.linea.build/network/how-to/gas-fees)). The fee follows the **compressed** size, so the
   content of the calldata and not only its length; `linea_estimateGas` takes its gas limit from the estimate of the call
   ([Linea, `linea_estimateGas`](https://docs.linea.build/reference/apis/linea-api/linea-estimategas)), and the SDK
   already asks it over the call itself because a call that reverts is refused.
2. **The inputs.** The quote's inputs, read before the facade decrypts and the same whatever the decryption gives, gain
   the two costs of the newest block's `extraData`: one read of a block header, which names no account, no contract and
   no length. Nothing is decrypted for the figure, and no byte that depends on a ciphertext or a balance leaves the device
   ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md)): the endpoint learns less than from the call sent later.
3. **The figure.** The priority fee per gas is the larger of the chain's own and
   `1.2 × (variable_cost × C ÷ G + fixed_cost)`, rounded up, and the maximum fee per gas rises by as much. `C` is the
   bound of the size the chain prices: `ceil(8 × (n + 3) ÷ 254) × 32`, with `n` = 20 (the sender) + the length in
   bytes of the **unsigned** transaction. The chain compresses the sender and the transaction as encoded for signing, so
   the signature is no part of it; where the result is longer than the input it takes the input plus a header of 3
   bytes; and it packs the result into field elements of 254 bits, 32 bytes each, so bytes that do not compress, which
   a proof nearly is, are priced about 0.8 % above their length (`TxEncodingUtils.encodeForCompressor`,
   `BlobMaker.RawCompressedSize`, `Consensys/linea-monorepo` at `1fb70497e0e4`). The signed length is therefore no bound. `G` is the
   operation's counted gas without the margin. The maximum cost is then the gas limit times that fee, held to the caps
   (`FeeAboveCap`). **Above the compressor's input limit**, `n` over 262,144 bytes, the chain prices nothing: the
   operation is refused by name before any quote, as a transaction above a limit of the chain, with no figure.
   **The sequencer's two checks.** The sequencer holds a transaction to the same formula twice, by its gas limit before
   it runs and by the gas it used after (`ProfitableTransactionSelector`), with a margin that is the operator's setting,
   1.0 by default; the estimate divides by its own gas estimate with 1.2 on the live chain. The local figure passes the
   first check always, since the gas limit is not below `G`. It passes the second while the gas used is at least `G`
   times the sequencer's margin over 1.2 in the data term. An operation that uses less is not covered by the local
   figure: what is sent is the estimate of point 4, which divides by the use it estimates, and a fee that still
   fails the second check means the transaction is not included and nothing is charged; the row stays `sent` and its
   `resend` asks again.
4. **Never below what is sent, for every send on such a chain.** This point holds for every operation the SDK sends
   itself on a chain whose `l1_fee` is `linea`, decrypting or not: no raise above the confirmed maximum cost without a
   new confirmation. At `submit` the fees of `linea_estimateGas` over the signed call are taken as they are while the
   maximum cost they give is at or below the one the person confirmed. Above it nothing is sent: the operation answers
   a named refusal that carries the new quote, and is sent only after the person confirms that one. This also covers an
   operation that uses less gas than `G`, whose fee per gas is then higher than the local figure. The built place that
   changes is the `Linea` arm of `with_l1_by` in `src/op/quote.rs`, which `signed_quote` reaches at `submit` and at a
   self-relay `resend`: before, it raised both fee fields to the estimate's, held by the caps alone (`FeeAboveCap`).
5. **What the endpoint holds when the person declines the new quote.** The estimate of point 4 runs after the first
   confirmation, as every simulation does, and carries the signed call. Two cases, by what the call is to somebody else:
   - **A call that carries a subject's signed `mtx`** (any key kind whose gas another account pays): whoever holds the
     calldata can send it from an account of its own. A decline is then never reported as "not sent": the operation
     is kept as a row that holds its lane's nonce (`Row::holds_nonce`, `src/op/state.rs`; the state a self-relay whose
     simulation was refused already has, written and never broadcast by the SDK), shown as one that may still land,
     until the chain uses its nonce or its deadline passes. Meanwhile nothing of the same intent is built beside it:
     a prepare on that lane is `LaneCommitted`, and a payment's own rule (`PayIdPaid`, `warning.live`) names it. No new
     state is needed.
   - **A call that is of use to its sender alone** (the contract takes `msg.sender` as the account, no signed request
     in the calldata): nobody else can make it. It is treated as not sent, and the payer's nonce is given back as after
     a refused simulation.
6. **A header the SDK cannot read.** The layout is: a version byte of value 1, then the fixed cost, the variable cost
   and the chain's gas price, 4 bytes each, big-endian, in units of 1,000 wei, and zero bytes for the rest
   (`LineaExtraDataHandler`, `Consensys/linea-monorepo` at `1fb70497e0e4`). Another version byte, a shorter field, or a byte of
   the rest that is not zero gives no local figure, never a guess. The operation is still offered: its review says in
   words that the fee is known only once the proof is made, and point 4's second confirmation is then always asked,
   with the chain's figure.

*What was open, and how it closed* (read in Linea's source at the commit named, by this text's writer for the layout,
the compressor's input, the header, the packing, the input limit and the two checks; on the live chain by the code
task, read only, not by this text): (a) the layout of `extraData` is point 6's; (b) the signed length is **not** a bound
of the priced size, and point 3's `C` is: it equalled the chain's answer at five sizes of random bytes from 1,000 to
100,000; (c) the estimate divides by its own gas estimate, the sequencer by the limit and then by the use. Still open:
that the chain's own documentation says nowhere that `linea_estimateGas` refuses a call that reverts (the code's note in
`src/op/quote.rs` says it), and that the margins are settings of the chain's operator, so 1.2 and 1.0 are what was
read, not a promise.

*Why this one.* A public probe of filler bytes does not work on this chain: `linea_estimateGas` runs the call, so
filler bytes sent to the token revert, and sent to another address they are divided by another gas figure; and since the
fee follows the compressed size, the answer for filler bytes is not the answer for a proof. A ceiling the person confirms
alone tells nothing about the cost, while pricing the chain's own bound of the size (point 3) with its own two parameters is an upper bound of
the data term, sends nothing, and leaves the ceiling's role to point 4.

*As built.* The refusal is `QuoteRaised`. `Op::submit` has written the row by then and answers its id, as it does where an
`OFFCHAIN` verdict is missing: the state is `InFlight { SimRefused }`, `Op::refusal` the code and `Op::raised_quote` the new quote,
which the person confirms by `Op::resend`; nothing else sends the row, and that one is signed at the payer's nonce as it then is. A row
that one account of the user's sent, and whose cost is raised for another, keeps the first one's transaction: it is resent as before, and
the first account signs no second one. `create_public_wraps` quotes and signs in one call and asks no confirmed maximum. `Op::resend` above its quote and
`Op::register_bls_multi`, which writes no row, answer the error `QuoteRaised` with the new quote in it. Under point 6 the quote's
`max_cost` is empty and the review has the line `warning.networkFee`. An input above the compressor's limit is `GasAboveTxCap`.

*Code places:* `src/op/quote.rs` (`QuoteInputs` and `quote_inputs` for the two costs, `with_l1_local` for
point 3, `with_l1_by`, `signed_quote` and the `submit` above it for point 4, `src/op/state.rs` for point 5), `src/confidential/pqz_pool/hidden.rs` (the payer's
check, through the same inputs), `clients/scaas-rpc/src/evm.rs` (the header read, beside `linea_fees`), the fake chain of
`tests/common/fake_chain.rs`. *Tests (required), each with its control:* the quote of a Zether debit and of a PQZ debit
on a `linea` chain profile has the figure of point 3 for a given `extraData`, and a recorder sees no
`linea_estimateGas` and no request after the inputs (control: the same operation with no `l1_fee` shows the chain's
own fees); the figure grows with the calldata's length and not with its content (control: equal lengths, equal figures);
the payer's check refuses `FeeAboveCap` a step 2 whose raised cost is above the cap and whose cost without the raise
is below it (control: the cap one unit higher passes); a `submit` whose estimate is at or below the confirmed cost
sends with the estimate's fees (control), one unit above sends nothing, makes no broadcast request and answers the new
quote, for a decrypting operation and for one that decrypts nothing; a declined new quote of a relayed subject's `mtx`
leaves a row that holds its lane's nonce, a prepare beside it is `LaneCommitted`, and it ends when its nonce is used
or its deadline passes (control: a declined call of the sender's own account leaves no such row and its payer nonce
is taken by the next quote); an `extraData` of another layout gives the words of point 5 and no number; against the formula of point 1 over
calldata of every compressed size from 0 to its length plus the header, packed as the chain packs it, and a gas
used of `G`, the local figure is never the lower one, and it equals the chain's own size for bytes that do not
compress at the five sizes read on the live chain (kept as fixed pairs of length and size; control: the signed length in
`C`'s place is below them); an input of 262,144 bytes is quoted and one byte more is refused by name with no figure;
an `extraData` with another version byte, and one with a non-zero rest, give no number.
*Mutants:* the declined `mtx` reported as not sent; the raise dropped; the margin 1.0; the signed length taken as `C`; the packing into 254-bit elements left out; the 3 bytes of the header left out; the sender's 20 bytes left out; a non-zero rest of `extraData` accepted; an unknown version byte read as version 1; an input above 262,144 bytes quoted; the comparison of point 4 dropped, and turned
to "above or equal"; the chain's own fee taken where the local one is larger.
`pqvault-core` and `pqchat-core` BUILT, UNAUDITED ([CLI-PQC-0021](pqchat-core.md#CLI-PQC-0021)).
A signed record's call of the app's own contract may go relayed (owner 2026-11-27, [CLI-PQC-0018](../decisions/CLI-PQC-0018.md) F3;
BUILT, UNAUDITED): `AppCore::relay_app_call(chain, kind, contract, entry, args)` checks `entry` and `args` as `prepare_app_call`
does (`Argument`, `AppDomainRefused`), takes `kind` `pqchat` only (the one app kind door A takes), writes every `int8` as a JSON
number (the job API's form; every other value as given: a caller passes the job API's forms) and posts `{chain, op: {entry,
contract: kind, token: contract, args, validUntil}}` to every gateway the chain profile keeps (`POST /v1/op`,
[NODE-GW-0009](../node/gateway.md#NODE-GW-0009)); `validUntil` is now plus the chain profile's validity window, a job field the record
does not sign; nothing is simulated here (the gateway simulates). `AppRelay { queued, refused, unreachable }`: whether a gateway
queued it (a queue is no landing), each refusal as its code and detail (a revert the simulation named, an operator's limit),
and the gateways unreachable; a chain profile with no gateway is `SubmitPathNone`. No row is kept: the signed record is the
caller's. `pqchat_entry_hash(PqTopicEntry)` and `pqchat_edit_hash(PqTopicEdit)` give the typed digest a topic `ref` pins
(G5, [CTR-CHAT-0031](../contracts/pqchat.md#CTR-CHAT-0031)); no key.

<a id="pq-kind-path"></a>**A chain may put its PQ verify kinds on different paths** (owner 2026-12-21,
[ARCH-POS-0044](../decisions/ARCH-POS-0044.md)'s Change of that day; BUILT on branch `pq-kind-path`, `b97546413`
(`op::gas::tests::mldsa_path_per_kind`, `falcon_path_per_kind`,
`solidity_path_parses_only_as_a_verifier_path`, `op::tests::pq_verify_path_is_read_per_kind`,
`precompiled_for_reads_the_signer_and_the_attached_kind`, `tests/evm_chain_profiles.rs`'s
`a_declared_path_is_not_read_from_the_profile`); UNAUDITED;
[spec](../superpowers/specs/2026-12-21-pq-kind-path.md) §5 and §7). The SDK takes no path from a chain profile: it
reads each kind's path from the deployed registry (`verifierOf(kind)`, then `PRECOMPILE()`: the read of review X-1
in the quote's paragraph above), and a chain's own gas rows are measured on the paths that chain declares
([evm.md](../networks/evm.md#pq-paths)). The read becomes per kind, for all five kinds: on a chain where one ML-DSA
kind is on the precompile and another on the cache, each signer is quoted from the row of its own kind's path, also
within one operation; a Falcon kind's verifier is read the same way and a Falcon row carries its path, `precompile`
or `solidity` (a row without a path is a `solidity` row). A kind whose read fails, does not decode or has no registry
is taken on its software path, the safe side. A Falcon kind on a precompile takes its `precompile` row where one
answers the quote, else its `solidity` row (`gas.rs`'s `verify_row`); of several matching rows of no registry
the dearest, never the first in file order (review S-1). That fall-back is safe only while the
precompile costs no more than the Solidity row, 2,356,000 (`fndsa512`) and 4,825,000 (`fndsa1024`) with margin; a
precompile may cost up to the kind's cap, 2,500,000 and 5,250,000, and one priced in that band is under-quoted (a
self-relay runs out of gas: gas lost, nothing else). No listed chain is in that band; a chain that is gets its
measured `precompile` row (the spec's KP-14). Among the chain's own rows of a kind of two paths (P-256, ML-DSA, Falcon) the row
of the path read answers first (`precompile`; `cache` for ML-DSA, `solidity` for the others), then a row of no path; a row of the
other path never answers and does not keep the tables' rows from answering
(`op::gas::tests::a_chains_own_row_answers_on_the_path_read`). The reads are sequential: an attached signature of unknown kind reads all seven kinds,
two `eth_call`s each, at the quote, `signed_quote` and `requoted` alike; bounded, slow only on a remote node
(review S-5). **A P-256 kind** (`webauthn-p256`, `p256`) is read the same way: its verifier runs P256VERIFY (0x100) where the chain
had it when the verifier was deployed, else OpenZeppelin's Solidity check, and its `PRECOMPILE()` answers which as a `bool`. The word 1
is the precompile; any other answer, a failed read or no registry is Solidity, the dearer side. The SDK never asks 0x100 itself: a
verifier deployed on a chain that gains it later still runs Solidity, and is quoted so. On Solidity the quote takes the kind's
`solidity` row, never the reference table's row of no path (BUILT, UNAUDITED, `line::precompiled`;
`op::tests::pq_verify_path_is_read_per_kind`, `a_p256_quote_reads_the_verifiers_own_path`, `op::gas::tests::a_p256_check_without_its_precompile_is_quoted_by_its_solidity_row`). A
WebAuthn assertion of ua-rs's longest size whose client data is mostly origin is above the kind's cap of 400,000 on Solidity: the
registry refuses it there, and the row stands at the cap. A base row that holds the kind's own check (`register` and
`registerWebAuthn` of the two kinds, their payment KEM entries and `setPaymentKemKey`) has a second one, `<kind>-solidity`, chosen by the
same answer, as is the registration that stands for a slot's check of a kind without a verify row
(`a_slot_without_a_verify_row_by_its_registration`). ML-DSA-87's base rows (`setKemKey` and `cacheExpandedKey` too) have `<kind>-cache`,
where its verifier names no precompile: there a registration with a payment KEM entry, 17,680,457 regular gas with one and 26,530,314
with two, does not fit a cap of 2^24, so the review takes the entries out of it, each a `setPaymentKemKey` of its own. ML-DSA-44's and -65's one row is
the cached path's, the dearer (`account::register::tests::a_registrys_own_check_is_quoted_by_its_verifiers_path`). A `resend` by the holder's own
account quotes a taxed payment by the figure of its first quote, the sum of its rows or its form's row, which the operation's row
keeps (`a_taxed_payments_resend_keeps_its_own_figure`, `ztax_resend_keeps_its_own_figure`). Before this round one
answer covered every ML-DSA kind of an operation, and a Falcon row was taken whatever the registry's verifier named. Zether needs nothing here: no EVM deploy target lacks
EIP-2537 ([NET-EVM-0006](../networks/evm.md#fork-live-gate)), so the chain profile gains no field, and a failed call
shows the contract's revert ([ARCH-POS-0046](../decisions/ARCH-POS-0046.md)).

<a id="CLI-SDK-0021"></a>**CLI-SDK-0021** — **`seal_for_arweave`, `upload_file`, `fetch_file` and `open_file` put an app core's
file on Arweave and read it back; the upload key signs only the item `ua-rs` built; the client keeps the signed bytes until
the item is settled; the free tier carries the smallest bucket, the operator payer the rest, and the client never holds an
operator credential** (owner 2026-11-21, [ARCH-POS-0019](../decisions/ARCH-POS-0019.md) Q4 (`ar://`) and Q5 (operator payer, free
tier, no credential in the client); the calls, the bucket split, settlement and the re-post schedule controller calls of
[ARCH-POS-0020](../decisions/ARCH-POS-0020.md), owner: no; BUILT in the SDK, as the "As built" line below states, its tests
against fake bundlers, gateways and payer; the node's payer ([NODE-SPN-0005](../node/sponsorship.md#NODE-SPN-0005)) SPECIFIED, nothing
built; UNAUDITED; design in the
[spec](../superpowers/specs/2026-11-21-avax-polkadot-arweave.md) part D). Beside the file seal calls of `pqchat-core`'s O9 (b):
`seal_for_arweave(app, file) -> ArweaveFile {url, ct_sha256, sha256, size, key, item}` runs in one `ua-rs` call: a fresh file key
handle, the frame and the object of [CLI-UAL-0065](ua-libraries.md#CLI-UAL-0065), `ctSha256` computed there, the upload key derived
and the item built, signed and verified ([CLI-UAL-0064](ua-libraries.md#CLI-UAL-0064)); `key` comes out as `seal_file` gives it
(PqChat: in the `file` content; PqVault: sealed under `kFile`), and `url` = `ar://<id>` is known before any upload.
`upload_file(app, item)` takes only an item `ua-rs` built (a kept item is reloaded by a parser that verifies its signature and
the no-tag shape) and posts it through `scaas-rpc` ([CLI-RPC-0014](scaas-rpc.md#CLI-RPC-0014)) to the release's bundler list, only on
the user's send; an object in the 2^16-B bucket goes on the free tier, best effort; a larger one, or a free-tier refusal, carries
`x-paid-by` with the operator payer's address after the node's payer ([NODE-SPN-0005](../node/sponsorship.md#NODE-SPN-0005)) approved
that upload address, and while no payer is configured that is `PayerUnavailable` (until the payer runs, objects above 2^16 B
serve tests only). **Settlement and re-posts.** The app core keeps the signed bytes until [CLI-RPC-0013](scaas-rpc.md#CLI-RPC-0013)
reports the item settled. If it is not settled, the SDK re-posts the same bytes (same id, never re-signed, never under another
key) at 24 h, 72 h and 7 days after the send, asking the payer for a new approval of the same upload address when a re-post is
refused for payment; this bounded schedule is the one exception to [CLI-RPC-0008](scaas-rpc.md#CLI-RPC-0008)'s "no automatic
re-send", allowed because the bytes and the id are the same. After the last re-post the file is `UploadUnsettled`, shown to the
user, who may re-post the same bytes by hand; the bytes are kept until settlement or the user's deletion. A PqVault item that
names an `ar://` object is written only after one gateway read of the object has passed the check. `fetch_file(app, url, size,
ct_sha256) -> FileObject` refuses a malformed `url`, and a `size` whose bucket is above the platform's cap, before any request;
reads through CLI-RPC-0013 with the exact length `bucket(size) + 16`, marked as feeding a decryption, with SHA-256 equal to
`ct_sha256` as the gateway's acceptance check. `open_file(app, object, key, size, sha256, ct_sha256) -> Plaintext` checks the
exact length and SHA-256 of the object against `ct_sha256` before any decryption, whoever fetched the bytes (pqchat-core T10b),
then the tag, the frame, the zero pad, `size` and `sha256` in `ua-rs` before any plaintext leaves it; a failure is `FileHashMismatch` (or the read's
error), shown on the device only, and nothing the client sends depends on it ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md)). It
runs on the user's action, or for the 2^16-B bucket automatically if the app allows it. The gateway and bundler lists are the
release's pinned data, with `named` entries from the operator or holder. The user is told, before the first upload, that the
object is public and permanent: a `redact` hides the message, never the object. The metadata cost is stated: the payer's
approvals and the receipt's `payer` link every funded upload key to the operator's payer address, and the bundler sees the
uploader's IP. **Three payment paths** (owner 2026-11-22, decisions CLI-SDK-0032; Arweave never depends on the node): the free
tier; the user's **self-pay** (Turbo credits from the user's own wallet, or a per-upload payment: the uploader's own item, a 402
`PaymentRequired`; the paying wallet links the user's upload keys at the bundler, and the client shows `SELF_PAY_NOTICE`); the
operator's payer (NODE-SPN-0005, optional, an operator convenience). **As built** (BUILT, UNAUDITED; feature `arweave`, without the
EVM part: `src/arweave.rs` `ArweaveFiles` (`upload_file`, `keep_up`, `fetch_file`), `ArweaveConfig` with `Payer::{None,
SelfPay, Operator}`; with `app-core`: `AppCore::seal_file`, `open_file` (every store) and `seal_for_arweave`; tests
`tests/arweave.rs`; decisions CLI-SDK-0033 (66)). PqChat's `file` content (pqchat-core T10b, owner 2026-11-22; feature
`pqchat-records`; [CLI-PQC-0002](pqchat-core.md#CLI-PQC-0002)): `pqchat_seal_file_message(account, k, pos,
header, fields_json, file_key)` seals a `file` content given without its key, the key entered from the `File` handle inside
`ua-rs`; `pqchat_open_file(content, object)` opens the object a received content names, its length and `ctSha256` checked
before any decryption, the key read inside `ua-rs` (BUILT, UNAUDITED; CLI `app-core pqchat-seal-file-message`, `app-core
pqchat-open-file`; tests `tests/pqchat_keys.rs`). The kept bytes are the app core's (`KeptUpload`); `keep_up(kept, now)` takes the
app's clock.

<a id="CLI-SDK-0034"></a>**CLI-SDK-0034** — **Before signing, the SDK checks that the target contract's registry generation knows every
derived UA the operation names** (owner 2026-11-24; SPECIFIED).
- **What is checked:** the signer, the receivers and the role holders, by `kindOf` on the registry in the target's env
  ([CTR-UA-0073](../contracts/accounts.md#CTR-UA-0073)).
- **An unknown UA is refused before signing,** with a named error that says which UA, which generation, and the way out:
  - when the kind exists in that generation, the UA registers there too, with the same bytes and the same id;
  - when it does not, the user uses another UA or a native address.
- **Wallets:** a wallet creating a UA registers it in the oldest generation still in use that supports its kind.
- **Built for a receiver** (Tasks 36a and 36c, UNAUDITED; `src/line.rs` `credited`, `src/op/receiver_tests.rs`, `tests/dex.rs`): every
  operation that credits a UA in the clear asks for it before it is signed, and asks what the contract's entry asks, no more. It asks the
  registry of the contract whose transfer credits the receiver (its `registry()`: that generation and the ones before it), which is the
  token the message names where the signed contract pays in another one's units: an unwrap's underlying, a mandate payment's token, an
  order's received token, a wrap order's wrapped token. A contract that names no registry knows no UA (`ReceiverUnregistered`).
  One list holds the entries; a test walks every typed operation and every entry of the SDK and fails on a receiver the list does not name.
  The signer and the role holders are not checked yet, and the error's way out is not named.

  | Entries | What is asked | Refused as |
  |---|---|---|
  | transfer, operator transfer, taxed payment, payee fee, mandate payment, relay fee, wrap order, trade order, liquidity order; the unshields' recipient and a pool withdraw's public one | a native id, or a registered UA of a kind that signs | `ReceiverUnregistered`, `ReceiverKindNotAccepted` |
  | wrap to a UA, unwrap to a UA, mint to a UA | a registered UA of a kind that signs; a native id is refused | the same |
  | Zether shield and wrap-shield | a registered UA of kind `0x0141` | the same |
  | PQZ shield and wrap-shield | a registered UA with a PQZ key the token reads (its proof, its length, its holder kind) | the same |

**QR payloads** (owner 2026-11-28; SPECIFIED, nothing built): the SDK depends on the format core of `scaas-qr` and offers its
QR calls (`Qr::receive`, `Qr::pay_request`, `Qr::sign_pay_request`, `Qr::from_hand_off`, `Qr::assemble`, `Qr::review_info`, the
review from an info part with its unverified rows marked; `Qr::readable_uri` and `Qr::eip681`, the two text exports); a scanned
`signed-op` is imported by `Op::import_signed` with its checks as built, confidential operations included once the QR crate is
built (owner 2026-11-28, the blob's JSON cap then 1 MiB, [CLI-QR-0005](../decisions/CLI-QR-0005.md)), and the confirm is only ever on
the assembled payload's review. Rules [CLI-QR-0001](../decisions/CLI-QR-0001.md) to
[CLI-QR-0008](../decisions/CLI-QR-0008.md); design in the [QR spec](../superpowers/specs/2026-11-28-qr-payloads.md).

## 8. Runtime, events, errors

<a id="CLI-SDK-0011"></a>**CLI-SDK-0011** — **The SDK is async on tokio and reports by subscription** (BUILT: plan T1, T14, `tests/history.rs`). The API is `async`;
the SDK adopts the app's tokio runtime or starts its own for a binding, and every exported async call runs its body on that runtime, so a
generator that polls from a foreign executor never runs I/O outside a reactor. Scrypt, Argon2id, proofs and slow key generation run off
the async workers, bounded (one at a time by default). A dropped call means: a read is abandoned, a store write completes or leaves the
old item, a submission completes to its written state. Events (seed locked and unlocked, keystore changes, mismatches and rollbacks,
abandoned hidden-set operations, operation states, balances, history items, dropped endpoints) go to each subscriber's bounded
queue; a slow subscriber gets `Lagged` with the count missed and re-reads state, and the SDK never waits for it. Watching is bounded per
poll. No event callback crosses a binding: the only interfaces an app implements are `SecureStore` and `Authenticator`, whose errors
include an unexpected-callback case, so a host exception never panics the SDK. A change of the SDK's state by another process is the event `StateChanged` (found by a cheap read of the state's revision on each poll, or at once where the store reports changes) (owner 2026-11-17).
History and watching are BUILT (plan T14; `clients/scaas-sdk/src/wallet/history.rs`, `src/watch.rs`, `tests/history.rs`): history
pages backwards from the chain profile's final block, one log window per request with both bounds, newest first, the account's operations
on the first page; `watch` takes only an account a keystore row names (a hidden set's account is never written, so no event or
cursor names it), reads at most `max_watch` (account, chain, token) triples per poll in turn, and keeps each triple's cursor in the
SDK's state; `StateChanged` and `state_rev` are built as stated.

<a id="CLI-SDK-0013"></a>**CLI-SDK-0013** — **Errors are named, stable codes; the layers below keep their names** (BUILT: plan T1, `src/error.rs`,
`tests/config.rs` `error_codes_are_names`). An error
answers `code()`, the variant's name, appended and never reused. `ua-rs`'s and `scaas-rpc`'s codes pass through by their own names (a
scaas-node refusal keeps its node `code`, [CLI-RPC-0010](scaas-rpc.md#CLI-RPC-0010)); `ua-rs`'s `Argument` is named per call where
scaas-app's contract has a name; no code name has two meanings across the layers. A name scaas-app's contract also uses means the same
thing in both (`VaultOpen`, `VaultParams`, `VaultVersion`, `VaultFormat`, `VaultIo`, `MnemonicInvalid`, `ChainUnknown`,
`EndpointScheme`, `EndpointAllFailed`, `EndpointNoMajority`, `AbiMismatch`, `Internal`). `BroadcastRejected` is not an error: it is the
code of a send outcome, never final ([CLI-RPC-0008](scaas-rpc.md#CLI-RPC-0008)). A node's `detail` text is untrusted: a UI shows a message
by `code`. The SDK's own names include `StoreConflict`, `KeystoreMismatch`, `KeystoreRollback`, `AccountUnverified`, `SeedUnknown`,
`SeedExists`, `AccountExists`, `LabelTaken`, `ConfirmationMissing`, `VaultPassphraseWeak`, `DerivationPassphraseShort`, `OriginSignature`,
`AuthenticatorRefused`, `ChainProfileMismatch`, `FeatureMissing`, `PreparedStale`, `PreparedUnknown`, `OpaqueCallRefused`, `FeeAboveCap`,
`GasAboveTxCap`, `GasUnquoted`, `QuoteRaised` (a self-relay on a Linea chain costs more than was confirmed, [its quote](#linea-local-quote)), `PayerDelegated`, `SubmitPathNone`, `VerdictRefused`, `RequestAuthDue`, `RequestAuthRefused`, `TxTypeRefused`, `RawDigestRefused`, `AppDomainRefused`,
`AppPurposeRefused`, `AppSaltMismatch`, `AppHandleForeign`, `AppLabelRefused`, `AppKeyUsage`, `AppArenaFull`, `KemKeyGone`,
`ReceiverUnregistered`, `ReceiverKindNotAccepted`, `RegistrationUaMismatch`, `RegistrationKindDisabled`, `RegistrationPopInvalid`,
`RegistrationKemMissing`, `RegistrationPqzKeyInUse`,
`NoFreeRelayer` (every gateway of the list was given an attempt of the pool withdraw that can still land, whatever it answered, ZAP-0060, PQP-0093; the PQZ pool's names the first block at which one is free again), `GasAboveBlockShare`, `RegistrationVerifyOnly` (the kind's home, `kindHome(kind)`, is another generation of the line), `UaUnregistered`
(no generation of the bound registry's line holds the UA), `PqzHomeNone` (no PQZ home on the walk), `LaneCommitted` (a confidential prepare
that an own operation past its commitment point keeps back, by its lane and nonce or by its account, [CLI-SDK-0010](#CLI-SDK-0010)), and for Arweave
(CLI-SDK-0021) `PayerUnavailable`, `PaymentRequired`, `UploadRejected`, `UploadUnsettled`, with `ArweaveItem`, `FileTooLarge` and
`FileHashMismatch` shared with `scaas-ua`
([CTR-UA-0065](../contracts/accounts.md#CTR-UA-0065), [off-chain readers](../contracts/accounts.md#off-chain-readers)). A
warning (`short_seed`, `imported_key`) comes beside a success, never as an error.

## 9. Bindings

<a id="CLI-SDK-0012"></a>**CLI-SDK-0012** — **Bindings are generated from the SDK's one API; an app links one Rust library** (owner
2026-11-11; generators and the C point controller calls; BUILT for Dart: `clients/scaas-sdk/bindings/dart`, generated
by `clients/scaas-sdk/runs/2026-11-17-scaas-sdk-gen.sh` with its drift check, plan T20, decisions CLI-SDK-0030; the sync C++ surface BUILT: `clients/scaas-sdk/bindings/cpp`, plan T20b; the C# binding BUILT over the async API, its spike having shown `uniffi-bindgen-cs` carrying async: `clients/scaas-sdk/bindings/cs`, plan T20c; the Python binding BUILT: `clients/scaas-sdk/bindings/python`, plan T20d; the Kotlin binding BUILT: `clients/scaas-sdk/bindings/kotlin`, plan T20e; the Swift binding BUILT: `clients/scaas-sdk/bindings/swift`, plan T20f; the JS / TS binding BUILT over wasm-bindgen: `clients/scaas-sdk/bindings/js`, plan T20g; the Java binding BUILT over the async API: `clients/scaas-sdk/bindings/java`, plan T20e2; the Go binding BUILT over the async API: `clients/scaas-sdk/bindings/go`, plan T20h; each language switched on and off in
`clients/scaas-sdk/bindings/langs`, decisions CLI-SDK-0033 (102)). The public Rust API is the binding surface: module objects
shared by reference, owned strings, byte vectors, integers, records and enums, string ids, no fixed-size arrays, lifetimes or generics,
secrets only as `SecretBytes`, every async call on the SDK's runtime. Generators: `flutter_rust_bridge` 2 for Dart and Flutter (the
two platform interfaces as one generated record of async closures); official UniFFI for Python, Kotlin and Swift over the async API;
`wasm-bindgen` for JS / TS in the browser over the async API; `uniffi-bindgen-go` for Go, `uniffi-bindgen-cs` for C# and `uniffi-bindgen-java` for Java
(fallback: a Java facade over the Kotlin binding) after a spike each (async if the generator carries it, else `sync-api`); all in this round (owner 2026-11-18). **C++ / Qt** (owner 2026-11-18, Q-B1 (b), after the spike showed `uniffi-bindgen-cpp`
refusing every async item): no C++ binding is generated from the SDK; Qt reaches it through the app's one library's own C ABI
(scaas-app's `app-core-rust`, cbindgen, as `app-matrix`), whose Rust side owns the one tokio runtime and returns each async call
through a completion callback that the Qt side posts to its GUI thread. **Third-party C++ apps, and every UniFFI generator without async** (owner 2026-11-18, (a′): C++, C#, maybe Go; Kotlin, Swift and
Python use the async API): a sync surface behind the feature `sync-api` (off by default), generated to C++ by UniFFI with
`uniffi-bindgen-cpp` (C# after its own generator spike): each exported async call has a `*_blocking` twin over the same
body (one macro, a test that none is missing), cancellation by an explicit cancel token, the platform interfaces sync, events
the same pull subscription. The SDK has no C ABI of its own in this round, and `ua-c` stays the signer's C surface. No binding is
written by hand per language, and no app-facing binding wraps `ua-rs` directly. No panic crosses the boundary (unwinding builds, every
call caught, a failed task `Internal`). An app links one Rust static library that holds the SDK and its app cores (scaas-app's
`app-core-rust`, [CLI-SDK-0019](#CLI-SDK-0019)); two Rust libraries in one process are not allowed. Each generated binding refuses, at load, a library
whose API version or feature bits differ from what it was generated against, or a test-only `vectors` build of `ua-rs`
(`AbiMismatch`), in Rust at the library's opening on every binding, FRB's `sdk_open` included (review T26 C-2,
`the_opening_runs_the_load_check`). `ua-rs`'s existing wrappers stay as they
are for clients that use the signer without the SDK ([the wallet surface](ua-libraries.md#the-wallet-surface-of-ua-rs-built)).

The JS binding follows [CLI-SDK-0002's browser custody rule](#pool-web-custody) for pool secrets (BUILT for both pools): the browser
package's one public entry is `bindings/js/web/index.js`, over wasm-bindgen's glue, which it does not expose.

**Rust-only calls** (BUILT; the list of `clients/scaas-sdk/tests/binding.rs`'s `rust_only`, each kept out of the UniFFI surface
and, where it says so, out of the FRB Dart surface by `frb_hint!(ignore)`): `Sdk::open`, `spawn`, `poll` and `close`,
`Wallet::native_sign`, `Vault::lock` and `lock_all`; until the bindings' wave-2 regeneration (user-profiles plan W7):
`Vault::import_key_locked`, `unlock_key`, `lock_key`, `lock_key_separately`, `Op::follow_imported`, `Op::resend_imported`, and
`Vault::imported_keys` (owner 2026-11-30, [CLI-TUI-0013](scaas-tui.md#CLI-TUI-0013); FRB-ignored too, UNAUDITED): a seed's
imported keys as rows, each its network, index, `locked` (key-locked and not open in this session) and its address while
open, no secret; the seed unlocked (`WalletLocked`); test `imported_keys_lists_the_locked_and_the_open`.

**In the browser** (owner 2026-11-27; PLANNED): scaas-app's web build and extension sign only through the SDK, a native EOA signs a
dApp's typed EIP-712 data only (never `eth_sign` or `personal_sign`), the provider sits in the top frame only, bridge mode to the
native app comes before a wasm key host, Firefox and Safari re-open from a session key in `storage.session`, and the passkey
residual of a `webauthn-p256` key under another extension's host permissions is an accepted risk:
[CLI-SDK-0037](../decisions/CLI-SDK-0037.md).

## 10. Chain profiles and native chains

<a id="CLI-SDK-0015"></a>**CLI-SDK-0015** — **Chain profiles are the app's pinned data; the chain is asked, never assumed** (BUILT: plan T1,
T11, T24, T40, `tests/config.rs`, `wallet.rs`, `evm_chain_profiles.rs`).
A chain profile names its chain key (`<chain>-mainnet`, `<chain>-testnet`, `scaas-testnet`), family, chain id, `chain_uid`
([NET-ALL-0024](../networks/README.md#NET-ALL-0024)), the RPC node list and the gateways with a credential per endpoint where one is
needed ([CLI-RPC-0002](scaas-rpc.md#CLI-RPC-0002); an end-user app uses none, and no credential is ever stored in the keystore or the SDK's
state), the finality rule of its decisive and decryption reads, the chain's per-transaction gas cap where it has one, the SCaaS
contracts, the reviewed tokens and DEX list and the PQZ verifiers. Every chain connection pins its `chain_uid`. A non-EVM chain
profile names the family's identity in `family_params` (Soroban's passphrase; the genesis hash of Solana, NEAR and Algorand;
Sui's genesis checkpoint digest; Cosmos's first block hash with its `initial_height`; Aptos's chain id; GRAM's zero state, root
and file hash), and `Sdk::open` refuses (`Argument`) a `chain_uid` other than [NET-ALL-0022](../networks/README.md#NET-ALL-0022)'s
word derived from it, a non-EVM chain profile without its params, and one word in two chain profiles (BUILT on branch
`chain-uid-derived`: plan T7a, T7b, `tests/family_words.rs`; UNAUDITED). The Sui, Cosmos and GRAM clients compare the identity
with what each endpoint serves ([CLI-RPC-0003](scaas-rpc.md#CLI-RPC-0003)). So one SDK holds one chain profile per `chain_uid`:
two registry generations of one chain are one chain profile (the bound registry's line is walked, F2), and a caller that must
bind an older generation as its registry, or a second deploy set of the chain, opens a second SDK. Each of these refusals
is the bare `Argument`: it does not name which check failed, so a chain profile author derives the expected word with
`python3 -I script/deploybook.py chain-uid-family <label> <identity hex>` (`chain-uid <genesisHash> <chainId>` for EVM
and Hedera) and compares. A gateway's or a
contract's `chain_uid` that differs from the chain profile is `ChainProfileMismatch` and that source is not used
([CLI-SGN-0033](signers-clientkeys.md#CLI-SGN-0033)); a token found through the factory's index
([CTR-TOK-0027](../contracts/token-wrappers.md#CTR-TOK-0027)) but not on the chain profile's list is shown as unlisted, its name and symbol
bounded and stripped of control and direction-override characters. Fees, gas limits and block gas come from the chain, under the
chain profile's caps; a gas price of 0 is a value like any other; no block limit is configured.

<a id="CLI-SDK-0016"></a>**CLI-SDK-0016** — **EVM keys sign only built transactions; other native chains sign through one guarded entry**
(owner 2026-11-17; BUILT: plan T11, T11b, T19, `tests/wallet.rs`, `src/wallet/raw_tests.rs`; UNAUDITED). EVM native sends (`evm`, `hedera_ecdsa`) are transactions of type 0, 1 or 2 built and signed in `ua-rs`
(3 and 4 refused; 0 by default where the chain has no base fee; owner 2026-11-18, ruling 3), quoted and capped, a delegated sender's
quote carrying the delegation mark (ruling 5); no EVM key signs a raw digest. Soroban's native XLM send is built by the SDK from named fields and signed by `ua-rs`'s transaction builder (plan
T41.soroban, `soroban_prepare_native_send`, `tests/soroban_ops.rs`). For another chain an app's own encoder builds the transaction and the SDK signs it through
one entry that exists only behind its own feature and marker and is absent from the default generated surface. The entry, not
`ua-rs`'s existing calls, enforces the restrictions (`ua-rs` keeps its native-key digest signing for other uses): native keys only,
never a UA key or a SCaaS kind, never an EVM-address key; NEAR, Sui, Stellar and Hedera Ed25519 through `ua-rs`'s envelope-building
calls (the transaction bytes in, the chain's envelope built and hashed in `ua-rs`), never as a bare digest; GRAM, whose native key is its
SCaaS identity and whose signed value has its SCaaS payload's form, kept off the entry; a refused off-chain envelope (Solana OCMS, Aptos `APTOS\n`) refused by the SDK itself
(and by `ua-rs`), with no first-byte rule (a `0x05` / `0x19 0x01` refusal was withdrawn: it refused real Polkadot and Solana
transactions and protected no payload); a bare 32-byte digest only for the Bitcoin sighash. All refusals are `RawDigestRefused`. The preimage is built in the app's
process from the transaction the user reviewed, decoded. **Residual:** a Bitcoin sighash is opaque to
`ua-rs`, and a Bitcoin key's secret also controls an unfunded EVM address; the defence is the caller's obligation. The Bitcoin, NEAR and
Polkadot keys and addresses are BUILT (plan T19, feature `native-networks`); their native sends are PLANNED (NEAR and Bitcoin after
the freeze, DOT deferred; owner 2026-11-22).

## 11. The CLI

The CLI: [scaas-cli.md](scaas-cli.md#CLI-SDK-0017).

The interactive terminal front-end over the SDK is `scaas-tui`, a separate program with its own rules
([CLI-TUI-0001](scaas-tui.md#CLI-TUI-0001)): a session that follows events and reviews every operation on screen, where the CLI runs one
call per command.

## 12. User profiles

Status: **BUILT** in part, wave 1 ([plan](../superpowers/plans/2026-11-27-user-profiles.md) UP1 to UP11, KH; branch
`user-profiles` at `f9a599996`): the byte formats and their vectors, `ua-rs`'s `ProfileKeys` and `ExportKey` (feature
`key-handles`), the key-lock label in `ua-rs` and clientkeys, the crate `scaas-profile` and the SDK's `user_profile` (`UserProfiles`,
`UserProfile`, `Sdk::close`); Fable's code review of wave 1 at `74d7eab01` and its fix round (2026-11-28, the plan's
"Code review 2026-11-28", with the owner's rulings of that day); each rule below names what of it is built. **SPECIFIED** (wave 2): platform unlock, the CLI, TUI and
app surfaces, the pqchat-core and pqvault-core store adapters, the SDK's key-lock calls, the browser store, the bindings of the
surface, the chain-profile rename, the settings' chain-profile meaning, the Matrix client closed at lock. The design is the [user-profiles spec](../superpowers/specs/2026-11-27-user-profiles.md)
(a frame; the owner's rulings on its open points, 2026-11-27, in its §16; Fable's review of the same day applied, its §19). A **user profile** ("Profile" on screen, `UserProfile` / `user_profile` in code) is one local
identity with its own keystore, app-core state and settings; a **chain profile** (`ChainProfile`, §10) is a chain's pinned data.
UNAUDITED.

<a id="CLI-UPR-0001"></a>**CLI-UPR-0001** — **"Profile" on screen, `UserProfile` in code; a chain's pinned data is a "chain profile"**
(owner 2026-11-27; BUILT: the names `UserProfile` / `user_profile`, the SDK module and the crate `scaas-profile`, and the
chain-profile rename, wave 2 W5; the TUI's crate and docs follow at its next merge with `dev`). The per-chain profile of §10, the
CLI's and the TUI's profile files and their default, caps and features are called chain profiles (`ChainProfile`) in docs and
code. The rename touches no on-chain byte (spec §15): the stable code `ProfileMismatch` became `ChainProfileMismatch` with it
(owner 2026-11-27), before the CLI's `--profile` flag; `scripts/chain_profile_rename_check.py` holds the old names out.

<a id="CLI-UPR-0002"></a>**CLI-UPR-0002** — **User profiles live in the SDK layer and every client uses them** (owner 2026-11-27;
BUILT: the one surface, `scaas-profile` and the SDK's `user_profile`, plan UP5 to UP10, `scaas-profile` `tests/*.rs` and the SDK's
`tests/user_profile.rs`; its use by the CLI, plan W6, `clients/scaas-cli`; its use by `scaas-tui`, plan T15, `clients/scaas-tui` `tests/user_profile.rs`; SPECIFIED: its use by scaas-app, and its bindings, wave 2): scaas-app desktop and mobile, `scaas-tui` and the CLI `scaas` open, lock and switch profiles through one SDK surface
(spec §11), with no profile logic of their own. **Change (owner 2026-11-27, decisions CLI-UPR-0002's Change of that date;
BUILT, `74b860488` and plan UP6 to UP10):** the store lives in `scaas-profile`, used by the SDK and by scaas-app's default build: a crate of its own over `ua-rs`
only (the profile root, the index, the envelope, the instance lock, the sealed store with its journal, generations, manifests and
anchor, hidden profiles, delete, migration, export and import, the storage of settings), with its own error codes named as the
SDK's. The SDK depends on it and adds what needs the SDK: an `Sdk` opened on a profile, `Sdk::close()` at lock and switch, the
chain-profile meaning of the settings (BUILT, plan W6, review E-7: `UserProfile::sdk` applies them to the chain profiles and limits
its `Sdk` opens with, `user_profile::apply`; decisions CLI-UPR-0002's Change of 2026-11-28), the store keys handed to app cores, and the
`SecureStore` face with the mapping of the store's codes to `StoreError` and `SdkError`.

<a id="CLI-UPR-0003"></a>**CLI-UPR-0003** — **A machine holds many profiles, each its own data directory** (owner 2026-11-27;
BUILT: one directory `p/<id>/` per profile with its keystore, `sdk.state`, settings and the parts `pqchat` and `pqvault`,
`scaas-profile` `tests/profiles.rs`, `tests/settings.rs`; BUILT (plan W1): pqchat-core's adapter, `ProfileStore` over `UserProfile::pqchat_part`, pqchat-core `tests/profile_store.rs`; pqvault-core has no adapter (no store or cache of its own: its cache is the app's, through `part_store(PqVault)`; plan W1, open point 4; review B-11, F-11)): its encrypted store (many seeds, many native secret keys, hidden sets: the keystore of §3 unchanged), its chat and vault
state, and its own settings, its chain-profile settings included. The release chain profiles stay the build's (CLI-TUI-0011); a
profile only selects and overlays them under CLI-TUI-0006.

<a id="CLI-UPR-0004"></a>**CLI-UPR-0004** — **Each profile is protected separately; opening one unlocks nothing of another** (owner
2026-11-27; BUILT: each profile's own data key, passphrase wrap and KDF parameters, `ua-rs` `ProfileKeys` (`tests/profile.rs`),
`scaas-profile` `tests/profiles.rs`, `tests/reseal.rs`; BUILT in the SDK (plan W3): the biometric unlock, as platform unlock ([CLI-UPR-0023](#CLI-UPR-0023)), the SDK's `g6_*`; review F-11): its own passphrase and KDF parameters, an optional biometric unlock, opt-in (the pattern of PqVault's
O7 (b)). Each seed keeps its own vault passphrase inside (CLI-SDK-0003).

<a id="CLI-UPR-0005"></a>**CLI-UPR-0005** — **A first run with no profile creates "default"; its passphrase is asked when its first
secret is created** (owner 2026-11-27; BUILT: `scaas-profile` `first_run_default`, the SDK's `passphrase_required_before_any_work`
(every secret-creating call refused until `set_passphrase`); SPECIFIED: the clients' prompt, wave 2).

<a id="CLI-UPR-0006"></a>**CLI-UPR-0006** — **A profile is open in at most one instance; instances meet only over the network** (owner
2026-11-27; BUILT: the instance lock, `scaas-profile` `tests/lock.rs`; the two-instance PqChat end-to-end test, `pqchat-core`
`e2e_two_instances_two_profiles`, plan W8, local: green on anvil 1.8.5, and on anvil 1.9.0 since `676116204` (the fixture's
chain carries its ML-DSA-65 cached-path verify row; review X-1, re-review X-4)). A lock file in the profile's directory; a second instance opening the same profile is refused with
`ProfileInUse`. Instances with different profiles work together only over PqChat, Matrix and the node, with no local side channel,
so two-person chat is tested on one machine.

<a id="CLI-UPR-0007"></a>**CLI-UPR-0007** — **Switching locks the current profile, forgetting its secrets exactly as a seed lock does
(CLI-SDK-0006), then opens the other** (owner 2026-11-27; BUILT: the lock, `UserProfile::lock` (`lock_all`, `Sdk::close`, the arena wiped, the
instance lock released), the SDK's `g11_sdk_twice_and_locked`, `g11_no_request_after_lock`,
`g11_lock_revokes_hidden_set_of_a_locked_seed`; the Matrix client closed at lock and switch on the profile layer's side,
`UserProfile::on_lock` (its closers run before `Sdk::close`, at delete, and at a drop without lock), plan W2,
`w2_on_lock_closers_run_before_the_stores_close`, `w2_switch_closes_before_the_next_open`; SPECIFIED: the clients' switch, wave 2), on
desktop and mobile.
**Change (controller 2026-11-28, review D-4 = F-8 = H-4, D-5; BUILT, `d4_closer_registered_while_locking_is_refused`,
`d5_hanging_or_panicking_closer_still_locks`):** `lock` and `delete` take the closers once, so `on_lock` from then on is
`ProfileLocked`; both run them before the `sdk` mutex is taken, each as its own task awaited at most 15 s (aborted past it, a panic
ending at its join), then `Sdk::close` and the store close run whatever happened.

<a id="CLI-UPR-0008"></a>**CLI-UPR-0008** — **The profile list shows the user-given names only; a profile may be hidden from it and is
then opened only by typing its name** (owner 2026-11-27; BUILT: `list`, `open_hidden`, `scaas-profile` `tests/hidden.rs`, the
SDK's `hidden_calls_route`; SPECIFIED: the clients' pickers and prompts, wave 2), as a hidden set opens only by its passphrase.

<a id="CLI-UPR-0009"></a>**CLI-UPR-0009** — **A profile's id is a UUIDv7** (owner 2026-11-27; BUILT: `vectors/profile/ids.json` read by clientkeys and `scaas-profile`
`ids_rows`). Its timestamp gives each
profile's creation time, hidden ones included, to anyone who can list the profile root (spec §4, §14).

<a id="CLI-UPR-0010"></a>**CLI-UPR-0010** — **The id is stable, names the profile's directory, and never leaves the device** (controller
call; BUILT: `scaas-profile` `envelope_rows` (an envelope under another id is `ProfileFormat`), `export_refusals_and_payload`
(no id in an export)). The name is a label only; a rename keeps the id; an envelope whose id differs from its directory is refused. The
id is never on chain, in a job, a request, a message, a log, an error, an event, a backup or an export, and is not derived from any
seed, key or name; it reaches the client only to name keychain items, and `UserProfileInfo`'s `Debug` redacts it.

<a id="CLI-UPR-0011"></a>**CLI-UPR-0011** — **One profile root, a directory on every platform; the index is a cache of the envelopes'
public names; a one-time move from the CLI's data directory into "default"** (controller call; BUILT: `scaas-profile`
`g12_root_modes_and_symlink`, `g10_rebuild_lists_every_visible`, `tests/lifecycle.rs` `migration_moves_into_default`,
`g4_crash_at_each_migration_step`, `legacy_beside_profiles_reported`, the sources given as `ProfilesConfig.legacy` and
`legacy_overlay`; migration's step (3) at `set_passphrase`'s commit, owner 2026-11-28 (decisions);
SPECIFIED: the CLI computing the source paths, wave 2). Profiles sit in `p/<id>/`
under a root the SDK tightens to `0700` only when it holds profiles or was made by the SDK (another wider directory refused, a
symlinked root refused); on mobile the root is the app's private directory and the app supplies only keychain items. A visible
profile's name is a public field of its envelope, so a rebuilt index (never a first run while profiles exist) lists every visible
profile; a row that points at a hidden envelope is refused and dropped. The generation of a protected profile accepts only HMAC
names, their `.lock` files and FileStore's crash-left temporaries (removed at open); the unprotected `g0` holds plain items of part
`sdk` only. The migration reads `--data-dir` or the default data directory on every OS, under the root lock and the legacy keystore
lock, only when no profile directory exists; legacy items beside existing profiles are reported. **Change (owner 2026-11-28; BUILT,
`scaas-profile` `q5_root_owner_compared`, `q5_proc_self_shortcut`):** on Unix a root another user owns is `ProfileRootUnsafe`, its
owner compared with the process's uid read without `unsafe`: `/proc/self`'s owner on Linux, else a probe file's the process
creates in the root and removes. **Change (owner 2026-11-28; BUILT,
`scaas-profile` `migrated_default_sealed_after_commit`, the SDK's `migrated_default_refused_until_sealed`):** `set_passphrase` on a
migrated "default" holding a keystore needs the user's confirm of the seeds moved: the SDK's `migrated_seeds()` shows their count
and labels (the keystore's public fields), `set_passphrase` takes `ConfirmMigratedSeeds { seeds }` with that count (the crate
`ConfirmMigratedKeystore`); without it, or with another count, `ConfirmationMissing`, before any KDF, nothing written.

<a id="CLI-UPR-0012"></a>**CLI-UPR-0012** — **A profile's items are sealed under its own random data key, wrapped by Argon2id of its
passphrase; every state refuses what does not belong to it** (controller call; BUILT: `vectors/profile/envelope.json`, `ua-rs`
`tests/profile.rs`, `scaas-profile` `g3_state_flipped_and_marker`, `g3_unprotected_refuses_sealed`, `name_hint`,
`set_passphrase_seals_and_keeps`; hide and a hidden rename take the passphrase ([CLI-UPR-0013](#CLI-UPR-0013)); BUILT (plan W3b): the
biometric wrap's use, `UserProfile::{enable_platform_unlock, disable_platform_unlock}`, `ProfileUnlock::Platform`, `scaas-profile`
`Profiles::{open_platform, platform_salt}`, `OpenProfile::{enable_platform, disable_platform}`, the SDK's `g6_*`,
`name_hint_platform_open_after_rename`, `settings_platform_unlock_cannot_weaken`, `scaas-profile`
`platform_vector_file_opens_by_its_secret` (the wrap's associated-data row); bound in every binding (plan W7); SPECIFIED:
the clients' announcement, wave 2). An envelope with per-profile parameters
(default 64 MiB / 3 / 4); the wraps' associated data the canonical object of exactly its public fields format, version, id, state,
generation and parameters with their salt, after `ua-rs`'s `seal_key` prefix; the visible name a clear hint outside it, checked
against the sealed label after unlock (`ProfileIndexMismatch`, the hint rewritten from the label), so rename, hide and show need no
passphrase and never touch the wraps; the hidden flag sealed in the label; a protected
profile refuses any plain item, an unprotected one any sealed item and (outside a migration) a keystore, and a keychain marker, where
there is one, refuses an unprotected envelope after protection and is rewritten when missing; an unprotected profile is announced at
every open and its settings shown before they are sealed; the passphrase in OpaqueString form, its length rule counted on that form,
never kept; an unprotected profile holds no secret (`ProfilePassphraseRequired`); the biometric wrap per device, off by default, under
a policy that requires the current biometric enrollment, never on a hidden profile, dropped at a passphrase change. Owner 2026-11-27:
the default is 64 MiB / 3 / 4, stronger allowed within the bounds, no timing run; at the first secret the profile passphrase and the
seed's vault passphrase are two entries. **Change (owner 2026-11-28; BUILT, vectors first):** the label's associated data
binds the envelope's revision, `lp("scaas.profile.label") ‖ be16(1) ‖ lp(id) ‖ be64(rev)`; every envelope write re-seals the label
at its new revision; an older envelope written back with its revision raised opens its wrap and fails its label:
`ProfileRollback` with its event, nothing written. **Change (controller 2026-11-28, review A-3, A-7; BUILT, `ua-rs`
`platform_rows`, `scaas-profile` `platform_enable_and_disable`, `platform_key_left_by_a_reseal_is_removed_at_open`):** the
platform secret is exactly 32 bytes (the platform key's output; another length `Argument`, as an all-zero one), and a protected
open of an envelope with no `platform` wrap removes the keychain item `scaas.profile.<id>.unlock` best-effort, only where the
keychain's `get` finds it (a delete that failed at a re-seal or a `hide()` leaves no item for good; re-review C-1: a keychain
answering an absent item's delete with an error raises no event); a re-seal or an open whose delete fails says so with
`Event::ProfileKeychainStale`
(no field; plan W7, `platform_key_left_by_a_reseal_is_removed_at_open`). **Change (controller 2026-11-28, review H-8, A-4; BUILT, vectors
first: `envelope.json` `platform`, `labels`, `wrap_refusals`, `platform_refusals`; `scaas-profile`
`platform_wrap_put_back_after_disable_is_refused`, `platform_checked_at_parse`, `platform_survives_a_rename_not_a_hide`):** the
envelope's `platform` is `{id, salt, wrap}`, `id` 16 random bytes fresh at each enable and in the platform wrap's associated data
after its domain; the sealed label names that id (`platform`) at every envelope write, and an open whose label does not name
the envelope's `platform.id` is `ProfileFormat`, so a wrap put back after `disable_platform_unlock` opens nothing; a `platform`
with a salt not 32 bytes, a wrap not 60, an id not 16, or on an envelope without a name is `ProfileFormat` at parse.

<a id="CLI-UPR-0013"></a>**CLI-UPR-0013** — **At most 16 hidden profiles, created without ever being listed, never two with one name and
passphrase, found by a bounded search over the envelopes with no early stop and one error; hidden from the list, not deniable on
disk** (controller call; BUILT: `scaas-profile` `tests/hidden.rs`, `hidden_import`; `hide` and a hidden `rename` take the typed passphrase
for the duplicate search, a controller call in decisions). `create_hidden`, a hidden import and `hide()` refuse at the cap (`ProfileHiddenLimit`); every
path that makes a profile hidden or changes a hidden one's name or passphrase runs the duplicate check; the search takes the
envelopes without a public name and the unusable directories (not the index), at most 32 (`ProfileSearchTooLarge`), runs max(count,
4) KDFs at each envelope's own parameters, compares names by one helper (NFKC, then lower case), and opens only a single match;
`ProfileOpen` for every failure. Owner 2026-11-27: the name is a label, not key material; nothing stronger than hidden from the list
is offered. **Change (owner 2026-11-28; BUILT, `scaas-profile` `hidden_duplicates_listed_never_picked`, the SDK's
`hidden_duplicates_through_sdk`):** two instances' concurrent `create_hidden` of one (name, passphrase) may both pass the duplicate
check (accepted); a hidden open with two or more matches is `ProfileHiddenAmbiguous`, never a silent pick; `hidden_matches` lists
them as opaque choices (place and creation time, no id) and `open_hidden_match` opens the chosen one after a fresh search.

<a id="CLI-UPR-0014"></a>**CLI-UPR-0014** — **The instance lock is a non-blocking OS advisory lock held for the open profile's life**
(controller call; BUILT: `scaas-profile` `tests/lock.rs`, `search_locks_only_the_match`; SPECIFIED: the CLI's side, wave 2; Web Locks
with the browser store, PLANNED). `try_lock` before the envelope is read, released by the OS at any process end, nothing written into
it, so no stale lock exists; the hidden search reads without a lock and locks only its match; local filesystems only; Web Locks in a
browser. When built it replaces, for a profile, the shared-directory sentence of [CLI-SDK-0017](scaas-cli.md#CLI-SDK-0017) and the SDK spec §6.3:
clients share the root and the index, never an open profile. Owner 2026-11-27: a second instance is refused even when it only reads,
and an app extension is refused while the app has the profile open.

<a id="CLI-UPR-0015"></a>**CLI-UPR-0015** — **Create, rename, hide and delete are atomic and confirmed; a profile with a lost passphrase
can still be deleted** (controller call; BUILT: `scaas-profile` `tests/lifecycle.rs` (`delete_open_profile`,
`delete_locked_visible`, `g10_crash_at_each_delete_step`, `damaged_directory_reported_never_removed`, `hidden_not_deleted_by_id`),
`create_names_and_limit`, the SDK's `delete_through_sdk`). Create is journaled with its index row; delete needs the name typed, shows how
many seeds lack a backup and asks a second confirmation for them, and starts by renaming the directory to a tombstone, which start-up
finishes; a directory without an envelope is reported, never removed; a locked visible profile is deleted with the name typed and a
confirmation that its data is lost. A whole profile exports and imports by [CLI-UPR-0017](#CLI-UPR-0017). Owner 2026-11-27: a hidden
profile whose passphrase is lost is neither named nor deleted by the app; the user removes its directory by hand; no call deletes
unlisted directories. **Change (owner 2026-11-28; BUILT, `scaas-profile` `g1_two_step_old_copy_after_a_tombstone_refused`, the
SDK's `g1_purge_tombstones_through_sdk`):** a deleted id keeps a permanent marker, `p/.tombstones/<id>`, written by a delete before
its rename and by start before it finishes a tombstone; a directory under a marked id is refused at start (`ProfileRollback`
reported) and at open (`ProfileRollback`), never listed, searched or opened, its keychain items never used, until the user calls
`purge_tombstones` with its confirm.

<a id="CLI-UPR-0016"></a>**CLI-UPR-0016** — **Clients open a profile by name, a hidden one only through a prompt; the CLI never follows
the last profile an app opened** (controller call; BUILT: `ProfilesConfig.write_last` in `scaas-profile` and the SDK, an open that never writes `last` (the CLI's
setting), `scaas-profile` `e5_cli_never_writes_last`, the SDK's `e5_write_last_through_sdk`; the CLI's flags, descriptors and
`profile` commands, plan W6, `clients/scaas-cli` `tests/cli.rs` (`cli_never_follows_last`, `profile_unknown_without_a_prompt`,
`one_descriptor_per_secret`, `list_create_import_rebuild_open_no_profile`, `hidden_by_descriptors`, `write_last_never`, …);
the TUI's flags and picker, plan T15, `clients/scaas-tui` `tests/user_profile.rs`, `tests/pty.rs`;
SPECIFIED: the apps' pickers, wave 2). `--profile <name>` or `--profile-name-fd` (else "default"; an unknown
name `ProfileUnknown`) and `--profile-hidden`, the hidden name and every passphrase from the terminal without echo or one file
descriptor per secret, never the command line or the environment, a descriptor never read for two secrets (owner 2026-11-28,
decisions CLI-UPR-0016's Change); commands that need no profile open none; the CLI names the profile
on stderr (a line that lands in CI logs, stated); `scaas profile set-settings --file` replaces `--overlay`, the commands named after
their SDK calls (owner 2026-11-28, spec §13); the apps' pickers always offer
"Open another profile"; a hidden profile's name is never drawn; the clipboard value a client set is cleared at lock. Owner
2026-11-27: the idle lock locks the seeds, as today, not the profile.

<a id="CLI-UPR-0017"></a>**CLI-UPR-0017** — **A whole profile exports and imports as one sealed file** (owner 2026-11-27; BUILT:
`vectors/profile/export.json`, `ua-rs` `ExportKey`, `scaas-profile` `tests/export.rs`, the SDK's `g9_export_import_through_sdk`).
Inside: the profile's store items (seed vaults sealed as today), its index entry and its settings, its chain-profile settings
included. Never inside: the OS lock, caches. Sealed under a passphrase the user types at export, with the profile envelope's
Argon2id bounds; a typed confirm; the integrity of the whole file bound in the seal. Import makes a new profile with a new UUIDv7; a
file never overwrites an existing profile. Vectors in clientkeys and `ua-rs` before code (spec §10, export and import).

<a id="CLI-UPR-0018"></a>**CLI-UPR-0018** — **The export file holds no id, so an import is always a new profile; it is sealed in pinned
chunks, bounded, verified before it is parsed, and brings no setting that could weaken the profile** (controller call; BUILT: `scaas-profile` `tests/export.rs`, `tests/settings.rs` `import_filter`, the
SDK's `g9_every_refusal_row_is_import_open`; the imported operations in flight marked `imported`; BUILT (plan W4): the call that
follows one on the user's word, `Op::follow_imported`, before which no call reads or sends it, `w4_*` tests; bound in every
binding, W7).
The file holds the label (name, hidden flag), the keystore and the operation state (operations in flight followed only on the user's
word), and the settings without credential references; never `keystore.prev`, the PqChat store, caches, locks, the envelope or
keychain items (owner 2026-11-27 for `keystore.prev`, the PqChat store and credential references). Export needs the name typed and
the profile passphrase, writes a new `0600` file never through a symlink; the seal is AES-256-GCM-SIV in chunks of exactly 1 MiB (the
last 1 byte to 1 MiB) with a last-chunk flag, a header of at most 4 KiB, the items `keystore` and `sdk.state` only, the payload at most
64 MiB (`ProfileExportTooLarge`); import keeps a stronger policy, lowered caps and the default chain profile, every endpoint, `first`
mark, idle-lock and clipboard choice only on the user's confirm of each, and always drops a credential reference; one error
`ProfileImportOpen`, header reasons in the local log, a new profile passphrase and a new PqChat device id. **Change (controller
2026-11-28, review B-10; BUILT, `scaas-profile` `import_drops_the_cursors`):** the imported `sdk.state` loses its history
`cursors` (a cursor as written would set where a watch starts; `u64::MAX` silenced it), so every watch starts again.
**Change (controller 2026-11-28, review B-1, B-2; BUILT, `b1_relay_fee_refuses_an_imported_call`,
`b2_followed_import_not_resigned_without_its_confirm`):** a relay fee whose paid call is an `imported` operation not yet followed
is `Argument`; a followed imported operation keeps `imported` in its row, and its self-relay re-sign (the payer's key over the
import's `contract` and calldata) is `ConfirmationMissing` unless `Op::resend_imported` names that contract
(`ConfirmImportedResign`; bound, W7); the same-bytes arms of `resend` are unchanged.

<a id="CLI-UPR-0019"></a>**CLI-UPR-0019** — **The sealed store: AES-256-GCM-SIV with a random nonce per seal, pinned length-framed
associated data, HMAC file names, one manifest per part with tombstones, and an anchor over generation, manifests and envelope**
(controller call; BUILT: `vectors/profile/items.json`, `ua-rs` `tests/profile.rs`, `scaas-profile` `tests/store.rs`; the encodings
the spec leaves open as the plan's "Pinned formats"). Associated data: domain, profile-format version, store part, item name, rev; file names HMAC-SHA-256 of
part and name under a key derived from `DEK_p`, no part name handed to another store; each part's manifest a sealed item of the
reserved part `profile`, holding every item's rev and a tombstone per deleted item (a re-created item continuing above it; tombstones
dropped at a re-seal), at most 65,536 entries (`ProfilePartFull`), written under the store write lock with `put_if`; an item below its manifest or at its tombstone is `ProfileRollback`
(an event; the item stays readable, its writes refused until `accept_rollback(part, name)`; BUILT, `scaas-profile`
`c3_item_rollback_readable_until_accepted`, the SDK's `c3_accept_rollback_through_sdk`; part `pqchat` below), a listed item
missing `ProfileDamaged` (an event, `c3_listed_item_missing_damaged`); the label's associated data binds the envelope's revision
([CLI-UPR-0012](#CLI-UPR-0012)); the anchor compared as the keystore's ([CLI-UPR-0028](#CLI-UPR-0028)); the anchor a file every client
writes, and also a keychain item where there is one; a covered set put back together with the file is not seen (stated); every derived key separated by its own HKDF label, distinct from PqVault's; every
key and plaintext buffer zeroized at the end of its call; `DEK_p` in a new profile arena of `ua-rs`. **Change (controller
2026-11-28, review A-6 = F-12, F-3, H-2; BUILT in `scaas-profile`, `raw_face_one_part_one_face`,
`raw_old_item_put_back_fails_closed`):** part `pqchat` has one face, the raw one (`Core::{get_raw, put_raw}`, `RawPart`):
`put_if`, `delete` and `accept_rollback` refuse it (`Argument`), the raw face refuses every other part (`Argument`), and a name
with a tombstone is absent, its first raw write stored above it (call 5 below; it was `VaultFormat` while no call left one); a
rolled-back raw item is `ProfileRollback` on read as on write (its
reader keeps no other copy, so it fails closed), and since `accept_rollback` refuses the part a counter is never re-anchored
below what was used; the way out is pqchat-core's (a new device id, CTR-CHAT-0012). **Change (controller 2026-11-28 call 3,
review C-1 = F-1; BUILT in `scaas-profile`, `raw_delete_leaves_no_tombstone`, `pruned_epochs_are_gone_and_refused`,
`pruned_watermark_kept_at_reseal`; reopens plan W1 call 1):** the raw face has a delete (`Core::delete_raw`, `RawPart::delete`,
at the stored rev, else `StoreConflict`) that keeps no tombstone (the name leaves the manifest; an old copy of a deleted item
put back reads as present, so pqchat-core deletes only a cleared draft), and part `pqchat` keeps instead one monotonic
**pruned-epoch watermark** per session in its sealed manifest (`pruned`, absent when empty, each an entry under the bound):
`Core::prune_raw(part, session, epoch)` / `RawPart::prune` removes every epoch item `e/<session>/<epoch>/<rest>` at or below it
in the same manifest write, then its file, and those names are `Argument` on read, write and delete from then on, so a pruned
item put back is never read as live; the watermark only rises and a re-seal carries it (`Core::pruned_raw` reads it).
**Change (controller 2026-11-29 call 5, review C2; BUILT in `scaas-profile`, `raw_unread_delete_moves_the_store_forward`,
`raw_face_one_part_one_face`; UNAUDITED):** the raw face has one delete that keeps a tombstone, the **unread delete**
(`Core::delete_raw_unread(part, name)`, `RawPart::delete_unread`): it opens nothing, so it removes a rolled-back or damaged item
too, and moves the store forward: a tombstone at the name's last rev (its manifest entry's, an earlier tombstone's, or its
file's rev when higher, the file not opened; a rev above 2^53 is no item's and is not taken) in the manifest first, the anchor,
then the file. The old bytes put back then read as rolled back (`ProfileRollback`), and the name's next raw write (`expected`
0) is stored at the tombstone's rev + 1, which replaces the tombstone, so the old bytes stay below it. The store takes the name
as given and refuses only an epoch item's name (`e/…`, `Argument`: an epoch's items are pruned, never deleted unread) and
another part (`Argument`); which names it is used for is pqchat-core's closed list (`sessions`, `prefs/…`;
[CLI-PQC-0009](pqchat-core.md#CLI-PQC-0009)), never the store's. Bound: a tombstone takes its name's place in the manifest, so part
`pqchat` holds at most one per name deleted so (`sessions` and the `prefs/…` names), under the 65,536 entries; a re-seal drops
them. `accept_rollback(PqChat)` stays refused (H-2).

<a id="pool-manifests"></a>
**Pool records in a profile (CLI-UPR-0019, 2026-12-15; the store's trees BUILT in `scaas-profile`, UNAUDITED: `Core::pool_get`, `pool_put_if`, `pool_delete`, `pool_list`, `pool_pages`, the re-seal; tests `tests/pool.rs` `pool_roots_survive_split_and_reseal`, `pool_records_cross_manifest_limit`, `pool_split_interrupted_reopens_previous_tree`, `pool_pages_missing_stale_substituted`, `pool_records_follow_the_item_rules`, `tests/store.rs` `pool_rows`; vectors `vectors/profile/items.json` `pool_*`; the SDK's records over them BUILT, UNAUDITED: `PartStore` sends an item named by 32 hex digits to the Zether tree and one named by `q` and 32 hex digits to the PQZ tree; tests `pool_records_with_user_profile` of `pool_store_tests.rs` and `pqz_pool/records_tests.rs`).** Each ordinary wallet record of
[ZAP-0078](../superpowers/specs/2026-11-30-zether-anonymity-sdk.md#ZAP-0078) or
[PQP-0117](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0117) remains a separate
`SecureStore` item. Index these names in separate sealed, paged trees for Zether and PQZ. The anchored
`sdk` manifest authenticates each tree by an optional root reference, revision and hash in fixed metadata.
Reserve space for both roots within the manifest byte bound. Pool names, page references and their
tombstones consume no slots in its ordinary list. The existing
65,536-entry limit and `ProfilePartFull` still apply to that list, including its tombstones.

Authenticate each child by its identity, revision and hash. Bound each page by the item byte limit and
65,536 entries including tombstones or child references. Split before either limit is exceeded, including
at the root. Bound traversal by the key length and reject cycles. Keep the same HMAC naming, associated
data, revision checks, tombstone and re-seal rules throughout. Under the write lock make new items and
pages durable before publishing their root by manifest compare-and-swap. Keep the previous tree readable
until publication. A missing referenced page is `ProfileDamaged`, a stale or substituted page is
`ProfileRollback`. Neither is an empty subtree. The [anchor comparison](#CLI-UPR-0028) and
[export contents](#CLI-UPR-0018) stay unchanged.

<a id="CLI-UPR-0020"></a>**CLI-UPR-0020** — **No crash loses a profile: re-seals by a journal written as protected and a new generation,
generations removed only when lower or journaled, root work under a briefly held root lock, deletes by tombstone** (controller call;
BUILT: `scaas-profile` `tests/reseal.rs`, `tests/lifecycle.rs` `g10_crash_at_each_delete_step`, `g4_crash_at_each_migration_step`,
`import_temporary_directory`, `start_cleans_up`; SPECIFIED: the platform wrap's drop, with platform unlock, wave 2). Setting or changing the passphrase writes `profile.envelope.next` (protected, `gen + 1`, a new data key; the platform wrap
dropped), re-seals into `g<N+1>/`, then commits by one rename and writes the anchor; an uncommitted journal is rolled back at the
profile's own open, its generation first; a lower generation is removed only when `g<gen>/` exists and the wrap has opened, else
`ProfileDamaged`; a higher one without a journal is `ProfileDamaged`; nothing is removed before authentication; the root lock covers only short root steps, never a KDF run, a re-seal or a dialog; create and import are journaled with
their row; start removes only the temporary directories and tombstones whose locks it can take and takes no live profile's lock.

<a id="CLI-UPR-0021"></a>**CLI-UPR-0021** — **KDF bounds per field and per device; `p` is fixed; a cost the device cannot pay is named**
(controller call; BUILT: `ua-rs` `kdf_bound_rows`, `kdf_out_of_memory`; `scaas-profile` `g8_bounds_before_any_kdf`,
`g8_start_during_held_kdf`; the device's maximum `ProfilesConfig.kdf_max_kib`). `m` 64 MiB to 1 GiB on desktop and to 256 MiB on mobile and in a browser, `t` 3 to 10, `p` 4; outside
the general bounds `ProfileFormat`, above this device's maximum `ProfileKdfTooLarge`, both before any KDF runs; out of memory
`ProfileKdfOutOfMemory`, never "wrong passphrase"; a test-only parameter set behind `test-hooks`, refused in a release build.

<a id="CLI-UPR-0022"></a>**CLI-UPR-0022** — **The profile layer fits the SDK: its own config, its own `Sdk` closed at lock, named store
errors, a sealed size bound and a synchronous store face for pqchat-core** (controller call; BUILT: `ProfilesConfig`, `UserProfile::sdk`, `Sdk::close`, the
`StoreError` codes, `rev_of`'s sealed bound, the synchronous core in `scaas-profile`, the SDK's face, the SDK's `secure_store_face`,
`store_codes_are_the_sdks`, `g11_*`; BUILT (plan W1): pqchat-core's `PqChatStore` face and `StoreFault`, `profile_store_round_trip`,
`store_fault_carries_profile_locked` (review F-11); the browser's core PLANNED; the crate is CLI-UPR-0002's Change). `UserProfiles` takes a root
directory, the app's keychain interface, an authenticator and its own heavy limiter; a profile opens and keeps its `Sdk` (a second
call returns it), and its lock calls the new `Sdk::close` (tasks stopped, pools dropped, a closed flag) and leaves a state every later
call meets (`ProfileLocked`); `StoreError` gains `VaultFormat`, `ProfileLocked`, `ProfilePassphraseRequired`, `ProfileRollback`,
`ProfileDamaged`, `ProfileBusy` and `ProfilePartFull` (the last two: owner 2026-11-28, below); `rev_of` reads a sealed item up to the base64 of its plain bound; `keystore.head` stays unsealed; one synchronous
sealed core, the SDK's `SecureStore` over it on `spawn_blocking`, pqchat-core's `PqChatStore` over it directly from a blocking task (a
synchronous face never waits on a future; the one helper is pqchat-core's `Items`, made async over `spawn_blocking`), `StoreFault`
carrying the code; the browser needs an async core of its own (PLANNED); no new crate. **Change (owner 2026-11-28; BUILT, the SDK's
`store_codes_map_by_name`, `store_codes_by_name`, `secure_store_face`):** `ProfileBusy` and `ProfilePartFull` are `StoreError`
codes: the store face passes them through by name (they were `Unavailable`), `vault::io` maps each to the `SdkError` of the same
name, and the wasm store's JS names and the bindings carry them. **Change (plan W7, review E-8; BUILT on branch `user-profiles-w7`, the
bindings regenerated once on the bumped binding tools: `tests/binding.rs`, the user-profile smoke rows of every binding (C++,
C#, Python, Kotlin, Swift, Java, Go, Dart), runner `2026-11-29-user-profiles-w7-mutants.py` 2/2; UNAUDITED):** the profile API in every
binding. UniFFI (`src/profile_binding.rs`): the objects `UserProfiles` and `UserProfile`, every call with its `*_blocking` twin
(`tests/binding.rs` holds both lists equal), opened by `user_profiles_new` (`_blocking` under `sync-api`) over a binding
`ProfilesConfig` (the load check, the root, the limits, the device's KDF maximum), the app's `ProfileKeychain` (a synchronous
foreign interface in both surfaces; `remove` is its delete) and the authenticator; the calls run on the profiles' own runtime;
`UserProfile::sdk` takes a binding `ProfileSdkConfig` and gives `binding::Sdk`, every call of which is `ProfileLocked` after
`lock`; `UserProfiles::events()` is a list call (E-8); the store crate's records as remote records, its confirm markers as a `bool`
that lifts only as `true`, the settings' chain map as a map. FRB (`ffi/src/api/user_profile.rs`): the same calls on handles,
`profiles_new` over closures, the settings as their JSON text, an export to a path (freezed 4 cannot build the
one-variant `ExportTarget`). Rust-only: `part_store`, `pqchat_part` (the app cores are Rust),
`matrix_store` (the store key never crosses a language boundary), `on_lock`, `Sdk::close`, the test hooks. No JS binding: the
browser's store is PLANNED. The calls bound with it: `Vault::{unlock_key, lock_key, lock_key_separately}`,
`Op::{follow_imported, resend_imported}`, and `ImportKey.key_passphrase` (`import_key` with it is `import_key_locked`).

<a id="CLI-UPR-0023"></a>**CLI-UPR-0023** — **Platform unlock on a shared OS account is an accepted risk; each seed and each imported
secret key may carry its own passphrase, never opened by platform unlock** (owner 2026-11-27; BUILT in the SDK (plan W3): platform unlock of a profile ([CLI-UPR-0012](#CLI-UPR-0012)) and the key-lock calls
([CLI-UPR-0024](#CLI-UPR-0024)), bound in every binding (plan W7); the key-lock vault label BUILT in `ua-rs` and clientkeys). Everyone enrolled on the
OS account opens a profile whose platform unlock is on. The user may lock each secret item with its own passphrase, optional per
item: every seed (its own vault passphrase) and every imported native secret key; that passphrase is only typed, never opened by
platform or biometric unlock. **Change (controller 2026-11-28, review B-6, G-2, H-8; BUILT):** the platform key's removal is
the keychain's: `disable_platform_unlock`, `hide()` and a re-seal delete `scaas.profile.<id>.unlock` through `ProfileKeychain`,
and an app whose `Authenticator` keeps the platform key under that name removes the key there. With an authenticator and no
`ProfileKeychain` nothing removes the key; `disable_platform_unlock` still guarantees that no wrap made before it opens the
profile again (the label no longer names its id, [CLI-UPR-0012](#CLI-UPR-0012)), whether or not the key survives. Not covered
without a keychain: a whole older envelope written back with its file anchor (spec §14).

<a id="CLI-UPR-0024"></a>**CLI-UPR-0024** — **The key lock: an imported key under its own passphrase, opened only by typing it, untouched
by every seed-wide operation; what a platform unlock leaves readable is stated** (controller call; BUILT in `ua-rs` and clientkeys: the label, the `prf`
refusal, the loops' skips, the backup and link left out, `ua-rs` `tests/wallet_vault.rs` `key_lock_*`,
`keystore_json_key_lock_rows`, clientkeys `test/vault.test.js`, `test/keystore.test.js`; a key-locked import's plain
`native-import:` vault refused at every open path and the mark kept against an older manifest, `ua-rs`
`key_lock_refuses_the_old_plain_vault`, `key_lock_mark_kept_against_an_older_manifest` (review B-1, B-4); BUILT in the SDK (controller call
2026-11-28): the seed-wide loops of `vault/unlock.rs` and `vault/prf.rs` (the unlock, the passphrase re-wrap, the PRF enable and
disable) skip it, `key_locked_vault_skipped_by_seed_wide_loops`; BUILT in the SDK (plan W3a): `Vault::{import_key_locked,
unlock_key, lock_key, lock_key_separately}` and `KeyLocked`, `vault::tests::kl_*`, `ua-rs` `Wallet::forget_import`
(`forget_import_drops_one_held_import`) and review B-1's reverse order (a manifest that newly marks a held import drops it,
`key_lock_reverse_order_drops_the_held_key`); the key passphrase is `ImportKey.key_passphrase` in every binding (plan W7;
`Vault::import_key_locked` its Rust form, controller call W3; `w7_import_key_with_key_passphrase_is_locked`); the SDK has no backup or link
call, so `Wallet::backup_left_out` is the count an app shows). `import_key` takes an
optional key passphrase; such a key is the vault `native-import-locked:<network>:<n>` with a pin envelope only, opened by
`unlock_key` alone, never by the seed's unlock of any kind, a passkey, a platform secret or the profile's unlock; every seed-wide loop
(re-wrap, PRF enable and disable, same-DEK re-seal, retained-PRF open) skips it, and a reader refuses one that carries a `prf`
envelope; the seed's sealed backup and device link leave it out and say so; a signature while it is locked is `KeyLocked`;
`lock_key_separately` moves an existing import under its own passphrase and rewrites `keystore.prev` in the same procedure. A
platform unlock of the profile leaves readable its settings, the keystore's public fields, the operation history, the PqChat and
Matrix stores and PqVault's cache; no seed, imported key, key-locked key, PqVault item or sealed PqChat history.
**Change (controller 2026-11-28, review B-7; BUILT, `vault::tests::b7_lock_key_separately_retry_finishes_the_scrub`):** a key
already key-locked with no plain vault (the second write failed, or a crash between the two) gets the `keystore.prev` scrub write
alone from `lock_key_separately`, `Ok`; residual stated: until that call, or any later keystore write, `keystore.prev` may still
hold the plain vault.

<a id="CLI-UPR-0025"></a>**CLI-UPR-0025** — **A re-seal holds the profile's exclusive store write lock for its whole run; no write is
lost** (controller call; BUILT: `scaas-profile` `writer_waits_then_busy`, `writer_through_change_waits_and_lands`; BUILT (plan W1): the
pqchat-core writer through its adapter, `writer_through_change_passphrase_waits`; pqvault-core has no writer of its own (its cache is
the app's, through `part_store(PqVault)`; review F-11)). Every writer of every part (the SDK, pqchat-core, pqvault-core) takes the store write lock for a
write; a re-seal takes it from before its journal to its commit, so writers wait (never `StoreConflict`), at most 120 s, then
`ProfileBusy` with nothing written, and otherwise write into the new generation; a pqchat counter never goes backwards.
**Change (controller 2026-11-28, review H-5 = F-9; BUILT, `scaas-profile` `lock_waits_for_a_reseal_in_flight`):** a lock waits
for the write in flight: it closes the store, takes the store write lock (the same bound, whatever the closed flag), then locks
the current generation's keys and frees the instance lock, so a re-seal's commit never leaves a new `DEK_p` open in a closed
store and no second instance opens while it commits. **Cost per raw call (review C-4 = F-1; stated, not measured):** every
read opens part `pqchat`'s whole manifest once; every write reads it twice, writes the item and the manifest, then the anchor,
which reads the three parts' manifest files and writes `profile.head` (three atomic file writes, each `fsync`ed) and, where
there is one, the keychain item. The manifest grows linearly with the part's entries (about 175 B each for a `seen/` name: about
1 MiB at 5,000 entries); pqchat-core's pruning (CLI-PQC-0009) bounds what one session keeps.

<a id="CLI-UPR-0026"></a>**CLI-UPR-0026** — **A settings change that could weaken the profile needs the profile passphrase typed**
(controller call; BUILT: `scaas-profile` `weakening_rule`, `set_settings_needs_the_passphrase_to_weaken`, the SDK's
`settings_weakening_needs_the_passphrase`). Adding an endpoint, a `first` mark or a credential reference, turning the idle lock off or lengthening
it, and turning the clipboard opt-in on need the passphrase, checked against the envelope (a platform unlock does not count); a change
that only strengthens, or picks the default chain profile, does not. **Change (owner 2026-11-28; BUILT, `scaas-profile`
`reverse_of_a_strengthening_weakens`):** the reverse of a strengthening counts as weakening: a chain profile's `strict_majority`
turned off, a lowered cap raised or removed, per chain profile and global.
**Change (controller 2026-11-28 call 2, review H-1 = B-4, F-7; BUILT, the SDK's `user_profile::apply`,
`h1_unprotected_settings_apply_only_what_strengthens`, `apply::tests::{h1_*, b4_*, e7_*}`):** an unprotected profile's settings
are a plain file anyone who writes the root can plant, so `UserProfile::sdk` applies only what strengthens there (lowered caps,
`strict_majority`); settings that add an endpoint or name a credential are `ProfilePassphraseRequired` until the profile is
protected. On any profile a credential's label names exactly one endpoint of its list after the merge (else `Argument`), and an
`http://` endpoint takes a credential only when local: an IP literal in 127.0.0.0/8 or `::1`, or the literal host `localhost`
(no DNS lookup decides it); a credential file is a regular file. No verifier endpoint is added from settings (CLI-TUI-0006), and
`strict_majority` sets the verifier policy too. A reference that cannot be read keeps the `Sdk` closed with its own code (review
B-3, controller call 6; BUILT in plan W7, `apply::tests::{e7_credential_refusals, b8_credential_fifo_refused}`):
`CredentialMissing` for an environment variable that is not set, `CredentialFileReadable` for a file that is not a regular file,
cannot be read, is above 64 KiB or is group- or world-readable; a reference naming neither or both stays `Argument`. Neither code
carries the label or the path (CLI-SDK-0013: the SDK's own codes carry nothing); the client names the reference from the settings
it shows.

<a id="CLI-UPR-0027"></a>**CLI-UPR-0027** — **An import is two calls: a preview of everything in the file, then the import of the user's
choices** (controller call; BUILT: `scaas-profile` `preview_then_import`, `import_temporary_directory`, the SDK's
`g9_export_import_through_sdk`; `ImportChoices` also carries the new profile's KDF parameters; the preview refuses an item without
a JSON `rev` and reads `sdk.state` with the SDK's operation-state parser, `a17_item_without_rev_refused_at_the_preview`,
`c5_preview_reads_state_with_the_sdk_parser`). `import_preview(source, export_passphrase)` verifies and opens the whole file, keeps the decrypted
payload in memory (at most 64 MiB; nothing plain on disk) and returns the name, the hidden flag, the counts and every setting with an item
id, kept ones included, each string through the name helper; `import(review, choices, profile_passphrase, name)` writes the new
profile into a temporary directory under its own lock, sealed under its key from the first byte, and commits it under the root lock
by one rename and the row.

<a id="CLI-UPR-0028"></a>**CLI-UPR-0028** — **The anchor is compared as the keystore's: ahead is a crash and the anchor follows; below, or
another hash at the same revision, is a rollback** (controller call; BUILT: the anchor rows of
`vectors/profile/items.json`, `scaas-profile` `anchor_follows_a_crash_refuses_a_rollback`, `keychain_anchor`, `anchor_rows`;
SPECIFIED: the CLI and the desktop app taking turns on macOS, wave 2). The anchor holds the generation, each part
manifest's revision and hash, and the envelope's revision (a new envelope field) and hash; a value ahead of it (a kill between a write
and the anchor's, or a write by a client that could not reach this anchor) moves the anchor forward; a value below it, or another
hash at the same revision, is `ProfileRollback`. Every client writes the anchor file; a client with a keychain also writes the
keychain item, and both are compared by this rule, so the CLI and the desktop app taking turns raise no event.

**The Matrix store key** (owner 2026-11-27; BUILT: the sealed item, `matrix_store()` (`MatrixStore { dir, key }`, the key a
`Zeroizing<[u8; 32]>` for `StoreKey::from_bytes`), `scaas-profile` `matrix_store_key_per_profile`, the SDK's
`w2_matrix_key_stable_per_profile_and_apart` (across reopen and re-seal), `scaas-matrix` `two_profiles_two_stores_no_shared_file`;
the client closed at lock and switch by `UserProfile::on_lock`, plan W2; the per-profile Matrix e2e over Synapse, `scaas-matrix`
`matrix_per_profile_against_synapse`, plan W8; SPECIFIED: the clients registering it, wave 2): a sealed item of the profile that owns the Matrix client, not an OS
secret-storage item; `scaas-matrix` holds it until the profile locks: [CLI-UPR-0029](../decisions/CLI-UPR-0029.md). Each profile has its
own Matrix (logins, session, store, keys, device id), one `scaas-matrix` client per open profile, closed at a switch before the
other opens ([CLI-PQC-0020](../decisions/CLI-PQC-0020.md)).

**Mobile backup** (owner 2026-11-27; SPECIFIED, nothing built: app code, wave 2): the profile root is excluded from every cloud backup and device-to-device transfer
(Android `getNoBackupFilesDir()` plus a `<cross-platform-transfer>` exclusion; iOS `isExcludedFromBackup` on the root at every start,
Complete protection, keychain items `ThisDeviceOnly`); the export ([CLI-UPR-0017](#CLI-UPR-0017)) is the only way to move a profile:
[CLI-UPR-0030](../decisions/CLI-UPR-0030.md).

<a id="CLI-UPR-0032"></a>**CLI-UPR-0032** — **scaas-app's default build links `ua-rs` only with the profile-crypto features; no signing
code is compiled into it** (owner 2026-11-27; BUILT, plan KH, `bb00216d6`). `scaas-profile` takes `ua-rs` without its defaults and with `user-profile` and
`json` only; `user-profile` is `key-handles` (the arena, `KeyHandle`, `KeyUsage`, `AppKeys` over an arena of its own, AEAD, HKDF,
HMAC, Argon2id, `seal_key`, the OS RNG, `passphrase_bytes`, `Nonce`, `ProfileKeys`, `ExportKey`; [ua-libraries.md](ua-libraries.md)
"Features"), which enables no `wallet`, `pq`, `signers`, `fam-*`, `zether` or `pqz`. What needs a seed or a UA kind (`Wallet::app_keys`,
the app root key, the KEM wrap, the PqChat keys, the tree) stays in `app-core`. `clients/ua-rs/runs/2026-11-27-key-handles-nm.py`
checks it: the `user-profile` rlib defines no signing symbol (`nm`), a `wallet` build does (the control), and `scaas-profile`'s
graph enables no signing feature. Verify-only code (classical kind verification, FROST/MuSig2 key-data and PoP checks)
stays; revisit only for a measured size need (owner 2026-11-27).
