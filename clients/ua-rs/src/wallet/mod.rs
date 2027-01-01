// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Feature `wallet` (ua-rs-sign; spec §4, §8.2, §9.1): a [`Wallet`] holds the BIP-39 entropy at its own length (16–32 bytes,
//! never padded) and the 64-byte seed of the BIP-39 passphrase, in its secret store; [`Wallet::ua_key`] and
//! [`Wallet::native_key`] derive keys exactly as clientkeys (`derive`) and return handles that hold the store, its generation
//! and a slot, no secret bytes. [`Wallet::lock`] waits for operations in flight, wipes the store and revokes every handle for
//! good (`KeyRevoked`); dropping the wallet locks it, and a handle that outlives it stays valid memory that answers
//! `KeyRevoked`. Signing: [`UaKey::sign_ua`], [`UaKey::sign_member`], the native keys' key proof and raw digest, all through
//! the [`Signer`] trait (`sign`, `signer`; T3a: the classic curves; `pqsign`, T3b: ML-DSA, SLH-DSA, Falcon; `pairing`, T3c:
//! scaas Schnorr, BLS with roles, the MuSig2 / FROST sessions, every arkworks secret multiplication by
//! `scaas_ct::secret_mul`); `uasig`, T3d: the `UASig` builder and the minimal `msig` sets over `&dyn Signer` (T4: native keys
//! and members by typed data); `eip712`, `policy`, T4: the faithful EIP-712 hasher, the SCaaS builders' canonical step, the
//! `Expect` policy of [`NativeKey::sign_typed`]; `tx`, T5: [`NativeKey::sign_transaction`], EVM types 0-3 (no type 4); `webauthn`, T6:
//! [`webauthn_challenge`] and [`webauthn_assertion`] (against the expected challenge, verified before return); `kem`, T7: the UA
//! KEM key through its UA key's own store ([`UaKey::kem_key`]), [`kem_encaps`], [`KemKeyPair`]; `aead`, `seal`, T8: AEAD, HKDF, HMAC,
//! [`seal`] / [`KemKeyPair::open`], the sealed containers of backup and link ([`seal_container`], [`KemKeyPair::open_container`],
//! [`LinkSession`], [`Wallet::from_link`]); `vault`, `manifest`, T9: the clientkeys vault v1 ([`Vault`], [`Wallet::seal_vault`],
//! [`Wallet::open_vault`]), the [`Manifest`], discovery, imported keys, the [`SeedBackup`] confirmation, [`Wallet::backup_seal`] and
//! [`Wallet::restore_backup`]; `store`, T10: [`Wallet::unlock`] (the seed vault into a new arena at the raised generation) and
//! [`Wallet::memory_protection`] (the arena's chunks `mlock`ed and no-dump, feature `mlock`). Randomness: `rand_core` 0.6
//! `OsRng` inside; no call takes an RNG. Without `wallet`, feature `key-handles` (owner 2026-11-27, user-profiles O15) compiles
//! only [`Error`], `aead`, the arena (`store`), `appkey` and `profile`: no seed, no UA kind, no signing code. UNAUDITED.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

mod aead;
#[cfg(feature = "app-core")]
mod app_refusals;
#[cfg(feature = "key-handles")]
mod appkey;
#[cfg(all(feature = "app-core", feature = "fam-arweave"))]
mod arweave;
#[cfg(feature = "wallet")]
pub mod bounded;
#[cfg(feature = "vectors")]
pub mod derive;
#[cfg(all(feature = "wallet", not(feature = "vectors")))]
pub(crate) mod derive;
#[cfg(feature = "wallet")]
mod eip712;
#[cfg(feature = "wallet")]
pub mod entries;
#[cfg(feature = "app-core")]
mod file;
#[cfg(feature = "vectors")]
pub mod kem;
#[cfg(all(feature = "wallet", not(feature = "vectors")))]
mod kem;
#[cfg(feature = "wallet")]
mod manifest;
#[cfg(feature = "wallet")]
mod mldsa_signer;
#[cfg(feature = "vectors")]
pub mod pairing;
#[cfg(all(feature = "wallet", not(feature = "vectors")))]
mod pairing;
#[cfg(feature = "wallet")]
mod policy;
// the payment request's issuance check, one for both pool families (pqz-pool L3 controller call 6): the Zether pool's
// file, compiled under either pool feature
#[cfg(any(feature = "zether", feature = "pqz"))]
#[path = "pool/issue.rs"]
pub(crate) mod issue;
// a group UA's payment records, one for both pool families (pqz-pool L3 controller call 6, Task 20)
#[cfg(any(feature = "zether", feature = "pqz"))]
#[path = "pool/group_record.rs"]
pub(crate) mod group_record;
// an exclusion whose checks are done and who signs it, one for both pool families (CTR-GOV-0034)
#[cfg(any(feature = "zether", feature = "pqz"))]
#[path = "pool/exclusion.rs"]
pub(crate) mod exclusion;
// the custody attestation's rule, one for both pool families (pqz-pool L3 controller call 6, Task 9)
#[cfg(any(feature = "zether", feature = "pqz"))]
#[path = "pool/custody_rule.rs"]
pub(crate) mod custody_rule;
// ZAP-0054's delivery KDF and AEAD, one for both pool families (pqz-pool L3 controller call 6, Task 8)
#[cfg(any(feature = "zether", feature = "pqz"))]
#[path = "pool/delivery_kdf.rs"]
pub(crate) mod delivery_kdf;
// the sealed index, the item names and the payment tag of the caller's store, one for both pool families
#[cfg(feature = "zether")]
mod pool;
#[cfg(feature = "app-core")]
pub mod pqchat;
#[cfg(feature = "app-core")]
pub mod pqchat_file;
#[cfg(feature = "app-core")]
pub mod pqchat_keys;
#[cfg(feature = "vectors")]
pub mod pqsign;
#[cfg(all(feature = "wallet", not(feature = "vectors")))]
mod pqsign;
#[cfg(feature = "app-core")]
pub mod pqvault;
#[cfg(feature = "pqz")]
mod pqz_group;
#[cfg(feature = "key-handles")]
mod profile;
#[cfg(any(feature = "zether", feature = "pqz"))]
pub(crate) mod store_seal;
// the published-request check, one for both pool families (pqz-pool L3 controller call 6, Task 7)
#[cfg(any(feature = "zether", feature = "pqz"))]
#[path = "pool/published.rs"]
pub(crate) mod published;
#[cfg(feature = "roots")]
pub mod roots;
#[cfg(feature = "vectors")]
pub mod seal;
#[cfg(all(feature = "wallet", not(feature = "vectors")))]
mod seal;
#[cfg(feature = "wallet")]
mod secret;
#[cfg(feature = "wallet")]
mod service_pull;
#[cfg(feature = "vectors")]
pub mod sign;
#[cfg(all(feature = "wallet", not(feature = "vectors")))]
mod sign;
#[cfg(feature = "wallet")]
mod signer;
#[cfg(feature = "fam-soroban")]
pub mod soroban_tx;
mod store;
#[cfg(feature = "wallet")]
mod substrate;
#[cfg(feature = "app-core")]
pub mod tree;
#[cfg(feature = "app-core")]
pub mod tree_public;
#[cfg(feature = "wallet")]
mod tx;
#[cfg(feature = "wallet")]
mod uasig;
#[cfg(feature = "wallet")]
mod vault;
#[cfg(feature = "wallet")]
mod webauthn;

pub use aead::{aead_open, aead_seal, hkdf_expand_sha256, hkdf_sha256, hmac_sha256, Alg};
#[cfg(feature = "app-core")]
pub use app_refusals::{SCAAS_APP_IDS, SCAAS_DOMAIN_NAMES, SCAAS_PURPOSES};
#[cfg(feature = "key-handles")]
pub use appkey::{
    passphrase_bytes, AppKeys, Argon2Params, KeyHandle, KeyUsage, Nonce, APP_KEYS_MAX, KEYWRAP,
};
#[cfg(feature = "app-core")]
pub use appkey::{KemWrap, APP_ROOT};
#[cfg(all(feature = "app-core", feature = "fam-arweave", feature = "vectors"))]
pub use arweave::{vectors_sign_count, vectors_upload_key};
#[cfg(all(feature = "app-core", feature = "fam-arweave"))]
pub use arweave::{ArweaveFile, UPLOAD_INFO};
#[cfg(any(feature = "zether", feature = "pqz"))]
pub use custody_rule::{CustodyAttestation, CustodyAttested, CustodyMember, RecordCustody};
#[cfg(any(feature = "zether", feature = "pqz"))]
pub(crate) use eip712::encode_atom;
#[cfg(feature = "zether")]
pub use eip712::pool_statement_typed_data;
#[cfg(feature = "zether")]
pub(crate) use eip712::pool_type_string;
#[cfg(feature = "pqz")]
pub(crate) use eip712::pqz_verify_request_typed_data;
#[cfg(any(feature = "zether", feature = "pqz"))]
pub(crate) use eip712::{from_hex, to_hex};
#[cfg(feature = "wallet")]
pub use eip712::{
    liquidity_order_typed_data, pqz_pool_typed_data, pqz_verdict_typed_data,
    rescue_vault_typed_data, scaas_typed_data, Erc7739Wallet, RescueVaultOp, TypedData,
};
#[cfg(any(feature = "zether", feature = "pqz"))]
pub(crate) use eip712::{pool_custody, pool_custody_deposit};
#[cfg(feature = "pqz")]
pub(crate) use eip712::{pqz_auth_typed_data, pqz_pool_form, u256_to_dec}; // the PQZ facade's
#[cfg(any(feature = "zether", feature = "pqz"))]
pub use exclusion::CheckedExclusion;
#[cfg(feature = "app-core")]
pub use file::SealedFile;
#[cfg(any(feature = "zether", feature = "pqz"))]
pub use group_record::{sign_group_kem_record, sign_group_request, DepositSignature, RecordSigner};
#[cfg(any(feature = "zether", feature = "pqz"))]
pub use issue::{NotOwnSeed, RequestShown};
#[cfg(feature = "wallet")]
#[cfg(feature = "zether")]
pub(crate) use kem::own_record_digest;
#[cfg(feature = "vectors")]
pub use kem::vectors_decapsulations;
#[cfg(feature = "wallet")]
pub use kem::{
    is_kem_holder, kem_encaps, KemKeyPair, KemRecord, KemVersionShown, PaymentKemKey,
    PaymentKemRecord, RegistrationFields, RegistrationOptions, RegistrationSignatures,
};
#[cfg(feature = "pqz")]
pub(crate) use kem::{
    kem_pk_of, payment_kem_key_in, payment_kem_open_key_in, payment_kem_root, payment_kem_seed,
};
#[cfg(feature = "vectors")]
pub use manifest::vectors_backup_payload;
#[cfg(feature = "wallet")]
pub use manifest::{
    AllowRollback, ImportEntry, ImportedUaEntry, KemEntry, KeptPqzShare, Manifest, ManifestEntry,
    NativeEntry, PqzBackupName, PqzBackupRecord, PqzHeldEntry, PqzHeldOpening, RegistryId,
};
#[cfg(feature = "wallet")]
pub use mldsa_signer::MlDsaSigner;
#[cfg(feature = "vectors")]
pub use pairing::NonceSlotProbe;
#[cfg(feature = "wallet")]
pub use pairing::{FrostSession, Musig2Session};
#[cfg(feature = "wallet")]
pub use policy::{
    fee_due, scaas_bls_multi_message, scaas_purpose, sign_auditor_consent_native, sign_scaas,
    sign_scaas_bls_multi, sign_scaas_member, sign_typed_by, AllowAnyTypedData, AllowRow,
    DecodedCall, Expect, Invalidate, OwnShield, PqzPoolPayee, PqzPoolRagequitPayout, SubjectKey,
};
#[cfg(all(feature = "zether", feature = "vectors"))]
pub use pool::vectors_deposit_hidden_row;
#[cfg(all(feature = "zether", feature = "vectors"))]
pub use pool::vectors_ragequit_row;
#[cfg(feature = "zether")]
pub use pool::{check_exclude, sign_asp_root, sign_exclude, AspRootShown, ExcludeShown};
#[cfg(feature = "zether")]
pub use pool::{
    cosign_deposit_public, Delivery, DepositShown, DepositSigner, KeptNote, KeptRead, Opened,
    OutgoingEntry, PublicDeposit, PublicDepositArgs, SealedDelivery, ZetherPoolSpend,
    POOL_DUMMY_DRAWS, POOL_ENTRY_LEN, POOL_ENTRY_PLAIN, POOL_KEPT_MAX, POOL_MARK_HEAD,
    POOL_MARK_HEAD_UNKNOWN, POOL_MARK_IMPORTED, POOL_MARK_OUTGOING, POOL_MARK_REOPENABLE,
    POOL_POSITION_UNKNOWN, POOL_RECORD_TYPES,
};
#[cfg(feature = "zether")]
pub use pool::{custody_check, CustodyAsked, CustodyRecord, CustodyShown, CustodyVerdict};
#[cfg(feature = "zether")]
pub use pool::{sign_ragequit, LabelRecord, Ragequit, RagequitArgs, RagequitShown};
#[cfg(all(feature = "zether", feature = "vectors"))]
pub use pool::{
    vectors_box_key_aad, vectors_creator_memo_open, vectors_creator_memo_seal,
    vectors_delivery_aad, vectors_delivery_key, vectors_open_with, vectors_pool_entry_parses,
    vectors_pool_fs, vectors_pool_key_uses, vectors_pool_views, vectors_pool_word_reads,
    vectors_record_key_aad, vectors_seal_to, vectors_view_key_parse, PoolChain,
};
#[cfg(all(feature = "zether", feature = "vectors"))]
pub use pool::{vectors_withdraw_row, DrawBytes, RowProver, WithdrawRow};
#[cfg(feature = "zether")]
pub use pool::{
    zether_pool_view_import, Dedication, KemRecordPair, ViewFull, ViewIncoming, ViewKeyExport,
    ViewKeyImported, ViewKeyNamed, ViewKeyTerms, ZetherPoolView, ZetherPoolViewHandle,
    POOL_DEDICATIONS_MAX, POOL_KNOWN_VERSIONS_MAX, POOL_VIEW_KEY_MAX,
};
#[cfg(feature = "zether")]
pub use pool::{
    CreditBytes, LinkBytes, NoteOpening, TransferShown, WithdrawArgs, WithdrawAuditor,
    WithdrawBytes, WithdrawPayout, WithdrawStmtBytes, Withdrawal,
};
#[cfg(feature = "zether")]
pub use pool::{DeliveryRecord, ImportOut, PoolPages, ResendFrom, Resent, ScanNote, ScanOut};
#[cfg(feature = "zether")]
pub use pool::{DepositBytes, HiddenDeposit, HiddenDepositArgs};
#[cfg(feature = "zether")]
pub use pool::{
    KeptEntry, LineEnd, LineRoot, PoolAmount, PoolDepositRecord, PoolSpendRecord, PoolTaxCredit,
    PoolTaxPaid, ReceivedCredit, RecoverInput, RecoverOut, RecoveredLine, RecoveredSpend,
};
#[cfg(feature = "zether")]
pub use pool::{
    PoolTaxArgs, PoolTaxPayment, PoolTaxSecondPayment, SecondWithdrawal, TaxWithdrawBytes,
    TaxWithdrawStmtBytes, WithdrawSecondAuditor,
};
#[cfg(feature = "pqz")]
pub use pqz_group::{
    BackupWarning, ConfirmedRebuilder, GroupRead, KeepManyShares, MemberKem, OpeningBackup,
    EACH_SHARE_IS_THE_KEY, REBUILT_KEY_ROTATE,
};
#[cfg(feature = "key-handles")]
pub use profile::{ExportKey, ProfileKeys};
#[cfg(feature = "pqz")]
pub(crate) use seal::now;
#[cfg(feature = "wallet")]
pub use seal::{
    seal, seal_container, AcceptedJson, ContainerExpect, ContainerExpectJson, ContainerSigner,
    CurrentJson, ExpectedSender, LinkSession, MembersJson, Recipient, RecipientId, Sealed,
    SealedContainer, LINK_SKEW, LINK_WINDOW, MAX_PT, PURPOSE_BACKUP, PURPOSE_LINK,
};
#[cfg(feature = "wallet")]
pub use secret::{
    secret_dispose, secret_read, secret_write, secrets_live, SecretBytes, SECRET_MAX,
};
#[cfg(feature = "wallet")]
pub use service_pull::{service_pull, RelayFeeWrap, ServicePull};
#[cfg(feature = "wallet")]
pub use sign::{sign_digest_by, sign_key_proof_by, sign_message_by, MAX_RAW_MESSAGE};
#[cfg(feature = "vectors")]
pub use sign::{
    vectors_fail_os_rng, vectors_one_shot_reads, vectors_taproot_sign, vectors_taproot_sign_check,
    vectors_ua_signatures,
};
#[cfg(feature = "wallet")]
#[cfg(any(feature = "pqz", feature = "zether"))]
pub(crate) use signer::one_store;
#[cfg(feature = "vectors")]
pub use signer::TestExternalKey;
#[cfg(feature = "wallet")]
pub use signer::{AllowRawDigest, ExternalKey, KeyRef, SigRole, SignRequest, Signer, StoreId};
#[cfg(feature = "fam-dot")]
pub use substrate::{ss58_public_key, system_account_key};
#[cfg(feature = "wallet")]
pub use tx::{sign_transaction_by, AccessListItem, EvmTx, SignedTx};
#[cfg(feature = "app-core")]
pub use uasig::{
    app_record_digest, is_scaas_purpose, sign_app_record, verify_app_record, verify_app_record_key,
    AppPath, AppRecordState,
};
#[cfg(feature = "wallet")]
pub use uasig::{
    membership_sig, membership_sig_current, msig_combine, msig_sig, msig_sig_app, msig_sig_current,
    msig_slot_sig_current, msig_update_typed_data, registration_typed_data, stored_kind, ua_sig,
    ua_sig_app, Slot, UaSigRequest,
};
#[cfg(feature = "wallet")]
pub use vault::{check_passphrase, PrfEnvelope, Unlock, Vault};
#[cfg(feature = "vectors")]
pub use vectors::{
    vectors_before_lock_waits, vectors_chunks_released, vectors_pause_after_copy,
    vectors_stack_clears,
};
#[cfg(feature = "wallet")]
pub use webauthn::{webauthn_assertion, webauthn_challenge, WEBAUTHN_MAX_ASSERTION};
#[cfg(feature = "wallet")]
pub use zeroize::ZeroizeOnDrop;
#[cfg(feature = "pqz")]
pub(crate) use {
    pqz_group::{cosigner, listed, quorum},
    seal::open_from,
};

use crate::UAError;
#[cfg(any(feature = "zether", feature = "pqz"))]
pub(crate) use kem::kem_pk_check;
#[cfg(any(feature = "zether", feature = "pqz"))]
pub(crate) use policy::metatx_sig;
#[cfg(feature = "pqz")]
pub(crate) use policy::{confirmed, pool_digest, pool_struct};
#[cfg(feature = "wallet")]
use rand_core::{OsRng, RngCore};
#[cfg(any(feature = "zether", feature = "pqz"))]
pub(crate) use sign::PoolFamily;
#[cfg(feature = "wallet")]
use std::sync::Arc;
#[cfg(feature = "pqz")]
// the PQZ facade's lease (T21 L82); unused, and so a -D warnings error, in a build without `pqz`
pub(crate) use store::{below, copied, Lease};
pub use store::{protect, MemoryProtection};
#[cfg(feature = "wallet")]
pub(crate) use store::{Handle, SecretStore};
#[cfg(feature = "pqz")]
pub use uasig::msig_holds_pqz;
#[cfg(feature = "pqz")]
pub(crate) use uasig::{
    msig_slot_sig_checked, msig_slot_sig_pool, signer_id, ua_sig_checked, ua_sig_pool,
};
#[cfg(feature = "wallet")]
use unicode_normalization::UnicodeNormalization;
#[cfg(feature = "wallet")]
use zeroize::{Zeroize, Zeroizing};

/// A wallet error; [`Error::code`] is the name the vector files use. `Display` never shows an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// An argument out of its range or form (index ≥ 2^31, a kind not derived from the seed, a bad mnemonic, JSON past its
    /// bounds).
    Argument,
    /// The handle's wallet was locked or freed after the handle was made (spec §8.2).
    KeyRevoked,
    /// The call needs secrets and the wallet is locked.
    WalletLocked,
    /// The kind exists but this build lacks it.
    KindUnavailable,
    /// The OS random number generator failed.
    Rng,
    /// Falcon key generation gave up after falcon-rs's 1,000 attempts (PQClean looped on), probability below
    /// 2^-1000 with a working stream (CLI-UAL-0066, Fable audit FR-9): no key.
    FalconKeygenCap,
    /// A Falcon signature this build made that does not verify under its own key: a fault (CLI-UAL-0066, FR-12); nothing
    /// returned.
    FalconSelfCheck,
    /// The signing policy refused the typed data: it is not what the `Expect` says the user confirmed (spec §5.4, MD-9); or a
    /// purpose an [`MlDsaSigner`] was not built for.
    PolicyRefused,
    /// A WebAuthn assertion that is not the chains' form for the expected challenge, or does not verify (spec §5.6).
    WebAuthnAssertion,
    /// A KEM key asked of a kind that holds none (CTR-UA-0032; an `msig` has none, MD-11; spec §6.1).
    KemHolder,
    /// A KEM input refused by its checks: `kemPk` scheme, length or modulus, a short ciphertext, an all-zero X25519 secret
    /// (spec §6.2); the derived key's self-test (FIPS 203 §7.3).
    KemCheck,
    /// An AEAD tag that does not verify (spec §7): no plaintext.
    Aead,
    /// A seal that does not open with this key, purpose and `aad` (decapsulation checks, tag), or a container whose sender
    /// signature, `UASig` form or member set does not verify (spec §6.3).
    SealOpen,
    /// A seal or container of a version or scheme other than 1 (spec §6.3).
    SealVersion,
    /// A container whose purpose, recipient, sender or key data is not the expected one, an `msig` sender without its
    /// `accepted` lookup or with a signer not accepted, an unknown member key (spec §6.3, C-03, CTR-UA-0037).
    ContainerSender,
    /// A link container created outside its session's window (spec §6.3, C-11).
    ContainerReplay,
    /// A vault that does not open with this passphrase or PRF secret (wrong, or the vault altered), or a seed vault whose
    /// payload is not BIP-39 entropy (spec §8.1).
    VaultOpen,
    /// A pin envelope outside `N ∈ {2^15, 2^16, 2^17}, r = 8, p = 1` (refused before scrypt runs; CLI-SGN-0021).
    VaultParams,
    /// A vault of a version other than 1 (`v: 2` and its tombstone): open it where it was made and export v1 (spec §8.1).
    VaultVersion,
    /// A backup older than the one the wallet holds, without [`AllowRollback`] (spec §6.3, C-11).
    BackupRollback,
    /// [`Wallet::unlock`] with a seed vault that opened but whose seed, with this BIP-39 passphrase, does not derive the UA of
    /// the kept manifest's first entry: another wallet's vault, or another BIP-39 passphrase. Not `VaultOpen` (the vault did
    /// open: a new vault passphrase does not help) and not `Argument` (the input is well formed); the wallet stays locked.
    WalletMismatch,
    /// A PQZ call whose `proofSystemId` or deployed parameter set is not this build's (spec §10.2: one set per build).
    PqzSetMismatch,
    /// A member's part of a taxed payment on a PQZ token with openings (`PQZL_SPLIT_ID`), until the member call checks the openings
    /// (MOK-0011). The token is not at fault, and another set does not help.
    PqzOpeningUnsupported,
    /// An operation this build does not make under a scoped key. No call of this crate answers it now (PQP-0142); the name stays.
    PqzScopedKeyUnsupported,
    /// The PQZ key handed is not the one the token reads: another class (registry, the token's own, with the opening), another
    /// token's or chain's scoped key, or a key that is not the account's registered one on an `OFFCHAIN` token (PQP-0142). Refused
    /// before any secret is used.
    PqzKeyMismatch,
    /// A call that decrypts under a token's own key without the opening, not given the holder's acceptance of that key's exposure for
    /// this chain and token ([`crate::facade::pqz::AcceptTokenKeyExposure`]). Refused before the key is used.
    TokenKeyExposureNotAccepted,
    /// An external key's answer that, once normalised (low-s, `v`), does not verify against its [`KeyRef`] under the request's
    /// role (spec §9.4, MD-13): nothing is returned.
    ExternalSignature,
    /// A WebAuthn assertion whose `authData` and `clientDataJSON` together exceed [`WEBAUTHN_MAX_ASSERTION`] (owner
    /// 2026-11-19, G3): nothing returned.
    WebAuthnTooLong,
    /// An app-core key handle used for an operation of another usage, or a `seal` / `open` whose `aad` starts with the
    /// key-wrap constant (scaas-sdk spec §12.2).
    AppKeyUsage,
    /// An app-core key handle of another scope or store (scaas-sdk spec §12.3).
    AppHandleForeign,
    /// `seal_key` of the app root key or a key derived from it (owner ruling A-3, 2026-11-23; scaas-sdk spec §12.3).
    AppKeyRooted,
    /// The arena holds its stated number of live app-core key handles (scaas-sdk spec §12.2); nothing dropped.
    AppArenaFull,
    /// An app record under a SCaaS purpose (`UAKinds`, `APP_PURPOSE_NS`, the seal purpose; scaas-sdk spec §12.4).
    AppPurposeRefused,
    /// An app record whose domain is a SCaaS contract's or the registry's, or not the path's form (scaas-sdk spec §12.4).
    AppDomainRefused,
    /// An app portable record whose domain `salt` is not its `app_id` (scaas-sdk spec §12.4).
    AppSaltMismatch,
    /// A PqChat content or `sealedInfo` whose padding or canonical JSON is not what a sealer writes (`pqchat_keys`; UA-7
    /// §6.5, pqchat-core spec §5 K4, K5): nothing returned.
    PqChatContent,
    /// A PqChat chain walk of more than 2^20 steps (CLI-PQC-0014): refused before any step.
    PqChatTooFar,
    /// A network of a family this build leaves out (plan T42: its `fam-<row>` feature is off); nothing derived or signed.
    FeatureMissing,
    /// A file whose bucket is above the platform's cap or the store's largest object (CLI-UAL-0065); nothing sealed or read.
    FileTooLarge,
    /// A file object whose length is not exactly `bucket(size) + 16` (CLI-UAL-0065): not decrypted.
    FileLength,
    /// A file object whose frame, once the tag verified, has a `len` other than the signed `size` or a non-zero pad byte
    /// (CLI-UAL-0065): no plaintext.
    FileFrame,
    /// A file whose SHA-256 is not the signed `sha256` (or an object whose SHA-256 is not `ctSha256`): no plaintext.
    FileHashMismatch,
    /// An Arweave data item `ua-rs` built that its own verifying parser refused (CLI-UAL-0064): nothing returned.
    ArweaveItem,
    /// Argon2id could not allocate its memory (argon2's `OutOfMemory`; user-profiles spec §7.5): never `Argument`.
    KdfOutOfMemory,
    /// A Zether pool transcript that is not the release's (its length, then its sha256 against `POOL_TRANSCRIPT_SHA256`),
    /// or a key built from it whose digest is not `POOL_KEY_DIGESTS[circuitId]` (ZAP-0074 "Proving keys"): no key.
    PoolTranscript,
    /// A Zether pool circuit specified and not built: 19, LegoGroth16 (ZAP-0043, PLANNED): no key, no proof. Also a
    /// circuit other than 16 or 17 given to `poolVerifyRagequit` (ZAP-0073).
    PoolCircuit,
    /// A Zether pool key not made for the `circuitId` named (ZAP-0073's strict entry): nothing verified.
    PoolKeyMismatch,
    /// A Zether pool proof refused by the strict entry: its length, a scalar `>= r`, a point's encoding, curve, subgroup
    /// or identity, or the reference verifier (ZAP-0036, ZAP-0073).
    PoolProof,
    /// A payment request whose `kemPk` does not hash to its `kemPkHash` (ZAP-0076's payer check): nothing built.
    KemHashMismatch,
    /// A payment request of another chain word or token than the pool paid (ZAP-0055's payer refusal): nothing built.
    AnonRequestForeign,
    /// A delivery whose opened note does not rebuild the leaf given (ZAP-0055, ZAP-0074): the note dropped, nothing
    /// returned.
    LeafMismatch,
    /// A published payment request the check could not verify from the reads given (ZAP-0076, ZAP-0054's payer
    /// rule): a word or a pointer missing, the key data not the payee's, a stored signature refused, an `msig` payee
    /// without agreed reads: nothing built.
    AnonRequestUnverified,
    /// A pool payout whose seed this process already sealed for another credit (another amount or key; PQP-0064): a second one
    /// would repeat its randomness. Nothing returned; the same credit again is answered.
    PqzSeedReused,
    /// The process's PQZ opening sealer takes no more seeds (its cap of 4,096) or was left broken by a panic: restart the
    /// process. Nothing sealed.
    PqzSealerUnusable,
    /// A read of a group's structure or key record that no strict majority of nodes gave (ARCH-POS-0015): nothing sealed, kept or
    /// installed (MOK-0005).
    ReadNotAgreed,
    /// A UA that is not an enabled and accepted direct member of the group in force.
    NotListedMember,
    /// A member's KEM key that its registry record does not authenticate (PTX-0043): nothing sealed to it.
    MemberKemRecord,
    /// A backup of the same key was made in the same second: a backup is named by that time. Nothing sealed; try again.
    PqzBackupTime,
    /// The wallet's own entries with one more backup record pass half of what a backup payload holds: nothing sealed. Drop the
    /// records of a version that is emptied.
    PqzBackupRecordsFull,
    /// A share not kept: the kept ones would pass half of what a backup payload holds, or it is past the eighth of one signer and
    /// group without its person's confirmation. Tell the sender.
    PqzSharesFull,
    /// The group used no key of the share's `pqzKeyHash` on the registry the share came with: not resealed.
    PqzKeyNotUsed,
    /// A proving call on a PQZ token with openings over a received note, without its line's deposit record or, of a hidden deposit, its
    /// step-1 credit (PQP-0112): hand them, as the reads' `needs` asks. Nothing proved.
    PqzSinkCreditNeeded,
    /// A verifier request whose statement is not the one its entry's struct and the records rebuild, or a step 2 that is not the one
    /// this seed derives: another deposit, leaf or statement (PQP-0104). Nothing signed.
    HandoffMismatch,
    /// A verifier request whose proof is empty, longer than its relation's bound, or does not verify over its statement (PQP-0104).
    /// Nothing signed.
    ProofNotValid,
    /// A debit of an `OFFCHAIN` token whose statement, rebuilt under each verifier fee given, never hashes to the statement hash of
    /// its call's verdict (PFS-0016): the fee's rows or the call's fields are not that debit's. Nothing is guessed or summed.
    PqzFeeUnmatched,
    /// A fault of this process that says nothing of the inputs (a worker thread or its context missing; outside the PQZL prover
    /// also memory and a caught panic): no verdict on the inputs, nothing returned. A PQZL prove that runs out of memory or
    /// panics is `Argument` (ARCH-POS-0013: whether it does can depend on what the statement's ciphertext decrypts to).
    InternalFault,
    /// A TreeKEM session's named refusal (`tree_public::TreeError`; spec 2026-11-23-pqchat-treekem §8, §10, §11).
    #[cfg(feature = "app-core")]
    Tree(tree_public::TreeError),
    Ua(UAError),
}

impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Error::Argument => "Argument",
            Error::KeyRevoked => "KeyRevoked",
            Error::WalletLocked => "WalletLocked",
            Error::KindUnavailable => "KindUnavailable",
            Error::Rng => "Rng",
            Error::FalconKeygenCap => "FalconKeygenCap",
            Error::FalconSelfCheck => "FalconSelfCheck",
            Error::PolicyRefused => "PolicyRefused",
            Error::WebAuthnAssertion => "WebAuthnAssertion",
            Error::WebAuthnTooLong => "WebAuthnTooLong",
            Error::KemHolder => "KemHolder",
            Error::KemCheck => "KemCheck",
            Error::Aead => "Aead",
            Error::SealOpen => "SealOpen",
            Error::SealVersion => "SealVersion",
            Error::ContainerSender => "ContainerSender",
            Error::ContainerReplay => "ContainerReplay",
            Error::VaultOpen => "VaultOpen",
            Error::VaultParams => "VaultParams",
            Error::VaultVersion => "VaultVersion",
            Error::BackupRollback => "BackupRollback",
            Error::WalletMismatch => "WalletMismatch",
            Error::PqzSetMismatch => "PqzSetMismatch",
            Error::PqzOpeningUnsupported => "PqzOpeningUnsupported",
            Error::PqzScopedKeyUnsupported => "PqzScopedKeyUnsupported",
            Error::PqzKeyMismatch => "PqzKeyMismatch",
            Error::TokenKeyExposureNotAccepted => "TokenKeyExposureNotAccepted",
            Error::ExternalSignature => "ExternalSignature",
            Error::AppKeyUsage => "AppKeyUsage",
            Error::AppHandleForeign => "AppHandleForeign",
            Error::AppKeyRooted => "AppKeyRooted",
            Error::AppArenaFull => "AppArenaFull",
            Error::AppPurposeRefused => "AppPurposeRefused",
            Error::AppDomainRefused => "AppDomainRefused",
            Error::AppSaltMismatch => "AppSaltMismatch",
            Error::PqChatContent => "PqChatContent",
            Error::PqChatTooFar => "PqChatTooFar",
            Error::FeatureMissing => "FeatureMissing",
            Error::FileTooLarge => "FileTooLarge",
            Error::FileLength => "FileLength",
            Error::FileFrame => "FileFrame",
            Error::FileHashMismatch => "FileHashMismatch",
            Error::ArweaveItem => "ArweaveItem",
            Error::KdfOutOfMemory => "KdfOutOfMemory",
            Error::PoolTranscript => "PoolTranscript",
            Error::PoolCircuit => "PoolCircuit",
            Error::PoolKeyMismatch => "PoolKeyMismatch",
            Error::PoolProof => "PoolProof",
            Error::KemHashMismatch => "KemHashMismatch",
            Error::AnonRequestForeign => "AnonRequestForeign",
            Error::LeafMismatch => "LeafMismatch",
            Error::AnonRequestUnverified => "AnonRequestUnverified",
            Error::PqzSeedReused => "PqzSeedReused",
            Error::PqzSealerUnusable => "PqzSealerUnusable",
            Error::ReadNotAgreed => "ReadNotAgreed",
            Error::NotListedMember => "NotListedMember",
            Error::MemberKemRecord => "MemberKemRecord",
            Error::PqzBackupTime => "PqzBackupTime",
            Error::PqzBackupRecordsFull => "PQZ_BACKUP_RECORDS_FULL",
            Error::PqzSharesFull => "PQZ_SHARES_FULL",
            Error::PqzKeyNotUsed => "PqzKeyNotUsed",
            Error::PqzSinkCreditNeeded => "PqzSinkCreditNeeded",
            Error::HandoffMismatch => "HandoffMismatch",
            Error::ProofNotValid => "ProofNotValid",
            Error::PqzFeeUnmatched => "PqzFeeUnmatched",
            Error::InternalFault => "InternalFault",
            #[cfg(feature = "app-core")]
            Error::Tree(e) => e.code(),
            Error::Ua(e) => e.code(),
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Ua(e) => e.fmt(f),
            other => f.write_str(other.code()),
        }
    }
}

impl std::error::Error for Error {}

impl From<UAError> for Error {
    fn from(e: UAError) -> Self {
        Error::Ua(e)
    }
}

pub type Result<T> = core::result::Result<T, Error>;

/// The networks of clientkeys `NETWORKS` (`seed.js`), their SLIP-44 paths, then those of `NATIVE_NETWORKS` (ua-rs-native spec
/// §4.1: an app's native backend; no import, no imported UA, no key proof).
#[cfg(feature = "wallet")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Network {
    Evm,
    Cosmos,
    HederaEcdsa,
    HederaEd25519,
    Sui,
    Stellar,
    Ton,
    Aptos,
    Solana,
    /// Bitcoin BIP-84 P2WPKH, `m/84'/c'/0'/k/i` (`c` 0 or 1, `k` 0 receive or 1 change), ECDSA over the BIP-143 sighash.
    BitcoinP2wpkh,
    /// Bitcoin BIP-86 P2TR key path, `m/86'/c'/0'/k/i`, BIP-340 over the BIP-341 sighash with the tweaked key.
    BitcoinP2tr,
    /// NEAR, `m/44'/397'/i'` (SLIP-10 ed25519), the implicit account id; no coin-type override.
    Near,
    /// Polkadot sr25519 (`substrate-bip39`, the bare account; junction paths through `Wallet::polkadot_key`), SS58; index 0 and
    /// no coin type only.
    Polkadot,
}

#[cfg(feature = "wallet")]
const NETWORK_NAMES: [(Network, &str); 13] = [
    (Network::Evm, "evm"),
    (Network::Cosmos, "cosmos"),
    (Network::HederaEcdsa, "hedera_ecdsa"),
    (Network::HederaEd25519, "hedera_ed25519"),
    (Network::Sui, "sui"),
    (Network::Stellar, "stellar"),
    (Network::Ton, "ton"),
    (Network::Aptos, "aptos"),
    (Network::Solana, "solana"),
    (Network::BitcoinP2wpkh, "bitcoin_p2wpkh"),
    (Network::BitcoinP2tr, "bitcoin_p2tr"),
    (Network::Near, "near"),
    (Network::Polkadot, "polkadot"),
];

#[cfg(feature = "wallet")]
impl Network {
    /// The `fam-<row>` feature that holds this network (plan T42; Hedera's ECDSA side is its EVM side).
    pub fn feature(self) -> &'static str {
        match self {
            Network::Evm | Network::HederaEcdsa => "fam-evm",
            Network::HederaEd25519 => "fam-hedera",
            Network::Cosmos => "fam-cosmos",
            Network::Sui => "fam-sui",
            Network::Stellar => "fam-soroban",
            Network::Ton => "fam-ton",
            Network::Aptos => "fam-aptos",
            Network::Solana => "fam-solana",
            Network::BitcoinP2wpkh | Network::BitcoinP2tr => "fam-btc",
            Network::Near => "fam-near",
            Network::Polkadot => "fam-dot",
        }
    }

    /// Whether this build has the network's family (its [`Network::feature`]).
    pub fn built(self) -> bool {
        match self.feature() {
            "fam-evm" => cfg!(feature = "fam-evm"),
            "fam-hedera" => cfg!(feature = "fam-hedera"),
            "fam-cosmos" => cfg!(feature = "fam-cosmos"),
            "fam-sui" => cfg!(feature = "fam-sui"),
            "fam-soroban" => cfg!(feature = "fam-soroban"),
            "fam-ton" => cfg!(feature = "fam-ton"),
            "fam-aptos" => cfg!(feature = "fam-aptos"),
            "fam-solana" => cfg!(feature = "fam-solana"),
            "fam-btc" => cfg!(feature = "fam-btc"),
            "fam-near" => cfg!(feature = "fam-near"),
            _ => cfg!(feature = "fam-dot"),
        }
    }

    /// `FeatureMissing` for a network this build leaves out.
    pub fn require(self) -> Result<()> {
        if self.built() {
            Ok(())
        } else {
            Err(Error::FeatureMissing)
        }
    }

    /// Every network, in the C ABI's order (`SCAAS_UA_NETWORK_*`: clientkeys `NETWORKS`, then `NATIVE_NETWORKS`).
    pub fn all() -> [Network; 13] {
        NETWORK_NAMES.map(|(n, _)| n)
    }
    /// The clientkeys name (`evm`, `hedera_ecdsa`, …).
    pub fn from_name(name: &str) -> Option<Network> {
        NETWORK_NAMES
            .iter()
            .find(|(_, n)| *n == name)
            .map(|(net, _)| *net)
    }
    pub fn name(self) -> &'static str {
        NETWORK_NAMES
            .iter()
            .find(|(net, _)| *net == self)
            .map_or("", |(_, n)| n)
    }
    /// The signature scheme of this network's keys (ua-rs-native spec §4.1): every `match` on it names each scheme, so a new
    /// one is a compile error where it is not handled, never a silent default.
    pub fn scheme(self) -> NativeScheme {
        match self {
            Network::Evm | Network::Cosmos | Network::HederaEcdsa | Network::BitcoinP2wpkh => {
                NativeScheme::Secp256k1Ecdsa
            }
            Network::BitcoinP2tr => NativeScheme::Bip340Taproot,
            Network::Polkadot => NativeScheme::Sr25519,
            Network::HederaEd25519
            | Network::Sui
            | Network::Stellar
            | Network::Ton
            | Network::Aptos
            | Network::Solana
            | Network::Near => NativeScheme::Ed25519,
        }
    }
    /// The derived UA kind of this network's scheme, the one kind an imported key of it may take (T20c, owner 2026-11-08):
    /// `ed25519` (`0x0102`) or `secp256k1` (`0x0108`) for the nine networks of clientkeys `NETWORKS`; `None` for the native
    /// networks of `NATIVE_NETWORKS`, which have no import and no imported UA (ua-rs-native spec §4.1).
    pub fn scheme_kind(self) -> Option<u16> {
        match self {
            Network::Evm | Network::Cosmos | Network::HederaEcdsa => Some(0x0108),
            Network::HederaEd25519
            | Network::Sui
            | Network::Stellar
            | Network::Ton
            | Network::Aptos
            | Network::Solana => Some(0x0102),
            Network::BitcoinP2wpkh | Network::BitcoinP2tr | Network::Near | Network::Polkadot => {
                None
            }
        }
    }
    pub(crate) fn bitcoin(self) -> bool {
        matches!(self, Network::BitcoinP2wpkh | Network::BitcoinP2tr)
    }
    /// The coin-type override this network takes (spec §4.5): NEAR none (it would alias `stellar` / `ton`); the nine any below
    /// 2^31 (checked at derivation).
    fn coin_ok(self, coin_type: Option<u32>) -> Result<()> {
        match (self, coin_type) {
            (Network::Near | Network::Polkadot, Some(_)) => Err(Error::Argument),
            (Network::BitcoinP2wpkh | Network::BitcoinP2tr, Some(c)) if c > 1 => {
                Err(Error::Argument)
            }
            _ => Ok(()),
        }
    }
    /// A network with a SCaaS family, whose key may sign the key proof (the nine; ua-rs-native spec §4.2).
    pub(crate) fn key_proof(self) -> bool {
        self.scheme_kind().is_some()
    }
    /// The SLIP-44 path of key `i` (Bitcoin: on chain `change`); element 1 is the coin type.
    fn path(self, i: u32, change: u32) -> Vec<u32> {
        const H: u32 = derive::HARDENED;
        match self {
            Network::Evm => vec![44 | H, 60 | H, H, 0, i],
            Network::Cosmos => vec![44 | H, 118 | H, H, 0, i],
            Network::HederaEcdsa => vec![44 | H, 3030 | H, H, 0, i],
            Network::HederaEd25519 => vec![44 | H, 3030 | H, H, H, i | H],
            Network::Sui => vec![44 | H, 784 | H, i | H, H, H],
            Network::Stellar => vec![44 | H, 148 | H, i | H],
            Network::Ton => vec![44 | H, 607 | H, i | H],
            Network::Aptos => vec![44 | H, 637 | H, i | H, H, H],
            Network::Solana => vec![44 | H, 501 | H, i | H, H],
            Network::BitcoinP2wpkh => vec![84 | H, H, H, change, i],
            Network::BitcoinP2tr => vec![86 | H, H, H, change, i],
            Network::Near => vec![44 | H, 397 | H, i | H],
            // Polkadot keys come from the substrate-bip39 mini-secret, not from a BIP-32 / SLIP-10 path
            Network::Polkadot => vec![],
        }
    }
}

/// The signature scheme of a native network's keys (ua-rs-native spec §4.1, §4.2).
#[cfg(feature = "wallet")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeScheme {
    /// ECDSA secp256k1, RFC 6979 (no extra data), low-s, `r ‖ s ‖ v`.
    Secp256k1Ecdsa,
    /// BIP-340 over the BIP-341 key-path tweaked key (BIP-86).
    Bip340Taproot,
    /// Ed25519 (RFC 8032).
    Ed25519,
    /// sr25519 (schnorrkel, context `substrate`).
    Sr25519,
}

/// What the store keeps one slot for.
#[cfg(feature = "wallet")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum KeyId {
    Ua(u16, u32, u32),
    Native(Network, u32, Option<u32>),
    /// A Bitcoin key of the change chain: network, coin type, index (the receive chain is `Native`; ua-rs-native spec §4.3).
    BitcoinChange(Network, Option<u32>, u32),
    /// A Polkadot junction path's key: the SHA-256 of the path (one canonical spelling per key; the bare key is `Native`).
    Polkadot([u8; 32]),
    /// A UA's KEM key: its UA and the KEM record's version (spec §6.1).
    Kem([u8; 32], u64),
    /// A payment KEM key: its UA, family and version (ZAP-0054).
    PaymentKem([u8; 32], u8, u64),
    /// Imported key `n` (`native-import:<network>:<n>`, spec §8.3).
    Import(u32),
    /// The Zether key `m/12381/<coin>/<account>/<use>` (spec §10.1, feature `zether`).
    #[cfg(feature = "zether")]
    Zether(u32, u32, u32),
    /// The Zether pool's spend handle: `poolSeed` of a UA, the handle's `(chainUid, token)` (ZAP-0053, feature `zether`).
    #[cfg(feature = "zether")]
    ZetherPool([u8; 32], [u8; 32], [u8; 20]),
    /// The PQZ leaf `seed32` of `account` / `index` / key version (spec §10.2, group 3g C8; feature `pqz`).
    #[cfg(feature = "pqz")]
    Pqz(u32, u32, u64),
    /// A PQZ `seed32` rebuilt from an `msig`'s k-of-n backup, by its key hash (T16a, feature `pqz`).
    #[cfg(feature = "pqz")]
    PqzHeld([u8; 32]),
    /// A held key of an `msig`'s opening record, `seed32 ‖ openKemSeed`, by its key hash (MOK-0001, feature `pqz`): apart from
    /// [`Self::PqzHeld`], so the registry-class facade and the proof path never find it.
    #[cfg(feature = "pqz")]
    PqzHeldOpening([u8; 32]),
    /// A three-key PQZ handle's slot `seed32 ‖ openKemSeed` of `account` / `index` / UA / chainUid / token (`None`:
    /// `offchain-shared`) / key version (T21 O5 (b), feature `pqz`).
    #[cfg(feature = "pqz")]
    PqzScoped(u32, u32, [u8; 32], [u8; 32], Option<[u8; 20]>, u64),
    /// The `offchain-token` seed of a token without the opening: account / index / chainUid / token / key version (CTR-PQZ-0037,
    /// feature `pqz`).
    #[cfg(feature = "pqz")]
    PqzToken(u32, u32, [u8; 32], [u8; 20], u64),
    /// The PQZ pool's spend tier of a UA: its `poolSeed` (PQP-0126, pqz-pool L3 Task 2; feature `pqz`).
    #[cfg(feature = "pqz")]
    PqzPoolSpend([u8; 32]),
    /// The PQZ pool's full view tier of a UA: `fvkSeed` and `ak` per hash instance.
    #[cfg(feature = "pqz")]
    PqzPoolFull([u8; 32]),
    /// The PQZ pool's incoming view tier of a UA: shared (`None`) or of one payment KEM version.
    #[cfg(feature = "pqz")]
    PqzPoolIncoming([u8; 32], Option<u64>),
    /// A payment KEM key a PQZ pool tier's slot derives: that slot (the seed's origin), the family and the version (an
    /// imported view key's from another seed stays apart from this wallet's own key of the same UA and version).
    #[cfg(feature = "pqz")]
    PaymentKemIn(store::Slot, u8, u64),
}

/// A mnemonic as clientkeys `normalizeMnemonic` (NFKD, lower case, single spaces), at most 1 KiB and 24 words (spec §9.3),
/// English, with its checksum.
#[cfg(feature = "wallet")]
fn parse_mnemonic(words: &str) -> Result<bip39::Mnemonic> {
    if words.len() > 1024 {
        return Err(Error::Argument);
    }
    let nfkd = sized(|| words.nfkd());
    let lower = sized(|| nfkd.chars().flat_map(char::to_lowercase));
    if lower.split_whitespace().count() > 24 {
        return Err(Error::Argument);
    }
    let joined = Zeroizing::new(lower.split_whitespace().collect::<Vec<_>>().join(" "));
    bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &joined)
        .map_err(|_| Error::Argument)
}

/// `chars()` collected into a buffer of its exact size (counted on a first pass), so no reallocation frees an unwiped copy of
/// a secret string (T21 L32).
#[cfg(feature = "wallet")]
pub(crate) fn sized<I: Iterator<Item = char>>(chars: impl Fn() -> I) -> Zeroizing<String> {
    let mut s = Zeroizing::new(String::with_capacity(chars().map(char::len_utf8).sum()));
    s.extend(chars());
    s
}

/// Whether `word` is one word of the BIP-39 English list (NFKD, lower case, surrounding white space ignored): an import
/// screen's per-word check (scaas-sdk spec §6.4, R17), so the list never leaves `ua-rs`.
#[cfg(feature = "wallet")]
pub fn bip39_word_in_list(word: &str) -> bool {
    let nfkd = sized(|| word.trim().nfkd());
    let lower = sized(|| nfkd.chars().flat_map(char::to_lowercase));
    bip39::Language::English.find_word(&lower).is_some()
}

#[cfg(feature = "wallet")]
const INDEX_INFO: &[u8] = b"scaas.keystore.index.v2";
/// The longest `accounts` array an index MAC covers: 1,024 rows of a few hundred bytes.
#[cfg(feature = "wallet")]
const INDEX_ACCOUNTS_MAX: usize = 1 << 20;

/// The public fields of a keystore seed entry the index MAC covers (scaas-sdk spec §6.2), in its canonical order.
/// `accounts_json` is the entry's `accounts` array as the container holds it: compact JSON, each row's fields in the order
/// clientkeys writes them; `vaults` the entry's vault texts by label (scaas-sdk T13b ruling 3: the MAC covers them).
#[cfg(feature = "wallet")]
pub struct IndexFields<'a> {
    pub id: &'a str,
    pub label: &'a str,
    pub words: u32,
    pub fingerprint: &'a str,
    pub origin: &'a str,
    pub class: &'a str,
    pub warnings: &'a [String],
    pub backup: &'a str,
    pub accounts_json: &'a str,
    pub vaults: &'a std::collections::BTreeMap<String, String>,
}

/// The MAC's input (clientkeys `indexCanonical`): `{"id":…,"label":…,"words":…,"fingerprint":…,"origin":…,"class":…,
/// "warnings":[…],"backup":…,"accounts":[…],"vaults":{label:text,…}}`, the vaults by sorted label, strings as `JSON.stringify`
/// writes them. `Argument` when `accounts_json` is not one JSON array (1 MiB, depth 3) written without white space outside its
/// strings.
#[cfg(feature = "wallet")]
pub fn index_canonical(f: &IndexFields) -> Result<String> {
    let v = bounded::json(f.accounts_json.as_bytes(), INDEX_ACCOUNTS_MAX, 3)?;
    if !v.is_array() || serde_json::to_string(&v).map_or(0, |t| t.len()) != f.accounts_json.len() {
        return Err(Error::Argument);
    }
    let s = |x: &str| serde_json::Value::from(x).to_string();
    let warnings = serde_json::Value::from(f.warnings.to_vec()).to_string();
    let vaults = serde_json::to_string(f.vaults).map_err(|_| Error::Argument)?; // a BTreeMap: keys sorted
    Ok(format!(
        "{{\"id\":{},\"label\":{},\"words\":{},\"fingerprint\":{},\"origin\":{},\"class\":{},\"warnings\":{warnings},\"backup\":{},\"accounts\":{},\"vaults\":{vaults}}}",
        s(f.id),
        s(f.label),
        f.words,
        s(f.fingerprint),
        s(f.origin),
        s(f.class),
        s(f.backup),
        f.accounts_json
    ))
}

/// The 64-byte BIP-39 seed of `entropy` with the passphrase (NFKD).
#[cfg(feature = "wallet")]
fn seed_of(entropy: &[u8], bip39_passphrase: &str) -> Result<Zeroizing<[u8; 64]>> {
    let m = bip39::Mnemonic::from_entropy(entropy).map_err(|_| Error::Argument)?;
    let pass = sized(|| bip39_passphrase.nfkd());
    Ok(Zeroizing::new(m.to_seed_normalized(&pass)))
}

/// The entropy of a parsed mnemonic, at its BIP-39 length; the `Mnemonic` (word indices, `ZeroizeOnDrop`) is dropped here.
#[cfg(feature = "wallet")]
fn entropy_of(m: bip39::Mnemonic) -> Result<Zeroizing<Vec<u8>>> {
    let (mut a, len) = m.to_entropy_array();
    let e = Zeroizing::new(a.get(..len).ok_or(Error::Argument)?.to_vec());
    a.zeroize();
    Ok(e)
}

#[cfg(feature = "wallet")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum BackupState {
    Fresh,
    Revealed,
    Challenged,
    Verified,
}

/// The recovery phrase of a new wallet (spec §8.4, CLI-SGN-0011, clientkeys `SeedBackup`): shown once ([`SeedBackup::reveal`]),
/// confirmed by three words at random positions ([`SeedBackup::challenge`], [`SeedBackup::verify`]), only then handed out once
/// ([`SeedBackup::take`]) and forgotten. States `fresh → revealed → challenged → verified → taken`.
#[cfg(feature = "wallet")]
pub struct SeedBackup {
    entropy: Option<Zeroizing<Vec<u8>>>,
    state: BackupState,
    asked: [usize; 3],
}

/// The capacity of [`SeedBackup::reveal`]'s buffer: 24 words of at most 8 letters, each with its space.
#[cfg(feature = "wallet")]
const REVEAL_CAP: usize = 24 * 9;

#[cfg(feature = "wallet")]
impl SeedBackup {
    fn words(&self) -> Result<bip39::Mnemonic> {
        bip39::Mnemonic::from_entropy(self.entropy.as_deref().ok_or(Error::Argument)?)
            .map_err(|_| Error::Argument)
    }

    /// The words, once (`Argument` after), in a buffer of capacity 24 × 9 reserved before they are written.
    pub fn reveal(&mut self) -> Result<Zeroizing<String>> {
        store::cleared(|| {
            if self.state != BackupState::Fresh {
                return Err(Error::Argument);
            }
            // 24 English words of at most 8 letters and their spaces fit 24 × 9 bytes: reserved, so the buffer never moves (T21 L32)
            let mut words = Zeroizing::new(String::with_capacity(REVEAL_CAP));
            std::fmt::Write::write_fmt(&mut *words, format_args!("{}", self.words()?))
                .map_err(|_| Error::Argument)?;
            self.state = BackupState::Revealed;
            Ok(words)
        })
    }

    /// Three distinct positions to ask, 1-based and ascending (OS RNG); asked again after a miss. `Argument` before `reveal`.
    pub fn challenge(&mut self) -> Result<[usize; 3]> {
        store::cleared(|| {
            if !matches!(self.state, BackupState::Revealed | BackupState::Challenged) {
                return Err(Error::Argument);
            }
            let count = self.words()?.word_count();
            let bound = u32::try_from(count).map_err(|_| Error::Argument)?;
            let mut picked: Vec<usize> = Vec::with_capacity(3);
            while picked.len() < 3 {
                let mut b = [0u8; 4];
                OsRng.try_fill_bytes(&mut b).map_err(|_| Error::Rng)?;
                let n = u32::from_be_bytes(b);
                // uniform: draws above the last whole multiple of `count` are redrawn
                if n >= u32::MAX - u32::MAX % bound {
                    continue;
                }
                let i = usize::try_from(n % bound).map_err(|_| Error::Argument)?;
                if !picked.contains(&i) {
                    picked.push(i);
                }
            }
            picked.sort_unstable();
            let mut asked = [0usize; 3];
            asked.iter_mut().zip(&picked).for_each(|(a, p)| *a = *p);
            self.asked = asked;
            self.state = BackupState::Challenged;
            Ok(asked.map(|i| i + 1))
        })
    }

    /// Whether `answers` are the words at the asked positions, in order (case and surrounding space ignored); `true` makes the
    /// entropy available to [`SeedBackup::take`]. `Argument` before a challenge.
    pub fn verify(&mut self, answers: &[&str]) -> Result<bool> {
        store::cleared(|| {
            if self.state != BackupState::Challenged {
                return Err(Error::Argument);
            }
            let m = self.words()?;
            let words: Vec<&str> = m.words().collect();
            let ok = answers.len() == self.asked.len()
                && self.asked.iter().zip(answers).all(|(i, a)| {
                    words.get(*i)
                        == Some(&sized(|| a.trim().chars().flat_map(char::to_lowercase)).as_str())
                });
            if ok {
                self.state = BackupState::Verified;
            }
            Ok(ok)
        })
    }

    /// The entropy, once the words were confirmed; `None` before that and after the first call.
    pub fn take(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        if self.state != BackupState::Verified {
            return None;
        }
        self.entropy.take()
    }
}

/// A wallet: its secret store. `Send + Sync`, no `Clone`; dropping it locks it.
///
/// The handles are neither `Clone` nor `Debug` and give no secret bytes (spec §8.2; positive control first):
/// ```
/// use scaas_ua::wallet::{KemKeyPair, NativeKey, UaKey, Wallet};
/// fn need<T: Send + Sync>() {}
/// need::<UaKey>();
/// need::<NativeKey>();
/// need::<KemKeyPair>();
/// need::<Wallet>();
/// ```
/// ```compile_fail,E0277
/// fn need<T: Clone>() {}
/// need::<scaas_ua::wallet::UaKey>();
/// ```
/// ```compile_fail,E0277
/// fn need<T: Clone>() {}
/// need::<scaas_ua::wallet::NativeKey>();
/// ```
/// ```compile_fail,E0277
/// fn need<T: Clone>() {}
/// need::<scaas_ua::wallet::KemKeyPair>();
/// ```
/// ```compile_fail,E0277
/// fn need<T: Clone>() {}
/// need::<scaas_ua::wallet::Wallet>();
/// ```
/// ```compile_fail,E0277
/// fn need<T: std::fmt::Debug>() {}
/// need::<scaas_ua::wallet::UaKey>();
/// ```
/// ```compile_fail,E0277
/// fn need<T: std::fmt::Debug>() {}
/// need::<scaas_ua::wallet::NativeKey>();
/// ```
/// ```compile_fail,E0277
/// fn need<T: std::fmt::Debug>() {}
/// need::<scaas_ua::wallet::KemKeyPair>();
/// ```
/// ```compile_fail,E0277
/// fn need<T: std::fmt::Debug>() {}
/// need::<scaas_ua::wallet::Wallet>();
/// ```
#[cfg(feature = "wallet")]
#[cfg_attr(
    not(feature = "vectors"),
    doc = "A release build (no feature `vectors`) has no secret accessor and no RNG or fixed-randomness parameter (F-01):",
    doc = "```compile_fail,E0599",
    doc = "fn f(k: &scaas_ua::wallet::UaKey) {",
    doc = "    let _ = k.vectors_with_secret(|s| s.to_vec());",
    doc = "}",
    doc = "```",
    doc = "```compile_fail,E0599",
    doc = "fn f(w: &scaas_ua::wallet::Wallet) {",
    doc = "    let _ = w.vectors_entropy();",
    doc = "}",
    doc = "```",
    doc = "```compile_fail,E0599",
    doc = "fn f(k: &scaas_ua::wallet::UaKey) {",
    doc = "    let _ = k.vectors_sign_ua_fixed(&[0; 32], &[0; 32], &[0; 32]);",
    doc = "}",
    doc = "```",
    doc = "```compile_fail,E0599",
    doc = "fn f(k: &scaas_ua::wallet::UaKey) {",
    doc = "    let _ = k.vectors_musig2_session(&[], &[], &[0; 32]);",
    doc = "}",
    doc = "```",
    doc = "```compile_fail,E0599",
    doc = "let _ = scaas_ua::wallet::KemKeyPair::vectors_ephemeral(&[0; 96]);",
    doc = "```",
    doc = "```compile_fail,E0599",
    doc = "fn f(w: &scaas_ua::wallet::Wallet, k: &scaas_ua::wallet::UaKey) {",
    doc = "    let _ = w.vectors_link_seal(k, &[], \"1\", 0, &[0; 32], &[0; 32]);",
    doc = "}",
    doc = "```"
)]
pub struct Wallet {
    store: Arc<SecretStore>,
    /// the id every vault of this wallet carries (scaas-sdk T13b ruling 3): its seed vault's, else drawn at its first seal
    vault_id: std::sync::OnceLock<String>,
}

#[cfg(feature = "wallet")]
impl Wallet {
    /// A new wallet of 24 words (32 bytes of OS entropy) and no BIP-39 passphrase, and its backup.
    pub fn generate() -> Result<(Wallet, SeedBackup)> {
        let mut e = Zeroizing::new(vec![0u8; 32]);
        OsRng.try_fill_bytes(&mut e).map_err(|_| Error::Rng)?;
        let w = Wallet::from_entropy(&e, "")?;
        Ok((
            w,
            SeedBackup {
                entropy: Some(e),
                state: BackupState::Fresh,
                asked: [0; 3],
            },
        ))
    }

    /// The wallet of a 12- to 24-word English mnemonic (NFKD, case and spacing as clientkeys) and its BIP-39 passphrase.
    pub fn from_mnemonic(words: &str, bip39_passphrase: &str) -> Result<Wallet> {
        store::cleared(|| {
            let entropy = entropy_of(parse_mnemonic(words)?)?;
            Wallet::from_entropy(&entropy, bip39_passphrase)
        })
    }

    /// The store from the entropy, its BIP-39 seed and its `substrate-bip39` mini-secret (the passphrase as given; spec §4.3).
    fn from_entropy(entropy: &[u8], bip39_passphrase: &str) -> Result<Wallet> {
        store::cleared(|| {
            let w = Wallet {
                store: SecretStore::new(),
                vault_id: std::sync::OnceLock::new(),
            };
            w.store.open(
                entropy,
                &*seed_of(entropy, bip39_passphrase)?,
                &substrate::mini_secret(entropy, bip39_passphrase),
            )?;
            Ok(w)
        })
    }

    /// Waits for every operation in flight, wipes every secret and revokes every handle made before (spec §8.2).
    pub fn lock(&self) {
        self.store.lock();
    }

    /// The BIP-32 master key's fingerprint of this wallet's seed (clientkeys `masterFingerprint`; scaas-sdk spec §6.1): the
    /// first 4 bytes of HASH160 of the master public key. A wallet of the empty BIP-39 passphrase gives its seed's main-set
    /// fingerprint, the keystore's duplicate check. `WalletLocked` while locked.
    pub fn fingerprint(&self) -> Result<[u8; 4]> {
        self.store.with_seed(|seed| {
            Ok(bip32::XPrv::new(seed)
                .map_err(|_| Error::Argument)?
                .public_key()
                .fingerprint())
        })
    }

    /// The next BIP-85 child of this wallet (scaas-sdk spec §6.4; clientkeys `bip85Child`): BIP-85's BIP-39 application, 24
    /// words, `m/83696968'/39'/0'/24'/<i>'` with `i` the manifest's `bip85Next`, which is raised under the store's lock before
    /// the child is returned and never lowered, so a removed child's words never come back. The child's wallet (empty BIP-39
    /// passphrase) and its backup. The caller derives from a main set (an empty BIP-39 passphrase); `Argument` once the index
    /// would reach 2^31, `WalletLocked` while locked.
    pub fn bip85_child(&self) -> Result<(Wallet, SeedBackup)> {
        use hmac::{KeyInit as _, Mac as _};
        let entropy = self.store.with_all(|a, m| {
            let i = m.bip85_next;
            let next = i
                .checked_add(1)
                .filter(|n| *n < derive::HARDENED)
                .ok_or(Error::Argument)?;
            let seed: Zeroizing<[u8; 64]> =
                Zeroizing::new(a.seed_bytes()?.try_into().map_err(|_| Error::Argument)?);
            let path = [83696968, 39, 0, 24, i].map(|c| c | derive::HARDENED);
            let k = derive::bip32(&*seed, &path)?;
            let mut mac = hmac::Hmac::<sha2::Sha512>::new_from_slice(b"bip-entropy-from-k")
                .map_err(|_| Error::Argument)?;
            mac.update(&*k);
            let out = Zeroizing::new(mac.finalize().into_bytes().to_vec());
            m.bip85_next = next;
            Ok(Zeroizing::new(
                out.get(..32).ok_or(Error::Argument)?.to_vec(),
            ))
        })?;
        let w = Wallet::from_entropy(&entropy, "")?;
        Ok((
            w,
            SeedBackup {
                entropy: Some(entropy),
                state: BackupState::Fresh,
                asked: [0; 3],
            },
        ))
    }

    /// The number of words of this wallet's mnemonic (12, 15, 18, 21 or 24: its entropy's length), the keystore's `words` check
    /// (scaas-sdk spec §6.1). `WalletLocked` while locked.
    pub fn word_count(&self) -> Result<u32> {
        self.store
            .with_arena(|a| u32::try_from(a.entropy()?.len() * 3 / 4).map_err(|_| Error::Argument))
    }

    /// The keystore index MAC of a seed entry (clientkeys `indexMac`; scaas-sdk spec §6.2): `HMAC-SHA256(HKDF-SHA256(entropy,
    /// "", "scaas.keystore.index.v2", 32), canonical)` under this wallet's BIP-39 entropy. `Argument` for fields outside their
    /// form ([`index_canonical`]); `WalletLocked` while locked.
    pub fn index_mac(&self, fields: &IndexFields) -> Result<[u8; 32]> {
        let canonical = index_canonical(fields)?;
        self.store.with_arena(|a| {
            let k = hkdf_sha256(a.entropy()?, &[], INDEX_INFO, 32)?;
            Ok(hmac_sha256(&k, canonical.as_bytes()))
        })
    }

    /// Whether `mac` is [`Wallet::index_mac`] of `fields` (compared in constant time); errors as `index_mac`.
    pub fn verify_index_mac(&self, fields: &IndexFields, mac: &[u8; 32]) -> Result<bool> {
        let want = self.index_mac(fields)?;
        Ok(want.iter().zip(mac).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0)
    }

    /// The arena's memory protection now (spec §8.2, feature `mlock`, best effort): all zero while locked.
    pub fn memory_protection(&self) -> MemoryProtection {
        self.store.memory_protection()
    }

    /// Reopens a locked wallet from its entropy at the raised generation; earlier handles stay revoked. `Argument` if open.
    /// [`Wallet::unlock`] calls it.
    pub(crate) fn unlock_entropy(&self, entropy: &[u8], bip39_passphrase: &str) -> Result<()> {
        store::cleared(|| {
            self.store.open(
                entropy,
                &*seed_of(entropy, bip39_passphrase)?,
                &substrate::mini_secret(entropy, bip39_passphrase),
            )
        })
    }

    /// The UA key `kind` of `account` / `index` (spec §4): `Argument` for a value ≥ 2^31, index ≠ 0 on an EIP-2333 kind
    /// (`0x0104`–`0x0107`, `0x0112`), or a kind not derived from the seed; `KindUnavailable` for Falcon on a build without
    /// it; `WalletLocked` while locked.
    pub fn ua_key(&self, kind: u16, account: u32, index: u32) -> Result<UaKey> {
        let (secret, key_data) = self.store.key(KeyId::Ua(kind, account, index), |seed| {
            derive::ua_key(kind, derive::ua_secret(seed, kind, account, index)?)
        })?;
        // a MuSig2 participant (0x0110, 0x0112) or a bls12381-multi member (0x0121) has no UA of its own: its group is the UA
        let ua = if matches!(kind, 0x0110 | 0x0112 | 0x0121) {
            None
        } else {
            Some(crate::derive_ua(kind, &key_data, false)?)
        };
        if let Some(ua) = ua {
            self.store.note(|m| m.add_ua(kind, account, index, ua));
        }
        Ok(UaKey {
            kind,
            account,
            index,
            key_data,
            ua,
            secret,
            imported: false,
        })
    }

    /// Key `index` of `network` (clientkeys `deriveKey`), `coin_type` in place of the network's (Pi Network: `Stellar`,
    /// 314159); `Argument` for a value ≥ 2^31.
    pub fn native_key(
        &self,
        network: Network,
        index: u32,
        coin_type: Option<u32>,
    ) -> Result<NativeKey> {
        self.derive_native(network, coin_type, 0, index)
    }

    /// Bitcoin key `index` of chain `change` (0 receive, 1 change; ua-rs-native spec §5.1): `change` 0 is
    /// [`Wallet::native_key`]'s slot. `Argument` for another network, `change` outside {0, 1} or a coin type other than 0 / 1.
    pub fn bitcoin_key(
        &self,
        network: Network,
        coin_type: Option<u32>,
        change: u32,
        index: u32,
    ) -> Result<NativeKey> {
        if !network.bitcoin() || change > 1 {
            return Err(Error::Argument);
        }
        self.derive_native(network, coin_type, change, index)
    }

    fn derive_native(
        &self,
        network: Network,
        coin_type: Option<u32>,
        change: u32,
        index: u32,
    ) -> Result<NativeKey> {
        network.require()?;
        network.coin_ok(coin_type)?;
        if network == Network::Polkadot {
            if index != 0 {
                return Err(Error::Argument);
            }
            return self.polkadot_bare();
        }
        let id = if change == 0 {
            KeyId::Native(network, index, coin_type)
        } else {
            KeyId::BitcoinChange(network, coin_type, index)
        };
        let (secret, public_key) = self.store.key(id, |seed| {
            let s = derive::native_secret(seed, network, index, coin_type, change)?;
            let public = derive::native_public(network, &s)?;
            Ok((s, public))
        })?;
        self.store
            .note(|m| m.add_native(network, coin_type, index, change));
        Ok(NativeKey {
            network,
            index,
            coin_type,
            change,
            public_key,
            secret,
        })
    }

    /// The Polkadot key of the junction path `path` (spec §7.3; `sp-core` / polkadot.js): `""` is the bare account
    /// ([`Wallet::native_key`]'s slot), `//x` a hard junction, `/x` a soft one (a soft step draws a fresh nonce half from the OS
    /// RNG: its public key and address are reproducible, its signatures not). `Argument` for a path outside the grammar (a
    /// `///` password part, an empty junction, a byte outside `0x21`–`0x7e`, a junction over 64 bytes, `0x` or `+`, a number
    /// outside `u64` or with a leading zero, over 16 junctions or 512 bytes), or a 65th path; the path is noted in the manifest's
    /// `polkadotPaths` (public data).
    pub fn polkadot_key(&self, path: &str) -> Result<NativeKey> {
        Network::Polkadot.require()?;
        let junctions = substrate::parse_path(path)?;
        if junctions.is_empty() {
            return self.polkadot_bare();
        }
        let listed = self.store.manifest().polkadot_paths;
        if listed.len() >= manifest::MAX_POLKADOT_PATHS && !listed.iter().any(|p| p == path) {
            return Err(Error::Argument);
        }
        use sha2::Digest as _;
        let id = KeyId::Polkadot(sha2::Sha256::digest(path.as_bytes()).into());
        let (secret, public_key) = self.store.key_from_mini(id, |mini| {
            let sk = substrate::derive(&substrate::bare(mini)?[..], &junctions, sign::os_aux)?;
            let public = substrate::public(&sk[..])?;
            Ok((Zeroizing::new(sk.to_vec()), public))
        })?;
        self.store.note(|m| m.add_polkadot_path(path));
        Ok(NativeKey {
            network: Network::Polkadot,
            index: 0,
            coin_type: None,
            change: 0,
            public_key,
            secret,
        })
    }

    /// The bare Polkadot account (spec §7.2): the mini-secret's Ed25519-mode expansion, a 64-byte schnorrkel secret in the arena.
    fn polkadot_bare(&self) -> Result<NativeKey> {
        let (secret, public_key) =
            self.store
                .key_from_mini(KeyId::Native(Network::Polkadot, 0, None), |mini| {
                    let sk = substrate::bare(mini)?;
                    let public = substrate::public(&sk[..])?;
                    Ok((Zeroizing::new(sk.to_vec()), public))
                })?;
        self.store
            .note(|m| m.add_native(Network::Polkadot, None, 0, 0));
        Ok(NativeKey {
            network: Network::Polkadot,
            index: 0,
            coin_type: None,
            change: 0,
            public_key,
            secret,
        })
    }
}

/// Feature `zether` (spec §10.1, T14): the facade's key handle.
#[cfg(feature = "zether")]
impl Wallet {
    /// The Zether key of `coin` / `account` (`key_use` 7: the conf key, 8: the viewing key; any other `Argument`), BLS12-381,
    /// EIP-2333 path `m/12381/<coin>/<account>/<use>` (zether-prover `ZetherKey::derive`); `x` stays in this wallet's arena
    /// (`lock()` revokes the handle), `Y` and the UA come out. `WalletLocked` while locked.
    pub fn zether_key(
        &self,
        coin: u32,
        account: u32,
        key_use: u32,
    ) -> Result<crate::facade::zether::ZetherKey> {
        crate::facade::zether::derive(&self.store, coin, account, key_use)
    }

    /// The Zether pool's spend handle of `ua` on `(chain_uid, token)` (ZAP-0053; zether-pool L3 Task 8): `poolSeed` of `ua`
    /// from this wallet's own seed stays in its arena (`lock()` revokes the handle). `ua` is the UA the note's secrets are
    /// keyed by, of any kind: this wallet's own UA, the native id of a public depositor, or the `msig` or group-key UA whose
    /// deposit or KEM version this wallet's member builds. `WalletLocked` while locked.
    pub fn zether_pool_spend(
        &self,
        ua: [u8; 32],
        chain_uid: [u8; 32],
        token: [u8; 20],
    ) -> Result<ZetherPoolSpend> {
        pool::derive(&self.store, ua, chain_uid, token)
    }
}

/// Feature `pqz` (spec §10.2, T15): the facade's key handle and the one explicit export of a secret.
#[cfg(feature = "pqz")]
impl Wallet {
    /// The PQZ key of `account` / `index` (each below 2^31): `seed32 = HKDF-SHA256(seed, "scaas.ua.pq.v1",
    /// utf8("scaas.ua.pqz-mlwe.v1") ‖ be32(account) ‖ be32(index))` → `pqzl::keygen`; `seed32` stays in this wallet's arena
    /// (`lock()` revokes the handle), `pk` comes out. `WalletLocked` while locked.
    pub fn pqz_key(&self, account: u32, index: u32) -> Result<crate::facade::pqz::PqzKey> {
        self.pqz_key_version(account, index, 0)
    }

    /// The PQZ pool's spend handle of `ua` (PQP-0126's spend tier; pqz-pool L3 Task 2): `poolSeed` of `ua` from this
    /// wallet's own seed stays in its arena (`lock()` revokes the handle and the view handles made from it). `ua` is the UA
    /// the note's secrets are keyed by, of any kind: this wallet's own, or the `msig` or group-key UA whose deposit or
    /// request this wallet's member builds (PQP-0090). `WalletLocked` while locked.
    pub fn pqz_pool_spend(&self, ua: [u8; 32]) -> Result<crate::facade::pqz_pool::PqzPoolSpend> {
        crate::facade::pqz_pool::spend(&self.store, ua)
    }

    /// `poolViewKeyImport(bytes, ua, chainUid)` (PQP-0126; pqz-pool L3 Task 3): the view handle the bytes name, in this
    /// wallet's arena (`lock()` revokes it), after PQP-0126's checks against `read`, the caller's registry read of `ua`'s
    /// family-2 records on `chain_uid` ([`crate::facade::pqz_pool`]'s `viewkey` module). Each refusal is `Argument` with
    /// nothing kept; `PqzSetMismatch` in a build without a pool; `WalletLocked` while locked. **This import does not compare
    /// the key's `check` with the exporting device's** (PQP-0126, ZAP-0087's rule): the import returns `check`, and the caller
    /// (the SDK, `ViewKeyCheckUnconfirmed`) compares it after the import, before the handle issues a request or exports. A PQZ view handle has no signing call; the spend handle's address
    /// is its own store's seed's (B6, `RequestShown::not_own_seed`).
    pub fn pqz_pool_view_import(
        &self,
        bytes: &[u8],
        ua: [u8; 32],
        chain_uid: [u8; 32],
        read: &crate::facade::pqz_pool::PqzPoolKemRead<'_>,
    ) -> Result<crate::facade::pqz_pool::PqzPoolViewImported> {
        self.pqz_pool_view_import_if(bytes, ua, chain_uid, read, |_, _, _| true)?
            .ok_or(Error::InternalFault)
    }

    /// [`Self::pqz_pool_view_import`], the secret kept only where `fits` takes the answer; else `None`.
    pub(crate) fn pqz_pool_view_import_if(
        &self,
        bytes: &[u8],
        ua: [u8; 32],
        chain_uid: [u8; 32],
        read: &crate::facade::pqz_pool::PqzPoolKemRead<'_>,
        fits: impl FnOnce(&crate::facade::pqz_pool::Parsed, &[u64], &[u64]) -> bool,
    ) -> Result<Option<crate::facade::pqz_pool::PqzPoolViewImported>> {
        crate::facade::pqz_pool::view_import(&self.store, bytes, ua, chain_uid, read, fits)
    }

    /// The PQZ key of `account` / `index` at key version `version` (group 3g C8, ua-rs-sign T15o): version 0 is
    /// [`Wallet::pqz_key`]'s, every version v ≥ 1 appends `be64(v)` to the HKDF `info` (a single-key holder's rotation; an
    /// `msig` operator draws each version's `seed32` fresh instead, never from this). `WalletLocked` while locked.
    pub fn pqz_key_version(
        &self,
        account: u32,
        index: u32,
        version: u64,
    ) -> Result<crate::facade::pqz::PqzKey> {
        crate::facade::pqz::derive(&self.store, account, index, version)
    }

    /// The three-key handle of a PQZ key with the opening (T21 O5 (b), owner 2026-11-16; CLI-SGN-0051):
    /// `offchain-shared` (`scope.token` `None`) or `offchain-token` of a token with the opening, at `scope.version`. Its PQZ seed
    /// (K3-0002) and its opening KEM seed (K3-0006b) are derived from this wallet's seed into its arena (`lock()` revokes the handle);
    /// `pk` and the opening KEM key come out. `Argument` for an `msig`'s UA (MOK-0014): its record is built and its credits are
    /// checked from a held key only ([`Wallet::draw_pqz_opening_key`]). `WalletLocked` while locked.
    pub fn pqz_scoped_key(
        &self,
        scope: &crate::pqz3k::Scope,
    ) -> Result<crate::pqz3k::PqzKeyHandle> {
        crate::pqz3k::derive(&self.store, scope)
    }

    /// The PQZ key of `account` / `index` at key version `version` for one `OFFCHAIN` token that has its own key and **no
    /// opening** (class `offchain-token`, CTR-PQZ-0037; owner 2026-11-13). The token's verifier can recover the holder's key OF THIS
    /// TOKEN, and then every chain observer reads the holder's amounts in it; nothing else is exposed. Every call that decrypts under
    /// the handle takes the holder's acceptance of that ([`crate::facade::pqz::AcceptTokenKeyExposure`]). The handle proves debits of
    /// that token only, and only when the token's raw words say so ([`crate::facade::pqz::PqzTokenKey::call`]). `WalletLocked` while
    /// locked.
    pub fn pqz_token_key_without_opening(
        &self,
        account: u32,
        index: u32,
        chain_uid: &[u8; 32],
        token: &[u8; 20],
        version: u64,
    ) -> Result<crate::facade::pqz::PqzTokenKey> {
        crate::facade::pqz::token_key::derive(
            &self.store,
            account,
            index,
            chain_uid,
            token,
            version,
        )
    }

    /// The PQZ key of an `msig` rebuilt from its k-of-n backup (T16a, owner 2026-11-06; [`crate::facade::pqz_backup`]): the
    /// share `containers` (at most 16), each opened by `kk` as `expect` says (purpose `scaas/pqz-share/v1`); every header must
    /// be `(msig_ua, version, pqz_key_hash)` (the registered key's hash) with one `k` and `n`, the indices distinct, at least
    /// `k` of them; the rebuilt `seed32` must give a key of `pqz_key_hash`. Then it is installed in this wallet's store (lock
    /// revokes the handle) and this wallet's holder is the new operator. `Argument` for any of these; errors of the opening as
    /// [`KemKeyPair::open_container`]; `WalletLocked` while locked.
    ///
    /// It persists as an imported key does (T16b, owner 2026-11-06): listed in the manifest (`pqzHeld`, kept by `lock()`), in
    /// this wallet's backup and link payloads, and in a vault of label `pqz-held:<msig ua>:<version>:<pqzKeyHash>`
    /// ([`Wallet::seal_label_vault`]); after `unlock`, [`Wallet::open_label_vault`] of that vault holds it again (checked
    /// against `pqzKeyHash`) and [`Wallet::pqz_held_key`] returns it. The new operator should rotate to a new key version soon
    /// (spec 3g, `2026-11-06-pqz-key-versions.md` §1 / §7.2): every member who held k shares, and the old operator, can read
    /// under this version.
    #[cfg(feature = "pqz")]
    #[allow(clippy::too_many_arguments)]
    pub fn reconstruct_pqz_seed(
        &self,
        kk: &KemKeyPair,
        containers: &[SealedContainer],
        expect: &ContainerExpect,
        members: &crate::ua_portable::Members,
        current: &crate::ua_portable::Current,
        accepted: Option<&crate::ua_portable::Accepted>,
        record: &crate::pqz3k::GroupRecord,
    ) -> Result<crate::facade::pqz::PqzKey> {
        crate::facade::release_or_unlocked()?;
        record.agreed()?;
        if (record.kind, record.key_class) != (0x0120, 1) {
            return Err(Error::Argument);
        }
        let (msig_ua, version) = (&record.ua, record.version);
        let pqz_key_hash = &record.pqz_key_hash;
        // a seed listed for an opening record never becomes the facade's key (MOK-0003)
        self.store.manifest().one_use(pqz_key_hash, None)?;
        let k = crate::facade::pqz_backup::reconstruct(
            &self.store,
            kk,
            containers,
            expect,
            members,
            current,
            accepted,
            msig_ua,
            version,
            pqz_key_hash,
        )?;
        self.store.note(|m| {
            m.add_pqz_held(PqzHeldEntry {
                ua: *msig_ua,
                version,
                pqz_key_hash: *pqz_key_hash,
                opening: None,
            })
        });
        Ok(k)
    }

    /// Draws the PQZ key of an `msig`'s opening record (MOK-0001): the group `ua`, the key `version`, the scope `opening`. `seed32`
    /// comes from the OS generator inside the store, is held and is listed in the manifest with its record before this returns; no
    /// call returns it. The key is in its registration state: its public keys and its `R_REG` proof, nothing that reads or spends,
    /// until the group's record admits it ([`crate::pqz3k::HeldOpeningKey::admit`]). Seal its `pqz-held:` vault
    /// ([`Wallet::seal_label_vault`]) before the record is sent: a seed lost after that is a version nobody can use.
    /// `Argument` if this wallet holds a key drawn for that record, or for the zero token; `Rng` if the generator failed, nothing
    /// held; `WalletLocked` while locked.
    #[cfg(feature = "pqz")]
    pub fn draw_pqz_opening_key(
        &self,
        ua: &[u8; 32],
        version: u64,
        opening: &PqzHeldOpening,
    ) -> Result<crate::pqz3k::HeldOpeningKey> {
        crate::pqz3k::draw_held(&self.store, ua, version, opening, |b| {
            OsRng.try_fill_bytes(b).map_err(|_| Error::Rng)
        })
    }

    /// Test-only: [`Wallet::draw_pqz_opening_key`] from the generator `rng`.
    #[cfg(all(feature = "pqz", feature = "vectors"))]
    pub fn vectors_draw_pqz_opening_key(
        &self,
        ua: &[u8; 32],
        version: u64,
        opening: &PqzHeldOpening,
        rng: impl FnOnce(&mut [u8]) -> Result<()>,
    ) -> Result<crate::pqz3k::HeldOpeningKey> {
        crate::pqz3k::draw_held(&self.store, ua, version, opening, rng)
    }

    /// The key this wallet drew for an opening record, or reopened from its `pqz-held:` vault, a backup or a link, by its key
    /// hash, in its registration state. `Argument` unless the manifest lists it for an opening record and the store holds it;
    /// `WalletLocked` while locked.
    #[cfg(feature = "pqz")]
    pub fn pqz_opening_key(&self, pqz_key_hash: &[u8; 32]) -> Result<crate::pqz3k::HeldOpeningKey> {
        crate::pqz3k::held(&self.store, pqz_key_hash)
    }

    /// Whether this wallet may propose, for the group of `current`, a write that puts the group's own value under a key version
    /// (MOK-0003): `current` is an agreed read of the group's record at its current version. Refused: a version whose seed this
    /// wallet does not hold (`Wallet(Argument)`), whatever [`crate::pqz3k::HeldOpeningKey::admit`] refuses, a record that is not
    /// the current one (`NotCurrent`), one whose proof is not stored (`ProofNotStored`), and for a shield a later record already
    /// registered (`LaterRecord`), since a shield lands under the version current when it lands.
    #[cfg(feature = "pqz")]
    pub fn may_credit_group(
        &self,
        current: &crate::pqz3k::GroupRecord,
        write: crate::pqz3k::GroupWrite,
    ) -> core::result::Result<(), crate::pqz3k::Refused> {
        crate::pqz3k::may_credit(&self.store, current, write)
    }

    /// The PQZ key this wallet rebuilt ([`Wallet::reconstruct_pqz_seed`]) or reopened from its `pqz-held:` vault (T16b), by
    /// its key hash: `Argument` unless the manifest lists it and the store holds it (after `unlock`, open its vault first);
    /// `WalletLocked` while locked. Account and index `u32::MAX`.
    pub fn pqz_held_key(&self, pqz_key_hash: &[u8; 32]) -> Result<crate::facade::pqz::PqzKey> {
        if !self
            .store
            .manifest()
            .pqz_held
            .iter()
            .any(|e| e.pqz_key_hash == *pqz_key_hash)
        {
            return Err(Error::Argument);
        }
        crate::facade::pqz::held(&self.store, pqz_key_hash)
    }

    /// The 32-byte PQZ leaf `seed32` of `account` / `index` in the clear, for `pqz-cli` or a key oracle (spec §8.4,
    /// CTR-PQZ-0013): the only call that returns a secret, so it takes the marker value. The caller wipes it (`Zeroizing`).
    pub fn export_pqz_leaf_raw(
        &self,
        account: u32,
        index: u32,
        marker: crate::facade::pqz::AllowSecretExport,
    ) -> Result<Zeroizing<[u8; 32]>> {
        self.export_pqz_leaf_raw_version(account, index, 0, marker)
    }

    /// The key worker's side of CLI-SGN-0055 (clientkeys `sealPqKey`): the leaf `seed32` of `account` / `index` / `version`
    /// ([`Wallet::pqz_key_version`]'s) sealed as vault v2 under [`crate::facade::pqz::pqz_leaf_label`] and this wallet's vault
    /// id, as [`Wallet::seal_vault`] (the new-passphrase policy, `Argument`; the PRF envelope if given); open it with
    /// [`crate::facade::pqz::PqzKey::open_leaf`]. `Argument` for an index of 2^31 or more, `WalletLocked` while locked.
    pub fn seal_pq_key(
        &self,
        account: u32,
        index: u32,
        version: u64,
        vault_passphrase: &str,
        prf: Option<&PrfEnvelope>,
    ) -> Result<Vault> {
        let _lease = self.store.lease();
        let leaf = crate::facade::pqz::derive(&self.store, account, index, version)?.leaf()?;
        store::copied();
        Vault::seal(
            &self.vault_id()?,
            &crate::facade::pqz::pqz_leaf_label(account, index, version),
            &*leaf,
            vault_passphrase,
            prf,
        )
    }

    /// [`Wallet::export_pqz_leaf_raw`] of key version `version` ([`Wallet::pqz_key_version`]; T15o).
    pub fn export_pqz_leaf_raw_version(
        &self,
        account: u32,
        index: u32,
        version: u64,
        _: crate::facade::pqz::AllowSecretExport,
    ) -> Result<Zeroizing<[u8; 32]>> {
        crate::facade::pqz::derive(&self.store, account, index, version)?.leaf()
    }
}

#[cfg(feature = "wallet")]
impl Drop for Wallet {
    fn drop(&mut self) {
        self.store.lock();
    }
}

// `ZeroizeOnDrop` (the marker of zeroize: a type whose drop wipes what it holds) of each type a C ABI handle wraps (T12, spec
// §9.2 "`_free` zeroizes"); ua-c checks the bound statically. Where the wipe happens:
// - `Wallet`: its drop locks the store, which wipes and releases every arena chunk (`store.rs`, each `Chunk` zeroized at drop).
// - `UaKey`, `NativeKey`, `KemKeyPair`: no secret bytes of their own (their store's `Arc`, a generation and a slot); the slot is
//   wiped with its store, at the wallet's lock or drop, or, for an ephemeral key's own store, when its last handle drops.
// - `SeedBackup`: the entropy is `Zeroizing`.
// - `LinkSession`: its key's store is its own (wiped as above) and `from_link` wipes it whatever the outcome.
#[cfg(feature = "wallet")]
impl zeroize::ZeroizeOnDrop for Wallet {}
#[cfg(feature = "wallet")]
impl zeroize::ZeroizeOnDrop for UaKey {}
#[cfg(feature = "wallet")]
impl zeroize::ZeroizeOnDrop for NativeKey {}
#[cfg(feature = "wallet")]
impl zeroize::ZeroizeOnDrop for KemKeyPair {}
#[cfg(feature = "wallet")]
impl zeroize::ZeroizeOnDrop for SeedBackup {}
#[cfg(feature = "wallet")]
impl zeroize::ZeroizeOnDrop for LinkSession {}

/// A UA key handle: its store, generation and slot; no secret bytes. No `Clone`.
#[cfg(feature = "wallet")]
pub struct UaKey {
    kind: u16,
    account: u32,
    index: u32,
    key_data: Vec<u8>,
    ua: Option<[u8; 32]>,
    secret: Handle,
    /// The UA of an imported key ([`Wallet::imported_ua_key`], T20c): never a backup or link sender, never in `entries`.
    imported: bool,
}

#[cfg(feature = "wallet")]
impl UaKey {
    pub fn kind(&self) -> u16 {
        self.kind
    }
    pub fn account(&self) -> u32 {
        self.account
    }
    pub fn index(&self) -> u32 {
        self.index
    }
    pub fn key_data(&self) -> Vec<u8> {
        self.key_data.clone()
    }
    /// The UA; `None` for a MuSig2 participant (`0x0110`, `0x0112`).
    pub fn ua(&self) -> Option<[u8; 32]> {
        self.ua
    }
    /// The store this key's secret lives in, and so the wallet's seed beside it (B6: a published request's address
    /// compared with that seed's).
    #[cfg(any(feature = "zether", feature = "pqz"))]
    pub(crate) fn secret_store(&self) -> &std::sync::Arc<store::SecretStore> {
        self.secret.store()
    }
}

/// A native key handle; no secret bytes. No `Clone`.
#[cfg(feature = "wallet")]
pub struct NativeKey {
    network: Network,
    index: u32,
    coin_type: Option<u32>,
    /// Bitcoin's chain: 0 receive, 1 change; 0 elsewhere.
    change: u32,
    public_key: Vec<u8>,
    secret: Handle,
}

#[cfg(feature = "wallet")]
impl NativeKey {
    pub fn network(&self) -> Network {
        self.network
    }
    pub fn index(&self) -> u32 {
        self.index
    }
    pub fn coin_type(&self) -> Option<u32> {
        self.coin_type
    }
    /// Bitcoin's chain of this key: 0 receive, 1 change (0 on every other network).
    pub fn change(&self) -> u32 {
        self.change
    }
    /// The compressed secp256k1 key (P2TR: the internal key `P`) or the ed25519 key.
    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }
}

/// Test-only hooks (feature `vectors`, never in a release build): they hand out secrets.
#[cfg(feature = "vectors")]
mod vectors {
    use super::*;

    /// `(released, released with a non-zero byte)`: the arena chunks released on this thread (each wiped before it goes back;
    /// per thread, so tests running beside each other do not count for one another).
    pub fn vectors_chunks_released() -> (usize, usize) {
        store::vectors::chunks_released()
    }
    /// How often this thread cleared its stack after a use of a store secret.
    pub fn vectors_stack_clears() -> usize {
        store::vectors::stack_clears()
    }

    /// `f` runs once, on this thread, where the next leased operation holds its copy of a store secret, before it uses the
    /// copy (a vault's or a seal's KDF, a backup's seals, a group round): `lock()` from another thread meanwhile must wait
    /// (T21 L82).
    pub fn vectors_pause_after_copy(f: impl FnOnce() + 'static) {
        store::vectors::pause_after_copy(f)
    }

    /// `f` runs once, on this thread, when its next `lock()` finds a leased operation in flight, just before it waits for it.
    pub fn vectors_before_lock_waits(f: impl FnOnce() + 'static) {
        store::vectors::before_lock_waits(f)
    }

    impl Wallet {
        pub fn vectors_entropy(&self) -> Result<Zeroizing<Vec<u8>>> {
            self.store
                .with_arena(|a| Ok(Zeroizing::new(a.entropy()?.to_vec())))
        }
        pub fn vectors_seed(&self) -> Result<Zeroizing<[u8; 64]>> {
            self.store.seed()
        }
        /// The `substrate-bip39` mini-secret the store computed at open (spec §7.1).
        pub fn vectors_substrate_mini(&self) -> Result<Zeroizing<[u8; 32]>> {
            self.store.with_arena(|a| {
                Ok(Zeroizing::new(
                    a.mini()?.try_into().map_err(|_| Error::Argument)?,
                ))
            })
        }
        /// Bytes written to the store's arena.
        pub fn vectors_arena_used(&self) -> Result<usize> {
            self.store.used()
        }
        /// Whether `bytes` stand somewhere in the open arena.
        pub fn vectors_arena_holds(&self, bytes: &[u8]) -> Result<bool> {
            self.store.stands(bytes)
        }
        /// The FIPS 203 §7.3 self-tests run in this wallet's current store.
        pub fn vectors_kem_self_tests(&self) -> Result<usize> {
            self.store.self_tests()
        }
        pub fn vectors_unlock(&self, words: &str, bip39_passphrase: &str) -> Result<()> {
            self.unlock_entropy(&entropy_of(parse_mnemonic(words)?)?, bip39_passphrase)
        }
    }

    impl UaKey {
        /// `f` over the secret, under the store's guard, as a signer will run.
        pub fn vectors_with_secret<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Result<R> {
            self.secret.with(f)
        }
        /// Whether the bytes the handle's operations read lie in the arena and outside the handle itself.
        pub fn vectors_secret_in_arena(&self) -> Result<bool> {
            self.secret
                .in_arena((self as *const Self as usize, std::mem::size_of::<Self>()))
        }
    }

    impl NativeKey {
        pub fn vectors_with_secret<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Result<R> {
            self.secret.with(f)
        }
        pub fn vectors_secret_in_arena(&self) -> Result<bool> {
            self.secret
                .in_arena((self as *const Self as usize, std::mem::size_of::<Self>()))
        }
    }
}
