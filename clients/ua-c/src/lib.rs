// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! C ABI over `scaas-ua`; the header `include/scaas_ua.h` is generated from this file by cbindgen (tests/header.rs).
//! The caller owns every buffer; since ABI 6 (ua-rs-sign T12, spec §9.2) the opaque handles (`ScaasUaWallet`, `ScaasUaKey`,
//! `ScaasUaKemKey`, `ScaasUaLinkSession`, `ScaasUaSeedBackup`; T14: `ScaasUaZetherKey`; T15: `ScaasUaPqzKey`) are the only Rust allocations that cross it. Every export runs
//! inside `guard` (the one `catch_unwind`; `profile.release` keeps `panic = "unwind"`): a panic never unwinds into C, it is
//! `SCAAS_UA_ERR_INTERNAL` (frost-core's OS-RNG panics included, though no FROST call is exported). Status-returning exports go
//! through `run`, which also sets the thread-local `scaas_ua_last_error` detail; no detail carries an argument (a wallet error is
//! its status name). A handle's class is told before anything is read through its pointer (pqz-pool L3 Task 22, [`LIVE`]):
//! a handle of another class, a freed one or a pointer that is none is `SCAAS_UA_ERR_ARGUMENT`. UNAUDITED.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use scaas_ua as ua;
use std::any::TypeId;
use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Mutex, OnceLock, PoisonError, RwLock};
use std::{ptr, slice};
use ua::wallet as uw;

/// Bumped on any breaking signature or layout change; compare with `scaas_ua_abi_version()`. 5 -> 6: ua-rs-sign T12. 6 -> 7:
/// T26 A2-1, `current_json` after `accepted_json` in the container openers. 7 -> 8: ICP T1, `ScaasUaKind.lengths` holds
/// `SCAAS_UA_KIND_LENGTHS_MAX` lengths (`icp-principal`, NET-ICP-0005: 1 to 29 bytes), not two. 8 -> 9: `scaas_ua_wallet_pqz_scoped_key` takes
/// the holder's `kind` after `ua32` (MOK-0014).
pub const SCAAS_UA_ABI_VERSION: u32 = 9;

// The shared library never holds the test-only entry points (feature `vectors` of scaas-ua: secrets through hooks, F-01).
// The one exception is this crate's own test feature `vectors` (zether-pool L3 controller call 25d): the test runner's build
// apart (`--target-dir target/vectors`), never a shipped one; tests/refuse_vectors.rs proves that a build turning on
// scaas-ua's `vectors` without it still stops here.
// Review B-4: that test feature builds a debug library only; a release build with it (the product's file name) does not
// compile, since a C or C++ caller has no load check of its own.
#[cfg(all(feature = "vectors", not(debug_assertions)))]
compile_error!("ua-c's feature `vectors` is test-only: never in a release build");
#[cfg(not(feature = "vectors"))]
const _: () = assert!(
    !ua::build::VECTORS,
    "ua-c must not build scaas-ua with feature `vectors`"
);

/// The result of every fallible call: `SCAAS_UA_OK` or one of `SCAAS_UA_ERR_*`.
pub type ScaasUaStatus = i32;
pub const SCAAS_UA_OK: ScaasUaStatus = 0;
/// "UAKeyData": malformed key data, raw id or fixed-size input.
pub const SCAAS_UA_ERR_KEY_DATA: ScaasUaStatus = 1;
/// "UAIdInNativeSpace"
pub const SCAAS_UA_ERR_ID_IN_NATIVE_SPACE: ScaasUaStatus = 2;
/// "UAKindUnknown"
pub const SCAAS_UA_ERR_KIND_UNKNOWN: ScaasUaStatus = 3;
/// "UAKindNotDerived"
pub const SCAAS_UA_ERR_KIND_NOT_DERIVED: ScaasUaStatus = 4;
/// "UAKindNotNative"
pub const SCAAS_UA_ERR_KIND_NOT_NATIVE: ScaasUaStatus = 5;
/// "UAIdFormat"
pub const SCAAS_UA_ERR_ID_FORMAT: ScaasUaStatus = 6;
/// "UAPurposeUnknown"
pub const SCAAS_UA_ERR_PURPOSE_UNKNOWN: ScaasUaStatus = 7;
/// "UAArgument": NULL where a pointer is required, or a kind-table index out of range.
pub const SCAAS_UA_ERR_ARGUMENT: ScaasUaStatus = 8;
/// "UABuffer": `*out_len` was too small; it now holds the size needed.
pub const SCAAS_UA_ERR_BUFFER: ScaasUaStatus = 9;
/// "UAInternal": a fault of the library, not of the input: a caught panic (a bug), or a worker or memory fault.
pub const SCAAS_UA_ERR_INTERNAL: ScaasUaStatus = 10;
/// "UAPqzHolder": a PQZ key given for a kind that may not hold one (only 0x0130-0x0132, 0x0134, 0x0135 and a PQ-eligible msig may).
pub const SCAAS_UA_ERR_PQZ_HOLDER: ScaasUaStatus = 11;
/// "UAKemHolder": a KEM key or record given for a kind that may not hold one. The KEM holders are the single PQ kinds 0x0130-0x0132,
/// 0x0134 and 0x0135; an msig never holds a KEM key, PQ-eligible or not (CTR-UA-0032): a sender seals to each accepted member's key.
pub const SCAAS_UA_ERR_KEM_HOLDER: ScaasUaStatus = 12;
/// "UAKemVersion": a `setKemKey` record of version 0 (version 0 is the `register` key's) or past 2^64 − 1.
pub const SCAAS_UA_ERR_KEM_VERSION: ScaasUaStatus = 13;
/// "UAKemKeyLength": a KEM key that is empty or not 1,601 bytes (scheme byte + key).
pub const SCAAS_UA_ERR_KEM_KEY_LENGTH: ScaasUaStatus = 14;
/// "UAPqzPopHash": a PQZ key without its proof hash (or the reverse), a hash that is not 32 bytes, differs from the proof's
/// or is `keccak256("")`.
pub const SCAAS_UA_ERR_PQZ_POP_HASH: ScaasUaStatus = 15;
/// "UAPqzKeySet": `setPqzKey` on a registration that already has a PQZ key (write-once).
pub const SCAAS_UA_ERR_PQZ_KEY_SET: ScaasUaStatus = 16;
/// "UAKemScheme": the first byte of a KEM key is not an enabled KEM scheme id (only 1; 2 is reserved).
pub const SCAAS_UA_ERR_KEM_SCHEME: ScaasUaStatus = 17;
/// "UAMemberUnknown": an `msig` member's record is needed and was not given: key data alone does not show an `msig` member's eligibility.
/// The `_with` calls read it from `inner`; there it means an `inner` without that member, or one whose entry holds an `msig` (a third level).
pub const SCAAS_UA_ERR_MEMBER_UNKNOWN: ScaasUaStatus = 18;
/// "UAPoP": a registration's `msig` signature is not minimal at both levels: the registry would refuse it, so it is never built.
pub const SCAAS_UA_ERR_POP: ScaasUaStatus = 19;
/// "UAUnauthorized": `scaas_ua_replayed_member_sig`'s stored bytes are not that slot's acceptance, or the index is past the members.
pub const SCAAS_UA_ERR_UNAUTHORIZED: ScaasUaStatus = 20;
// ABI 6 (ua-rs-sign T12, spec §9.2): appended, nothing renumbered. A KEM key asked of a kind that holds none is UAKemHolder (12).
/// "UASealOpen": a seal that does not open with this key, purpose and aad, or a container whose sender signature, `UASig` form or
/// member set does not verify.
pub const SCAAS_UA_ERR_SEAL_OPEN: ScaasUaStatus = 21;
/// "UASealVersion": a seal or container of a version or scheme other than 1.
pub const SCAAS_UA_ERR_SEAL_VERSION: ScaasUaStatus = 22;
/// "UAKemCheck": a KEM input refused by its checks (kemPk scheme, length or modulus, ciphertext length, a non-canonical or small-order X25519 key).
pub const SCAAS_UA_ERR_KEM_CHECK: ScaasUaStatus = 23;
/// "UAAead": an AEAD tag that does not verify; nothing is written.
pub const SCAAS_UA_ERR_AEAD: ScaasUaStatus = 24;
/// "UAVaultOpen": a vault that does not open with this passphrase or PRF secret, or a seed vault whose payload is not BIP-39 entropy.
pub const SCAAS_UA_ERR_VAULT_OPEN: ScaasUaStatus = 25;
/// "UAVaultParams": a pin envelope outside N in {2^15, 2^16, 2^17}, r = 8, p = 1 (refused before scrypt runs).
pub const SCAAS_UA_ERR_VAULT_PARAMS: ScaasUaStatus = 26;
/// "UAVaultVersion": a vault of a version other than 1.
pub const SCAAS_UA_ERR_VAULT_VERSION: ScaasUaStatus = 27;
/// "UARawDigestRefused": `scaas_ua_sign_digest_raw` with a UA key (a UA key signs only the `ua_msg` it builds itself).
pub const SCAAS_UA_ERR_RAW_DIGEST_REFUSED: ScaasUaStatus = 28;
/// "UAPolicyRefused": the typed data is not what `expect_json` says the user confirmed (or `Any` without its opt-in).
pub const SCAAS_UA_ERR_POLICY_REFUSED: ScaasUaStatus = 29;
/// "UAExternalSignature": an external key's signature that does not verify against its key (phase 2; reserved).
pub const SCAAS_UA_ERR_EXTERNAL_SIGNATURE: ScaasUaStatus = 30;
/// "UAWalletLocked": the call needs the wallet's secrets and the wallet is locked.
pub const SCAAS_UA_ERR_WALLET_LOCKED: ScaasUaStatus = 31;
/// "UAKeyRevoked": the handle's wallet was locked or freed after the handle was made, or the link session was used.
pub const SCAAS_UA_ERR_KEY_REVOKED: ScaasUaStatus = 32;
/// "UAContainerSender": a container whose purpose, recipient, sender or key data is not the expected one, an `msig` sender without
/// `accepted_json` or with a signer not accepted, an unknown member key; a backup whose entropy does not derive its sender.
pub const SCAAS_UA_ERR_CONTAINER_SENDER: ScaasUaStatus = 33;
/// "UAContainerReplay": a link container created outside its session's window.
pub const SCAAS_UA_ERR_CONTAINER_REPLAY: ScaasUaStatus = 34;
/// "UABackupRollback": a backup older than the one the current wallet holds, without `scaas_ua_wallet_restore_backup_rollback`.
pub const SCAAS_UA_ERR_BACKUP_ROLLBACK: ScaasUaStatus = 35;
/// "UAWebAuthnAssertion": an assertion that is not the chains' form for the expected challenge, or does not verify.
pub const SCAAS_UA_ERR_WEBAUTHN_ASSERTION: ScaasUaStatus = 36;
/// "UAKindUnavailable": the kind exists but this build lacks it (Falcon without its C build, an external key in a release build,
/// a facade feature off); distinct from SCAAS_UA_ERR_KIND_UNKNOWN.
pub const SCAAS_UA_ERR_KIND_UNAVAILABLE: ScaasUaStatus = 37;
/// "UAWalletMismatch": `scaas_ua_wallet_unlock` with a seed vault (or BIP-39 passphrase) of another wallet; the wallet stays locked.
pub const SCAAS_UA_ERR_WALLET_MISMATCH: ScaasUaStatus = 38;
/// "UARng": the OS random number generator failed.
pub const SCAAS_UA_ERR_RNG: ScaasUaStatus = 39;
/// "UAPqzSetMismatch": a PQZ call whose `proofSystemId` or deployed parameter set (`scaas_ua_pqz_check_set`) is not this build's.
pub const SCAAS_UA_ERR_PQZ_SET_MISMATCH: ScaasUaStatus = 40;
/// "UAPqzKeyVersion": a PQZ key version other than `latest + 1`, or no version 0 stored (group 3g, KV-1; T15o: appended, ABI 6 kept).
pub const SCAAS_UA_ERR_PQZ_KEY_VERSION: ScaasUaStatus = 41;
/// "UAKeyInUse": a stored version of the UA holds this PQZ key (group 3g, KV-1; T15o).
pub const SCAAS_UA_ERR_KEY_IN_USE: ScaasUaStatus = 42;
/// "UAWebAuthnTooLong": an assertion whose authData and clientDataJSON together exceed 1,024 bytes (owner 2026-11-19, G3:
/// appended, ABI 6 kept).
pub const SCAAS_UA_ERR_WEBAUTHN_TOO_LONG: ScaasUaStatus = 43;
/// "UAPoolTranscript": a Zether pool transcript that is not the release's (its length, then its sha256), or a key built from it whose digest is not its row's: no key (zether-pool L3 Task 25: appended, ABI 8 kept).
pub const SCAAS_UA_ERR_POOL_TRANSCRIPT: ScaasUaStatus = 44;
/// "UAPoolCircuit": a Zether pool circuit specified and not built (19, LegoGroth16), or a circuit the call does not take: no key, no proof (zether-pool L3 Task 25: appended, ABI 8 kept).
pub const SCAAS_UA_ERR_POOL_CIRCUIT: ScaasUaStatus = 45;
/// "UAPoolKeyMismatch": a Zether pool key not made for the circuit named: nothing verified (zether-pool L3 Task 25: appended, ABI 8 kept).
pub const SCAAS_UA_ERR_POOL_KEY_MISMATCH: ScaasUaStatus = 46;
/// "UAPoolProof": a Zether pool proof refused by the strict entry (its length, a scalar, a point, the verifier) (zether-pool L3 Task 25: appended, ABI 8 kept).
pub const SCAAS_UA_ERR_POOL_PROOF: ScaasUaStatus = 47;
/// "UAKemHashMismatch": a payment KEM key whose hash is not the one registered or named (zether-pool L3 Task 25: appended, ABI 8 kept).
pub const SCAAS_UA_ERR_KEM_HASH_MISMATCH: ScaasUaStatus = 48;
/// "UAAnonRequestForeign": a payment request that is not this handle's (its recipient, chain or token) (zether-pool L3 Task 25: appended, ABI 8 kept).
pub const SCAAS_UA_ERR_ANON_REQUEST_FOREIGN: ScaasUaStatus = 49;
/// "UALeafMismatch": a Zether pool leaf that is not the one the opening rebuilds (zether-pool L3 Task 25: appended, ABI 8 kept).
pub const SCAAS_UA_ERR_LEAF_MISMATCH: ScaasUaStatus = 50;
/// "UAAnonRequestUnverified": a payment request whose KEM key was not checked against its registered hash (zether-pool L3 Task 25: appended, ABI 8 kept).
pub const SCAAS_UA_ERR_ANON_REQUEST_UNVERIFIED: ScaasUaStatus = 51;
/// "UAPqzSeedReused": a PQZ pool payout whose seed this process already sealed for another credit: nothing returned (pqz-pool L3 Task 12: appended, ABI 8 kept).
pub const SCAAS_UA_ERR_PQZ_SEED_REUSED: ScaasUaStatus = 52;
/// "UAPqzSealerUnusable": the process's PQZ opening sealer is full or was left broken by a panic: restart the process (pqz-pool L3 Task 12: appended, ABI 8 kept).
pub const SCAAS_UA_ERR_PQZ_SEALER_UNUSABLE: ScaasUaStatus = 53;
/// "UAPqzOpeningUnsupported": a member's part of a taxed payment on a PQZ token with openings, which the member call does not check yet: nothing signed (pqz-pool L3 Task 22: appended, ABI 8 kept).
pub const SCAAS_UA_ERR_PQZ_OPENING_UNSUPPORTED: ScaasUaStatus = 54;
/// "UAPqzScopedKeyUnsupported": no call of this build answers it (PQP-0142): the number is kept (pqz-pool L3 Task 22: appended, ABI 8 kept).
pub const SCAAS_UA_ERR_PQZ_SCOPED_KEY_UNSUPPORTED: ScaasUaStatus = 55;
/// "UAPqzSinkCreditNeeded": a proving call on a PQZ token with openings over a received note, without its line's deposit record or step-1 credit: nothing proved (pqz-pool L3, owner 2026-12-24: appended, ABI 8 kept).
pub const SCAAS_UA_ERR_PQZ_SINK_CREDIT_NEEDED: ScaasUaStatus = 56;
/// "UAHandoffMismatch": a PQZ verifier request whose statement is not the one its entry and the records rebuild, or a step 2 of another deposit or leaf: nothing signed (PQP-0104: appended, ABI 9 kept).
pub const SCAAS_UA_ERR_HANDOFF_MISMATCH: ScaasUaStatus = 57;
/// "UAProofNotValid": a PQZ verifier request whose proof is empty, longer than its relation's bound or does not verify: nothing signed (PQP-0104: appended, ABI 9 kept).
pub const SCAAS_UA_ERR_PROOF_NOT_VALID: ScaasUaStatus = 58;
/// "UAPaymentKemFamily": a payment record of a family the registry does not list (1 and 2 are) (ZAP-0054: appended, ABI 9 kept).
pub const SCAAS_UA_ERR_PAYMENT_KEM_FAMILY: ScaasUaStatus = 59;
/// "UAPaymentRequestToken": a payment request for the zero token (ZAP-0054: appended, ABI 9 kept).
pub const SCAAS_UA_ERR_PAYMENT_REQUEST_TOKEN: ScaasUaStatus = 60;
/// "UAPaymentRequestLength": a payment request whose `aK` is not of its family's length (32 B family 1, 64 B family 2) (ZAP-0054: appended, ABI 9 kept).
pub const SCAAS_UA_ERR_PAYMENT_REQUEST_LENGTH: ScaasUaStatus = 61;
/// "UAPqzFeeUnmatched": a debit of an OFFCHAIN token whose statement fits none of the verifier fees given, by the statement hash of its call's verdict: nothing checked further (PFS-0016: appended, ABI 9 kept).
pub const SCAAS_UA_ERR_PQZ_FEE_UNMATCHED: ScaasUaStatus = 62;
/// "UAPqzKeyMismatch": a PQZ key that is not the one the token reads: another class, another token's or chain's, or not the account's registered one: nothing used (PQP-0142: appended, ABI 9 kept).
pub const SCAAS_UA_ERR_PQZ_KEY_MISMATCH: ScaasUaStatus = 63;
/// "UATokenKeyExposureNotAccepted": a call that decrypts under a token's own PQZ key without the opening, not given the holder's acceptance for that chain and token: nothing used (PQP-0142: appended, ABI 9 kept).
pub const SCAAS_UA_ERR_TOKEN_KEY_EXPOSURE_NOT_ACCEPTED: ScaasUaStatus = 64;

/// The most key-data lengths a kind accepts (`icp-principal`: 1 to 29 bytes), the size of `ScaasUaKind.lengths`.
pub const SCAAS_UA_KIND_LENGTHS_MAX: usize = 29;

// Every kind of `ua::KINDS` fits `ScaasUaKind.lengths`, checked when the crate compiles (review C-4): a kind with more lengths
// fails the build here, not `scaas_ua_kind_info` at run time.
const _: () = {
    let mut rest: &[ua::Kind] = ua::KINDS;
    while let [kind, tail @ ..] = rest {
        assert!(
            kind.lengths.len() <= SCAAS_UA_KIND_LENGTHS_MAX,
            "a kind of ua::KINDS holds more lengths than ScaasUaKind.lengths (SCAAS_UA_KIND_LENGTHS_MAX)"
        );
        rest = tail;
    }
};

/// One row of the kind table. `name` and `group` are static NUL-terminated strings (never freed); `group` is NULL when
/// the kind has no group. `lengths[0..lengths_len]` are the accepted key-data lengths; `lengths_len == 0` means variable
/// length.
#[repr(C)]
pub struct ScaasUaKind {
    pub kind: u16,
    pub native: bool,
    pub lengths_len: u8,
    pub lengths: [u32; SCAAS_UA_KIND_LENGTHS_MAX],
    pub name: *const c_char,
    pub group: *const c_char,
}

/// One `msig` member: `id` is the member's 32-byte UA.
#[repr(C)]
pub struct ScaasUaMember {
    pub kind: u16,
    pub id: [u8; 32],
    pub weight: u16,
}

struct Fail(ScaasUaStatus, String);
type R<T> = Result<T, Fail>;

impl From<ua::UAError> for Fail {
    fn from(e: ua::UAError) -> Self {
        use ua::UAError::*;
        let status = match e {
            KeyData(_) => SCAAS_UA_ERR_KEY_DATA,
            IdInNativeSpace => SCAAS_UA_ERR_ID_IN_NATIVE_SPACE,
            KindUnknown(_) => SCAAS_UA_ERR_KIND_UNKNOWN,
            KindNotDerived(_) => SCAAS_UA_ERR_KIND_NOT_DERIVED,
            KindNotNative(_) => SCAAS_UA_ERR_KIND_NOT_NATIVE,
            IdFormat => SCAAS_UA_ERR_ID_FORMAT,
            PurposeUnknown => SCAAS_UA_ERR_PURPOSE_UNKNOWN,
            PqzHolder(_) => SCAAS_UA_ERR_PQZ_HOLDER,
            KemHolder(_) => SCAAS_UA_ERR_KEM_HOLDER,
            KemVersion => SCAAS_UA_ERR_KEM_VERSION,
            KemKeyLength => SCAAS_UA_ERR_KEM_KEY_LENGTH,
            PqzPopHash => SCAAS_UA_ERR_PQZ_POP_HASH,
            PqzKeySet => SCAAS_UA_ERR_PQZ_KEY_SET,
            PqzKeyVersion => SCAAS_UA_ERR_PQZ_KEY_VERSION,
            KeyInUse => SCAAS_UA_ERR_KEY_IN_USE,
            KemScheme => SCAAS_UA_ERR_KEM_SCHEME,
            KemCheck => SCAAS_UA_ERR_KEM_CHECK,
            MemberUnknown => SCAAS_UA_ERR_MEMBER_UNKNOWN,
            Pop => SCAAS_UA_ERR_POP,
            Unauthorized => SCAAS_UA_ERR_UNAUTHORIZED,
            NotVerifiable => SCAAS_UA_ERR_INTERNAL, // ua_portable::check_* only, not exported here
            PaymentKemFamily(_) => SCAAS_UA_ERR_PAYMENT_KEM_FAMILY,
            PaymentRequestToken => SCAAS_UA_ERR_PAYMENT_REQUEST_TOKEN,
            PaymentRequestLength(_) => SCAAS_UA_ERR_PAYMENT_REQUEST_LENGTH,
        };
        Fail(status, e.to_string())
    }
}
fn argument(what: &str) -> Fail {
    Fail(SCAAS_UA_ERR_ARGUMENT, format!("UAArgument: {what}"))
}
/// A wallet error: its status, the detail its name alone (`Display` of `uw::Error` never shows an input either).
impl From<uw::Error> for Fail {
    fn from(e: uw::Error) -> Self {
        use uw::Error as E;
        let status = match e {
            E::Ua(e) => return e.into(),
            E::Argument => SCAAS_UA_ERR_ARGUMENT,
            E::KeyRevoked => SCAAS_UA_ERR_KEY_REVOKED,
            E::WalletLocked => SCAAS_UA_ERR_WALLET_LOCKED,
            E::KindUnavailable => SCAAS_UA_ERR_KIND_UNAVAILABLE,
            E::Rng => SCAAS_UA_ERR_RNG,
            E::PolicyRefused => SCAAS_UA_ERR_POLICY_REFUSED,
            E::WebAuthnAssertion => SCAAS_UA_ERR_WEBAUTHN_ASSERTION,
            E::KemHolder => SCAAS_UA_ERR_KEM_HOLDER,
            E::KemCheck => SCAAS_UA_ERR_KEM_CHECK,
            E::Aead => SCAAS_UA_ERR_AEAD,
            E::SealOpen => SCAAS_UA_ERR_SEAL_OPEN,
            E::SealVersion => SCAAS_UA_ERR_SEAL_VERSION,
            E::ContainerSender => SCAAS_UA_ERR_CONTAINER_SENDER,
            E::ContainerReplay => SCAAS_UA_ERR_CONTAINER_REPLAY,
            E::VaultOpen => SCAAS_UA_ERR_VAULT_OPEN,
            E::VaultParams => SCAAS_UA_ERR_VAULT_PARAMS,
            E::VaultVersion => SCAAS_UA_ERR_VAULT_VERSION,
            E::BackupRollback => SCAAS_UA_ERR_BACKUP_ROLLBACK,
            E::WalletMismatch => SCAAS_UA_ERR_WALLET_MISMATCH,
            E::PqzSetMismatch => SCAAS_UA_ERR_PQZ_SET_MISMATCH,
            E::ExternalSignature => SCAAS_UA_ERR_EXTERNAL_SIGNATURE,
            E::WebAuthnTooLong => SCAAS_UA_ERR_WEBAUTHN_TOO_LONG,
            E::PoolTranscript => SCAAS_UA_ERR_POOL_TRANSCRIPT,
            E::PoolCircuit => SCAAS_UA_ERR_POOL_CIRCUIT,
            E::PoolKeyMismatch => SCAAS_UA_ERR_POOL_KEY_MISMATCH,
            E::PoolProof => SCAAS_UA_ERR_POOL_PROOF,
            E::KemHashMismatch => SCAAS_UA_ERR_KEM_HASH_MISMATCH,
            E::AnonRequestForeign => SCAAS_UA_ERR_ANON_REQUEST_FOREIGN,
            E::LeafMismatch => SCAAS_UA_ERR_LEAF_MISMATCH,
            E::AnonRequestUnverified => SCAAS_UA_ERR_ANON_REQUEST_UNVERIFIED,
            E::PqzSeedReused => SCAAS_UA_ERR_PQZ_SEED_REUSED,
            E::PqzSealerUnusable => SCAAS_UA_ERR_PQZ_SEALER_UNUSABLE,
            E::PqzOpeningUnsupported => SCAAS_UA_ERR_PQZ_OPENING_UNSUPPORTED,
            E::PqzScopedKeyUnsupported => SCAAS_UA_ERR_PQZ_SCOPED_KEY_UNSUPPORTED,
            E::PqzSinkCreditNeeded => SCAAS_UA_ERR_PQZ_SINK_CREDIT_NEEDED,
            E::HandoffMismatch => SCAAS_UA_ERR_HANDOFF_MISMATCH,
            E::ProofNotValid => SCAAS_UA_ERR_PROOF_NOT_VALID,
            E::PqzFeeUnmatched => SCAAS_UA_ERR_PQZ_FEE_UNMATCHED,
            E::PqzKeyMismatch => SCAAS_UA_ERR_PQZ_KEY_MISMATCH,
            E::TokenKeyExposureNotAccepted => SCAAS_UA_ERR_TOKEN_KEY_EXPOSURE_NOT_ACCEPTED,
            E::InternalFault => SCAAS_UA_ERR_INTERNAL,
            _ => SCAAS_UA_ERR_INTERNAL, // `#[non_exhaustive]`: a variant added later maps here until it has its status
        };
        fail(status)
    }
}
/// The two backup calls that take no read of the registry (MOK-0005).
fn backup_needs_reads() -> Fail {
    let detail = "UAKindUnavailable: PQZ_BACKUP_NEEDS_READS";
    Fail(SCAAS_UA_ERR_KIND_UNAVAILABLE, detail.into())
}
/// A failure whose detail is the status name.
fn fail(status: ScaasUaStatus) -> Fail {
    Fail(status, status_cstr(status).to_string_lossy().into_owned())
}
impl From<ua::json::JsonError> for Fail {
    fn from(e: ua::json::JsonError) -> Self {
        match e {
            ua::json::JsonError::Argument => argument("JSON"),
            ua::json::JsonError::Ua(e) => e.into(),
        }
    }
}

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::default());
}

/// The one `catch_unwind`: a panic becomes `SCAAS_UA_ERR_INTERNAL`.
fn guard<T>(f: impl FnOnce() -> R<T>) -> R<T> {
    catch_unwind(AssertUnwindSafe(f))
        .unwrap_or_else(|_| Err(Fail(SCAAS_UA_ERR_INTERNAL, "UAInternal: panic".into())))
}
/// A status-returning export: the status, with the detail ("" on success) stored for `scaas_ua_last_error`.
fn run(f: impl FnOnce() -> R<()>) -> ScaasUaStatus {
    let (status, detail) = match guard(f) {
        Ok(()) => (SCAAS_UA_OK, String::new()),
        Err(Fail(status, detail)) => (status, detail),
    };
    let _ = LAST_ERROR.try_with(|e| *e.borrow_mut() = CString::new(detail).unwrap_or_default());
    status
}
/// An infallible export: `fallback` on a panic.
fn safe<T>(fallback: T, f: impl FnOnce() -> T) -> T {
    guard(|| Ok(f())).unwrap_or(fallback)
}

fn arr<'a, const N: usize>(p: *const u8) -> R<&'a [u8; N]> {
    if p.is_null() {
        return Err(argument("NULL"));
    }
    Ok(unsafe { &*p.cast::<[u8; N]>() })
}
/// `len` items at `p`; NULL with `len == 0` is the empty slice.
fn bytes<'a, T>(p: *const T, len: usize) -> R<&'a [T]> {
    if len == 0 {
        return Ok(&[]);
    }
    if p.is_null() {
        return Err(argument("NULL"));
    }
    Ok(unsafe { slice::from_raw_parts(p, len) })
}
fn put<T>(p: *mut T, value: T) -> R<()> {
    if p.is_null() {
        return Err(argument("NULL"));
    }
    unsafe { p.write(value) };
    Ok(())
}
/// The bytes of a NUL-terminated string; the caller decodes them as UTF-8 and maps a failure per call.
fn cstr<'a>(p: *const c_char) -> R<&'a [u8]> {
    if p.is_null() {
        return Err(argument("NULL"));
    }
    Ok(unsafe { CStr::from_ptr(p) }.to_bytes())
}
/// Variable-size output: `*out_len` is the capacity on entry and the size written (or needed) on return.
fn write_var(out: *mut u8, out_len: *mut usize, b: &[u8]) -> R<()> {
    if out_len.is_null() {
        return Err(argument("NULL"));
    }
    let cap = unsafe { out_len.replace(b.len()) };
    if cap < b.len() {
        return Err(Fail(
            SCAAS_UA_ERR_BUFFER,
            format!("UABuffer: need {}", b.len()),
        ));
    }
    if b.is_empty() {
        return Ok(()); // an empty output (an empty plaintext) writes nothing: `out` may be NULL
    }
    if out.is_null() {
        return Err(argument("NULL"));
    }
    unsafe { ptr::copy_nonoverlapping(b.as_ptr(), out, b.len()) };
    Ok(())
}
/// `s` NUL-terminated; `*out_len` counts the NUL.
fn write_str(out: *mut c_char, out_len: *mut usize, s: &str) -> R<()> {
    write_var(
        out.cast(),
        out_len,
        CString::new(s).unwrap_or_default().as_bytes_with_nul(),
    )
}

/// The bytes of a string [`write_str`] has room for: none for a size query. `*out_len` is left as it is.
#[cfg(feature = "pqz")]
fn str_room(out: *const c_char, out_len: *const usize) -> R<usize> {
    if out_len.is_null() {
        return Err(argument("NULL"));
    }
    let cap = if out.is_null() {
        0
    } else {
        unsafe { *out_len }
    };
    Ok(cap.saturating_sub(1)) // the NUL
}

fn kind_row(i: usize) -> R<ScaasUaKind> {
    static STRINGS: OnceLock<Vec<(CString, Option<CString>)>> = OnceLock::new();
    let c = |s: &str| CString::new(s).unwrap_or_default();
    let strings = STRINGS.get_or_init(|| {
        ua::KINDS
            .iter()
            .map(|k| (c(k.name), k.group.map(c)))
            .collect()
    });
    let (k, s) = ua::KINDS
        .get(i)
        .zip(strings.get(i))
        .ok_or_else(|| argument("index"))?;
    if k.lengths.len() > SCAAS_UA_KIND_LENGTHS_MAX {
        return Err(fail(SCAAS_UA_ERR_INTERNAL)); // ScaasUaKind holds SCAAS_UA_KIND_LENGTHS_MAX lengths
    }
    let mut lengths = [0u32; SCAAS_UA_KIND_LENGTHS_MAX];
    lengths
        .iter_mut()
        .zip(k.lengths)
        .for_each(|(d, l)| *d = *l as u32);
    Ok(ScaasUaKind {
        kind: k.kind,
        native: k.native,
        lengths_len: k.lengths.len() as u8,
        lengths,
        name: s.0.as_ptr(),
        group: s.1.as_ref().map_or(ptr::null(), |g| g.as_ptr()),
    })
}

/// The library's `SCAAS_UA_ABI_VERSION`.
#[no_mangle]
pub extern "C" fn scaas_ua_abi_version() -> u32 {
    safe(0, || SCAAS_UA_ABI_VERSION)
}

/// The static code string of a status: "UAOk", "UAKeyData" ... "UAPurposeUnknown" (the vector files' `error` values),
/// "UAArgument", "UABuffer", "UAInternal", "UAPqzHolder", "UAKemHolder", "UAKemVersion", "UAKemKeyLength", "UAPqzPopHash",
/// "UAPqzKeySet", "UAKemScheme", "UAMemberUnknown", "UAPoP", "UAUnauthorized", then (ABI 6) "UA" and the wallet vector files'
/// `error` value: "UASealOpen" ... "UAWalletMismatch", "UARng", "UAPqzSetMismatch"; "UAStatusUnknown" for any other value.
#[no_mangle]
pub extern "C" fn scaas_ua_status_name(status: ScaasUaStatus) -> *const c_char {
    safe(c"UAStatusUnknown".as_ptr(), || status_cstr(status).as_ptr())
}

fn status_cstr(status: ScaasUaStatus) -> &'static CStr {
    match status {
        SCAAS_UA_OK => c"UAOk",
        SCAAS_UA_ERR_KEY_DATA => c"UAKeyData",
        SCAAS_UA_ERR_ID_IN_NATIVE_SPACE => c"UAIdInNativeSpace",
        SCAAS_UA_ERR_KIND_UNKNOWN => c"UAKindUnknown",
        SCAAS_UA_ERR_KIND_NOT_DERIVED => c"UAKindNotDerived",
        SCAAS_UA_ERR_KIND_NOT_NATIVE => c"UAKindNotNative",
        SCAAS_UA_ERR_ID_FORMAT => c"UAIdFormat",
        SCAAS_UA_ERR_PURPOSE_UNKNOWN => c"UAPurposeUnknown",
        SCAAS_UA_ERR_ARGUMENT => c"UAArgument",
        SCAAS_UA_ERR_BUFFER => c"UABuffer",
        SCAAS_UA_ERR_INTERNAL => c"UAInternal",
        SCAAS_UA_ERR_PQZ_HOLDER => c"UAPqzHolder",
        SCAAS_UA_ERR_KEM_HOLDER => c"UAKemHolder",
        SCAAS_UA_ERR_KEM_VERSION => c"UAKemVersion",
        SCAAS_UA_ERR_KEM_KEY_LENGTH => c"UAKemKeyLength",
        SCAAS_UA_ERR_PQZ_POP_HASH => c"UAPqzPopHash",
        SCAAS_UA_ERR_PQZ_KEY_SET => c"UAPqzKeySet",
        SCAAS_UA_ERR_KEM_SCHEME => c"UAKemScheme",
        SCAAS_UA_ERR_MEMBER_UNKNOWN => c"UAMemberUnknown",
        SCAAS_UA_ERR_POP => c"UAPoP",
        SCAAS_UA_ERR_UNAUTHORIZED => c"UAUnauthorized",
        SCAAS_UA_ERR_SEAL_OPEN => c"UASealOpen",
        SCAAS_UA_ERR_SEAL_VERSION => c"UASealVersion",
        SCAAS_UA_ERR_KEM_CHECK => c"UAKemCheck",
        SCAAS_UA_ERR_AEAD => c"UAAead",
        SCAAS_UA_ERR_VAULT_OPEN => c"UAVaultOpen",
        SCAAS_UA_ERR_VAULT_PARAMS => c"UAVaultParams",
        SCAAS_UA_ERR_VAULT_VERSION => c"UAVaultVersion",
        SCAAS_UA_ERR_RAW_DIGEST_REFUSED => c"UARawDigestRefused",
        SCAAS_UA_ERR_POLICY_REFUSED => c"UAPolicyRefused",
        SCAAS_UA_ERR_EXTERNAL_SIGNATURE => c"UAExternalSignature",
        SCAAS_UA_ERR_WALLET_LOCKED => c"UAWalletLocked",
        SCAAS_UA_ERR_KEY_REVOKED => c"UAKeyRevoked",
        SCAAS_UA_ERR_CONTAINER_SENDER => c"UAContainerSender",
        SCAAS_UA_ERR_CONTAINER_REPLAY => c"UAContainerReplay",
        SCAAS_UA_ERR_BACKUP_ROLLBACK => c"UABackupRollback",
        SCAAS_UA_ERR_WEBAUTHN_ASSERTION => c"UAWebAuthnAssertion",
        SCAAS_UA_ERR_KIND_UNAVAILABLE => c"UAKindUnavailable",
        SCAAS_UA_ERR_WALLET_MISMATCH => c"UAWalletMismatch",
        SCAAS_UA_ERR_RNG => c"UARng",
        SCAAS_UA_ERR_PQZ_SET_MISMATCH => c"UAPqzSetMismatch",
        SCAAS_UA_ERR_PQZ_KEY_VERSION => c"UAPqzKeyVersion",
        SCAAS_UA_ERR_KEY_IN_USE => c"UAKeyInUse",
        SCAAS_UA_ERR_WEBAUTHN_TOO_LONG => c"UAWebAuthnTooLong",
        SCAAS_UA_ERR_POOL_TRANSCRIPT => c"UAPoolTranscript",
        SCAAS_UA_ERR_POOL_CIRCUIT => c"UAPoolCircuit",
        SCAAS_UA_ERR_POOL_KEY_MISMATCH => c"UAPoolKeyMismatch",
        SCAAS_UA_ERR_POOL_PROOF => c"UAPoolProof",
        SCAAS_UA_ERR_KEM_HASH_MISMATCH => c"UAKemHashMismatch",
        SCAAS_UA_ERR_ANON_REQUEST_FOREIGN => c"UAAnonRequestForeign",
        SCAAS_UA_ERR_LEAF_MISMATCH => c"UALeafMismatch",
        SCAAS_UA_ERR_ANON_REQUEST_UNVERIFIED => c"UAAnonRequestUnverified",
        SCAAS_UA_ERR_PQZ_SEED_REUSED => c"UAPqzSeedReused",
        SCAAS_UA_ERR_PQZ_SEALER_UNUSABLE => c"UAPqzSealerUnusable",
        SCAAS_UA_ERR_PQZ_OPENING_UNSUPPORTED => c"UAPqzOpeningUnsupported",
        SCAAS_UA_ERR_PQZ_SCOPED_KEY_UNSUPPORTED => c"UAPqzScopedKeyUnsupported",
        SCAAS_UA_ERR_PQZ_SINK_CREDIT_NEEDED => c"UAPqzSinkCreditNeeded",
        SCAAS_UA_ERR_HANDOFF_MISMATCH => c"UAHandoffMismatch",
        SCAAS_UA_ERR_PROOF_NOT_VALID => c"UAProofNotValid",
        SCAAS_UA_ERR_PAYMENT_KEM_FAMILY => c"UAPaymentKemFamily",
        SCAAS_UA_ERR_PAYMENT_REQUEST_TOKEN => c"UAPaymentRequestToken",
        SCAAS_UA_ERR_PAYMENT_REQUEST_LENGTH => c"UAPaymentRequestLength",
        SCAAS_UA_ERR_PQZ_FEE_UNMATCHED => c"UAPqzFeeUnmatched",
        SCAAS_UA_ERR_PQZ_KEY_MISMATCH => c"UAPqzKeyMismatch",
        SCAAS_UA_ERR_TOKEN_KEY_EXPOSURE_NOT_ACCEPTED => c"UATokenKeyExposureNotAccepted",
        _ => c"UAStatusUnknown",
    }
}

/// The detail of this thread's last status-returning call, e.g. "UAKeyData: length"; "" after a success. Valid until
/// the next `scaas_ua_*` call on the same thread.
#[no_mangle]
pub extern "C" fn scaas_ua_last_error() -> *const c_char {
    safe(c"".as_ptr(), || LAST_ERROR.with(|e| e.borrow().as_ptr()))
}

/// The number of rows in the kind table.
#[no_mangle]
pub extern "C" fn scaas_ua_kind_count() -> usize {
    safe(0, || ua::KINDS.len())
}

/// Row `index` (below `scaas_ua_kind_count()`, else `SCAAS_UA_ERR_ARGUMENT`) of the kind table, in table order.
#[no_mangle]
pub extern "C" fn scaas_ua_kind_at(index: usize, out: *mut ScaasUaKind) -> ScaasUaStatus {
    run(|| put(out, kind_row(index)?))
}

/// The kind-table row of `kind`.
#[no_mangle]
pub extern "C" fn scaas_ua_kind_info(kind: u16, out: *mut ScaasUaKind) -> ScaasUaStatus {
    run(|| {
        let i = ua::KINDS
            .iter()
            .position(|k| k.kind == kind)
            .ok_or(ua::UAError::KindUnknown(kind))?;
        put(out, kind_row(i)?)
    })
}

#[no_mangle]
pub extern "C" fn scaas_ua_is_native(kind: u16) -> bool {
    safe(false, || ua::is_native(kind))
}

#[no_mangle]
pub extern "C" fn scaas_ua_is_zether(kind: u16) -> bool {
    safe(false, || ua::is_zether(kind))
}

#[no_mangle]
pub extern "C" fn scaas_ua_is_signing(kind: u16) -> bool {
    safe(false, || ua::is_signing(kind))
}

#[no_mangle]
pub extern "C" fn scaas_ua_is_member(kind: u16, hedera_native: bool) -> bool {
    safe(false, || ua::is_member(kind, hedera_native))
}

/// Whether `kind` may hold a PQZ key attribute (mldsa44, mldsa65, fndsa512, mldsa87, fndsa1024); these single kinds are also the
/// only KEM holders. A PQ-eligible msig may hold a PQZ key (`scaas_ua_msig_pqz_eligible`), never a KEM key (CTR-UA-0032).
#[no_mangle]
pub extern "C" fn scaas_ua_is_pqz_holder(kind: u16) -> bool {
    safe(false, || ua::is_pqz_holder(kind))
}

/// `*out = true` iff the `msig` key data is PQ-eligible: its members outside 0x0130-0x0135 weigh less than the threshold. An `msig`
/// member is `SCAAS_UA_ERR_MEMBER_UNKNOWN` here: `scaas_ua_msig_pqz_eligible_with` reads its record.
#[no_mangle]
pub extern "C" fn scaas_ua_msig_pqz_eligible(
    key_data: *const u8,
    key_data_len: usize,
    out: *mut bool,
) -> ScaasUaStatus {
    scaas_ua_msig_pqz_eligible_with(key_data, key_data_len, ptr::null(), out)
}

// `inner` of the `_with` calls (ua::json::inner_json): NULL is none.
fn inner_of(p: *const c_char) -> R<Vec<([u8; 32], Vec<u8>)>> {
    if p.is_null() {
        return Ok(vec![]);
    }
    Ok(ua::json::inner_json(
        std::str::from_utf8(cstr(p)?).map_err(|_| argument("JSON"))?,
    )?)
}

/// `scaas_ua_msig_pqz_eligible` with `inner`, the `msig` members' structures: the JSON `{id: keyData}` of `scaas_ua_registration_args`'
/// `inner` (NUL-terminated, bytes as "0x..." hex; NULL, "" or "null" is none; over 65,536 bytes, more than 16 entries or key data over 580
/// bytes is `SCAAS_UA_ERR_ARGUMENT`). An `msig` member is PQ iff it is PQ-eligible itself, read from its entry. A member without an entry,
/// or an entry that holds an `msig` (two levels only), is `SCAAS_UA_ERR_MEMBER_UNKNOWN`.
#[no_mangle]
pub extern "C" fn scaas_ua_msig_pqz_eligible_with(
    key_data: *const u8,
    key_data_len: usize,
    inner: *const c_char,
    out: *mut bool,
) -> ScaasUaStatus {
    run(|| {
        let i = inner_of(inner)?;
        let eligible =
            ua::msig_pqz_eligible_with(bytes(key_data, key_data_len)?, &ua::json::lookup(&i))?;
        put(out, eligible)
    })
}

/// The 32-byte TAG of a derived kind, or of the PQZ scheme 0x0142.
#[no_mangle]
pub extern "C" fn scaas_ua_tag(kind: u16, out32: *mut u8) -> ScaasUaStatus {
    run(|| put(out32.cast(), ua::tag(kind)?))
}

/// The tag string of a derived kind or of the PQZ scheme 0x0142 (NUL-terminated; `*out_len` counts the NUL).
#[no_mangle]
pub extern "C" fn scaas_ua_kind_tag_string(
    kind: u16,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| write_str(out, out_len, &ua::kind_tag_string(kind)?))
}

/// Governance bit `bit`'s row of `governance_bits.json` (spec 2026-11-02-governance §1.2) as JSON, `{bit, name, type, sentences}`
/// (NUL-terminated; `*out_len` counts the NUL). Bits 0-34; any other bit is `SCAAS_UA_ERR_ARGUMENT` (35-127 free, 128-255 the
/// application's `bitLabel`).
#[no_mangle]
pub extern "C" fn scaas_ua_governance_bit(
    bit: u8,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        write_str(
            out,
            out_len,
            ua::governance_bit(bit).ok_or_else(|| argument("bit"))?,
        )
    })
}

/// The 32-byte GROUP tag of `group`; `*present = false` (and `out32` untouched) for an unknown or non-UTF-8 group.
#[no_mangle]
pub extern "C" fn scaas_ua_group_tag(
    group: *const c_char,
    out32: *mut u8,
    present: *mut bool,
) -> ScaasUaStatus {
    run(|| {
        match std::str::from_utf8(cstr(group)?)
            .ok()
            .and_then(ua::group_tag)
        {
            Some(t) => {
                put(present, true)?;
                put(out32.cast(), t)
            }
            None => put(present, false),
        }
    })
}

/// The group tag string (NUL-terminated); `*present = false` (and `out` untouched) for an unknown or non-UTF-8 group.
#[no_mangle]
pub extern "C" fn scaas_ua_group_tag_string(
    group: *const c_char,
    out: *mut c_char,
    out_len: *mut usize,
    present: *mut bool,
) -> ScaasUaStatus {
    run(|| {
        match std::str::from_utf8(cstr(group)?)
            .ok()
            .and_then(ua::group_tag_string)
        {
            Some(s) => {
                put(present, true)?;
                write_str(out, out_len, &s)
            }
            None => put(present, false),
        }
    })
}

/// The 32-byte MSG_TAG.
#[no_mangle]
pub extern "C" fn scaas_ua_msg_tag(out32: *mut u8) -> ScaasUaStatus {
    run(|| put(out32.cast(), ua::msg_tag()))
}

/// The 32-byte purpose tag (version 1); a non-UTF-8 purpose is `SCAAS_UA_ERR_PURPOSE_UNKNOWN`.
#[no_mangle]
pub extern "C" fn scaas_ua_purpose_tag(purpose: *const c_char, out32: *mut u8) -> ScaasUaStatus {
    scaas_ua_purpose_tag_v(purpose, 1, out32)
}

/// The 32-byte tag of a purpose version: every purpose is v1, `pop` is also v2 (the portable PoP); any other pair is
/// `SCAAS_UA_ERR_PURPOSE_UNKNOWN`.
#[no_mangle]
pub extern "C" fn scaas_ua_purpose_tag_v(
    purpose: *const c_char,
    version: u32,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        let p = std::str::from_utf8(cstr(purpose)?).map_err(|_| ua::UAError::PurposeUnknown)?;
        put(out32.cast(), ua::purpose_tag_v(p, version)?)
    })
}

/// The 32-byte UA of a derived kind's key data (no member-rule checks; see `scaas_ua_derive_ua`).
#[no_mangle]
pub extern "C" fn scaas_ua_ua_of(
    kind: u16,
    key_data: *const u8,
    key_data_len: usize,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        put(
            out32.cast(),
            ua::ua_of(kind, bytes(key_data, key_data_len)?)?,
        )
    })
}

/// The 32-byte UA after full key-data validation.
#[no_mangle]
pub extern "C" fn scaas_ua_derive_ua(
    kind: u16,
    key_data: *const u8,
    key_data_len: usize,
    hedera_native: bool,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        put(
            out32.cast(),
            ua::derive_ua(kind, bytes(key_data, key_data_len)?, hedera_native)?,
        )
    })
}

/// The 32-byte id of a native kind's raw address.
#[no_mangle]
pub extern "C" fn scaas_ua_native_id(
    kind: u16,
    raw: *const u8,
    raw_len: usize,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| put(out32.cast(), ua::native_id(kind, bytes(raw, raw_len)?)?))
}

/// The 32-byte keyHash; `*present = false` (and `out32` untouched) for structure kinds.
#[no_mangle]
pub extern "C" fn scaas_ua_key_hash_of(
    kind: u16,
    key_data: *const u8,
    key_data_len: usize,
    out32: *mut u8,
    present: *mut bool,
) -> ScaasUaStatus {
    run(
        || match ua::key_hash_of(kind, bytes(key_data, key_data_len)?)? {
            Some(h) => {
                put(present, true)?;
                put(out32.cast(), h)
            }
            None => put(present, false),
        },
    )
}

/// `SCAAS_UA_OK` when the key data is valid for `kind`.
#[no_mangle]
pub extern "C" fn scaas_ua_validate_key_data(
    kind: u16,
    key_data: *const u8,
    key_data_len: usize,
    hedera_native: bool,
) -> ScaasUaStatus {
    run(|| {
        Ok(ua::validate_key_data(
            kind,
            bytes(key_data, key_data_len)?,
            hedera_native,
        )?)
    })
}

/// Whether the 32-byte id is in the native id space.
#[no_mangle]
pub extern "C" fn scaas_ua_in_native_space(id32: *const u8, out: *mut bool) -> ScaasUaStatus {
    run(|| put(out, ua::in_native_space(arr(id32)?)))
}

/// The 32-byte ua_msg over a 32-byte purpose tag and a 32-byte digest.
#[no_mangle]
pub extern "C" fn scaas_ua_ua_message(
    kind: u16,
    purpose32: *const u8,
    digest32: *const u8,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        put(
            out32.cast(),
            ua::ua_message(kind, arr(purpose32)?, arr(digest32)?)?,
        )
    })
}

/// The 32-byte chain keyHash.
#[no_mangle]
pub extern "C" fn scaas_ua_chain_key_hash(chain_id: u64, out32: *mut u8) -> ScaasUaStatus {
    run(|| put(out32.cast(), ua::chain_key_hash(chain_id)))
}

/// The places `d` = 0, 2, 6 of one public wrap kind (PWR-0015); a zero address where no public wrap is there.
#[repr(C)]
pub struct ScaasUaPublicWrapPlaces {
    pub d0: [u8; 20],
    pub d2: [u8; 20],
    pub d6: [u8; 20],
}

/// `publicWraps(underlying)`'s six places (PWR-0007's order: Zether d = 0, 2, 6, then PQZ d = 0, 2, 6).
#[repr(C)]
pub struct ScaasUaPublicWraps {
    pub zether: ScaasUaPublicWrapPlaces,
    pub pqz: ScaasUaPublicWrapPlaces,
}

fn wrap_kind(k: u8) -> R<ua::factory::WrapKind> {
    match k {
        0 => Ok(ua::factory::WrapKind::Zether),
        1 => Ok(ua::factory::WrapKind::Pqz),
        _ => Err(argument("wrap_kind")),
    }
}
/// A public-wrap helper's refusal: `SCAAS_UA_ERR_ARGUMENT`, its name in the detail.
fn public_wrap_fail(e: ua::factory::PublicWrapError) -> Fail {
    use ua::factory::PublicWrapError as E;
    argument(match e {
        E::D(_) => "PublicWrapD",
        E::Length(_) => "PublicWrapLength",
        E::NotAnAddress(_) => "PublicWrapNotAnAddress",
    })
}
fn public_wrap_places(p: ua::factory::PublicWrapPlaces) -> ScaasUaPublicWrapPlaces {
    ScaasUaPublicWrapPlaces {
        d0: p.d0,
        d2: p.d2,
        d6: p.d6,
    }
}

/// The public wrap of `(underlying, wrap_kind, d)` made by `factory` (PWR-0004): `wrap_kind` 0 Zether, 1 PQZ (the ABI's
/// `PublicWrapKind`, never the token kind 3 / 5); `d` 0, 2 or 6. Another `wrap_kind` or `d`: `SCAAS_UA_ERR_ARGUMENT`.
#[no_mangle]
pub extern "C" fn scaas_ua_public_wrap_address(
    factory20: *const u8,
    underlying20: *const u8,
    wrap_kind_: u8,
    d: u8,
    out20: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        let a = ua::factory::public_wrap_address(
            arr(factory20)?,
            arr(underlying20)?,
            wrap_kind(wrap_kind_)?,
            d,
        )
        .map_err(public_wrap_fail)?;
        put(out20.cast(), a)
    })
}

/// The 68 bytes of `createPublicWraps(underlying, wrap_kind)`'s calldata.
#[no_mangle]
pub extern "C" fn scaas_ua_create_public_wraps_calldata(
    underlying20: *const u8,
    wrap_kind_: u8,
    out68: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        let c =
            ua::factory::create_public_wraps_calldata(arr(underlying20)?, wrap_kind(wrap_kind_)?);
        let c: [u8; 68] = c.try_into().map_err(|_| fail(SCAAS_UA_ERR_INTERNAL))?;
        put(out68.cast(), c)
    })
}

/// `publicWraps(underlying)`'s return data, exactly 192 bytes of six address words; any other shape `SCAAS_UA_ERR_ARGUMENT`.
#[no_mangle]
pub extern "C" fn scaas_ua_decode_public_wraps(
    ret: *const u8,
    ret_len: usize,
    out: *mut ScaasUaPublicWraps,
) -> ScaasUaStatus {
    run(|| {
        let w = ua::factory::decode_public_wraps(bytes(ret, ret_len)?).map_err(public_wrap_fail)?;
        put(
            out,
            ScaasUaPublicWraps {
                zether: public_wrap_places(w.zether),
                pqz: public_wrap_places(w.pqz),
            },
        )
    })
}

/// `createPublicWraps`'s own return data (a simulation's), exactly 96 bytes of three address words; any other shape
/// `SCAAS_UA_ERR_ARGUMENT` (the 192 bytes of `publicWraps` included).
#[no_mangle]
pub extern "C" fn scaas_ua_decode_created_public_wraps(
    ret: *const u8,
    ret_len: usize,
    out: *mut ScaasUaPublicWrapPlaces,
) -> ScaasUaStatus {
    run(|| {
        let p = ua::factory::decode_created_public_wraps(bytes(ret, ret_len)?)
            .map_err(public_wrap_fail)?;
        put(out, public_wrap_places(p))
    })
}

/// `keccak256(data)`: what a member checks its own signature bytes against (`memberSigHashOf`, an `msig`'s `popOf`).
#[no_mangle]
pub extern "C" fn scaas_ua_keccak256(
    data: *const u8,
    data_len: usize,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| put(out32.cast(), ua::keccak256(bytes(data, data_len)?)))
}

/// The 32-byte portable EIP-712 domain separator `DS_P` (`EIP712Domain(string name,string version)` = ("SCaaS UA Portable",
/// "1"), no chain id, verifying contract or salt; typed-signing TS-D1). Every portable digest is `keccak256(0x1901 ‖ DS_P ‖ hashStruct)`.
#[no_mangle]
pub extern "C" fn scaas_ua_portable_domain_separator(out32: *mut u8) -> ScaasUaStatus {
    run(|| put(out32.cast(), ua::ua_portable::PORTABLE_DOMAIN_SEPARATOR))
}

/// `hashStruct(UAKemRecord{ua, version, scheme: kem_pk[0], kemPkHash: keccak256(kem_pk)})`: the `kem` word of a portable
/// record. Version 0 with an empty key is the zero record `UAKemRecord{ua, 0, 0, 0}` (no KEM record); version 0 with a key
/// is the `register` key's record (owner 2026-10-31); otherwise the rules of `scaas_ua_kem_record_digest`.
#[no_mangle]
pub extern "C" fn scaas_ua_kem_record_hash(
    ua32: *const u8,
    version: u64,
    kem_pk: *const u8,
    kem_pk_len: usize,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        put(
            out32.cast(),
            ua::ua_portable::kem_record_hash(arr(ua32)?, version, bytes(kem_pk, kem_pk_len)?)?,
        )
    })
}

/// The typed `UAPortableRecord{ua, kind, pqzKeyHash, kem}` digest (what `R_REG` proves over at `register`); every hash input 32
/// bytes, `pqz_key_hash32` all zero without a key, `kem_record_hash32` = `scaas_ua_kem_record_hash` (the zero record's without one).
#[no_mangle]
pub extern "C" fn scaas_ua_portable_record_digest(
    ua32: *const u8,
    kind: u16,
    pqz_key_hash32: *const u8,
    kem_record_hash32: *const u8,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        put(
            out32.cast(),
            ua::ua_portable::portable_record_digest(
                arr(ua32)?,
                kind,
                arr(pqz_key_hash32)?,
                arr(kem_record_hash32)?,
            ),
        )
    })
}

/// The typed `UARegistration{UAPortableRecord{ua, kind, pqzKeyHash, kem}, pqzPopHash}` digest: what the signer's `pop` signs
/// under `ua_message(kind, POP_V2, ·)` and what a native `msig` member signs itself (`eth_signTypedData_v4`, TS-D4).
#[no_mangle]
pub extern "C" fn scaas_ua_registration_digest(
    ua32: *const u8,
    kind: u16,
    pqz_key_hash32: *const u8,
    kem_record_hash32: *const u8,
    pqz_pop_hash32: *const u8,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        let d = ua::ua_portable::registration_digest(
            arr(ua32)?,
            kind,
            arr(pqz_key_hash32)?,
            arr(kem_record_hash32)?,
            arr(pqz_pop_hash32)?,
        );
        put(out32.cast(), d)
    })
}

/// The typed `UAKemRecord{ua, version, scheme, kemPkHash}` digest `setKemKey` signs: version 1 ... 2^64 - 1
/// (`SCAAS_UA_ERR_KEM_VERSION` for 0), a 1,601-byte key, scheme byte first (`SCAAS_UA_ERR_KEM_SCHEME` for an id other than 1, `SCAAS_UA_ERR_KEM_KEY_LENGTH`).
#[no_mangle]
pub extern "C" fn scaas_ua_kem_record_digest(
    ua32: *const u8,
    version: u64,
    kem_pk: *const u8,
    kem_pk_len: usize,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        put(
            out32.cast(),
            ua::ua_portable::kem_record_digest(arr(ua32)?, version, bytes(kem_pk, kem_pk_len)?)?,
        )
    })
}

/// What the UA signs for a KEM record: `ua_message(kind, PURPOSE_KEM, kem_record_digest)`; a kind that holds no KEM key (an msig
/// among them, CTR-UA-0032) is `SCAAS_UA_ERR_KEM_HOLDER`.
#[no_mangle]
pub extern "C" fn scaas_ua_kem_record_message(
    kind: u16,
    ua32: *const u8,
    version: u64,
    kem_pk: *const u8,
    kem_pk_len: usize,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        put(
            out32.cast(),
            ua::ua_portable::kem_record_message(
                kind,
                arr(ua32)?,
                version,
                bytes(kem_pk, kem_pk_len)?,
            )?,
        )
    })
}

/// The portable PoP of a registration, as `scaas_ua_holder_pop_message` writes it (all hashes 32 bytes). `message` is
/// `ua_message(kind, POP_V2, registration_digest)`: what the signer's `pop` signs. `has_member_digest` (an `msig` only) says
/// `member_digest` is set: what each derived member signs under `member`; a native member signs `registration_digest` itself
/// (TS-D4).
#[repr(C)]
pub struct ScaasUaHolderPop {
    pub pqz_key_hash: [u8; 32],
    pub pqz_pop_hash: [u8; 32],
    pub kem_record_hash: [u8; 32],
    pub portable_record_digest: [u8; 32],
    pub registration_digest: [u8; 32],
    pub message: [u8; 32],
    pub has_member_digest: bool,
    pub member_digest: [u8; 32],
}

/// The optional proof hash: NULL or length 0 = absent; any other length than 32 is `SCAAS_UA_ERR_PQZ_POP_HASH`.
fn opt_hash<'a>(p: *const u8, len: usize) -> R<Option<&'a [u8; 32]>> {
    let b = bytes(p, len)?;
    if b.is_empty() {
        return Ok(None);
    }
    Ok(Some(b.try_into().map_err(|_| ua::UAError::PqzPopHash)?))
}
/// The optional bytes: NULL or length 0 = absent.
fn opt_bytes<'a>(p: *const u8, len: usize) -> R<Option<&'a [u8]>> {
    Ok(Some(bytes(p, len)?).filter(|b| !b.is_empty()))
}

/// The portable PoP message of a registration (UA-8 P1, P2) into `*out`. `key_data` (needed for an `msig`, to show it is
/// PQ-eligible), `pqz_key` with its proof `pqz_pop` (or only the 32-byte `pqz_pop_hash`; NULL / length 0 = absent) and the
/// initial KEM key `kem_pk` (its record is always version 0, owner 2026-10-31; NULL / length 0 = absent). Only holders carry
/// a key or a record: a PQZ key a single PQ kind or an msig whose `key_data` shows it PQ-eligible (`SCAAS_UA_ERR_PQZ_HOLDER`), a
/// KEM key a single PQ kind only, never an msig (`SCAAS_UA_ERR_KEM_HOLDER`, CTR-UA-0032); a PQZ key always comes with its proof
/// hash and only with it (`SCAAS_UA_ERR_PQZ_POP_HASH`).
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn scaas_ua_holder_pop_message(
    kind: u16,
    ua32: *const u8,
    key_data: *const u8,
    key_data_len: usize,
    pqz_key: *const u8,
    pqz_key_len: usize,
    pqz_pop: *const u8,
    pqz_pop_len: usize,
    pqz_pop_hash: *const u8,
    pqz_pop_hash_len: usize,
    kem_pk: *const u8,
    kem_pk_len: usize,
    out: *mut ScaasUaHolderPop,
) -> ScaasUaStatus {
    let (p, h) = ((pqz_pop, pqz_pop_len), (pqz_pop_hash, pqz_pop_hash_len));
    scaas_ua_holder_pop_message_with(
        kind,
        ua32,
        key_data,
        key_data_len,
        pqz_key,
        pqz_key_len,
        p.0,
        p.1,
        h.0,
        h.1,
        kem_pk,
        kem_pk_len,
        ptr::null(),
        out,
    )
}

/// `scaas_ua_holder_pop_message` for an `msig` with `msig` members: `inner` gives their key data, as in `scaas_ua_msig_pqz_eligible_with`
/// (NULL = none: a holder check that needs an `msig` member's record is then `SCAAS_UA_ERR_MEMBER_UNKNOWN`).
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn scaas_ua_holder_pop_message_with(
    kind: u16,
    ua32: *const u8,
    key_data: *const u8,
    key_data_len: usize,
    pqz_key: *const u8,
    pqz_key_len: usize,
    pqz_pop: *const u8,
    pqz_pop_len: usize,
    pqz_pop_hash: *const u8,
    pqz_pop_hash_len: usize,
    kem_pk: *const u8,
    kem_pk_len: usize,
    inner: *const c_char,
    out: *mut ScaasUaHolderPop,
) -> ScaasUaStatus {
    run(|| {
        let i = inner_of(inner)?;
        let h = ua::ua_portable::holder_pop_message_with(
            kind,
            arr(ua32)?,
            bytes(key_data, key_data_len)?,
            opt_bytes(pqz_key, pqz_key_len)?,
            opt_bytes(pqz_pop, pqz_pop_len)?,
            opt_hash(pqz_pop_hash, pqz_pop_hash_len)?,
            opt_bytes(kem_pk, kem_pk_len)?,
            &ua::json::lookup(&i),
        )?;
        put(
            out,
            ScaasUaHolderPop {
                pqz_key_hash: h.pqz_key_hash,
                pqz_pop_hash: h.pqz_pop_hash,
                kem_record_hash: h.kem_record_hash,
                portable_record_digest: h.portable_record_digest,
                registration_digest: h.registration_digest,
                message: h.message,
                has_member_digest: h.member_digest.is_some(),
                member_digest: h.member_digest.unwrap_or_default(),
            },
        )
    })
}

/// The 32-byte message `R_REG` proves over: `ua_message(0x0142, POP_V2, portable_record_digest(ua, kind, key_hash(pqz_key),
/// kem_record_hash))`, `kind` the registering kind; `kem_pk` the register KEM key (version 0), NULL / length 0 when absent.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn scaas_ua_pqz_reg_message(
    kind: u16,
    ua32: *const u8,
    pqz_key: *const u8,
    pqz_key_len: usize,
    kem_pk: *const u8,
    kem_pk_len: usize,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        let m = ua::pqz_reg_message(
            kind,
            arr(ua32)?,
            bytes(pqz_key, pqz_key_len)?,
            opt_bytes(kem_pk, kem_pk_len)?,
        )?;
        put(out32.cast(), m)
    })
}

/// The typed `UAPqzKey{ua, pqzKeyHash}` digest: what a later PQZ key's `R_REG` proves over.
#[no_mangle]
pub extern "C" fn scaas_ua_pqz_key_digest(
    ua32: *const u8,
    pqz_key_hash32: *const u8,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        put(
            out32.cast(),
            ua::ua_portable::pqz_key_digest(arr(ua32)?, arr(pqz_key_hash32)?),
        )
    })
}

/// The typed `UAPqzKeyRecord{UAPqzKey{ua, pqzKeyHash}, pqzPopHash}` digest: what `setPqzKey`'s signature signs under
/// `ua_message(kind, PURPOSE_PQZ_KEY, ·)` (and a native `msig` member signs itself, TS-D4).
#[no_mangle]
pub extern "C" fn scaas_ua_pqz_key_record_digest(
    ua32: *const u8,
    pqz_key_hash32: *const u8,
    pqz_pop_hash32: *const u8,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        put(
            out32.cast(),
            ua::ua_portable::pqz_key_record_digest(
                arr(ua32)?,
                arr(pqz_key_hash32)?,
                arr(pqz_pop_hash32)?,
            ),
        )
    })
}

/// The typed `UAMembership{ua, member}` digest: what `member` signs to accept its slot in the `msig` `ua` (CTR-UA-0037): a native
/// member this digest itself, a derived member `member_digest(ua, ua_message(MSIG, PURPOSE_MEMBERSHIP, ·))` under `member`.
#[no_mangle]
pub extern "C" fn scaas_ua_membership_digest(
    ua32: *const u8,
    member32: *const u8,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        put(
            out32.cast(),
            ua::ua_portable::membership_digest(arr(ua32)?, arr(member32)?),
        )
    })
}

/// The PQZ key record of `setPqzKey` (ruling A1-I1), as `scaas_ua_pqz_key_record_message` writes it. `message` is what the UA
/// signs, `pqz_reg_message` what the key's `R_REG` proves over; `member_digest` as in `ScaasUaHolderPop`.
#[repr(C)]
pub struct ScaasUaPqzKeyRecord {
    pub pqz_key_hash: [u8; 32],
    pub pqz_pop_hash: [u8; 32],
    pub pqz_key_digest: [u8; 32],
    pub record_digest: [u8; 32],
    pub message: [u8; 32],
    pub pqz_reg_message: [u8; 32],
    pub has_member_digest: bool,
    pub member_digest: [u8; 32],
}

/// The signed, portable, write-once PQZ key record into `*out`: accepted only by a registration without a PQZ key
/// (`already_set` = it has one: `SCAAS_UA_ERR_PQZ_KEY_SET`). The holder rules of `scaas_ua_holder_pop_message`; the key and
/// its proof (or 32-byte hash) are both required.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn scaas_ua_pqz_key_record_message(
    kind: u16,
    ua32: *const u8,
    key_data: *const u8,
    key_data_len: usize,
    pqz_key: *const u8,
    pqz_key_len: usize,
    pqz_pop: *const u8,
    pqz_pop_len: usize,
    pqz_pop_hash: *const u8,
    pqz_pop_hash_len: usize,
    already_set: bool,
    out: *mut ScaasUaPqzKeyRecord,
) -> ScaasUaStatus {
    let (p, h) = ((pqz_pop, pqz_pop_len), (pqz_pop_hash, pqz_pop_hash_len));
    scaas_ua_pqz_key_record_message_with(
        kind,
        ua32,
        key_data,
        key_data_len,
        pqz_key,
        pqz_key_len,
        p.0,
        p.1,
        h.0,
        h.1,
        already_set,
        ptr::null(),
        out,
    )
}

/// `scaas_ua_pqz_key_record_message` for an `msig` with `msig` members: `inner` as in `scaas_ua_holder_pop_message_with`.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn scaas_ua_pqz_key_record_message_with(
    kind: u16,
    ua32: *const u8,
    key_data: *const u8,
    key_data_len: usize,
    pqz_key: *const u8,
    pqz_key_len: usize,
    pqz_pop: *const u8,
    pqz_pop_len: usize,
    pqz_pop_hash: *const u8,
    pqz_pop_hash_len: usize,
    already_set: bool,
    inner: *const c_char,
    out: *mut ScaasUaPqzKeyRecord,
) -> ScaasUaStatus {
    run(|| {
        let i = inner_of(inner)?;
        let r = ua::ua_portable::pqz_key_record_message_with(
            kind,
            arr(ua32)?,
            bytes(key_data, key_data_len)?,
            bytes(pqz_key, pqz_key_len)?,
            opt_bytes(pqz_pop, pqz_pop_len)?,
            opt_hash(pqz_pop_hash, pqz_pop_hash_len)?,
            already_set,
            &ua::json::lookup(&i),
        )?;
        put(
            out,
            ScaasUaPqzKeyRecord {
                pqz_key_hash: r.pqz_key_hash,
                pqz_pop_hash: r.pqz_pop_hash,
                pqz_key_digest: r.pqz_key_digest,
                record_digest: r.record_digest,
                message: r.message,
                pqz_reg_message: r.pqz_reg_message,
                has_member_digest: r.member_digest.is_some(),
                member_digest: r.member_digest.unwrap_or_default(),
            },
        )
    })
}

/// The `MemberSig` a copy sends to `acceptMembership` from the bytes of its `UAMemberSig` alone, which hash to `memberSigHashOf(ua, index)` (CTR-UA-0037), as one slot JSON
/// `{index, members: [{index, sig}], sig}` (the shape of a `pop` entry of `scaas_ua_registration_args`; NUL-terminated, `*out_len` counts
/// the NUL). `key_data` is the `msig` `ua`'s; `stored` the bytes `UAMemberSig` carried: a signing slot's `sig`, an `msig` slot's
/// `abi.encode(InnerSig[])`, canonical, at most 16 entries. Anything else, or an index past the members, is `SCAAS_UA_ERR_UNAUTHORIZED`;
/// malformed key data `SCAAS_UA_ERR_KEY_DATA`.
#[no_mangle]
pub extern "C" fn scaas_ua_replayed_member_sig(
    key_data: *const u8,
    key_data_len: usize,
    index: u16,
    stored: *const u8,
    stored_len: usize,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let j = ua::json::replayed_member_sig_json(
            bytes(key_data, key_data_len)?,
            index,
            bytes(stored, stored_len)?,
        )?;
        write_str(out, out_len, &j)
    })
}

/// `*out = true` iff the 32-byte purpose tag is POP_V2, KEM, PQZ_KEY or MEMBERSHIP. Under these, and under the portable record
/// purposes this predicate does not list (ua-rs `portable_record_purposes`: pqz-scoped-key and payment-kem, ZAP-0054's payment
/// KEM record and payment request) and under msig-update, a code-less or EIP-7702-designator native `msig` member signs the
/// record's typed digest itself (`eth_signTypedData_v4`, TS-D4); every other purpose stays UAAuth. `false` alone does not mean
/// UAAuth.
#[no_mangle]
pub extern "C" fn scaas_ua_is_portable_purpose(tag32: *const u8, out: *mut bool) -> ScaasUaStatus {
    run(|| put(out, ua::ua_portable::is_portable_purpose(arr(tag32)?)))
}

fn domain(
    generation: u32,
    chain_id: u64,
    registry20: *const u8,
    chain_uid32: *const u8,
) -> R<ua::Domain> {
    Ok(ua::Domain {
        generation,
        chain_id,
        registry: *arr(registry20)?,
        chain_uid: *arr(chain_uid32)?,
    })
}

/// The 32-byte UARegistry EIP-712 domain separator; `registry20` is 20 bytes, `chain_uid32` 32 bytes.
#[no_mangle]
pub extern "C" fn scaas_ua_ua_auth_domain_separator(
    generation: u32,
    chain_id: u64,
    registry20: *const u8,
    chain_uid32: *const u8,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        put(
            out32.cast(),
            ua::ua_auth_domain_separator(&domain(generation, chain_id, registry20, chain_uid32)?),
        )
    })
}

/// The 32-byte UAAuth digest; `registry20` is 20 bytes, every other input 32 bytes.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn scaas_ua_ua_auth_digest(
    generation: u32,
    chain_id: u64,
    registry20: *const u8,
    chain_uid32: *const u8,
    ua32: *const u8,
    purpose32: *const u8,
    digest32: *const u8,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        let d = domain(generation, chain_id, registry20, chain_uid32)?;
        put(
            out32.cast(),
            ua::ua_auth_digest(&d, arr(ua32)?, arr(purpose32)?, arr(digest32)?),
        )
    })
}

/// The 32-byte member digest.
#[no_mangle]
pub extern "C" fn scaas_ua_member_digest(
    structure_ua32: *const u8,
    ua_msg32: *const u8,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        put(
            out32.cast(),
            ua::member_digest(arr(structure_ua32)?, arr(ua_msg32)?),
        )
    })
}

/// The canonical form of an id (NUL-terminated); non-UTF-8 text is `SCAAS_UA_ERR_ID_FORMAT`.
#[no_mangle]
pub extern "C" fn scaas_ua_canonical_id(
    text: *const c_char,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let t = std::str::from_utf8(cstr(text)?).map_err(|_| ua::UAError::IdFormat)?;
        write_str(out, out_len, &ua::canonical_id(t)?)
    })
}

/// How a client shows a `bytes32` id before the user signs (NUL-terminated): the EIP-55 address of a native-space id, else the
/// URN `urn:scaas:ua:v1:<kind name>:<hex32>` under `kind`, the id's registry kind (0 = none known: `SCAAS_UA_ERR_KIND_UNKNOWN`).
/// `id` is `0x` + 64 hex digits; non-UTF-8 text is `SCAAS_UA_ERR_ID_FORMAT`.
#[no_mangle]
pub extern "C" fn scaas_ua_id_display(
    id: *const c_char,
    kind: u16,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let t = std::str::from_utf8(cstr(id)?).map_err(|_| ua::UAError::IdFormat)?;
        write_str(out, out_len, ua::id_display(t, kind)?.text())
    })
}

fn json_call(
    f: fn(&str) -> ua::json::JsonResult<String>,
    input: *const c_char,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let t = std::str::from_utf8(cstr(input)?).map_err(|_| argument("JSON"))?;
        write_str(out, out_len, &f(t)?)
    })
}

/// The registry's explicit arguments of a registration, JSON in and out (NUL-terminated; `*out_len` counts the NUL).
/// `input`: `{kind, keyData, pqzKey, pqzPopHash, pqzPop, kemPk, pop, kemCommit, inner}` (bytes as "0x..." hex, an absent field is
/// empty, an msig's `pop` is `[{index, members: [{index, sig}], sig}]`, `inner` `{id: keyData}` its msig members' structures,
/// `kemCommit` true / false forces the KEM form, absent: the hash commit
/// only when the full call is over 261,909 B). Out: `{args, kemFill, calldataLength, kemFillCalldataLength}`, `args.entry` =
/// `register`, `registerMsig`, `registerWebAuthn`, `registerMuSig2` or `registerFrost`, `kemFill` the `setKemKey(ua, 0, ...)`
/// that stores a hash-committed key (null otherwise). `SCAAS_UA_ERR_ARGUMENT` when the input is not this JSON; a `kemPk` for a kind
/// that holds no KEM key, an msig among them (CTR-UA-0032), `SCAAS_UA_ERR_KEM_HOLDER`.
#[no_mangle]
pub extern "C" fn scaas_ua_registration_args(
    input: *const c_char,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    json_call(ua::json::registration_args_json, input, out, out_len)
}

/// The registry call of a registration, JSON in and out as `scaas_ua_registration_args`: `input` the `args` it gives
/// (`entry` one of the registry's registration functions, `attrs.paymentKems` the payment KEM entries); out
/// `{calldata}` ("0x..." hex, selector first). Anything else `SCAAS_UA_ERR_ARGUMENT`.
#[no_mangle]
pub extern "C" fn scaas_ua_registry_calldata(
    input: *const c_char,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    json_call(ua::json::registry_call_json, input, out, out_len)
}

/// `setKemKey`'s explicit arguments, JSON in and out as `scaas_ua_registration_args`. `input`: `{ua, version, kemPk, sig}`, `sig`
/// the `UASig` `{keyData, signature, members: [{index, members: [{index, sig}], sig}]}` (absent: empty, the version-0 fill of a hash commit).
/// Out: `{ua, version, kem, sig}`.
#[no_mangle]
pub extern "C" fn scaas_ua_set_kem_key_args(
    input: *const c_char,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    json_call(ua::json::set_kem_key_args_json, input, out, out_len)
}

/// `setPqzKey`'s explicit arguments, JSON in and out as `scaas_ua_registration_args`. `input`: `{ua, pqzKey, pqzPopHash, sig}`,
/// `sig` as in `scaas_ua_set_kem_key_args`. Out: the same fields, `sig` complete.
#[no_mangle]
pub extern "C" fn scaas_ua_set_pqz_key_args(
    input: *const c_char,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    json_call(ua::json::set_pqz_key_args_json, input, out, out_len)
}

/// CTR-UA-0044 `updateMsig`, JSON in and out as `scaas_ua_registration_args`. `input`: `{ua, chainUid, registry, version, threshold, members: [{kind, id, weight}], enabled, validUntilBlock, sigs}` (`enabled` a
/// decimal string or number, `sigs` the stored structure's member signatures). Out: `{digest, message, memberDigest, args}`: what a quorum of
/// the stored structure signs on that one registry, and the named arguments.
#[no_mangle]
pub extern "C" fn scaas_ua_msig_update(
    input: *const c_char,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    json_call(ua::json::msig_update_json, input, out, out_len)
}

/// What a payer signs (pay-meta-tax T41), JSON in and out: `{struct, domain: {name, chainId, verifyingContract, salt}, message}`,
/// `struct` `UAMetaTransfer`, `UAPayWithTax` (`{payment, taxMode, tax}`) or `UARelayFee`; out `{structHash, digest}`.
#[no_mangle]
pub extern "C" fn scaas_ua_pay_digest(
    input: *const c_char,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    json_call(ua::json::pay_digest_json, input, out, out_len)
}

/// `metaPayId` under `scaas.pay.meta.v3` (pay-meta-tax T41, T83): in `{salt, payNo?, save?, schema, body}` (`payNo` 32 bytes,
/// absent 0; `save` a bool, absent false), out `{payId, payNo, payNoUuid, save}` (`payNoUuid` the UUID text of a right-aligned
/// UUIDv7 `payNo`, else null: show the hex); a refused shape (`save` with `payNo` 0 included) is `UAArgument`.
#[no_mangle]
pub extern "C" fn scaas_ua_meta_pay_id(
    input: *const c_char,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    json_call(ua::json::meta_pay_id_json, input, out, out_len)
}

/// A service pull (spec 2026-11-09-service-pull §10, CLI-SGN-0048), JSON in and out, one call per step: in `{name?, token,
/// chainId, chainUid, entry, op, from, amount, batch, nonce, validUntil}` (`op` the operation's typed data in the service's domain),
/// then `auth` (the payer's `UASig` over `digest`) and `relayFee` `{name?, feeToken, router, executor, value, batch, nonce,
/// validUntil, feeAuth?}`; out `{service, entryRef, typedData, digest, selector, prompt}`, with `auth` `calldata` and `job`, with
/// `relayFee` its `{relayRef, callDataHash, typedData, digest}` and, with `feeAuth`, `relayCalldata`. A refusal is `UAArgument`.
#[no_mangle]
pub extern "C" fn scaas_ua_service_pull(
    input: *const c_char,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    json_call(ua::json::service_pull_json, input, out, out_len)
}

/// The `msig` key data for `n` members (`members` may be NULL when `n == 0`): 4 + 36 * n bytes.
#[no_mangle]
pub extern "C" fn scaas_ua_encode_msig(
    threshold: u16,
    members: *const ScaasUaMember,
    n: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let m: Vec<_> = bytes(members, n)?
            .iter()
            .map(|m| (m.kind, m.id, m.weight))
            .collect();
        write_var(out, out_len, &ua::encode_msig(threshold, &m))
    })
}

// ---------------------------------------------------------------------------------------------------------------------------
// ABI 6 (ua-rs-sign T12, spec §9.2): the wallet, its key handles, signing, KEM, seal / open, containers, vault, AEAD / HKDF /
// HMAC, WebAuthn, build discovery. Every JSON argument is read by scaas-ua's bounded decoders (spec §9.3: length and depth
// before any parse), the JSON calls above too (`scaas_ua::json`: 1 MiB / depth 6, a service pull 64 KiB / depth 7, `inner`
// 64 KiB / depth 1; T21 L48); no callback crosses the ABI.
// ---------------------------------------------------------------------------------------------------------------------------

/// `scaas_ua_features()` bits: what this build holds. A binding checks them (and `scaas_ua_abi_version()`) at load.
pub const SCAAS_UA_FEATURE_WALLET: u64 = 1 << 0;
pub const SCAAS_UA_FEATURE_PQ: u64 = 1 << 1;
/// The Falcon kinds 0x0132, 0x0135 sign and verify (PQClean built); clear: they are SCAAS_UA_ERR_KIND_UNAVAILABLE.
pub const SCAAS_UA_FEATURE_FALCON: u64 = 1 << 2;
pub const SCAAS_UA_FEATURE_ZETHER: u64 = 1 << 3;
pub const SCAAS_UA_FEATURE_PQZ: u64 = 1 << 4;
pub const SCAAS_UA_FEATURE_PQZ_SET_N2048_KMAX1024: u64 = 1 << 5;
pub const SCAAS_UA_FEATURE_PQZ_SET_N2304_KMAX4096: u64 = 1 << 6;
pub const SCAAS_UA_FEATURE_PQZ_SET_N2560_KMAX16384: u64 = 1 << 7;
pub const SCAAS_UA_FEATURE_PQZ_SET_N2816_KMAX65536: u64 = 1 << 8;
/// External keys (phase 2, MD-13): clear in every build of this round; `scaas_ua_external_key_new` is KIND_UNAVAILABLE.
pub const SCAAS_UA_FEATURE_EXTERNAL: u64 = 1 << 9;
/// The secret arena is `mlock`ed and no-dump (Unix; best effort, `scaas_ua_wallet_memory_protection` reports it).
pub const SCAAS_UA_FEATURE_MLOCK: u64 = 1 << 10;
/// scaas-ua was built with its test feature `vectors` (Cargo may unify it in): never in a release build. This crate refuses to
/// compile so, and every binding refuses to load a library with this bit (spec no-decryption-oracle §4.8, Codex C1, T15c2).
pub const SCAAS_UA_FEATURE_VECTORS: u64 = 1 << 11;
/// ua-rs-native (spec 2026-11-17-ua-rs-native §10.2): networks 9 to 12, `scaas_ua_sign_message_raw`, the Bitcoin and Polkadot key
/// calls, the address / SS58 / witness-program calls and the envelope calls; set in every `wallet` build of this round. A binding
/// refuses a v6 library without it at load.
pub const SCAAS_UA_FEATURE_NATIVE_NETWORKS: u64 = 1 << 12;

/// The networks of `scaas_ua_wallet_native_key` (clientkeys `NETWORKS`, then `NATIVE_NETWORKS`: 9 to 12, ua-rs-native).
pub const SCAAS_UA_NETWORK_EVM: u32 = 0;
pub const SCAAS_UA_NETWORK_COSMOS: u32 = 1;
pub const SCAAS_UA_NETWORK_HEDERA_ECDSA: u32 = 2;
pub const SCAAS_UA_NETWORK_HEDERA_ED25519: u32 = 3;
pub const SCAAS_UA_NETWORK_SUI: u32 = 4;
pub const SCAAS_UA_NETWORK_STELLAR: u32 = 5;
pub const SCAAS_UA_NETWORK_TON: u32 = 6;
pub const SCAAS_UA_NETWORK_APTOS: u32 = 7;
pub const SCAAS_UA_NETWORK_SOLANA: u32 = 8;
pub const SCAAS_UA_NETWORK_BITCOIN_P2WPKH: u32 = 9;
pub const SCAAS_UA_NETWORK_BITCOIN_P2TR: u32 = 10;
pub const SCAAS_UA_NETWORK_NEAR: u32 = 11;
pub const SCAAS_UA_NETWORK_POLKADOT: u32 = 12;
const NETWORKS: [&str; 13] = [
    "evm",
    "cosmos",
    "hedera_ecdsa",
    "hedera_ed25519",
    "sui",
    "stellar",
    "ton",
    "aptos",
    "solana",
    "bitcoin_p2wpkh",
    "bitcoin_p2tr",
    "near",
    "polkadot",
];
/// `coin_type` of `scaas_ua_wallet_native_key`: the network's own SLIP-44 coin type (any other value replaces it: Pi Network is
/// `SCAAS_UA_NETWORK_STELLAR` with 314159).
pub const SCAAS_UA_COIN_DEFAULT: u32 = u32::MAX;
/// `alg` of `scaas_ua_aead_seal` / `_open`.
pub const SCAAS_UA_AEAD_AES256_GCM: u32 = 1;
pub const SCAAS_UA_AEAD_AES256_GCM_SIV: u32 = 2;
/// A KEM public key: scheme byte 1, the ML-KEM-1024 key, the X25519 key.
pub const SCAAS_UA_KEM_PK_LEN: usize = 1601;
/// An ML-KEM-1024 ciphertext.
pub const SCAAS_UA_KEM_CT_LEN: usize = 1568;
/// The buffer `scaas_ua_seed_backup_reveal` needs: 24 words of at most 8 letters, their spaces and the NUL fit.
pub const SCAAS_UA_MNEMONIC_MAX: usize = 256;
/// The buffer `scaas_ua_seed_backup_take` needs: BIP-39 entropy is 16 to 32 bytes.
pub const SCAAS_UA_ENTROPY_MAX: usize = 32;

/// A wallet: its secret store and manifest. Free it with `scaas_ua_wallet_free` (which locks it first).
pub struct ScaasUaWallet(uw::Wallet);
/// A key handle: a UA key (`scaas_ua_wallet_ua_key`) or a native key (`scaas_ua_wallet_native_key`, an imported key); its
/// wallet's store, a generation and a slot, no secret bytes. Free it with `scaas_ua_key_free`.
pub struct ScaasUaKey(Key);
enum Key {
    Ua(uw::UaKey),
    Native(uw::NativeKey),
}
/// A KEM key pair: a UA's (`scaas_ua_kem_key`) or an ephemeral one (`scaas_ua_kem_ephemeral`). Free it with `scaas_ua_kem_free`.
pub struct ScaasUaKemKey(uw::KemKeyPair);
/// A device-link session (the new device's ephemeral key, short code and window); `scaas_ua_wallet_from_link` consumes it, after
/// which every call on it is SCAAS_UA_ERR_KEY_REVOKED. Free it with `scaas_ua_link_session_free`.
pub struct ScaasUaLinkSession(Mutex<Option<uw::LinkSession>>);
/// The recovery phrase of `scaas_ua_wallet_generate`: reveal once, challenge, verify, take. Free it with `scaas_ua_seed_backup_free`.
pub struct ScaasUaSeedBackup(Mutex<uw::SeedBackup>);
/// A Zether key (spec §10.1, feature `zether`; `scaas_ua_wallet_zether_key`): its wallet's store, a generation and the slot of
/// `x`, and the public `Y` and UA. Free it with `scaas_ua_zether_key_free`.
pub struct ScaasUaZetherKey(ZetherInner);
#[cfg(feature = "zether")]
type ZetherInner = ua::facade::zether::ZetherKey;
#[cfg(not(feature = "zether"))]
type ZetherInner = ();

/// A PQZ key (spec §10.2, feature `pqz`; `scaas_ua_wallet_pqz_key`): its wallet's store, a generation and the slot of the PQZ
/// leaf `seed32`, and the public `pk`. Free it with `scaas_ua_pqz_key_free`.
pub struct ScaasUaPqzKey(PqzInner);
#[cfg(feature = "pqz")]
type PqzInner = ua::facade::pqz::PqzKey;
#[cfg(not(feature = "pqz"))]
type PqzInner = ();

/// `Y` of a Zether key (`scaas_ua_zether_public`): the contracts' G1 encoding, 128 bytes.
pub const SCAAS_UA_ZETHER_Y_LEN: usize = 128;
/// `key_use` of `scaas_ua_wallet_zether_key`: the conf key and the viewing key.
pub const SCAAS_UA_ZETHER_USE_CONF: u32 = 7;
pub const SCAAS_UA_ZETHER_USE_VIEWING: u32 = 8;

/// The arena's memory protection now (`scaas_ua_wallet_memory_protection`): chunks, of them `mlock`ed, of them no-dump; all 0
/// while locked.
#[repr(C)]
pub struct ScaasUaMemoryProtection {
    pub chunks: usize,
    pub locked: usize,
    pub no_dump: usize,
}

/// A recipient of `scaas_ua_wallet_backup_seal`: the KEM key `kem_pk` of record `version` of the UA of (`kind`, `key_data`), a
/// single-key KEM holder (an `msig` has no KEM key: SCAAS_UA_ERR_KEM_HOLDER; seal to each accepted member); or, with `ephemeral`,
/// an ephemeral key named by keccak256(kem_pk) (`kind`, `key_data`, `version` unread).
#[repr(C)]
pub struct ScaasUaRecipient {
    pub kind: u16,
    pub key_data: *const u8,
    pub key_data_len: usize,
    pub version: u64,
    pub kem_pk: *const u8,
    pub kem_pk_len: usize,
    pub ephemeral: bool,
}

/// An external signer (phase 2, spec §9.4, MD-13), reserved: `sign` gets the request as named-field JSON and writes the kind's
/// signature bytes; `release` is called once when the key is freed. No build of this round takes one.
#[repr(C)]
pub struct ScaasUaExternalSigner {
    pub ctx: *mut std::ffi::c_void,
    pub sign: Option<
        unsafe extern "C" fn(
            ctx: *mut std::ffi::c_void,
            request_json: *const c_char,
            sig: *mut u8,
            sig_len: *mut usize,
        ) -> ScaasUaStatus,
    >,
    pub release: Option<unsafe extern "C" fn(ctx: *mut std::ffi::c_void)>,
}

/// Every live handle this library gave, by its address, with its class: read before a pointer is (pqz-pool L3 Task 22). It
/// holds no secret and no reference; a race of a free with a call on the same handle stays the caller's (the header's rule).
static LIVE: RwLock<Option<HashMap<usize, TypeId>>> = RwLock::new(None);

/// Whether `p` is a live handle of the class `T`; nothing is read through `p`.
fn is_live<T: 'static>(p: *const T) -> bool {
    let live = LIVE.read().unwrap_or_else(PoisonError::into_inner);
    live.as_ref().and_then(|l| l.get(&(p as usize))) == Some(&TypeId::of::<T>())
}

fn handle<'a, T: 'static>(p: *const T) -> R<&'a T> {
    if p.is_null() {
        return Err(argument("NULL"));
    }
    if !is_live(p) {
        return Err(argument("handle"));
    }
    Ok(unsafe { &*p })
}
/// `*out = a new handle of v`; `out` checked first, so nothing is allocated for a NULL `out`.
fn give<T: 'static>(out: *mut *mut T, v: T) -> R<()> {
    if out.is_null() {
        return Err(argument("NULL"));
    }
    let p = Box::into_raw(Box::new(v));
    let mut live = LIVE.write().unwrap_or_else(PoisonError::into_inner);
    live.get_or_insert_default()
        .insert(p as usize, TypeId::of::<T>());
    unsafe { out.write(p) };
    Ok(())
}
/// A handle of another class, or one already freed, is left alone.
fn free<T: 'static>(p: *mut T) {
    safe((), || {
        let own = {
            let mut live = LIVE.write().unwrap_or_else(PoisonError::into_inner);
            let live = live.get_or_insert_default();
            let own = live.get(&(p as usize)) == Some(&TypeId::of::<T>());
            if own {
                live.remove(&(p as usize));
            }
            own
        };
        if own {
            drop(unsafe { Box::from_raw(p) });
        }
    })
}
fn text<'a>(p: *const c_char) -> R<&'a str> {
    std::str::from_utf8(cstr(p)?).map_err(|_| argument("UTF-8"))
}
/// NULL is `None`.
fn opt_text<'a>(p: *const c_char) -> R<Option<&'a str>> {
    if p.is_null() {
        return Ok(None);
    }
    text(p).map(Some)
}
/// The capacity check of a variable output before the call runs (an opened plaintext or a revealed phrase is made once).
fn need(out_len: *mut usize, n: usize) -> R<()> {
    if out_len.is_null() {
        return Err(argument("NULL"));
    }
    if unsafe { *out_len } < n {
        unsafe { out_len.write(n) };
        return Err(Fail(SCAAS_UA_ERR_BUFFER, format!("UABuffer: need {n}")));
    }
    Ok(())
}
/// `s` NUL-terminated into `out` with no copy of its own (a secret: nothing left to wipe on this side).
fn write_secret_str(out: *mut c_char, out_len: *mut usize, s: &str) -> R<()> {
    need(out_len, s.len() + 1)?;
    if out.is_null() {
        return Err(argument("NULL"));
    }
    unsafe {
        ptr::copy_nonoverlapping(s.as_ptr(), out.cast::<u8>(), s.len());
        out.add(s.len()).write(0);
        out_len.write(s.len() + 1);
    }
    Ok(())
}
fn lock<'a, T>(m: &'a Mutex<T>) -> R<std::sync::MutexGuard<'a, T>> {
    m.lock().map_err(|_| fail(SCAAS_UA_ERR_INTERNAL))
}
fn ua_key(k: &ScaasUaKey) -> R<&uw::UaKey> {
    match &k.0 {
        Key::Ua(u) => Ok(u),
        Key::Native(_) => Err(argument("a UA key")),
    }
}
fn native_key(k: &ScaasUaKey) -> R<&uw::NativeKey> {
    match &k.0 {
        Key::Native(n) => Ok(n),
        Key::Ua(_) => Err(argument("a native key")),
    }
}
fn signer(k: &ScaasUaKey) -> &dyn uw::Signer {
    match &k.0 {
        Key::Ua(u) => u,
        Key::Native(n) => n,
    }
}
fn network(n: u32) -> R<uw::Network> {
    usize::try_from(n)
        .ok()
        .and_then(|i| NETWORKS.get(i))
        .and_then(|s| uw::Network::from_name(s))
        .ok_or_else(|| argument("network"))
}
/// Exactly one of the two unlock secrets is meant: the PRF secret first when both are given (clientkeys `dekFrom`: the
/// passphrase is then not tried); neither is SCAAS_UA_ERR_ARGUMENT.
fn unlock<'a>(vault_passphrase: *const c_char, prf32: *const u8) -> R<uw::Unlock<'a>> {
    if !prf32.is_null() {
        return Ok(uw::Unlock::Prf(arr(prf32)?));
    }
    Ok(uw::Unlock::VaultPassphrase(
        opt_text(vault_passphrase)?.ok_or_else(|| argument("unlock"))?,
    ))
}
fn vault(json: *const c_char) -> R<uw::Vault> {
    Ok(uw::Vault::from_json(cstr(json)?)?)
}
fn container(json: *const c_char) -> R<uw::SealedContainer> {
    Ok(uw::SealedContainer::from_json(cstr(json)?)?)
}

/// The opener's four JSON inputs: `expect_json` required, `members_json` NULL = none, `accepted_json` NULL = no lookup,
/// `current_json` NULL = no `msig` updated.
struct Opening {
    expect: uw::ContainerExpectJson,
    members: uw::MembersJson,
    accepted: Option<uw::AcceptedJson>,
    current: uw::CurrentJson,
}
impl Opening {
    fn read(
        expect_json: *const c_char,
        members_json: *const c_char,
        accepted_json: *const c_char,
        current_json: *const c_char,
    ) -> R<Opening> {
        if expect_json.is_null() {
            return Err(argument("expect_json"));
        }
        let members = if members_json.is_null() {
            uw::MembersJson::default()
        } else {
            uw::MembersJson::from_json(cstr(members_json)?)?
        };
        let accepted = if accepted_json.is_null() {
            None
        } else {
            Some(uw::AcceptedJson::from_json(cstr(accepted_json)?)?)
        };
        let current = if current_json.is_null() {
            uw::CurrentJson::default()
        } else {
            uw::CurrentJson::from_json(cstr(current_json)?)?
        };
        Ok(Opening {
            expect: uw::ContainerExpectJson::from_json(cstr(expect_json)?)?,
            members,
            accepted,
            current,
        })
    }
    /// `f(expect, members, current, accepted)` with the lookups as the opener takes them.
    fn with<T>(
        &self,
        f: impl FnOnce(
            &uw::ContainerExpect,
            &ua::ua_portable::Members,
            &ua::ua_portable::Current,
            Option<&ua::ua_portable::Accepted>,
        ) -> T,
    ) -> T {
        let members = |id: [u8; 32]| self.members.lookup(id);
        let current = |id: [u8; 32]| self.current.lookup(id);
        let accepted =
            |id: [u8; 32], i: u16| self.accepted.as_ref().is_some_and(|a| a.accepted(id, i));
        f(
            &self.expect.get(),
            &members,
            &current,
            self.accepted
                .as_ref()
                .map(|_| &accepted as &ua::ua_portable::Accepted),
        )
    }
}

/// The bits of what this build holds (`SCAAS_UA_FEATURE_*`), read from scaas-ua's own `cfg` (`scaas_ua::build`).
#[no_mangle]
pub extern "C" fn scaas_ua_features() -> u64 {
    safe(0, || {
        use ua::build as b;
        let sets = [
            SCAAS_UA_FEATURE_PQZ_SET_N2048_KMAX1024,
            SCAAS_UA_FEATURE_PQZ_SET_N2304_KMAX4096,
            SCAAS_UA_FEATURE_PQZ_SET_N2560_KMAX16384,
            SCAAS_UA_FEATURE_PQZ_SET_N2816_KMAX65536,
        ];
        let on = |x: bool, bit: u64| if x { bit } else { 0 };
        on(b::WALLET, SCAAS_UA_FEATURE_WALLET)
            | on(b::PQ, SCAAS_UA_FEATURE_PQ)
            | on(b::FALCON, SCAAS_UA_FEATURE_FALCON)
            | on(b::ZETHER, SCAAS_UA_FEATURE_ZETHER)
            | on(b::PQZ, SCAAS_UA_FEATURE_PQZ)
            | b::PQZ_SETS
                .iter()
                .zip(sets)
                .fold(0, |a, (x, bit)| a | on(*x, bit))
            | on(b::MLOCK, SCAAS_UA_FEATURE_MLOCK)
            | on(b::VECTORS, SCAAS_UA_FEATURE_VECTORS)
            | on(b::WALLET, SCAAS_UA_FEATURE_NATIVE_NETWORKS)
    })
}

/// A new wallet of 24 words (OS entropy, no BIP-39 passphrase) into `*out`, and its recovery phrase into `*backup`.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_generate(
    out: *mut *mut ScaasUaWallet,
    backup: *mut *mut ScaasUaSeedBackup,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() || backup.is_null() {
            return Err(argument("NULL"));
        }
        let (w, b) = uw::Wallet::generate()?;
        give(backup, ScaasUaSeedBackup(Mutex::new(b)))?;
        give(out, ScaasUaWallet(w))
    })
}

/// The wallet of a 12- to 24-word English mnemonic (at most 1 KiB) and its BIP-39 passphrase (NULL = empty).
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_from_mnemonic(
    words: *const c_char,
    bip39_passphrase: *const c_char,
    out: *mut *mut ScaasUaWallet,
) -> ScaasUaStatus {
    run(|| {
        give(
            out,
            ScaasUaWallet(uw::Wallet::from_mnemonic(
                text(words)?,
                opt_text(bip39_passphrase)?.unwrap_or(""),
            )?),
        )
    })
}

/// The wallet of a seed vault (clientkeys vault v1 JSON): exactly one of `vault_passphrase` and `prf32` is meant (both: the PRF
/// secret, the passphrase not tried; neither: SCAAS_UA_ERR_ARGUMENT); `bip39_passphrase` NULL = empty (asked at every unlock,
/// never stored). SCAAS_UA_ERR_VAULT_OPEN, _VAULT_PARAMS, _VAULT_VERSION as the vault.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_open_vault(
    vault_json: *const c_char,
    vault_passphrase: *const c_char,
    prf32: *const u8,
    bip39_passphrase: *const c_char,
    out: *mut *mut ScaasUaWallet,
) -> ScaasUaStatus {
    run(|| {
        let v = vault(vault_json)?;
        let w = uw::Wallet::open_vault(
            &v,
            unlock(vault_passphrase, prf32)?,
            opt_text(bip39_passphrase)?.unwrap_or(""),
        )?;
        give(out, ScaasUaWallet(w))
    })
}

/// Reopens a locked wallet from its seed vault (unlock as `scaas_ua_wallet_open_vault`) at a new generation: earlier handles
/// stay SCAAS_UA_ERR_KEY_REVOKED. SCAAS_UA_ERR_ARGUMENT while unlocked; SCAAS_UA_ERR_WALLET_MISMATCH for another wallet's vault.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_unlock(
    w: *const ScaasUaWallet,
    vault_json: *const c_char,
    vault_passphrase: *const c_char,
    prf32: *const u8,
    bip39_passphrase: *const c_char,
) -> ScaasUaStatus {
    run(|| {
        let w = handle(w)?;
        let v = vault(vault_json)?;
        Ok(w.0.unlock(
            &v,
            unlock(vault_passphrase, prf32)?,
            opt_text(bip39_passphrase)?.unwrap_or(""),
        )?)
    })
}

/// The seed vault JSON of this wallet under `vault_passphrase` (the new-passphrase policy: SCAAS_UA_ERR_ARGUMENT); a PRF
/// envelope is added by `scaas_ua_vault_enable_prf`. Each call makes a new vault (a size query too).
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_seal_vault(
    w: *const ScaasUaWallet,
    vault_passphrase: *const c_char,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        write_str(
            out_json,
            out_len,
            &handle(w)?
                .0
                .seal_vault(text(vault_passphrase)?, None)?
                .to_json(),
        )
    })
}

/// Waits for calls in flight, wipes the secrets and revokes every child handle (SCAAS_UA_ERR_KEY_REVOKED); the manifest stays.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_lock(w: *const ScaasUaWallet) -> ScaasUaStatus {
    run(|| {
        handle(w)?.0.lock();
        Ok(())
    })
}

/// Locks the wallet (as `scaas_ua_wallet_lock`) and frees it; its children stay valid memory and answer SCAAS_UA_ERR_KEY_REVOKED.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_free(w: *mut ScaasUaWallet) {
    free(w)
}

/// The arena's memory protection now.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_memory_protection(
    w: *const ScaasUaWallet,
    out: *mut ScaasUaMemoryProtection,
) -> ScaasUaStatus {
    run(|| {
        let m = handle(w)?.0.memory_protection();
        put(
            out,
            ScaasUaMemoryProtection {
                chunks: m.chunks,
                locked: m.locked,
                no_dump: m.no_dump,
            },
        )
    })
}

/// The UA key `kind` of `account` / `index` (each below 2^31; index 0 only for the EIP-2333 kinds); SCAAS_UA_ERR_WALLET_LOCKED
/// while locked.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_ua_key(
    w: *const ScaasUaWallet,
    kind: u16,
    account: u32,
    index: u32,
    out: *mut *mut ScaasUaKey,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        give(
            out,
            ScaasUaKey(Key::Ua(handle(w)?.0.ua_key(kind, account, index)?)),
        )
    })
}

/// Key `index` of `network` (`SCAAS_UA_NETWORK_*`), `coin_type` SCAAS_UA_COIN_DEFAULT or a coin type below 2^31.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_native_key(
    w: *const ScaasUaWallet,
    network: u32,
    index: u32,
    coin_type: u32,
    out: *mut *mut ScaasUaKey,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        let coin = (coin_type != SCAAS_UA_COIN_DEFAULT).then_some(coin_type);
        give(
            out,
            ScaasUaKey(Key::Native(handle(w)?.0.native_key(
                self::network(network)?,
                index,
                coin,
            )?)),
        )
    })
}

/// Bitcoin key `index` of chain `change` (0 receive, 1 change) of `network` (SCAAS_UA_NETWORK_BITCOIN_P2WPKH or _P2TR),
/// `coin_type` SCAAS_UA_COIN_DEFAULT, 0 or 1; anything else SCAAS_UA_ERR_ARGUMENT.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_bitcoin_key(
    w: *const ScaasUaWallet,
    network: u32,
    coin_type: u32,
    change: u32,
    index: u32,
    out: *mut *mut ScaasUaKey,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        let coin = (coin_type != SCAAS_UA_COIN_DEFAULT).then_some(coin_type);
        give(
            out,
            ScaasUaKey(Key::Native(handle(w)?.0.bitcoin_key(
                self::network(network)?,
                coin,
                change,
                index,
            )?)),
        )
    })
}

/// The Polkadot key of the junction path `path` (NUL-terminated UTF-8; "" the bare account): its grammar's refusals and a 65th
/// path are SCAAS_UA_ERR_ARGUMENT.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_polkadot_key(
    w: *const ScaasUaWallet,
    path: *const c_char,
    out: *mut *mut ScaasUaKey,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        give(
            out,
            ScaasUaKey(Key::Native(handle(w)?.0.polkadot_key(text(path)?)?)),
        )
    })
}

/// Imports a 32-byte key of `network` (a secp256k1 secret for evm, cosmos, hedera_ecdsa; an ed25519 seed for the others) as
/// `native-import:<network>:<n>`, listed in the manifest and the backup; its handle into `*out`. The caller zeroizes `secret`.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_import_native_key(
    w: *const ScaasUaWallet,
    network: u32,
    secret: *const u8,
    secret_len: usize,
    out: *mut *mut ScaasUaKey,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        let k = handle(w)?
            .0
            .import_native_key(self::network(network)?, bytes(secret, secret_len)?)?;
        give(out, ScaasUaKey(Key::Native(k)))
    })
}

/// Imported key `n` of `network` (`native-import:<network>:<n>`), only for the network it was imported for (CLI-SGN-0011): else
/// SCAAS_UA_ERR_ARGUMENT, as for a key the manifest lists but the wallet does not hold (after unlock: open its label vault first,
/// `scaas_ua_wallet_open_label_vault`). SCAAS_UA_ERR_WALLET_LOCKED while locked.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_imported_key(
    w: *const ScaasUaWallet,
    network: u32,
    n: u32,
    out: *mut *mut ScaasUaKey,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        give(
            out,
            ScaasUaKey(Key::Native(
                handle(w)?.0.imported_key(self::network(network)?, n)?,
            )),
        )
    })
}

/// The UA of imported key `n` of `network` (ua-rs-sign T20c, owner 2026-11-08): `kind` must be the derived kind of its own scheme,
/// secp256k1 (0x0108) for evm, cosmos, hedera_ecdsa, ed25519 (0x0102) for the others; any other kind (bip340 included) is
/// SCAAS_UA_ERR_ARGUMENT, as an import the wallet does not list or hold. Its id is keccak256(TAG(kind) || key_data), a separate
/// account from the native id, recomputed from the secret and listed in the manifest's `importedUas`. The handle is a UA key:
/// scaas_ua_sign_ua and scaas_ua_sign_member only (no raw digest), no KEM key (SCAAS_UA_ERR_KEM_HOLDER), never a backup or link
/// sender (SCAAS_UA_ERR_ARGUMENT). SCAAS_UA_ERR_WALLET_LOCKED while locked.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_imported_ua_key(
    w: *const ScaasUaWallet,
    network: u32,
    n: u32,
    kind: u16,
    out: *mut *mut ScaasUaKey,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        give(
            out,
            ScaasUaKey(Key::Ua(handle(w)?.0.imported_ua_key(
                self::network(network)?,
                n,
                kind,
            )?)),
        )
    })
}

/// A vault of label `manifest` (the manifest JSON), `native-import:<network>:<n>` (that imported key) or
/// `pqz-held:<ua>:<version>:<pqzKeyHash>` (a rebuilt PQZ key, its seed32) under
/// `vault_passphrase` (the new-passphrase policy), as `scaas_ua_wallet_seal_vault`; SCAAS_UA_ERR_ARGUMENT for another label or a
/// key the wallet does not hold. Each call makes a new vault (a size query too).
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_seal_label_vault(
    w: *const ScaasUaWallet,
    label: *const c_char,
    vault_passphrase: *const c_char,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        write_str(
            out_json,
            out_len,
            &handle(w)?
                .0
                .seal_label_vault(text(label)?, text(vault_passphrase)?, None)?
                .to_json(),
        )
    })
}

/// Opens a vault of `scaas_ua_wallet_seal_label_vault` into this (unlocked) wallet: `manifest` replaces the manifest,
/// `native-import:...` installs that key, so an imported key is reachable again after `scaas_ua_wallet_unlock`; `pqz-held:...`
/// installs that PQZ key only if its seed32 gives the label's pqzKeyHash (else SCAAS_UA_ERR_ARGUMENT, nothing held; then
/// `scaas_ua_wallet_pqz_held_key`; SCAAS_UA_ERR_KIND_UNAVAILABLE without `pqz`). Exactly one of
/// `vault_passphrase` and `prf32` as `scaas_ua_wallet_unlock`; SCAAS_UA_ERR_ARGUMENT for another label (the seed vault unlocks
/// with `scaas_ua_wallet_unlock`); the vault's errors as `scaas_ua_wallet_open_vault`.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_open_label_vault(
    w: *const ScaasUaWallet,
    vault_json: *const c_char,
    vault_passphrase: *const c_char,
    prf32: *const u8,
) -> ScaasUaStatus {
    run(|| {
        let w = handle(w)?;
        let v = vault(vault_json)?;
        Ok(w.0.open_label_vault(&v, unlock(vault_passphrase, prf32)?)?)
    })
}

/// The public manifest JSON `{v, entries, natives, kem, imports, importedUas, pqzHeld, backupGeneration, backupSenders}` (kept by
/// lock).
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_manifest_json(
    w: *const ScaasUaWallet,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| write_str(out, out_len, &handle(w)?.0.manifest().to_json()))
}

/// `[{index, ua}]` of the UA keys `kind` of `account` at indices `0..gap` (gap at most 1024; index 0 alone for EIP-2333 kinds),
/// derived and dropped; the registry scan is the caller's.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_discover_candidates(
    w: *const ScaasUaWallet,
    kind: u16,
    account: u32,
    gap: u32,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let c = handle(w)?.0.discover_candidates(kind, account, gap)?;
        let hex = |u: &[u8; 32]| {
            u.iter()
                .fold(String::from("0x"), |s, b| s + &format!("{b:02x}"))
        };
        let rows: Vec<String> = c
            .iter()
            .map(|(i, u)| format!("{{\"index\":{i},\"ua\":\"{}\"}}", hex(u)))
            .collect();
        write_str(out, out_len, &format!("[{}]", rows.join(",")))
    })
}

/// The backup of this wallet, one `scaas/backup/v1` container per recipient, signed by `sender` (a UA key of this wallet of a
/// kind that signs containers), as a JSON array of the container JSONs. Each call raises the wallet's backup generation once,
/// a size query or a too-small buffer included (generations need not be consecutive: a restore only compares them).
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_backup_seal(
    w: *const ScaasUaWallet,
    sender: *const ScaasUaKey,
    recipients: *const ScaasUaRecipient,
    n: usize,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        if out_len.is_null() {
            return Err(argument("NULL"));
        }
        let (w, sender) = (handle(w)?, ua_key(handle(sender)?)?);
        let rs = bytes(recipients, n)?
            .iter()
            .map(recipient)
            .collect::<R<Vec<_>>>()?;
        let cs = w.0.backup_seal(sender, &rs)?;
        write_str(
            out_json,
            out_len,
            &format!(
                "[{}]",
                cs.iter()
                    .map(uw::SealedContainer::to_json)
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        )
    })
}

/// A `ScaasUaRecipient` as the wallet's `Recipient`.
fn recipient(r: &ScaasUaRecipient) -> R<uw::Recipient> {
    let pk = bytes(r.kem_pk, r.kem_pk_len)?;
    if r.ephemeral {
        return Ok(uw::Recipient::ephemeral(pk));
    }
    Ok(uw::Recipient::ua(
        r.kind,
        bytes(r.key_data, r.key_data_len)?,
        r.version,
        pk,
    )?)
}

#[allow(clippy::too_many_arguments)]
fn restore(
    kk: *const ScaasUaKemKey,
    container_json: *const c_char,
    expect_json: *const c_char,
    members_json: *const c_char,
    accepted_json: *const c_char,
    current_json: *const c_char,
    current: *const ScaasUaWallet,
    bip39_passphrase: *const c_char,
    out: *mut *mut ScaasUaWallet,
    installed: *mut bool,
    rollback: Option<uw::AllowRollback>,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() || installed.is_null() {
            return Err(argument("NULL"));
        }
        let (kk, c) = (handle(kk)?, container(container_json)?);
        let o = Opening::read(expect_json, members_json, accepted_json, current_json)?;
        let cur = if current.is_null() {
            None
        } else {
            Some(&handle(current)?.0)
        };
        let pass = opt_text(bip39_passphrase)?.unwrap_or("");
        let r = o.with(|e, m, x, a| {
            uw::Wallet::restore_backup(&kk.0, &c, e, m, x, a, cur, rollback, pass)
        })?;
        put(installed, r.is_some())?;
        match r {
            Some(w) => give(out, ScaasUaWallet(w)),
            None => put(out, ptr::null_mut()),
        }
    })
}

/// The wallet a backup container carries, opened by `kk` against `expect_json` (`{purpose: "scaas/backup/v1", sender: {ua} |
/// {set}, recipient: {ua, version} | {kemPkHash}}`, 16 KiB), `members_json` (`{"<id>": {kind, keyData}}`, at most 512 KiB and
/// 64 UAs, NULL = none) and
/// `accepted_json` (`{"<msig id>": [accepted member indices]}`, the caller's `memberAccepted` reads; NULL for a single-key sender,
/// SCAAS_UA_ERR_CONTAINER_SENDER for an `msig` one) and `current_json` (`{"<msig id>": {msig, enabled}}`, an updated `msig`'s
/// `msigOf` bytes (CTR-UA-0009, hex) and `msigStateOf` bitmap (a decimal string), at most 512 KiB and 64 ids; NULL or an id not
/// named = never updated): an `msig` sender is judged on its current structure (CTR-UA-0044). Over `current` (NULL = none), a
/// wallet holding the sender's UA: an older generation is SCAAS_UA_ERR_BACKUP_ROLLBACK, an equal one installs nothing:
/// `*installed = false`, `*out = NULL`, SCAAS_UA_OK. Otherwise `*installed = true` and the new wallet in `*out`.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn scaas_ua_wallet_restore_backup(
    kk: *const ScaasUaKemKey,
    container_json: *const c_char,
    expect_json: *const c_char,
    members_json: *const c_char,
    accepted_json: *const c_char,
    current_json: *const c_char,
    current: *const ScaasUaWallet,
    bip39_passphrase: *const c_char,
    out: *mut *mut ScaasUaWallet,
    installed: *mut bool,
) -> ScaasUaStatus {
    restore(
        kk,
        container_json,
        expect_json,
        members_json,
        accepted_json,
        current_json,
        current,
        bip39_passphrase,
        out,
        installed,
        None,
    )
}

/// `scaas_ua_wallet_restore_backup` that may install an older backup over newer state (the `AllowRollback` marker): call it only
/// after the user confirmed the rollback.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn scaas_ua_wallet_restore_backup_rollback(
    kk: *const ScaasUaKemKey,
    container_json: *const c_char,
    expect_json: *const c_char,
    members_json: *const c_char,
    accepted_json: *const c_char,
    current_json: *const c_char,
    current: *const ScaasUaWallet,
    bip39_passphrase: *const c_char,
    out: *mut *mut ScaasUaWallet,
    installed: *mut bool,
) -> ScaasUaStatus {
    let allow = Some(uw::AllowRollback);
    restore(
        kk,
        container_json,
        expect_json,
        members_json,
        accepted_json,
        current_json,
        current,
        bip39_passphrase,
        out,
        installed,
        allow,
    )
}

/// The existing device's link container (JSON) to a new device's session: `session_kem_pk` (the session's
/// `scaas_ua_link_session_kem_pk`, SCAAS_UA_KEM_PK_LEN bytes, else SCAAS_UA_ERR_KEM_CHECK) and the `short_code` it shows, signed by
/// `sender` (a UA key of this wallet that signs containers, else SCAAS_UA_ERR_ARGUMENT), carrying the wallet's entropy, imported
/// keys, manifest entries and backup generation (raised by none), what `scaas_ua_wallet_from_link` installs. A size query seals
/// again. The container carries the entropy sealed to the session key: only the session's holder opens it.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_link_seal(
    w: *const ScaasUaWallet,
    sender: *const ScaasUaKey,
    session_kem_pk: *const u8,
    session_kem_pk_len: usize,
    short_code: *const c_char,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let c = handle(w)?.0.link_seal(
            ua_key(handle(sender)?)?,
            bytes(session_kem_pk, session_kem_pk_len)?,
            text(short_code)?,
        )?;
        write_str(out_json, out_len, &c.to_json())
    })
}

/// The wallet a link container carries to `session` (`expect_json` purpose `scaas/link/v1`, the other inputs as
/// `scaas_ua_wallet_restore_backup`; `created` in the session's 10-minute window, else SCAAS_UA_ERR_CONTAINER_REPLAY). Once the
/// inputs parse, the session is consumed whatever the outcome: every later call on it is SCAAS_UA_ERR_KEY_REVOKED (free it still).
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn scaas_ua_wallet_from_link(
    session: *const ScaasUaLinkSession,
    container_json: *const c_char,
    expect_json: *const c_char,
    members_json: *const c_char,
    accepted_json: *const c_char,
    current_json: *const c_char,
    bip39_passphrase: *const c_char,
    out: *mut *mut ScaasUaWallet,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        let (s, c) = (handle(session)?, container(container_json)?);
        let o = Opening::read(expect_json, members_json, accepted_json, current_json)?;
        let pass = opt_text(bip39_passphrase)?.unwrap_or("");
        let taken = lock(&s.0)?
            .take()
            .ok_or_else(|| fail(SCAAS_UA_ERR_KEY_REVOKED))?;
        let w = o.with(|e, m, x, a| uw::Wallet::from_link(taken, &c, e, m, x, a, pass))?;
        give(out, ScaasUaWallet(w))
    })
}

/// The recovery phrase, once, into a buffer of at least SCAAS_UA_MNEMONIC_MAX bytes (smaller: SCAAS_UA_ERR_BUFFER; `out` NULL:
/// SCAAS_UA_ERR_ARGUMENT; both with nothing revealed); SCAAS_UA_ERR_ARGUMENT after. The caller zeroizes it.
#[no_mangle]
pub extern "C" fn scaas_ua_seed_backup_reveal(
    b: *const ScaasUaSeedBackup,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let b = handle(b)?;
        need(out_len, SCAAS_UA_MNEMONIC_MAX)?;
        if out.is_null() {
            return Err(argument("NULL")); // before `reveal`, which shows the words once (T21 L50)
        }
        let words = lock(&b.0)?.reveal()?;
        write_secret_str(out, out_len, &words)
    })
}

/// Three word positions to ask, 1-based and ascending, into `out3[3]`; again after a miss. SCAAS_UA_ERR_ARGUMENT before reveal.
#[no_mangle]
pub extern "C" fn scaas_ua_seed_backup_challenge(
    b: *const ScaasUaSeedBackup,
    out3: *mut u32,
) -> ScaasUaStatus {
    run(|| {
        let b = handle(b)?;
        if out3.is_null() {
            return Err(argument("NULL"));
        }
        let p = lock(&b.0)?.challenge()?;
        let p = p.map(|i| u32::try_from(i).unwrap_or(u32::MAX));
        put(out3.cast::<[u32; 3]>(), p)
    })
}

/// `*ok = true` iff the `n` answers are the words at the asked positions, in order (case and surrounding space ignored); then the
/// entropy can be taken. SCAAS_UA_ERR_ARGUMENT before a challenge.
#[no_mangle]
pub extern "C" fn scaas_ua_seed_backup_verify(
    b: *const ScaasUaSeedBackup,
    answers: *const *const c_char,
    n: usize,
    ok: *mut bool,
) -> ScaasUaStatus {
    run(|| {
        let b = handle(b)?;
        let a = bytes(answers, n)?
            .iter()
            .map(|p| text(*p))
            .collect::<R<Vec<_>>>()?;
        let v = lock(&b.0)?.verify(&a)?;
        put(ok, v)
    })
}

/// The entropy once the words were confirmed, into a buffer of at least SCAAS_UA_ENTROPY_MAX bytes: `*taken = true` and its
/// length in `*out_len`; before that and after the first take `*taken = false`, `*out_len = 0`. The caller zeroizes it.
#[no_mangle]
pub extern "C" fn scaas_ua_seed_backup_take(
    b: *const ScaasUaSeedBackup,
    out: *mut u8,
    out_len: *mut usize,
    taken: *mut bool,
) -> ScaasUaStatus {
    run(|| {
        let b = handle(b)?;
        need(out_len, SCAAS_UA_ENTROPY_MAX)?;
        if out.is_null() || taken.is_null() {
            return Err(argument("NULL"));
        }
        match lock(&b.0)?.take() {
            Some(e) => {
                write_var(out, out_len, &e)?;
                put(taken, true)
            }
            None => {
                put(out_len, 0)?;
                put(taken, false)
            }
        }
    })
}

#[no_mangle]
pub extern "C" fn scaas_ua_seed_backup_free(b: *mut ScaasUaSeedBackup) {
    free(b)
}

#[no_mangle]
pub extern "C" fn scaas_ua_key_free(k: *mut ScaasUaKey) {
    free(k)
}

/// A UA key's key data, or a native key's public key (compressed secp256k1 or ed25519). Readable after its wallet is locked.
#[no_mangle]
pub extern "C" fn scaas_ua_key_data(
    k: *const ScaasUaKey,
    out: *mut u8,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let d = match &handle(k)?.0 {
            Key::Ua(u) => u.key_data(),
            Key::Native(n) => n.public_key(),
        };
        write_var(out, out_len, &d)
    })
}

/// A UA key's signature over `uaMessage(kind, purpose, digest)`, the purpose a tag of PURPOSES or pop v2 (else
/// SCAAS_UA_ERR_PURPOSE_UNKNOWN); a native key: SCAAS_UA_ERR_ARGUMENT.
#[no_mangle]
pub extern "C" fn scaas_ua_sign_ua(
    k: *const ScaasUaKey,
    purpose32: *const u8,
    digest32: *const u8,
    sig: *mut u8,
    sig_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        write_var(
            sig,
            sig_len,
            &ua_key(handle(k)?)?.sign_ua(arr(purpose32)?, arr(digest32)?)?,
        )
    })
}

/// A UA key's signature as a member of the structure `structure_ua32` over its `ua_msg` (the `member` purpose).
#[no_mangle]
pub extern "C" fn scaas_ua_sign_member(
    k: *const ScaasUaKey,
    structure_ua32: *const u8,
    structure_ua_msg32: *const u8,
    sig: *mut u8,
    sig_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        write_var(
            sig,
            sig_len,
            &ua_key(handle(k)?)?.sign_member(arr(structure_ua32)?, arr(structure_ua_msg32)?)?,
        )
    })
}

/// A `bls12381-multi` member key's (kind 0x0121) partial for the group key data `key_data` (`d`, its `ua` derived from it) over
/// its `ua_msg`: 128 bytes (EIP-2537 G1). The aggregator combines the members' partials into the group's named `signature` and
/// `signers`. A group that does not list this key, another kind or a native key: SCAAS_UA_ERR_ARGUMENT.
#[no_mangle]
pub extern "C" fn scaas_ua_sign_bls_multi(
    k: *const ScaasUaKey,
    key_data: *const u8,
    key_data_len: usize,
    ua_msg32: *const u8,
    sig: *mut u8,
    sig_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        write_var(
            sig,
            sig_len,
            &ua_key(handle(k)?)?.sign_bls_multi(bytes(key_data, key_data_len)?, arr(ua_msg32)?)?,
        )
    })
}

/// A `bls12381-multi` member key's PoP part for the group key data `key_data` (`d`; its `popMsg` derived from it): 128 bytes.
/// The aggregator combines all n parts into the registration's `pop`. Refusals as `scaas_ua_sign_bls_multi`.
#[no_mangle]
pub extern "C" fn scaas_ua_sign_bls_multi_pop(
    k: *const ScaasUaKey,
    key_data: *const u8,
    key_data_len: usize,
    sig: *mut u8,
    sig_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        write_var(
            sig,
            sig_len,
            &ua_key(handle(k)?)?.sign_bls_multi_pop(bytes(key_data, key_data_len)?)?,
        )
    })
}

/// A native EVM key's EIP-712 signature (r || s || v) of `typed_data_json` (1.25 MiB, depth 8), only if it is what `expect_json`
/// (clientkeys `expectDigest` input `{check, ...}`, 16 KiB, depth 4) says the user confirmed: else SCAAS_UA_ERR_POLICY_REFUSED.
#[no_mangle]
pub extern "C" fn scaas_ua_sign_typed(
    k: *const ScaasUaKey,
    typed_data_json: *const c_char,
    expect_json: *const c_char,
    sig: *mut u8,
    sig_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let k = native_key(handle(k)?)?;
        let td = uw::TypedData::from_json(cstr(typed_data_json)?)?;
        write_var(
            sig,
            sig_len,
            &k.sign_typed(&td, uw::Expect::from_json(cstr(expect_json)?)?)?,
        )
    })
}

/// `scaas_ua_sign_typed` with no SCaaS check (`Expect::Any`, the general EVM wallet's opt-in by this call's name): the standard
/// digest of the values as supplied.
#[no_mangle]
pub extern "C" fn scaas_ua_sign_typed_any(
    k: *const ScaasUaKey,
    typed_data_json: *const c_char,
    sig: *mut u8,
    sig_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let k = native_key(handle(k)?)?;
        let td = uw::TypedData::from_json(cstr(typed_data_json)?)?;
        write_var(
            sig,
            sig_len,
            &k.sign_typed(&td, uw::Expect::Any(uw::AllowAnyTypedData))?,
        )
    })
}

/// A native EVM key's signed transaction of types 0-3 (`tx_json` named fields, 16 KiB, depth 4; never chain id 0, no type 4):
/// the raw transaction, as `eth_sendRawTransaction` takes it (its y parity, r and s are inside; the RLP decodes them).
#[no_mangle]
pub extern "C" fn scaas_ua_sign_transaction(
    k: *const ScaasUaKey,
    tx_json: *const c_char,
    out: *mut u8,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let k = native_key(handle(k)?)?;
        write_var(
            out,
            out_len,
            &k.sign_transaction(&uw::EvmTx::from_json(cstr(tx_json)?)?)?
                .raw,
        )
    })
}

/// A native key's proof of control: its signature of `keccak256("scaas-subject-key-proof-v1" || challenge)`.
#[no_mangle]
pub extern "C" fn scaas_ua_sign_key_proof(
    k: *const ScaasUaKey,
    challenge: *const u8,
    challenge_len: usize,
    sig: *mut u8,
    sig_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        write_var(
            sig,
            sig_len,
            &native_key(handle(k)?)?.sign_key_proof(bytes(challenge, challenge_len)?)?,
        )
    })
}

/// A native key's signature of a raw 32-byte digest, by this call's own name (no flag argument); a UA key:
/// SCAAS_UA_ERR_RAW_DIGEST_REFUSED.
#[no_mangle]
pub extern "C" fn scaas_ua_sign_digest_raw(
    k: *const ScaasUaKey,
    digest32: *const u8,
    sig: *mut u8,
    sig_len: *mut usize,
) -> ScaasUaStatus {
    run(|| match &handle(k)?.0 {
        Key::Ua(_) => Err(fail(SCAAS_UA_ERR_RAW_DIGEST_REFUSED)),
        Key::Native(n) => write_var(
            sig,
            sig_len,
            &n.sign_digest(arr(digest32)?, uw::AllowRawDigest)?,
        ),
    })
}

/// A native key's signature of a raw message (1 to 131,072 bytes; ed25519 and sr25519 keys only; no SCaaS off-chain envelope:
/// SCAAS_UA_ERR_ARGUMENT), by this call's own name; a UA key: SCAAS_UA_ERR_RAW_DIGEST_REFUSED.
#[no_mangle]
pub extern "C" fn scaas_ua_sign_message_raw(
    k: *const ScaasUaKey,
    msg: *const u8,
    msg_len: usize,
    sig: *mut u8,
    sig_len: *mut usize,
) -> ScaasUaStatus {
    run(|| match &handle(k)?.0 {
        Key::Ua(_) => Err(fail(SCAAS_UA_ERR_RAW_DIGEST_REFUSED)),
        Key::Native(n) => write_var(
            sig,
            sig_len,
            &n.sign_message(bytes(msg, msg_len)?, uw::AllowRawDigest)?,
        ),
    })
}

/// The envelope calls (ua-rs-native spec §8.1): the chain's signing prefix or hash over the transaction bytes the app's encoder
/// made, each on its own network's key only (else SCAAS_UA_ERR_ARGUMENT); a UA key: SCAAS_UA_ERR_RAW_DIGEST_REFUSED.
fn envelope_key<'a>(k: *const ScaasUaKey) -> R<&'a uw::NativeKey> {
    match &handle(k)?.0 {
        Key::Ua(_) => Err(fail(SCAAS_UA_ERR_RAW_DIGEST_REFUSED)),
        Key::Native(n) => Ok(n),
    }
}
/// NEAR: ed25519 over `sha256(tx_borsh)`; a NEP-461 tagged payload (first u32, little-endian, >= 2^30): SCAAS_UA_ERR_ARGUMENT.
#[no_mangle]
pub extern "C" fn scaas_ua_sign_near_transaction(
    k: *const ScaasUaKey,
    tx: *const u8,
    tx_len: usize,
    sig: *mut u8,
    sig_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        write_var(
            sig,
            sig_len,
            &envelope_key(k)?.sign_near_transaction(bytes(tx, tx_len)?, uw::AllowRawDigest)?,
        )
    })
}
/// Sui: ed25519 over `blake2b-256(0x00 0x00 0x00 ‖ tx_bcs)`.
#[no_mangle]
pub extern "C" fn scaas_ua_sign_sui_transaction(
    k: *const ScaasUaKey,
    tx: *const u8,
    tx_len: usize,
    sig: *mut u8,
    sig_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        write_var(
            sig,
            sig_len,
            &envelope_key(k)?.sign_sui_transaction(bytes(tx, tx_len)?, uw::AllowRawDigest)?,
        )
    })
}
/// Stellar: ed25519 over `sha256(network_id32 ‖ 0x00000002 ‖ tx_xdr)`.
#[no_mangle]
pub extern "C" fn scaas_ua_sign_stellar_transaction(
    k: *const ScaasUaKey,
    network_id32: *const u8,
    tx: *const u8,
    tx_len: usize,
    sig: *mut u8,
    sig_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        write_var(
            sig,
            sig_len,
            &envelope_key(k)?.sign_stellar_transaction(
                arr(network_id32)?,
                bytes(tx, tx_len)?,
                uw::AllowRawDigest,
            )?,
        )
    })
}
/// Hedera Ed25519: ed25519 over the transaction's `bodyBytes`.
#[no_mangle]
pub extern "C" fn scaas_ua_sign_hedera_transaction(
    k: *const ScaasUaKey,
    tx: *const u8,
    tx_len: usize,
    sig: *mut u8,
    sig_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        write_var(
            sig,
            sig_len,
            &envelope_key(k)?.sign_hedera_transaction(bytes(tx, tx_len)?, uw::AllowRawDigest)?,
        )
    })
}

/// A native key's address as its network prints it (NUL-terminated); a UA key or a network with no address (`ton`,
/// `hedera_ed25519`): SCAAS_UA_ERR_ARGUMENT.
#[no_mangle]
pub extern "C" fn scaas_ua_key_address(
    k: *const ScaasUaKey,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        write_str(
            out,
            out_len,
            &native_key(handle(k)?)?
                .address()
                .ok_or_else(|| argument("no address"))?,
        )
    })
}

/// A Polkadot key's SS58 address at `prefix` (0 to 16,383, not 46 / 47; NUL-terminated); any other key: SCAAS_UA_ERR_ARGUMENT.
#[no_mangle]
pub extern "C" fn scaas_ua_key_ss58_address(
    k: *const ScaasUaKey,
    prefix: u16,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| write_str(out, out_len, &native_key(handle(k)?)?.ss58_address(prefix)?))
}

/// A Bitcoin key's witness program: `*version` 0 and `HASH160(pk)` (P2WPKH) or 1 and `x(Q)` (P2TR); any other key:
/// SCAAS_UA_ERR_ARGUMENT.
#[no_mangle]
pub extern "C" fn scaas_ua_key_witness_program(
    k: *const ScaasUaKey,
    version: *mut u8,
    out: *mut u8,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let (v, p) = native_key(handle(k)?)?
            .witness_program()
            .ok_or_else(|| argument("not a Bitcoin key"))?;
        put(version, v)?;
        write_var(out, out_len, &p)
    })
}

/// The `UASig` builder as one JSON call: `request_json` (64 KiB, depth 6) names its signing keys by position in `keys[0..n_keys]`:
/// `{purpose, digest, domain?, key}` (one key) or `{purpose, digest, domain?, msig: {keyData, inner?, current?, slots: [{index, key} |
/// {index, members: [{index, key}]}]}}`, `domain` `{generation, chainId, registry, chainUid}` (bytes "0x..." hex). An updated
/// `msig` (CTR-UA-0044): `keyData` its first structure (the id), `current` `[{ua, keyData, enabled, version}]` the structures that
/// authorize now (`msigOf`, `msigStateOf`) for it and its `msig` members, whose versions the signature's tags name (CTR-UA-0074); a
/// disabled slot: SCAAS_UA_ERR_ARGUMENT, nothing signed. Out: the
/// `UASig` `{keyData, signature, members: [{index, members: [{index, sig}], sig}]}`, the `sig` of the `_args` calls. An `msig` set
/// not minimal at both levels: SCAAS_UA_ERR_POP, nothing signed.
#[no_mangle]
pub extern "C" fn scaas_ua_uasig(
    request_json: *const c_char,
    keys: *const *const ScaasUaKey,
    n_keys: usize,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let req = uw::UaSigRequest::from_json(cstr(request_json)?)?;
        let ks = bytes(keys, n_keys)?
            .iter()
            .map(|k| handle(*k).map(signer))
            .collect::<R<Vec<_>>>()?;
        write_str(out, out_len, &ua::json::uasig_json(&req.sign(&ks)?))
    })
}

/// Reserved (phase 2, MD-13): a key handle over an external signer (`key_ref_json` `{kind, keyData}` | `{network, coinType,
/// address}`). No build of this round has one: SCAAS_UA_ERR_KIND_UNAVAILABLE, `cb` neither kept nor called, `*out` untouched.
#[no_mangle]
pub extern "C" fn scaas_ua_external_key_new(
    key_ref_json: *const c_char,
    cb: *const ScaasUaExternalSigner,
    out: *mut *mut ScaasUaKey,
) -> ScaasUaStatus {
    run(|| {
        let _ = (key_ref_json, cb, out);
        Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
    })
}

/// The UA's KEM key of record `version` (0 = the register key), derived through the UA key handle's own store: no wallet
/// argument. SCAAS_UA_ERR_KEM_HOLDER for a kind that holds none; SCAAS_UA_ERR_KEY_REVOKED once the wallet was locked.
#[no_mangle]
pub extern "C" fn scaas_ua_kem_key(
    ua_key: *const ScaasUaKey,
    version: u64,
    out: *mut *mut ScaasUaKemKey,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        give(
            out,
            ScaasUaKemKey(self::ua_key(handle(ua_key)?)?.kem_key(version)?),
        )
    })
}

/// An ephemeral KEM key (OS RNG, never stored): a device without a seed yet.
#[no_mangle]
pub extern "C" fn scaas_ua_kem_ephemeral(out: *mut *mut ScaasUaKemKey) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        give(out, ScaasUaKemKey(uw::KemKeyPair::generate_ephemeral()?))
    })
}

#[no_mangle]
pub extern "C" fn scaas_ua_kem_free(kk: *mut ScaasUaKemKey) {
    free(kk)
}

/// The key's `kemPk` (SCAAS_UA_KEM_PK_LEN bytes).
#[no_mangle]
pub extern "C" fn scaas_ua_kem_pk(kk: *const ScaasUaKemKey, out1601: *mut u8) -> ScaasUaStatus {
    run(|| {
        let pk: [u8; SCAAS_UA_KEM_PK_LEN] = handle(kk)?
            .0
            .kem_pk()
            .try_into()
            .map_err(|_| fail(SCAAS_UA_ERR_INTERNAL))?;
        put(out1601.cast(), pk)
    })
}

/// The 32-byte shared secret of (`mlkem_ct`, `x25519_eph32`): SCAAS_UA_ERR_KEM_CHECK for a ciphertext of other than 1,568 bytes
/// or a small-order key (ML-KEM's implicit rejection kept: a wrong ciphertext gives another secret). The caller zeroizes `ss32`.
#[no_mangle]
pub extern "C" fn scaas_ua_kem_decaps(
    kk: *const ScaasUaKemKey,
    mlkem_ct: *const u8,
    mlkem_ct_len: usize,
    x25519_eph32: *const u8,
    ss32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        let kk = handle(kk)?;
        if ss32.is_null() {
            return Err(argument("NULL"));
        }
        let ss =
            kk.0.decaps(bytes(mlkem_ct, mlkem_ct_len)?, arr(x25519_eph32)?)?;
        put(ss32.cast::<[u8; 32]>(), *ss)
    })
}

/// An encapsulation to `kem_pk` (scheme, length and modulus checked: SCAAS_UA_ERR_KEM_CHECK): the ciphertext, the ephemeral
/// X25519 key and the shared secret (OS RNG inside). The caller zeroizes `ss32`.
#[no_mangle]
pub extern "C" fn scaas_ua_kem_encaps(
    kem_pk: *const u8,
    kem_pk_len: usize,
    mlkem_ct1568: *mut u8,
    x25519_eph32: *mut u8,
    ss32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        if mlkem_ct1568.is_null() || x25519_eph32.is_null() || ss32.is_null() {
            return Err(argument("NULL"));
        }
        let (ct, e, ss) = uw::kem_encaps(bytes(kem_pk, kem_pk_len)?)?;
        let ct: [u8; SCAAS_UA_KEM_CT_LEN] =
            ct.try_into().map_err(|_| fail(SCAAS_UA_ERR_INTERNAL))?;
        put(mlkem_ct1568.cast(), ct)?;
        put(x25519_eph32.cast(), e)?;
        put(ss32.cast::<[u8; 32]>(), *ss)
    })
}

/// A seal of `pt` (at most 1 MiB) to `kem_pk` under `purpose` (`[a-z0-9./-]`, 1-64 bytes) and `aad`, version and scheme 1:
/// `mlkem_ct` (SCAAS_UA_KEM_CT_LEN), `x25519_eph32` and `ct` (`pt_len` + 16), both capacities checked before it runs. A seal
/// authenticates no sender: anyone can seal to any key.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn scaas_ua_seal(
    kem_pk: *const u8,
    kem_pk_len: usize,
    purpose: *const c_char,
    aad: *const u8,
    aad_len: usize,
    pt: *const u8,
    pt_len: usize,
    mlkem_ct: *mut u8,
    mlkem_ct_len: *mut usize,
    x25519_eph32: *mut u8,
    ct: *mut u8,
    ct_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let a = need(mlkem_ct_len, SCAAS_UA_KEM_CT_LEN);
        let b = need(ct_len, pt_len.saturating_add(16));
        a.and(b)?;
        if x25519_eph32.is_null() {
            return Err(argument("NULL"));
        }
        let s = uw::seal(
            bytes(kem_pk, kem_pk_len)?,
            text(purpose)?,
            bytes(aad, aad_len)?,
            bytes(pt, pt_len)?,
        )?;
        write_var(mlkem_ct, mlkem_ct_len, &s.mlkem_ct)?;
        put(x25519_eph32.cast(), s.x25519_eph)?;
        write_var(ct, ct_len, &s.ciphertext)
    })
}

/// The plaintext of a seal (version and scheme 1) under `purpose` and `aad`, into `pt` (capacity `ct_len` - 16, checked first):
/// SCAAS_UA_ERR_SEAL_OPEN for any failure. No replay protection: a valid seal opens again. The caller zeroizes `pt`.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn scaas_ua_open(
    kk: *const ScaasUaKemKey,
    purpose: *const c_char,
    aad: *const u8,
    aad_len: usize,
    mlkem_ct: *const u8,
    mlkem_ct_len: usize,
    x25519_eph32: *const u8,
    ct: *const u8,
    ct_len: usize,
    pt: *mut u8,
    pt_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let kk = handle(kk)?;
        need(pt_len, ct_len.saturating_sub(16))?;
        let s = uw::Sealed {
            version: 1,
            scheme: 1,
            mlkem_ct: bytes(mlkem_ct, mlkem_ct_len)?.to_vec(),
            x25519_eph: *arr(x25519_eph32)?,
            ciphertext: bytes(ct, ct_len)?.to_vec(),
        };
        write_var(
            pt,
            pt_len,
            &kk.0.open(text(purpose)?, bytes(aad, aad_len)?, &s)?,
        )
    })
}

/// The plaintext of a sealed container (`container_json`, 4 MiB, depth 7), accepted only as `expect_json` says, with
/// `members_json`, `accepted_json` and `current_json` as `scaas_ua_wallet_restore_backup` (all checks before decapsulation; no
/// container call without `expect_json`). `pt` needs the ciphertext's length - 16 (checked first). No replay protection. The
/// caller zeroizes `pt`.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn scaas_ua_open_container(
    kk: *const ScaasUaKemKey,
    container_json: *const c_char,
    expect_json: *const c_char,
    members_json: *const c_char,
    accepted_json: *const c_char,
    current_json: *const c_char,
    pt: *mut u8,
    pt_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let o = Opening::read(expect_json, members_json, accepted_json, current_json)?;
        let (kk, c) = (handle(kk)?, container(container_json)?);
        need(pt_len, c.sealed.ciphertext.len().saturating_sub(16))?;
        let p = o.with(|e, m, x, a| kk.0.open_container(&c, e, m, x, a))?;
        write_var(pt, pt_len, &p)
    })
}

/// A link session on the new device: an ephemeral KEM key, an 8-digit short code, its start now (window 10 minutes).
#[no_mangle]
pub extern "C" fn scaas_ua_link_session_new(out: *mut *mut ScaasUaLinkSession) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        give(
            out,
            ScaasUaLinkSession(Mutex::new(Some(uw::LinkSession::new()?))),
        )
    })
}

/// The session's `kemPk`, the key the existing device seals to.
#[no_mangle]
pub extern "C" fn scaas_ua_link_session_kem_pk(
    s: *const ScaasUaLinkSession,
    out1601: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        let s = handle(s)?;
        let g = lock(&s.0)?;
        let pk: [u8; SCAAS_UA_KEM_PK_LEN] = g
            .as_ref()
            .ok_or_else(|| fail(SCAAS_UA_ERR_KEY_REVOKED))?
            .kem_pk()
            .try_into()
            .map_err(|_| fail(SCAAS_UA_ERR_INTERNAL))?;
        put(out1601.cast(), pk)
    })
}

/// The 8-digit short code both screens show (NUL-terminated).
#[no_mangle]
pub extern "C" fn scaas_ua_link_session_short_code(
    s: *const ScaasUaLinkSession,
    out: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let s = handle(s)?;
        let code = lock(&s.0)?
            .as_ref()
            .ok_or_else(|| fail(SCAAS_UA_ERR_KEY_REVOKED))?
            .short_code();
        write_str(out, out_len, &code)
    })
}

#[no_mangle]
pub extern "C" fn scaas_ua_link_session_free(s: *mut ScaasUaLinkSession) {
    free(s)
}

/// `*out = true` iff the vault's pin envelope is weaker than today's parameters (rewrap it on unlock).
#[no_mangle]
pub extern "C" fn scaas_ua_vault_needs_rewrap(
    vault_json: *const c_char,
    out: *mut bool,
) -> ScaasUaStatus {
    run(|| put(out, vault(vault_json)?.needs_rewrap()))
}

/// The vault with a new pin envelope under `new_passphrase` (today's parameters, the new-passphrase policy) over the same DEK:
/// it rotates the passphrase KEK, not the DEK.
#[no_mangle]
pub extern "C" fn scaas_ua_vault_rewrap_pin(
    vault_json: *const c_char,
    old_passphrase: *const c_char,
    new_passphrase: *const c_char,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        write_str(
            out_json,
            out_len,
            &vault(vault_json)?
                .rewrap_pin(text(old_passphrase)?, text(new_passphrase)?)?
                .to_json(),
        )
    })
}

/// The vault with a PRF envelope (`prf32` the platform secret, `credential_id` the credential id or key alias, `salt` what the
/// platform was asked with), opened once by `vault_passphrase`. The caller zeroizes `prf32`.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn scaas_ua_vault_enable_prf(
    vault_json: *const c_char,
    vault_passphrase: *const c_char,
    prf32: *const u8,
    credential_id: *const c_char,
    salt: *const u8,
    salt_len: usize,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let prf = uw::PrfEnvelope {
            output: arr(prf32)?,
            credential_id: text(credential_id)?,
            salt: bytes(salt, salt_len)?,
        };
        write_str(
            out_json,
            out_len,
            &vault(vault_json)?
                .enable_prf(text(vault_passphrase)?, &prf)?
                .to_json(),
        )
    })
}

fn alg(a: u32) -> R<uw::Alg> {
    match a {
        SCAAS_UA_AEAD_AES256_GCM => Ok(uw::Alg::Aes256Gcm),
        SCAAS_UA_AEAD_AES256_GCM_SIV => Ok(uw::Alg::Aes256GcmSiv),
        _ => Err(argument("alg")),
    }
}

/// `ct || tag` (`data_len` + 16, checked first) of `data` under the caller's session key; nonce uniqueness is the caller's.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn scaas_ua_aead_seal(
    alg: u32,
    key32: *const u8,
    nonce12: *const u8,
    aad: *const u8,
    aad_len: usize,
    data: *const u8,
    data_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        need(out_len, data_len.saturating_add(16))?;
        let c = uw::aead_seal(
            self::alg(alg)?,
            arr(key32)?,
            arr(nonce12)?,
            bytes(aad, aad_len)?,
            bytes(data, data_len)?,
        )?;
        write_var(out, out_len, &c)
    })
}

/// The plaintext (`data_len` - 16, checked first) of `ct || tag`: SCAAS_UA_ERR_AEAD for a bad tag, nothing written. The caller
/// zeroizes it.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn scaas_ua_aead_open(
    alg: u32,
    key32: *const u8,
    nonce12: *const u8,
    aad: *const u8,
    aad_len: usize,
    data: *const u8,
    data_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        need(out_len, data_len.saturating_sub(16))?;
        let p = uw::aead_open(
            self::alg(alg)?,
            arr(key32)?,
            arr(nonce12)?,
            bytes(aad, aad_len)?,
            bytes(data, data_len)?,
        )?;
        write_var(out, out_len, &p)
    })
}

/// HKDF-SHA256 (RFC 5869) of `ikm`, `salt` and `info`: `len` bytes (at most 255 x 32) into `out`.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn scaas_ua_hkdf_sha256(
    ikm: *const u8,
    ikm_len: usize,
    salt: *const u8,
    salt_len: usize,
    info: *const u8,
    info_len: usize,
    out: *mut u8,
    len: usize,
) -> ScaasUaStatus {
    run(|| {
        let k = uw::hkdf_sha256(
            bytes(ikm, ikm_len)?,
            bytes(salt, salt_len)?,
            bytes(info, info_len)?,
            len,
        )?;
        let mut cap = len;
        write_var(out, &mut cap, &k)
    })
}

/// HMAC-SHA256 of `data` under `key` into `out32`.
#[no_mangle]
pub extern "C" fn scaas_ua_hmac_sha256(
    key: *const u8,
    key_len: usize,
    data: *const u8,
    data_len: usize,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        put(
            out32.cast(),
            uw::hmac_sha256(bytes(key, key_len)?, bytes(data, data_len)?),
        )
    })
}

/// The WebAuthn challenge of `purpose32` (a tag of PURPOSES or pop v2) and `digest32`: `uaMessage(0x0100, purpose, digest)`.
#[no_mangle]
pub extern "C" fn scaas_ua_webauthn_challenge(
    purpose32: *const u8,
    digest32: *const u8,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        put(
            out32.cast(),
            uw::webauthn_challenge(arr(purpose32)?, arr(digest32)?)?,
        )
    })
}

// ---------------------------------------------------------------------------------------------------------------------------
// The Zether facade (ua-rs-sign T14, spec §10.1; feature `zether`, in the default build): the key handle, zether-prover's
// commands with the handle's key, the balance-cache box. Without the feature every call is SCAAS_UA_ERR_KIND_UNAVAILABLE.
// ---------------------------------------------------------------------------------------------------------------------------

#[cfg(feature = "zether")]
fn zether<'a>(k: *const ScaasUaZetherKey) -> R<&'a ZetherInner> {
    Ok(&handle(k)?.0)
}

/// The Zether key of `coin` / `account` (`key_use`: SCAAS_UA_ZETHER_USE_CONF or _VIEWING, else SCAAS_UA_ERR_ARGUMENT), BLS12-381,
/// EIP-2333 path m/12381/<coin>/<account>/<use>; `x` stays in the wallet's store (lock and free revoke the handle:
/// SCAAS_UA_ERR_KEY_REVOKED). SCAAS_UA_ERR_WALLET_LOCKED while locked.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_zether_key(
    w: *const ScaasUaWallet,
    coin: u32,
    account: u32,
    key_use: u32,
    out: *mut *mut ScaasUaZetherKey,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        #[cfg(feature = "zether")]
        return give(
            out,
            ScaasUaZetherKey(handle(w)?.0.zether_key(coin, account, key_use)?),
        );
        #[cfg(not(feature = "zether"))]
        {
            let _ = (w, coin, account, key_use);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

#[no_mangle]
pub extern "C" fn scaas_ua_zether_key_free(k: *mut ScaasUaZetherKey) {
    free(k)
}

/// The key's `Y` (SCAAS_UA_ZETHER_Y_LEN bytes) and its UA (kind 0x0141); public, readable after lock.
#[no_mangle]
pub extern "C" fn scaas_ua_zether_public(
    k: *const ScaasUaZetherKey,
    y128: *mut u8,
    ua32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "zether")]
        {
            let k = zether(k)?;
            let y: [u8; SCAAS_UA_ZETHER_Y_LEN] =
                k.y().try_into().map_err(|_| fail(SCAAS_UA_ERR_INTERNAL))?;
            if y128.is_null() || ua32.is_null() {
                return Err(argument("NULL"));
            }
            put(y128.cast(), y)?;
            put(ua32.cast(), k.ua())
        }
        #[cfg(not(feature = "zether"))]
        {
            let _ = (k, y128, ua32);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// zether-prover's command `cmd` (encrypt, pop, ownerAuth, uaSig, shieldCalldata, envelope, typedDigest, namedCall, and the
/// words commands balance, pendingBalance, checkBalance, proveTransfer, proveTransferMulti, proveBurn, openMemo,
/// recoverTransfer, openDisclosure, auditorRead; pickDecoys: decoys, no key, T15n) on `request_json` (named fields, at most 1 MiB, depth 8) with the handle's key: its JSON
/// answer into `out_json`. Every field is checked against the command's allow-list: a `key` object, `revealSecret`,
/// `includeWitness`, an unknown field or another curve is SCAAS_UA_ERR_ARGUMENT, and so is a refusal of the prover (no
/// detail: it could name a request value). A size query runs the command again (a proof is made again, with new randomness).
/// ARCH-POS-0013 (ua-rs-sign T15c, T14b): a command that decrypts takes a named location and the raw storage words a reading
/// layer read (account slots, `bytes` data slots, entry, pointer, SSTORE2 code and memo words, the token's words), never a
/// ciphertext, entry, memo or parsed state field; the words are parsed, checked, bound to the handle's key and rebuilt
/// before the key is used. A debit's optional `balance` hint is the holder's own plaintext from its sealed balance-cache box,
/// never a value from the reading layer or a remote party: its check against the rebuilt `acc` is a balance-equality test
/// (spec no-decryption-oracle §4.7). This release library has no raw form (decrypt, decryptPending, raw*): each is
/// SCAAS_UA_ERR_ARGUMENT.
#[no_mangle]
pub extern "C" fn scaas_ua_zether_call(
    k: *const ScaasUaZetherKey,
    cmd: *const c_char,
    request_json: *const c_char,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "zether")]
        return write_str(
            out_json,
            out_len,
            &zether(k)?.call(text(cmd)?, cstr(request_json)?)?,
        );
        #[cfg(not(feature = "zether"))]
        {
            let _ = (k, cmd, request_json, out_json, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// clientkeys `sealBalanceCache`: the box `{"iv", "ct"}` (JSON) of the cache entries `entries_json` (at most 1 MiB) under the
/// key's `x` (AES-256-GCM, a fresh iv; a size query seals again).
#[no_mangle]
pub extern "C" fn scaas_ua_zether_seal_balance_cache(
    k: *const ScaasUaZetherKey,
    entries_json: *const u8,
    entries_json_len: usize,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "zether")]
        return write_str(
            out_json,
            out_len,
            &zether(k)?.seal_balance_cache(bytes(entries_json, entries_json_len)?)?,
        );
        #[cfg(not(feature = "zether"))]
        {
            let _ = (k, entries_json, entries_json_len, out_json, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// clientkeys `openBalanceCache`: the entries of a box into `out`. SCAAS_UA_ERR_AEAD for a box that does not open under this key
/// (clientkeys: an empty cache), SCAAS_UA_ERR_ARGUMENT for one that is not `{iv, ct}`. The caller zeroizes `out`.
#[no_mangle]
pub extern "C" fn scaas_ua_zether_open_balance_cache(
    k: *const ScaasUaZetherKey,
    box_json: *const c_char,
    out: *mut u8,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "zether")]
        return write_var(
            out,
            out_len,
            &zether(k)?.open_balance_cache(cstr(box_json)?)?,
        );
        #[cfg(not(feature = "zether"))]
        {
            let _ = (k, box_json, out, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

// ---------------------------------------------------------------------------------------------------------------------------
// The Zether pool (zether-pool L3 Task 25, ZAP-0076; feature `zether`): ua-rs's pool command door through the ABI. One JSON
// command per pool call (`scaas_ua_pool_commands` lists them with their doors and fields), each read by ua-rs's bounded
// reader against its own allow-list (named fields, `0x` hex, at most 1 MiB, depth 8; an unknown field: SCAAS_UA_ERR_ARGUMENT).
// Keys and signers are handles, never command fields; the proving keys are loaded once from the transcript's bytes. No
// cryptography here. Zether and PQZ stay apart. Without the feature every call is SCAAS_UA_ERR_KIND_UNAVAILABLE.
// ---------------------------------------------------------------------------------------------------------------------------

/// The pool's spend handle of a UA on one (chainUid, token) (`scaas_ua_wallet_pool_spend`): `poolSeed` stays in the wallet's
/// store (lock and free revoke it: SCAAS_UA_ERR_KEY_REVOKED). Free it with `scaas_ua_pool_spend_free`.
pub struct ScaasUaPoolSpend(PoolSpendInner);
#[cfg(feature = "zether")]
type PoolSpendInner = uw::ZetherPoolSpend;
#[cfg(not(feature = "zether"))]
type PoolSpendInner = ();

/// A viewing handle of the pool (`scaas_ua_pool_view_import`: the full or the incoming tier of a view key, as exported).
/// Free it with `scaas_ua_pool_view_free`.
pub struct ScaasUaPoolView(PoolViewInner);
#[cfg(feature = "zether")]
type PoolViewInner = uw::ZetherPoolViewHandle;
#[cfg(not(feature = "zether"))]
type PoolViewInner = ();

/// A payment KEM key (`scaas_ua_wallet_payment_kem_key`, ZAP-0054): the secret stays in the wallet's store. Free it with
/// `scaas_ua_payment_kem_key_free`.
#[cfg_attr(not(any(feature = "zether", feature = "pqz")), allow(dead_code))] // read by the pool commands only
pub struct ScaasUaPaymentKemKey(uw::PaymentKemKey);

/// The handles a pool command may use (each NULL when the command takes none): `signers[0..n_signers]` the keys a command's
/// `by` (or `signer`) names by position, `ua_key` a UA key, `zether_key` a Zether key, `payment_kem_key` a payment KEM key.
#[repr(C)]
pub struct ScaasUaPoolHandles {
    pub signers: *const *const ScaasUaKey,
    pub n_signers: usize,
    pub ua_key: *const ScaasUaKey,
    pub zether_key: *const ScaasUaZetherKey,
    pub payment_kem_key: *const ScaasUaPaymentKemKey,
}

/// The handles behind `h` (NULL: none), and the call `f` on them.
#[cfg(feature = "zether")]
fn with_pool_handles<T>(
    h: *const ScaasUaPoolHandles,
    f: impl FnOnce(&ua::facade::zether_pool::cmd::PoolHandles<'_>) -> R<T>,
) -> R<T> {
    use ua::facade::zether_pool::cmd::PoolHandles;
    if h.is_null() {
        return f(&PoolHandles::default());
    }
    let h = unsafe { &*h };
    let signers = bytes(h.signers, h.n_signers)?
        .iter()
        .map(|k| handle(*k).map(signer))
        .collect::<R<Vec<_>>>()?;
    let ua_key = if h.ua_key.is_null() {
        None
    } else {
        Some(ua_key(handle(h.ua_key)?)?)
    };
    let zether_key = if h.zether_key.is_null() {
        None
    } else {
        Some(zether(h.zether_key)?)
    };
    let payment_kem = if h.payment_kem_key.is_null() {
        None
    } else {
        Some(&handle(h.payment_kem_key)?.0)
    };
    f(&PoolHandles {
        signers: &signers,
        ua: ua_key,
        zether: zether_key,
        payment_kem,
    })
}

/// The pool's proving keys from the transcript's bytes (`srs/eip4844-2p15.json`'s extracted transcript, Task 15): once per
/// process; a later load changes nothing. Another length or a changed byte: SCAAS_UA_ERR_POOL_TRANSCRIPT.
#[no_mangle]
pub extern "C" fn scaas_ua_pool_keys_load(
    transcript: *const u8,
    transcript_len: usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "zether")]
        return Ok(ua::facade::zether_pool::cmd::pool_keys_load(bytes(
            transcript,
            transcript_len,
        )?)?);
        #[cfg(not(feature = "zether"))]
        {
            let _ = (transcript, transcript_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// `scaas_ua_pool_commands`' answer; names and fields are ASCII identifiers, so no escape is needed.
#[cfg(feature = "zether")]
fn pool_commands_json() -> String {
    ua::facade::zether_pool::cmd::pool_commands_json()
}

/// The pool's commands (JSON `[{name, doors, fields}]`, `doors` the bits 1 free (`scaas_ua_pool_call`), 2 spend
/// (`scaas_ua_pool_spend_call`), 4 and 8 a viewing handle (`scaas_ua_pool_view_call`)): the list a wrapper's surface test reads.
#[no_mangle]
pub extern "C" fn scaas_ua_pool_commands(
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "zether")]
        return write_str(out_json, out_len, &pool_commands_json());
        #[cfg(not(feature = "zether"))]
        {
            let _ = (out_json, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// The spend handle of `ua32` (the UA the notes are keyed by, ZAP-0053) on (`chain_uid32`, `token20`), from the wallet's seed.
/// SCAAS_UA_ERR_WALLET_LOCKED while locked.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_pool_spend(
    w: *const ScaasUaWallet,
    ua32: *const u8,
    chain_uid32: *const u8,
    token20: *const u8,
    out: *mut *mut ScaasUaPoolSpend,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        #[cfg(feature = "zether")]
        return give(
            out,
            ScaasUaPoolSpend(handle(w)?.0.zether_pool_spend(
                *arr(ua32)?,
                *arr(chain_uid32)?,
                *arr(token20)?,
            )?),
        );
        #[cfg(not(feature = "zether"))]
        {
            let _ = (w, ua32, chain_uid32, token20);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

#[no_mangle]
pub extern "C" fn scaas_ua_pool_spend_free(s: *mut ScaasUaPoolSpend) {
    free(s)
}

/// The payment KEM key of `ua32`, `family` (1 or 2) and `version` (ZAP-0054), from the wallet's seed.
/// SCAAS_UA_ERR_WALLET_LOCKED while locked.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_payment_kem_key(
    w: *const ScaasUaWallet,
    ua32: *const u8,
    family: u8,
    version: u64,
    out: *mut *mut ScaasUaPaymentKemKey,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        give(
            out,
            ScaasUaPaymentKemKey(handle(w)?.0.payment_kem_key(*arr(ua32)?, family, version)?),
        )
    })
}

#[no_mangle]
pub extern "C" fn scaas_ua_payment_kem_key_free(k: *mut ScaasUaPaymentKemKey) {
    free(k)
}

/// The payment KEM key's `kemPk` (SCAAS_UA_KEM_PK_LEN bytes) and its `kemPkHash` (keccak256 of it, the registered word).
#[no_mangle]
pub extern "C" fn scaas_ua_payment_kem_pk(
    k: *const ScaasUaPaymentKemKey,
    out1601: *mut u8,
    out_hash32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        let k = &handle(k)?.0;
        let pk: [u8; SCAAS_UA_KEM_PK_LEN] = k
            .kem_pk()
            .try_into()
            .map_err(|_| fail(SCAAS_UA_ERR_INTERNAL))?;
        put(out1601.cast(), pk)?;
        put(out_hash32.cast(), k.kem_pk_hash())
    })
}

/// Test-only (feature `vectors`, zether-pool L3 controller call 25d; never in a shipped build, not in the header): ua-rs's
/// test door of the rows that need a secret, fixed randomness or the test string, on the wallet `w` and spend handle `s`
/// (each NULL when the command reads none). Built only by the test runner, apart: `cargo build --locked --features vectors
/// --target-dir target/vectors`.
#[cfg(feature = "vectors")]
#[no_mangle]
pub extern "C" fn scaas_ua_vectors_pool_call(
    w: *const ScaasUaWallet,
    s: *const ScaasUaPoolSpend,
    cmd: *const c_char,
    request_json: *const c_char,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let w = if w.is_null() {
            None
        } else {
            Some(&handle(w)?.0)
        };
        let s = if s.is_null() {
            None
        } else {
            Some(&handle(s)?.0)
        };
        let r =
            ua::facade::zether_pool::cmd::vectors_pool_call(w, s, text(cmd)?, cstr(request_json)?)?;
        write_str(out_json, out_len, &r)
    })
}

/// A free pool command (door 1: builders and digests, the tree calls, the payer's checks, the key digest, the ragequit
/// verifier, the custody check, the signing calls on key handles, the auditor link read) on `request_json`: its JSON answer
/// into `out_json`. A size query runs the command again.
#[no_mangle]
pub extern "C" fn scaas_ua_pool_call(
    cmd: *const c_char,
    request_json: *const c_char,
    h: *const ScaasUaPoolHandles,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "zether")]
        return with_pool_handles(h, |h| {
            let r = ua::facade::zether_pool::cmd::pool_call(text(cmd)?, cstr(request_json)?, h)?;
            write_str(out_json, out_len, &r)
        });
        #[cfg(not(feature = "zether"))]
        {
            let _ = (cmd, request_json, h, out_json, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// A spend command (door 2: the derivations, the delivery's seal and open, the proving and signing calls, the reading calls,
/// the view-key export) on the spend handle `s`. A size query runs the command again (a proof is made again).
#[no_mangle]
pub extern "C" fn scaas_ua_pool_spend_call(
    s: *const ScaasUaPoolSpend,
    cmd: *const c_char,
    request_json: *const c_char,
    h: *const ScaasUaPoolHandles,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "zether")]
        return with_pool_handles(h, |h| {
            let r = handle(s)?.0.pool_call(text(cmd)?, cstr(request_json)?, h)?;
            write_str(out_json, out_len, &r)
        });
        #[cfg(not(feature = "zether"))]
        {
            let _ = (s, cmd, request_json, h, out_json, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// The buffer a view key's export needs (ZAP-0087's longest key: a shared or full key at 1,024 dedication entries and 2,048
/// known versions).
pub const SCAAS_UA_POOL_VIEW_KEY_MAX: usize = 78_042;
#[cfg(feature = "zether")]
const _: () = assert!(SCAAS_UA_POOL_VIEW_KEY_MAX == uw::POOL_VIEW_KEY_MAX);

/// A view key's import: `key` (`key_len` bytes, a secret the caller zeroizes) and `request_json`, `poolViewKeyImport`'s fields
/// `{named, kemRecords}` (the bytes never in JSON); the viewing handle into `*out` and the import's JSON answer into
/// `out_json`; the handle is given only with the answer (a size query gives none).
#[no_mangle]
pub extern "C" fn scaas_ua_pool_view_import(
    key: *const u8,
    key_len: usize,
    request_json: *const c_char,
    out: *mut *mut ScaasUaPoolView,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        #[cfg(feature = "zether")]
        return ua::facade::zether_pool::cmd::pool_view_import(
            bytes(key, key_len)?,
            cstr(request_json)?,
        )
        .map_err(Fail::from)
        .and_then(|(v, r)| {
            write_str(out_json, out_len, &r)?;
            give(out, ScaasUaPoolView(v))
        });
        #[cfg(not(feature = "zether"))]
        {
            let _ = (key, key_len, request_json, out_json, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// The bytes of an export into `out`, its capacity checked first: at least `max` (smaller: SCAAS_UA_ERR_BUFFER, `*out_len`
/// set to it, nothing exported); `*out_len` the bytes written.
#[cfg(any(feature = "zether", feature = "pqz"))]
fn view_key_out<B: std::ops::Deref<Target = Vec<u8>>>(
    out: *mut u8,
    out_len: *mut usize,
    max: usize,
    export: impl FnOnce() -> R<B>,
) -> R<()> {
    need(out_len, max)?;
    if out.is_null() {
        return Err(argument("NULL"));
    }
    let b = export()?;
    unsafe {
        ptr::copy_nonoverlapping(b.as_ptr(), out, b.len());
        out_len.write(b.len());
    }
    Ok(())
}

/// `poolViewKeyExport`'s bytes on the spend handle `s` (`request_json` the command's fields, `confirmed` the `check` the
/// user confirmed after `scaas_ua_pool_spend_call` showed the terms): the view key into `out`, a secret the caller
/// zeroizes, `*out_len` its length; never in a JSON answer. The capacity is checked before the export: below
/// SCAAS_UA_POOL_VIEW_KEY_MAX it is SCAAS_UA_ERR_BUFFER with `*out_len` set to it and nothing exported. Unconfirmed:
/// SCAAS_UA_ERR_ARGUMENT; another check: SCAAS_UA_ERR_POLICY_REFUSED.
#[no_mangle]
pub extern "C" fn scaas_ua_pool_spend_view_key_export(
    s: *const ScaasUaPoolSpend,
    request_json: *const c_char,
    out: *mut u8,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "zether")]
        return view_key_out(out, out_len, SCAAS_UA_POOL_VIEW_KEY_MAX, || {
            Ok(handle(s)?.0.pool_view_key_export(cstr(request_json)?)?)
        });
        #[cfg(not(feature = "zether"))]
        {
            let _ = (s, request_json, out, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// `poolViewKeyExport`'s bytes on the viewing handle `v` (a key below its tier), as scaas_ua_pool_spend_view_key_export.
#[no_mangle]
pub extern "C" fn scaas_ua_pool_view_view_key_export(
    v: *const ScaasUaPoolView,
    request_json: *const c_char,
    out: *mut u8,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "zether")]
        return view_key_out(out, out_len, SCAAS_UA_POOL_VIEW_KEY_MAX, || {
            Ok(handle(v)?.0.pool_view_key_export(cstr(request_json)?)?)
        });
        #[cfg(not(feature = "zether"))]
        {
            let _ = (v, request_json, out, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// A viewing command (doors 4 and 8, as the handle's tier allows) on the viewing handle `v`.
#[no_mangle]
pub extern "C" fn scaas_ua_pool_view_call(
    v: *const ScaasUaPoolView,
    cmd: *const c_char,
    request_json: *const c_char,
    h: *const ScaasUaPoolHandles,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "zether")]
        return with_pool_handles(h, |h| {
            let r = handle(v)?.0.pool_call(text(cmd)?, cstr(request_json)?, h)?;
            write_str(out_json, out_len, &r)
        });
        #[cfg(not(feature = "zether"))]
        {
            let _ = (v, cmd, request_json, h, out_json, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

#[no_mangle]
pub extern "C" fn scaas_ua_pool_view_free(v: *mut ScaasUaPoolView) {
    free(v)
}

// ---------------------------------------------------------------------------------------------------------------------------
// The PQZ pool (pqz-pool L3 Task 22, PQP-0115; feature `pqz`): ua-rs's PQZ pool command door through the ABI. One JSON
// command per pool call (`scaas_ua_pqz_pool_commands` lists them with their doors, key handles and fields), each read by
// ua-rs's bounded reader against its own allow-list (named fields, `0x` hex, at most 4 MiB, depth 8; an unknown field:
// SCAAS_UA_ERR_ARGUMENT). Keys and signers are handles, never command fields. A set without a pool (`n2816-kmax65536`):
// SCAAS_UA_ERR_PQZ_SET_MISMATCH. No cryptography here. Zether and PQZ stay apart. Without the feature every call is
// SCAAS_UA_ERR_KIND_UNAVAILABLE.
// ---------------------------------------------------------------------------------------------------------------------------

/// The PQZ pool's spend handle of a UA (`scaas_ua_wallet_pqz_pool_spend`): `poolSeed` stays in the wallet's store (lock and
/// free revoke it: SCAAS_UA_ERR_KEY_REVOKED). Free it with `scaas_ua_pqz_pool_spend_free`.
pub struct ScaasUaPqzPoolSpend(PqzPoolSpendInner);
#[cfg(feature = "pqz")]
type PqzPoolSpendInner = ua::facade::pqz_pool::PqzPoolSpend;
#[cfg(not(feature = "pqz"))]
type PqzPoolSpendInner = ();

/// A viewing handle of the PQZ pool (`scaas_ua_pqz_pool_view_import`: the full or the incoming tier of a view key, as
/// exported). Free it with `scaas_ua_pqz_pool_view_free`.
pub struct ScaasUaPqzPoolView(PqzPoolViewInner);
#[cfg(feature = "pqz")]
type PqzPoolViewInner = ua::facade::pqz_pool::PqzPoolViewHandle;
#[cfg(not(feature = "pqz"))]
type PqzPoolViewInner = ();

/// A PQZ key of an OFFCHAIN scope (`scaas_ua_wallet_pqz_scoped_key`): the auditor's key `poolLinkRead` takes. The secret stays
/// in the wallet's store. Free it with `scaas_ua_pqz_scoped_key_free`.
pub struct ScaasUaPqzScopedKey(PqzScopedInner);
#[cfg(feature = "pqz")]
type PqzScopedInner = ua::pqz3k::PqzKeyHandle;
#[cfg(not(feature = "pqz"))]
type PqzScopedInner = ();

/// The key handles a PQZ pool command may take beside its door's own (each NULL when it takes none; one given that the command
/// does not take: SCAAS_UA_ERR_ARGUMENT): `signers[0..n_signers]` the keys a command's `by` names by position, `ua_key` a UA
/// key, `pqz_key` a PQZ key, `auditor_key` an OFFCHAIN scope's, `payment_kem_key` a payment KEM key.
#[repr(C)]
pub struct ScaasUaPqzPoolHandles {
    pub signers: *const *const ScaasUaKey,
    pub n_signers: usize,
    pub ua_key: *const ScaasUaKey,
    pub pqz_key: *const ScaasUaPqzKey,
    pub auditor_key: *const ScaasUaPqzScopedKey,
    pub payment_kem_key: *const ScaasUaPaymentKemKey,
}

/// The handles behind `h` (NULL: none), each of its own class, and the call `f` on them.
#[cfg(feature = "pqz")]
fn with_pqz_pool_handles<T>(
    h: *const ScaasUaPqzPoolHandles,
    f: impl FnOnce(&ua::facade::pqz_pool::PqzPoolHandles<'_>) -> R<T>,
) -> R<T> {
    use ua::facade::pqz_pool::PqzPoolHandles;
    fn opt<'a, T: 'static>(p: *const T) -> R<Option<&'a T>> {
        if p.is_null() {
            return Ok(None);
        }
        handle(p).map(Some)
    }
    if h.is_null() {
        return f(&PqzPoolHandles::default());
    }
    let h = unsafe { &*h };
    let signers = bytes(h.signers, h.n_signers)?
        .iter()
        .map(|k| handle(*k).map(signer))
        .collect::<R<Vec<_>>>()?;
    f(&PqzPoolHandles {
        signers: &signers,
        ua: opt(h.ua_key)?.map(ua_key).transpose()?,
        pqz: opt(h.pqz_key)?.map(|k| (&k.0).into()),
        auditor: opt(h.auditor_key)?.map(|k| &k.0),
        payment_kem: opt(h.payment_kem_key)?.map(|k| &k.0),
        verified: None,
    })
}

/// The PQZ pool's commands (JSON `[{name, doors, keys, fields}]`; `doors` the bits 1 free (`scaas_ua_pqz_pool_call`), 2 spend
/// (`scaas_ua_pqz_pool_spend_call`), 4 and 8 a full and an incoming viewing handle (`scaas_ua_pqz_pool_view_call`); `keys` the
/// bits 1 signers, 2 UA key, 4 PQZ key, 8 auditor key, 16 payment KEM key): the list a wrapper's surface test reads.
#[no_mangle]
pub extern "C" fn scaas_ua_pqz_pool_commands(
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "pqz")]
        return write_str(
            out_json,
            out_len,
            &ua::facade::pqz_pool::pqz_pool_commands_json(),
        );
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (out_json, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// The spend handle of `ua32` (the UA the notes are keyed by), from the wallet's seed; one handle for every chain and token.
/// SCAAS_UA_ERR_WALLET_LOCKED while locked.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_pqz_pool_spend(
    w: *const ScaasUaWallet,
    ua32: *const u8,
    out: *mut *mut ScaasUaPqzPoolSpend,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        #[cfg(feature = "pqz")]
        return give(
            out,
            ScaasUaPqzPoolSpend(handle(w)?.0.pqz_pool_spend(*arr(ua32)?)?),
        );
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (w, ua32);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

#[no_mangle]
pub extern "C" fn scaas_ua_pqz_pool_spend_free(s: *mut ScaasUaPqzPoolSpend) {
    free(s)
}

/// The PQZ key of an OFFCHAIN scope (pqz-three-key): `account`, `index`, the holder `ua32` and
/// its kind `kind` (an `msig`'s is refused: its key is held, not derived, MOK-0014), the chain `chain_uid32`,
/// `token20` (NULL: the scope every token of the chain shares) and the key `version`, from the wallet's seed.
/// SCAAS_UA_ERR_WALLET_LOCKED while locked.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_pqz_scoped_key(
    w: *const ScaasUaWallet,
    account: u32,
    index: u32,
    ua32: *const u8,
    kind: u16,
    chain_uid32: *const u8,
    token20: *const u8,
    version: u64,
    out: *mut *mut ScaasUaPqzScopedKey,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        #[cfg(feature = "pqz")]
        return {
            let token = if token20.is_null() {
                None
            } else {
                Some(*arr(token20)?)
            };
            let scope = ua::pqz3k::Scope {
                account,
                index,
                ua: *arr(ua32)?,
                kind,
                chain_uid: *arr(chain_uid32)?,
                token,
                version,
            };
            give(
                out,
                ScaasUaPqzScopedKey(handle(w)?.0.pqz_scoped_key(&scope)?),
            )
        };
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (w, account, index, ua32, kind, chain_uid32, token20, version);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// The scoped key's `pk` (the set's `pkLen` bytes, `scaas_ua_pqz_set`); public.
#[no_mangle]
pub extern "C" fn scaas_ua_pqz_scoped_key_public(
    k: *const ScaasUaPqzScopedKey,
    out: *mut u8,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "pqz")]
        return write_var(out, out_len, &handle(k)?.0.pk());
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (k, out, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

#[no_mangle]
pub extern "C" fn scaas_ua_pqz_scoped_key_free(k: *mut ScaasUaPqzScopedKey) {
    free(k)
}

/// A free PQZ pool command (door 1: builders and digests, the tree calls, the wire forms' and the payer's checks, the custody
/// check, the signing calls on key handles, the verdict assembly, the auditor's link read) on `request_json`: its JSON answer
/// into `out_json`. A size query runs the command again: size `out_json` by SCAAS_UA_PQZ_OUT_MAX.
#[no_mangle]
pub extern "C" fn scaas_ua_pqz_pool_call(
    cmd: *const c_char,
    request_json: *const c_char,
    h: *const ScaasUaPqzPoolHandles,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "pqz")]
        return with_pqz_pool_handles(h, |h| {
            let r = ua::facade::pqz_pool::pqz_pool_call(text(cmd)?, cstr(request_json)?, h)?;
            write_str(out_json, out_len, &r)
        });
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (cmd, request_json, h, out_json, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// A spend command (door 2: the address, the proving and signing calls with the delivery's seal, the reading calls, the view-key
/// export's terms) on the spend handle `s`. A size query runs the command again (a proof is made again, with another length):
/// size `out_json` by SCAAS_UA_PQZ_OUT_MAX.
#[no_mangle]
pub extern "C" fn scaas_ua_pqz_pool_spend_call(
    s: *const ScaasUaPqzPoolSpend,
    cmd: *const c_char,
    request_json: *const c_char,
    h: *const ScaasUaPqzPoolHandles,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "pqz")]
        return with_pqz_pool_handles(h, |h| {
            let r = handle(s)?.0.pool_call(text(cmd)?, cstr(request_json)?, h)?;
            write_str(out_json, out_len, &r)
        });
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (s, cmd, request_json, h, out_json, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// A viewing command (doors 4 and 8, as the handle's tier allows) on the viewing handle `v`: no proving and no signing call.
#[no_mangle]
pub extern "C" fn scaas_ua_pqz_pool_view_call(
    v: *const ScaasUaPqzPoolView,
    cmd: *const c_char,
    request_json: *const c_char,
    h: *const ScaasUaPqzPoolHandles,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "pqz")]
        return with_pqz_pool_handles(h, |h| {
            let r = handle(v)?.0.pool_call(text(cmd)?, cstr(request_json)?, h)?;
            write_str(out_json, out_len, &r)
        });
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (v, cmd, request_json, h, out_json, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// The buffer a PQZ pool view key's export needs (PQP-0126's longest key).
pub const SCAAS_UA_PQZ_POOL_VIEW_KEY_MAX: usize = 78_342;
#[cfg(feature = "pqz")]
const _: () = assert!(SCAAS_UA_PQZ_POOL_VIEW_KEY_MAX == ua::facade::pqz_pool::POOL_VIEW_KEY_MAX);

/// A PQZ pool view key's import by the wallet `w` that holds it: `key` (`key_len` bytes, a secret the caller zeroizes) and
/// `request_json`, `poolViewKeyImport`'s fields `{ua, chainUid, records, readsAgreed}` (the bytes never in JSON); the viewing
/// handle into `*out` and the import's JSON answer into `out_json` (its `check` is compared with the exporting device's); the
/// handle is given only with the answer (a size query gives none).
#[no_mangle]
pub extern "C" fn scaas_ua_pqz_pool_view_import(
    w: *const ScaasUaWallet,
    key: *const u8,
    key_len: usize,
    request_json: *const c_char,
    out: *mut *mut ScaasUaPqzPoolView,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        #[cfg(feature = "pqz")]
        {
            // the handle's secret stays in the wallet's arena until `lock()`: kept only where the answer fits (CLI-UAL-0005)
            let (v, r) = ua::facade::pqz_pool::pqz_pool_view_import_within(
                &handle(w)?.0,
                bytes(key, key_len)?,
                cstr(request_json)?,
                str_room(out_json, out_len)?,
            )?;
            write_str(out_json, out_len, &r)?;
            let v = v.ok_or_else(|| fail(SCAAS_UA_ERR_INTERNAL))?;
            give(out, ScaasUaPqzPoolView(v))
        }
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (w, key, key_len, request_json, out_json, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// `poolViewKeyExport`'s bytes on the spend handle `p` (`request_json` the command's fields, `confirmed` the `terms` the user
/// confirmed after `scaas_ua_pqz_pool_spend_call` answered them): the view key into `out`, a secret the caller zeroizes,
/// `*out_len` its length; never in a JSON answer. The capacity is checked before the export: below
/// SCAAS_UA_PQZ_POOL_VIEW_KEY_MAX it is SCAAS_UA_ERR_BUFFER with `*out_len` set to it and nothing exported. Unconfirmed:
/// SCAAS_UA_ERR_ARGUMENT; other terms: SCAAS_UA_ERR_POLICY_REFUSED.
#[no_mangle]
pub extern "C" fn scaas_ua_pqz_pool_spend_view_key_export(
    p: *const ScaasUaPqzPoolSpend,
    request_json: *const c_char,
    out: *mut u8,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "pqz")]
        return view_key_out(out, out_len, SCAAS_UA_PQZ_POOL_VIEW_KEY_MAX, || {
            Ok(handle(p)?.0.pool_view_key_export(cstr(request_json)?)?)
        });
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (p, request_json, out, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// `poolViewKeyExport`'s bytes on the viewing handle `p` (a key below its tier), as scaas_ua_pqz_pool_spend_view_key_export.
#[no_mangle]
pub extern "C" fn scaas_ua_pqz_pool_view_view_key_export(
    p: *const ScaasUaPqzPoolView,
    request_json: *const c_char,
    out: *mut u8,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "pqz")]
        return view_key_out(out, out_len, SCAAS_UA_PQZ_POOL_VIEW_KEY_MAX, || {
            Ok(handle(p)?.0.pool_view_key_export(cstr(request_json)?)?)
        });
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (p, request_json, out, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

#[no_mangle]
pub extern "C" fn scaas_ua_pqz_pool_view_free(v: *mut ScaasUaPqzPoolView) {
    free(v)
}

/// Test-only (feature `vectors`, pqz-pool L3 Task 22; never in a shipped build, not in the header): ua-rs's test door of the
/// PQZ pool rows that need a secret or fixed randomness, and its key-use counters, on the wallet `w` and spend handle `s` (each
/// NULL when the command reads none).
#[cfg(all(feature = "vectors", feature = "pqz"))]
#[no_mangle]
pub extern "C" fn scaas_ua_vectors_pqz_pool_call(
    w: *const ScaasUaWallet,
    s: *const ScaasUaPqzPoolSpend,
    cmd: *const c_char,
    request_json: *const c_char,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let w = if w.is_null() {
            None
        } else {
            Some(&handle(w)?.0)
        };
        let s = if s.is_null() {
            None
        } else {
            Some(&handle(s)?.0)
        };
        let r = ua::facade::pqz_pool::vectors_pqz_pool_call(w, s, text(cmd)?, cstr(request_json)?)?;
        write_str(out_json, out_len, &r)
    })
}

// ---------------------------------------------------------------------------------------------------------------------------
// The PQZ facade (ua-rs-sign T15, spec §10.2; feature `pqz` with exactly one `pqz-set-*`): the key handle, the commands (enc,
// dec, the proofs of ops 1-5 and 7, the sender memo) with the handle's key, the balance-cache box, the build's parameter set,
// the leaf export. Without the feature every call is SCAAS_UA_ERR_KIND_UNAVAILABLE. Zether and PQZ stay apart.
// ---------------------------------------------------------------------------------------------------------------------------

/// The buffer `scaas_ua_pqz_call` needs at most, at every parameter set: twice the largest `MAX_INPUT` (524,288: a statement
/// and its proof, in hex) and 4,096 bytes for the memo, the message and the JSON. A proof's length varies from one build to the
/// next, so size `out_json` by this bound, not by a size query.
pub const SCAAS_UA_PQZ_OUT_MAX: usize = 1_052_672;
#[cfg(feature = "pqz")]
const _: () = assert!(SCAAS_UA_PQZ_OUT_MAX >= ua::facade::pqz::OUT_MAX);

#[cfg(feature = "pqz")]
fn pqz<'a>(k: *const ScaasUaPqzKey) -> R<&'a PqzInner> {
    Ok(&handle(k)?.0)
}

/// The PQZ key of `account` / `index` (each below 2^31, else SCAAS_UA_ERR_ARGUMENT): seed32 = HKDF-SHA256(seed, "scaas.ua.pq.v1",
/// "scaas.ua.pqz-mlwe.v1" || be32(account) || be32(index)) -> pqzl keygen; seed32 stays in the wallet's store (lock and free
/// revoke the handle: SCAAS_UA_ERR_KEY_REVOKED). SCAAS_UA_ERR_WALLET_LOCKED while locked.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_pqz_key(
    w: *const ScaasUaWallet,
    account: u32,
    index: u32,
    out: *mut *mut ScaasUaPqzKey,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        #[cfg(feature = "pqz")]
        return give(out, ScaasUaPqzKey(handle(w)?.0.pqz_key(account, index)?));
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (w, account, index);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// The PQZ key of `account` / `index` at key version `version` (group 3g C8, ua-rs-sign T15o): version 0 is
/// scaas_ua_wallet_pqz_key's key, every version v >= 1 appends be64(v) to the HKDF info. Otherwise as scaas_ua_wallet_pqz_key.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_pqz_key_version(
    w: *const ScaasUaWallet,
    account: u32,
    index: u32,
    version: u64,
    out: *mut *mut ScaasUaPqzKey,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        #[cfg(feature = "pqz")]
        return give(
            out,
            ScaasUaPqzKey(handle(w)?.0.pqz_key_version(account, index, version)?),
        );
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (w, account, index, version);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

#[no_mangle]
pub extern "C" fn scaas_ua_pqz_key_free(k: *mut ScaasUaPqzKey) {
    free(k)
}

/// The key's `pk` (the set's `pkLen` bytes, `scaas_ua_pqz_set`); public, readable after lock.
#[no_mangle]
pub extern "C" fn scaas_ua_pqz_public(
    k: *const ScaasUaPqzKey,
    out: *mut u8,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "pqz")]
        return write_var(out, out_len, &pqz(k)?.pk());
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (k, out, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// PQZ command `cmd` (enc, proveRegister, proveKeyRecord and, on raw storage words, balance, proveTransfer, proveBurn,
/// proveRefresh, proveTransferMulti, auditRead, proveDisclose, proveDiscloseSender, openMemo; pickDecoys: decoys, no key, T15n;
/// the proof path of release 3h, ua-rs-sign T20d4-T20d6: provenOpen, provenAdd, provenCancel, balanceProven, proveTransferProven,
/// proveTransferMultiProven, proveBurnProven, proveRefreshProven, one session per handle) on `request_json` (named fields, bytes "0x"
/// hex, u64 numbers; at most 4 MiB, depth 8) with the handle's key: its JSON answer into `out_json`. Every field is checked against
/// the command's allow-list: a `key`, `seed32` or any other field not on it is SCAAS_UA_ERR_ARGUMENT, a `proofSystemId` or `psid`
/// of another set SCAAS_UA_ERR_PQZ_SET_MISMATCH, a prover refusal SCAAS_UA_ERR_ARGUMENT (no detail). Pass `out_json` of
/// SCAAS_UA_PQZ_OUT_MAX bytes: a size query runs the command again (a new proof, with new randomness and, for a transfer, a new
/// salt) and the next proof's length can differ (SCAAS_UA_ERR_BUFFER). ARCH-POS-0013 (ua-rs-sign T15c, T15e): no command takes a
/// ciphertext, statement or `T`; a decrypting command takes a named location and the raw storage words the reading layer read
/// (scaas-ua `facade::pqz::COMMANDS`, `STATE_LAYOUT`), rebuilds every ciphertext itself and refuses words that do not parse,
/// check or bind to the handle's registered key with SCAAS_UA_ERR_ARGUMENT before the key is used.
#[no_mangle]
pub extern "C" fn scaas_ua_pqz_call(
    k: *const ScaasUaPqzKey,
    cmd: *const c_char,
    request_json: *const c_char,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "pqz")]
        return write_str(
            out_json,
            out_len,
            &pqz(k)?.call(text(cmd)?, cstr(request_json)?)?,
        );
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (k, cmd, request_json, out_json, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// `checkProven` (no-oracle spec §4.14.8; ua-rs-sign T20d7, T20d9) with no handle: the keyless check an MPC quorum's member runs
/// before any partial decryption. `request_json` as scaas-ua `facade::pqz::check_proven` takes it (the account's words without any
/// key word of the quorum, `pk` from the member's own record of the key generation, `own`, `blobs`, `credits`; at most 4 MiB,
/// depth 8) gives `{parts, sum}` in `out_json` (a size query checks again). Any failure, a key record of the quorum at the
/// version checked among them, is SCAAS_UA_ERR_ARGUMENT (no parts). Decrypts nothing and uses no key.
#[no_mangle]
pub extern "C" fn scaas_ua_pqz_check(
    request_json: *const c_char,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "pqz")]
        return write_str(
            out_json,
            out_len,
            &ua::facade::pqz::check_proven(cstr(request_json)?)?,
        );
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (request_json, out_json, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// The balance-cache box `{"iv", "ct"}` (JSON) of `entries` (at most 1 MiB) under the key's leaf (AES-256-GCM, AAD
/// "pqz-cache:<set>", a fresh iv; a size query seals again).
#[no_mangle]
pub extern "C" fn scaas_ua_pqz_seal_balance_cache(
    k: *const ScaasUaPqzKey,
    entries: *const u8,
    entries_len: usize,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "pqz")]
        return write_str(
            out_json,
            out_len,
            &pqz(k)?.seal_balance_cache(bytes(entries, entries_len)?)?,
        );
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (k, entries, entries_len, out_json, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// The entries of a box into `out`. SCAAS_UA_ERR_AEAD for a box that does not open under this key and set (an empty cache),
/// SCAAS_UA_ERR_ARGUMENT for one that is not `{iv, ct}`. The caller zeroizes `out`.
#[no_mangle]
pub extern "C" fn scaas_ua_pqz_open_balance_cache(
    k: *const ScaasUaPqzKey,
    box_json: *const c_char,
    out: *mut u8,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "pqz")]
        return write_var(out, out_len, &pqz(k)?.open_balance_cache(cstr(box_json)?)?);
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (k, box_json, out, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// This build's PQZ parameter set as JSON `{"set", "pkLen", "pqzlId", "pqzhId"}` (`pqzhId` null at a set without PQZH).
#[no_mangle]
pub extern "C" fn scaas_ua_pqz_set(out_json: *mut c_char, out_len: *mut usize) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "pqz")]
        return write_str(out_json, out_len, &ua::facade::pqz::pqz_set().to_json());
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (out_json, out_len);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// SCAAS_UA_OK if `deployed_json` (a token's `PqzSet` as `scaas_ua_pqz_set` writes it, at most 1 KiB) is this build's set, else
/// SCAAS_UA_ERR_PQZ_SET_MISMATCH (SCAAS_UA_ERR_ARGUMENT for malformed JSON).
#[no_mangle]
pub extern "C" fn scaas_ua_pqz_check_set(deployed_json: *const c_char) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "pqz")]
        return Ok(ua::facade::pqz::check_set(
            &ua::facade::pqz::PqzSet::from_json(cstr(deployed_json)?)?,
        )?);
        #[cfg(not(feature = "pqz"))]
        {
            let _ = deployed_json;
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// WARNING: returns a secret in the clear. The 32-byte PQZ leaf seed32 of `account` / `index` into `out32`, for `pqz-cli` or a
/// key oracle (spec §8.4); by this call's own name, never logged. The caller zeroizes `out32` (explicit_bzero / SecureZeroMemory).
/// SCAAS_UA_ERR_WALLET_LOCKED while locked.
#[no_mangle]
pub extern "C" fn scaas_ua_export_pqz_leaf_raw(
    w: *const ScaasUaWallet,
    account: u32,
    index: u32,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "pqz")]
        return put(
            out32.cast::<[u8; 32]>(),
            *handle(w)?.0.export_pqz_leaf_raw(
                account,
                index,
                ua::facade::pqz::AllowSecretExport,
            )?,
        );
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (w, account, index, out32);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// WARNING: returns a secret in the clear. The 32-byte PQZ leaf seed32 of `account` / `index` at key version `version`
/// (scaas_ua_wallet_pqz_key_version's; T15o) into `out32`, as scaas_ua_export_pqz_leaf_raw. The caller zeroizes `out32`.
/// SCAAS_UA_ERR_WALLET_LOCKED while locked.
#[no_mangle]
pub extern "C" fn scaas_ua_export_pqz_leaf_raw_version(
    w: *const ScaasUaWallet,
    account: u32,
    index: u32,
    version: u64,
    out32: *mut u8,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "pqz")]
        return put(
            out32.cast::<[u8; 32]>(),
            *handle(w)?.0.export_pqz_leaf_raw_version(
                account,
                index,
                version,
                ua::facade::pqz::AllowSecretExport,
            )?,
        );
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (w, account, index, version, out32);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// The PQZ leaf seed32 of `account` / `index` / `version` (scaas_ua_wallet_pqz_key_version's) sealed in the wallet as a vault v2
/// JSON of label `pqz:registry:<account>:<index>:<version>` under `vault_passphrase` (the new-passphrase policy:
/// SCAAS_UA_ERR_ARGUMENT) and the wallet's vault id (CLI-SGN-0055, clientkeys `sealPqKey`); a PRF envelope is added by
/// `scaas_ua_vault_enable_prf`. Each call makes a new vault (a size query too). SCAAS_UA_ERR_WALLET_LOCKED while locked.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_seal_pq_key(
    w: *const ScaasUaWallet,
    account: u32,
    index: u32,
    version: u64,
    vault_passphrase: *const c_char,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "pqz")]
        return write_str(
            out_json,
            out_len,
            &handle(w)?
                .0
                .seal_pq_key(account, index, version, text(vault_passphrase)?, None)?
                .to_json(),
        );
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (
                w,
                account,
                index,
                version,
                vault_passphrase,
                out_json,
                out_len,
            );
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// The PQZ key of a leaf vault of `scaas_ua_wallet_seal_pq_key` (or clientkeys `sealPqKey`) into `*out`, with no wallet: the
/// vault's label must be exactly that of `account` / `index` / `version` and its payload 32 bytes; the leaf goes into a store
/// of its own, freed by scaas_ua_pqz_key_free (CLI-SGN-0055, clientkeys `openPqKey`). Exactly one of `vault_passphrase` and
/// `prf32` as `scaas_ua_wallet_unlock`. Every refusal of the vault is SCAAS_UA_ERR_VAULT_OPEN (a wrong unlock, another leaf,
/// an altered or truncated JSON, another vault version or parameters; ARCH-POS-0013).
#[no_mangle]
pub extern "C" fn scaas_ua_pqz_open_leaf(
    vault_json: *const c_char,
    vault_passphrase: *const c_char,
    prf32: *const u8,
    account: u32,
    index: u32,
    version: u64,
    out: *mut *mut ScaasUaPqzKey,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        #[cfg(feature = "pqz")]
        return give(
            out,
            ScaasUaPqzKey(ua::facade::pqz::PqzKey::open_leaf(
                cstr(vault_json)?,
                unlock(vault_passphrase, prf32)?,
                account,
                index,
                version,
            )?),
        );
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (vault_json, vault_passphrase, prf32, account, index, version);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

// ---------------------------------------------------------------------------------------------------------------------------
// The k-of-n backup of an `msig` holder's PQZ key (ua-rs-sign T16a, owner 2026-11-06; feature `pqz`): Shamir shares of the
// operator's PQZ seed32 only, each sealed to one member's own single-key UA KEM key (an `msig` holds no KEM key), container
// purpose "scaas/pqz-share/v1"; any k rebuild the key, which must hash to the registered pqzKeyHash. A missing backup is a
// warning (`scaas_ua_pqz_seed_backup_warning`), never a refusal: `register` / `setPqzKey` build either way.
// ---------------------------------------------------------------------------------------------------------------------------

/// The backups JSON of `scaas_ua_pqz_seed_backup_warning`: at most 4 MiB, an array of backup records.
#[cfg(feature = "pqz")]
const PQZ_BACKUPS_JSON: usize = 4 << 20;

/// A JSON array (at most `max` bytes, `depth` deep) of items each read by `f` from its own JSON text.
#[cfg(feature = "pqz")]
fn json_list<T>(
    json: *const c_char,
    max: usize,
    depth: usize,
    f: impl Fn(&[u8]) -> uw::Result<T>,
) -> R<Vec<T>> {
    let v = uw::bounded::json(cstr(json)?, max, depth)?;
    let items = v.as_array().ok_or_else(|| argument("a JSON array"))?;
    Ok(items
        .iter()
        .map(|x| f(x.to_string().as_bytes()))
        .collect::<uw::Result<Vec<_>>>()?)
}

/// The k-of-n backup of the PQZ key `k`'s seed32 as the PQZ key of record `version` of the `msig` `msig_key_data` (its
/// CTR-UA-0009 key data): share i + 1 sealed to `recipients[i]` (`n` of them, each a direct member's own single-key UA KEM key,
/// distinct; an ephemeral key or the `msig` itself is refused), signed by `sender` (a UA key of a kind that signs containers).
/// `threshold` 0 takes the `msig`'s threshold; 1 <= k <= n. The record `{v, msigUa, version, pqzKeyHash, k, n, shares:
/// [container JSON]}` into `out_json`: public data (each share is sealed to its member); the caller keeps it, and the records
/// of old versions too. A size query deals again (new shares).
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn scaas_ua_pqz_seed_backup(
    k: *const ScaasUaPqzKey,
    sender: *const ScaasUaKey,
    msig_key_data: *const u8,
    msig_key_data_len: usize,
    version: u64,
    threshold: u8,
    recipients: *const ScaasUaRecipient,
    n: usize,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "pqz")]
        {
            if out_len.is_null() {
                return Err(argument("NULL"));
            }
            let (k, sender) = (pqz(k)?, ua_key(handle(sender)?)?);
            let rs = bytes(recipients, n)?
                .iter()
                .map(recipient)
                .collect::<R<Vec<_>>>()?;
            let t = (threshold != 0).then_some(threshold);
            let b = k.seal_seed_backup(
                sender,
                bytes(msig_key_data, msig_key_data_len)?,
                version,
                t,
                &rs,
            )?;
            write_str(out_json, out_len, &b.to_json())
        }
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (
                k,
                sender,
                msig_key_data,
                msig_key_data_len,
                version,
                threshold,
                recipients,
                n,
                out_json,
                out_len,
            );
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// Refused, SCAAS_UA_ERR_KIND_UNAVAILABLE, with nothing sealed: a share is sealed again only to a member that an agreed read of
/// the group in force lists, with its KEM record checked, on a person's confirmation that names it (MOK-0005), and this call
/// takes none of them. The entry that does is ua-rs's `Wallet::reseal_pqz_share`. The arguments are not read.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn scaas_ua_pqz_share_reseal(
    kk: *const ScaasUaKemKey,
    container_json: *const c_char,
    expect_json: *const c_char,
    members_json: *const c_char,
    accepted_json: *const c_char,
    current_json: *const c_char,
    to: *const ScaasUaRecipient,
    sender: *const ScaasUaKey,
    out_json: *mut c_char,
    out_len: *mut usize,
) -> ScaasUaStatus {
    let _ = (
        kk,
        container_json,
        expect_json,
        members_json,
        accepted_json,
        current_json,
        to,
        sender,
        out_json,
        out_len,
    );
    run(|| Err(backup_needs_reads()))
}

/// Refused, SCAAS_UA_ERR_KIND_UNAVAILABLE, with nothing installed: a key is rebuilt only for the record that an agreed read of
/// the registry shows (MOK-0005), and this call takes the group, version and hash from its caller's word. The entries that do are
/// ua-rs's `Wallet::reconstruct_pqz_seed` (the registry's own key) and `Wallet::rebuild_pqz_opening_key`. A key they rebuilt
/// reaches this library in a backup, a link or its vault of label `pqz-held:<msig ua>:<version>:<pqzKeyHash>`
/// (`scaas_ua_wallet_open_label_vault`, then `scaas_ua_wallet_pqz_held_key`). The arguments are not read.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn scaas_ua_wallet_pqz_reconstruct(
    w: *const ScaasUaWallet,
    kk: *const ScaasUaKemKey,
    containers_json: *const c_char,
    expect_json: *const c_char,
    members_json: *const c_char,
    accepted_json: *const c_char,
    current_json: *const c_char,
    msig_ua32: *const u8,
    version: u64,
    pqz_key_hash32: *const u8,
    out: *mut *mut ScaasUaPqzKey,
) -> ScaasUaStatus {
    let _ = (
        w,
        kk,
        containers_json,
        expect_json,
        members_json,
        accepted_json,
        current_json,
        msig_ua32,
        version,
        pqz_key_hash32,
        out,
    );
    run(|| Err(backup_needs_reads()))
}

/// The PQZ key `w` reopened from its `pqz-held:` vault, a backup or a link, by its key hash
/// `pqz_key_hash32`: SCAAS_UA_ERR_ARGUMENT unless the manifest lists it and the wallet holds it (after unlock, open its vault
/// first); SCAAS_UA_ERR_WALLET_LOCKED while locked. Account and index u32::MAX.
#[no_mangle]
pub extern "C" fn scaas_ua_wallet_pqz_held_key(
    w: *const ScaasUaWallet,
    pqz_key_hash32: *const u8,
    out: *mut *mut ScaasUaPqzKey,
) -> ScaasUaStatus {
    run(|| {
        if out.is_null() {
            return Err(argument("NULL"));
        }
        #[cfg(feature = "pqz")]
        return give(
            out,
            ScaasUaPqzKey(handle(w)?.0.pqz_held_key(arr(pqz_key_hash32)?)?),
        );
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (w, pqz_key_hash32);
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// `*missing = true` when `kind` is an `msig` (0x0120) and no backup record in `backups_json` (a JSON array of the records
/// `scaas_ua_pqz_seed_backup` writes, at most 4 MiB; NULL = none) covers its PQZ key `pqz_key` at `version` (the same `msig`
/// UA `ua32`, key hash and version, all n shares). The client shows the warning and still builds `register` / `setPqzKey`
/// (owner 2026-11-06: a warning, never a refusal). A single-key kind: false.
#[no_mangle]
pub extern "C" fn scaas_ua_pqz_seed_backup_warning(
    kind: u16,
    ua32: *const u8,
    version: u64,
    pqz_key: *const u8,
    pqz_key_len: usize,
    backups_json: *const c_char,
    missing: *mut bool,
) -> ScaasUaStatus {
    run(|| {
        #[cfg(feature = "pqz")]
        {
            let bs = if backups_json.is_null() {
                vec![]
            } else {
                json_list(
                    backups_json,
                    PQZ_BACKUPS_JSON,
                    10,
                    ua::facade::pqz_backup::PqzSeedBackup::from_json,
                )?
            };
            let w = ua::facade::pqz_backup::seed_backup_warning(
                kind,
                arr(ua32)?,
                version,
                bytes(pqz_key, pqz_key_len)?,
                &bs,
            );
            put(missing, w.is_some())
        }
        #[cfg(not(feature = "pqz"))]
        {
            let _ = (
                kind,
                ua32,
                version,
                pqz_key,
                pqz_key_len,
                backups_json,
                missing,
            );
            Err(fail(SCAAS_UA_ERR_KIND_UNAVAILABLE))
        }
    })
}

/// The `webauthn-p256` signature `abi.encode(authData, clientDataJSON, r, s)` of an assertion against `expected_challenge32`
/// (low-s, the chains' clientDataJSON rule), verified with `key_data` before it is written: SCAAS_UA_ERR_WEBAUTHN_ASSERTION;
/// authData and clientDataJSON above 1,024 bytes together: SCAAS_UA_ERR_WEBAUTHN_TOO_LONG.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn scaas_ua_webauthn_assertion(
    key_data: *const u8,
    key_data_len: usize,
    expected_challenge32: *const u8,
    auth_data: *const u8,
    auth_data_len: usize,
    client_data_json: *const u8,
    client_data_json_len: usize,
    r32: *const u8,
    s32: *const u8,
    out: *mut u8,
    out_len: *mut usize,
) -> ScaasUaStatus {
    run(|| {
        let a = uw::webauthn_assertion(
            bytes(key_data, key_data_len)?,
            arr(expected_challenge32)?,
            bytes(auth_data, auth_data_len)?,
            bytes(client_data_json, client_data_json_len)?,
            arr(r32)?,
            arr(s32)?,
        )?;
        write_var(out, out_len, &a)
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn abi_version_is_9() {
        assert_eq!(scaas_ua_abi_version(), 9);
    }

    /// PQP-0104's two refusals, and PFS-0016's one, keep their names and numbers from ua-rs to the status.
    #[test]
    fn verifier_request_refusals_have_their_status() {
        use ua::wallet::Error as E;
        let of = |e: E| {
            let name = format!("UA{}", e.code());
            (Fail::from(e).0, name)
        };
        assert_eq!(of(E::HandoffMismatch), (57, "UAHandoffMismatch".into()));
        assert_eq!(of(E::ProofNotValid), (58, "UAProofNotValid".into()));
        assert_eq!(of(E::PqzFeeUnmatched), (62, "UAPqzFeeUnmatched".into()));
        assert_eq!(of(E::PqzKeyMismatch), (63, "UAPqzKeyMismatch".into()));
        let e = E::TokenKeyExposureNotAccepted;
        assert_eq!(of(e), (64, "UATokenKeyExposureNotAccepted".into()));
    }

    /// ZAP-0054's three refusals of a payment record have their own status, never `INTERNAL`.
    #[test]
    fn payment_record_refusals_have_their_status() {
        use ua::UAError as E;
        for (e, status, name) in [
            (E::PaymentKemFamily(3), 59, c"UAPaymentKemFamily"),
            (E::PaymentRequestToken, 60, c"UAPaymentRequestToken"),
            (E::PaymentRequestLength(31), 61, c"UAPaymentRequestLength"),
        ] {
            assert_eq!((Fail::from(e).0, status_cstr(status)), (status, name));
        }
    }

    /// Each bit against the build: ua-c's own forwarded features, and the Falcon bit against whether a Falcon key derives.
    #[test]
    fn features_bits_match_the_build() {
        let f = scaas_ua_features();
        let has = |bit: u64| f & bit != 0;
        assert!(
            has(SCAAS_UA_FEATURE_WALLET) && has(SCAAS_UA_FEATURE_PQ),
            "ua-c always builds the wallet"
        );
        assert_eq!(
            has(SCAAS_UA_FEATURE_MLOCK),
            cfg!(all(unix, feature = "mlock"))
        );
        assert_eq!(has(SCAAS_UA_FEATURE_ZETHER), cfg!(feature = "zether"));
        assert_eq!(has(SCAAS_UA_FEATURE_PQZ), cfg!(feature = "pqz"));
        let sets = [
            (
                SCAAS_UA_FEATURE_PQZ_SET_N2048_KMAX1024,
                cfg!(feature = "pqz-set-n2048-kmax1024"),
            ),
            (
                SCAAS_UA_FEATURE_PQZ_SET_N2304_KMAX4096,
                cfg!(feature = "pqz-set-n2304-kmax4096"),
            ),
            (
                SCAAS_UA_FEATURE_PQZ_SET_N2560_KMAX16384,
                cfg!(feature = "pqz-set-n2560-kmax16384"),
            ),
            (
                SCAAS_UA_FEATURE_PQZ_SET_N2816_KMAX65536,
                cfg!(feature = "pqz-set-n2816-kmax65536"),
            ),
        ];
        sets.iter().for_each(|(bit, on)| assert_eq!(has(*bit), *on));
        assert!(
            !has(SCAAS_UA_FEATURE_EXTERNAL),
            "MD-13: no external key in a release build"
        );
        assert!(!has(SCAAS_UA_FEATURE_VECTORS), "C1: never a vectors build");
        // ua-rs-native (spec §10.2): bit 12 in every wallet build, nothing past it
        assert!(has(SCAAS_UA_FEATURE_NATIVE_NETWORKS), "the native networks");
        assert_eq!(f >> 13, 0, "no bit past SCAAS_UA_FEATURE_NATIVE_NETWORKS");
        let w = uw::Wallet::from_mnemonic(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
            "",
        )
        .unwrap();
        let falcon = w.ua_key(0x0132, 0, 0);
        assert_eq!(has(SCAAS_UA_FEATURE_FALCON), falcon.is_ok());
        if let Err(e) = falcon {
            assert_eq!(e, uw::Error::KindUnavailable);
        }
    }

    /// Spec §9.2 "`_free` zeroizes": each type a handle wraps is `ZeroizeOnDrop` (scaas-ua says where its wipe happens).
    #[test]
    fn handles_wipe_on_free() {
        fn wipes<T: uw::ZeroizeOnDrop>() {}
        wipes::<uw::Wallet>();
        wipes::<uw::UaKey>();
        wipes::<uw::NativeKey>();
        wipes::<uw::KemKeyPair>();
        wipes::<uw::LinkSession>();
        wipes::<uw::SeedBackup>();
        #[cfg(feature = "zether")]
        wipes::<ZetherInner>();
        #[cfg(feature = "pqz")]
        wipes::<PqzInner>();
    }

    /// pqz-pool L3 Task 22 (R2-4): each class of handle where another is expected, and a pointer that is no handle at all (its
    /// page is not mapped, so a read through it would end the process): refused by the class, nothing read; the handle's own
    /// class answers, before and after; a free by another class frees nothing, a second free is no free.
    #[cfg(feature = "pqz")]
    #[test]
    fn handle_class_told_before_typed_access() {
        fn made<T>(f: impl FnOnce(*mut *mut T) -> ScaasUaStatus) -> *mut T {
            let mut p = ptr::null_mut();
            assert_eq!(f(&mut p), SCAAS_UA_OK, "{}", last_error_str());
            p
        }
        let words = c"legal winner thank year wave sausage worth useful legal winner thank yellow";
        let w = made(|o| scaas_ua_wallet_from_mnemonic(words.as_ptr(), ptr::null(), o));
        let ua = [7u8; 32];
        let key = made(|o| scaas_ua_wallet_ua_key(w, 0x0108, 0, 0, o));
        let pqz = made(|o| scaas_ua_wallet_pqz_key(w, 0, 0, o));
        let spend = made(|o| scaas_ua_wallet_pqz_pool_spend(w, ua.as_ptr(), o));
        let scoped = made(|o| {
            let u = ua.as_ptr();
            scaas_ua_wallet_pqz_scoped_key(w, 0, 0, u, 0x0130, u, ptr::null(), 1, o)
        });
        // MOK-0014: an `msig`'s key is held, never derived
        let (u, mut o) = (ua.as_ptr(), ptr::null_mut());
        let msig = scaas_ua_wallet_pqz_scoped_key(w, 0, 0, u, 0x0120, u, ptr::null(), 1, &mut o);
        assert_eq!((msig, o.is_null()), (SCAAS_UA_ERR_ARGUMENT, true));
        let kem = made(|o| scaas_ua_wallet_payment_kem_key(w, ua.as_ptr(), 2, 1, o));
        let none: *mut u8 = ptr::without_provenance_mut(0x10);
        let all: [*mut u8; 7] = [
            w.cast(),
            key.cast(),
            pqz.cast(),
            spend.cast(),
            scoped.cast(),
            kem.cast(),
            none,
        ];
        let (cmd, body) = (c"poolAddress", c"{}");
        let mut buf = vec![0 as c_char; SCAAS_UA_PQZ_OUT_MAX];
        for p in all {
            let mut n = buf.len();
            let (o, b) = (buf.as_mut_ptr(), body.as_ptr());
            // each door of a pool, a PQZ and a scoped key with every class: "handle" is the class check's word
            let is = |own: *mut u8, got: ScaasUaStatus| {
                let class =
                    got == SCAAS_UA_ERR_ARGUMENT && last_error_str() == "UAArgument: handle";
                assert_eq!(class, !std::ptr::eq(own, p), "{}", last_error_str());
            };
            is(
                spend.cast(),
                scaas_ua_pqz_pool_spend_call(p.cast(), cmd.as_ptr(), b, ptr::null(), o, &mut n),
            );
            is(
                pqz.cast(),
                scaas_ua_pqz_call(p.cast(), c"enc".as_ptr(), b, o, &mut n),
            );
            is(pqz.cast(), scaas_ua_pqz_public(p.cast(), o.cast(), &mut n));
            is(
                scoped.cast(),
                scaas_ua_pqz_scoped_key_public(p.cast(), o.cast(), &mut n),
            );
            is(
                ptr::null_mut(),
                scaas_ua_pqz_pool_view_call(p.cast(), cmd.as_ptr(), b, ptr::null(), o, &mut n),
            );
            // the key handles beside a command: each of its own class, before the command is read
            let mut h = ScaasUaPqzPoolHandles {
                signers: ptr::null(),
                n_signers: 0,
                ua_key: ptr::null(),
                pqz_key: ptr::null(),
                auditor_key: ptr::null(),
                payment_kem_key: ptr::null(),
            };
            let mut call = |h: &ScaasUaPqzPoolHandles| {
                scaas_ua_pqz_pool_call(c"poolLinkRead".as_ptr(), b, h, o, &mut n)
            };
            h.auditor_key = p.cast();
            is(scoped.cast(), call(&h));
            h.auditor_key = ptr::null();
            h.pqz_key = p.cast();
            is(pqz.cast(), call(&h));
            h.pqz_key = ptr::null();
            h.payment_kem_key = p.cast();
            is(kem.cast(), call(&h));
            h.payment_kem_key = ptr::null();
            h.ua_key = p.cast();
            is(key.cast(), call(&h));
        }
        // a free of another class, then of no handle: nothing freed, the handle answers; then its own, twice
        scaas_ua_pqz_key_free(spend.cast());
        scaas_ua_pqz_pool_spend_free(none.cast());
        assert!(is_live(spend));
        scaas_ua_pqz_pool_spend_free(spend);
        assert!(!is_live(spend));
        scaas_ua_pqz_pool_spend_free(spend);
        scaas_ua_pqz_key_free(pqz);
        scaas_ua_pqz_scoped_key_free(scoped);
        scaas_ua_payment_kem_key_free(kem);
        scaas_ua_key_free(key);
        scaas_ua_wallet_free(w);
    }

    /// Controller call 3: a pool command is none of the PQZ door's, a PQZ command none of the pool's, each with its own handle.
    #[cfg(feature = "pqz")]
    #[test]
    fn pool_handle_on_the_pqz_door_and_pqz_key_on_the_pool_door_refused() {
        let w = uw::Wallet::from_mnemonic(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
            "",
        )
        .unwrap();
        let (key, spend) = (w.pqz_key(0, 0).unwrap(), w.pqz_pool_spend([7; 32]).unwrap());
        let none = ua::facade::pqz_pool::PqzPoolHandles::default();
        for c in ua::facade::pqz_pool::PQZ_POOL_COMMANDS {
            assert_eq!(
                key.call(c.name, b"{}").err(),
                Some(uw::Error::Argument),
                "{}",
                c.name
            );
        }
        let mut n = 0;
        for c in ua::facade::pqz::COMMANDS {
            let r = spend.pool_call(c, b"{}", &none);
            assert_eq!(r.err(), Some(uw::Error::Argument), "{c}");
            n += 1;
        }
        assert!(n > 10, "{n}");
    }

    #[test]
    fn a_panic_is_internal_never_an_unwind() {
        assert_eq!(run(|| panic!("a bug")), SCAAS_UA_ERR_INTERNAL);
        assert_eq!(last_error_str(), "UAInternal: panic");
        assert_eq!(safe(7u8, || panic!("a bug")), 7);
    }

    fn last_error_str() -> String {
        unsafe { CStr::from_ptr(scaas_ua_last_error()) }
            .to_string_lossy()
            .into_owned()
    }
}
