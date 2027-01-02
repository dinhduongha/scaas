// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Feature `pqz` (ua-rs-sign T15; spec §10.2, §8.2, §8.4, §9.3): the PQZ facade over `pqz-core/ffi` (feature `prove`, the Rust
//! PQZL backend; PQZH where the set has it). One parameter set per build (`pqz-set-<set>` → pqz-ffi `set-<set>`).
//!
//! - **Key.** [`crate::wallet::Wallet::pqz_key`]: `seed32 = HKDF-SHA256(seed, "scaas.ua.pq.v1", utf8("scaas.ua.pqz-mlwe.v1") ‖
//!   be32(account) ‖ be32(index))` (CTR-PQZ-0013), key version v ≥ 1 with `‖ be64(v)` ([`crate::wallet::Wallet::pqz_key_version`],
//!   group 3g C8) into the wallet's arena; the handle holds the store, its generation and the slot
//!   (no secret bytes) and the public `pk`. Every secret operation rebuilds `s`, `e` by `pqzl::keygen(seed32)` under the store's
//!   read guard (wiped on drop), so `lock()` revokes the handle (`KeyRevoked`, for good; spec §8.2).
//!   [`crate::wallet::Wallet::export_pqz_leaf_raw`] is the one export of `seed32` (marker [`AllowSecretExport`]).
//! - **Set.** [`pqz_set`] names this build's set, `PK` length and `proofSystemId`s; [`check_set`] compares a token's deployed
//!   `PqzSet` with it, and every proving command names the token's `proofSystemId`: another set's is `PqzSetMismatch`.
//! - **No decryption oracle** (ARCH-POS-0013, owner 2026-11-06; spec no-decryption-oracle §4.3–§4.6, T15e): a command that
//!   decrypts takes a named location and the **raw** storage words the reading layer read at one block (account struct slots,
//!   pending slots, `acc` slots, SSTORE2 codes, the registry's key record), never a ciphertext, statement, `T`, `p` or parsed
//!   field. The facade alone checks `psid`, parses the words by the pinned layout ([`STATE_LAYOUT`]), checks them (public data
//!   only), binds the selected leg and the role to the handle's registered key, rebuilds `T`, `p`, the entries and the op 5
//!   statement exactly as `PqzCore`, and only then uses the key. Every refusal before that is `Argument` (another set's `psid`:
//!   `PqzSetMismatch`); after it only `KeyRevoked` and, for a debit over the balance, `Argument` to the caller. Whether the words
//!   are real chain state of a catalogued token is the reading layer's duty (R1–R7), not this library's (§4.12).
//! - **Commands** ([`COMMANDS`], [`PqzKey::call`]: `enc`, `proveRegister`, `proveKeyRecord` and the words commands `balance`,
//!   `proveTransfer`, `proveBurn`, `proveRefresh`, `proveTransferMulti`, `auditRead`, `proveDisclose`, `proveDiscloseSender`,
//!   `openMemo`; the raw `dec` and `raw*` commands only under feature `vectors`): named-field JSON (bounded reader, 4 MiB, depth 8), each field on its
//!   command's allow-list (so no `key`, `seed32`, `s`, `e` or witness field passes, at any depth: the only nested objects are
//!   the legs `{pk, ua, amount}`), parsed into typed values. `enc` (`pqzl::try_enc_win`), `dec` (`try_dec_win`), the proofs
//!   `proveRegister` / `proveKeyRecord` (op 3 `R_REG`, under the build's PQZL id only (CTR-UA-0043), over `pqz_reg_message` / the `setPqzKey` message of the named key
//!   `version`: `UAPqzKey` at 0, `UAPqzKeyVersion` from 1, group 3g), `proveTransfer`
//!   (op 1, `R_TX` / `R_TX0`) and `proveTransferMulti` (op 7), each with an explicit `mode` (owner 2026-11-06; T15b, T15k): `HASH`
//!   with the sender memo `memo::seal` under `seed32` (op 1: op 7's encoding with M = 1, `PqzCore.SEALED` = 42, T36a),
//!   `BUNDLE` without; `proveBurn`, `proveRefresh` (op 2). Every debit carries release 3h's `ownTag` (proof-path spec PP-3, C4:
//!   `HMAC-SHA256(HKDF-SHA256(seed32, "", "PQZ/owntag/v1", 32), chainUid ‖ token ‖ fromUA ‖ sendCounter ‖
//!   keccak256(P(u) ‖ P(v_f)))`, `u` its `u_0` / `u′`, `P` the stored form, `seed32` the debited version's) in its answer and
//!   `memoHash = keccak256(memo ‖ ownTag)` in its statement (C3; the memo `salt ‖ sealedMemo` on `HASH`, empty on `BUNDLE`,
//!   a burn and a refresh), as the 3h `PqzCore` statements; the pre-3h words are in `legacy/ua-rs-sign/`, never built
//!   (ua-rs-sign T20d2). `proveDiscloseSender` (op 4 of the
//!   sender's own entry: `r, e1, e2_j` re-derived, the amount read from the entry, T15l), `proveDisclose` (op 5, receiver or
//!   auditor), `openMemo`; path (B) `provenOpen`, `provenAdd`, `provenCancel`, `balanceProven` (submodule `proven`). Statements are `pqz-stmt`'s builders, witnesses pqz-ffi's layouts (`fixture::wit_*`), proofs
//!   `pqz_ffi::prove` with `rnd32` from the OS RNG (hedged, CTR-PQZ-0019). The debit's balance is `Dec(T)` with the handle's key.
//! - **Encryption randomness** (CTR-PQZ-0019): a transfer (op 1, op 7) draws a fresh 16-byte `salt` and encrypts from
//!   `seed_enc = HKDF-SHA256(seed32, "SCAAS-PQZ-ENC-V2", chainUid ‖ token(20) ‖ fromUA ‖ sendCounter ‖ salt)`, so the
//!   sender re-derives it for `SENDER_S`; burn and refresh encrypt from a fresh OS-RNG seed. `sendCounter` enters `seed_enc`,
//!   `ownTag` and the memo key as the 32-byte statement word `H_SEND_COUNTER` (owner 2026-12-02: no width conversion, no
//!   bound).
//! - **Balance cache** (as §10.1's box): AES-256-GCM under `HKDF-SHA256(seed32, no salt, "scaas-pqz-balance-cache-v1", 32)`,
//!   AAD `pqz-cache:<set>`, the box `{iv, ct}` in unpadded base64url.
//!
//! Not exposed: the verifiers, the precompile, the self-test, `test-hooks`, `fuzz`, the C core (spec §10). The raw debits
//! (feature `vectors`) take `memoHash` as the vector files give it (pqz-core's statement rows, not a release's formula). The fixed-randomness entry points
//! exist only under feature `vectors`. Residual (spec §8.2): pqz-core's copies of `seed32`, `s`, `e` and the witness on its
//! worker thread and in the prover. UNAUDITED.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

use super::pqz_pack::{unpack, ACC_WORDS, CTP, PKP, VP};
use super::pqz_path::pool_entry_ref;
use crate::pqz3k::Origin;
use crate::wallet::{
    aead_open, aead_seal, bounded, from_hex, hkdf_sha256, store_seal, to_hex, Alg, Error, Handle,
    KeyId, Result, SecretStore,
};
use base64ct::{Base64UrlUnpadded, Encoding};
use hkdf::Hkdf;
use pqz_ffi::fixture::{wit_debit, wit_ds, wit_key, wit_multi};
use pqz_ffi::pqzl::{self, Key, CT_BYTES, PK_BYTES};
use pqz_ffi::selftest::digits;
use pqz_ffi::stmt::{
    built_legs, check_pk, coeffs_ok, legs_per_group, u64_word, Debit, Disclose, Form, Multi,
    Register, Stmt, Word, DELTA, DISC_WORDS, DW_AMOUNT, H_AMOUNT, H_BENEFICIARY, H_CHAIN_ID,
    H_CHAIN_UID, H_ENVELOPE, H_FEE, H_FROM, H_MEMO_HASH, H_P, H_RECIPIENT, H_RECIPIENTS_HASH,
    H_REGISTRY, H_SALT, H_SEND_COUNTER, H_SHIELD_IN, H_TO, H_TOKEN, H_VALID_UNTIL, PQZH_ID,
    PQZL_ID, Q,
};
use pqz_ffi::ProveError;
use rand_core::{OsRng, RngCore};
use serde_json::{json, Map, Value};
use sha2::Sha256;
use std::sync::Arc;
use subtle::{Choice, ConstantTimeEq, ConstantTimeLess};
// ARCH-POS-0013 (Fable P3-3, T15c2): what only the raw commands use (`dec`, the `raw*` commands) compiles only under the test
// feature `vectors`, so a release build cannot construct `Req::Dec` or a request from a caller's `T`, statement or memo.
#[cfg(feature = "vectors")]
use pqz_ffi::stmt::{check_ct, parse};
use zeroize::{Zeroize, Zeroizing};

/// An auditor's reads of a balance entry.
mod audit;
/// An `msig` cosigner's check of an op 1 and an op 7 (CLI-SGN-0089), over [`leg`].
mod cosign;
/// The holder's key of a token, one kind for the three classes (PQP-0142).
mod holder;
/// The amount of a debit's leg, checked by the holder of the debited key (CLI-SGN-0089).
mod leg;
/// The debits of a token with the opening (CTR-PQZ-0040), for the scoped handle.
pub(crate) mod opening;
/// The plain commands of a key with the opening.
mod opening_call;
/// Path (B), the proof path (no-oracle spec §4.14; T20d4).
mod proven;
/// An entry with a second auditor as stored, and C's reader (SAU-0040).
pub(crate) mod second_build;
mod second_disclose;
pub(crate) mod second_read;
pub(crate) mod second_rebuild;
pub(crate) mod second_sent;
pub(crate) mod second_tax;
/// The two steps of a hidden pool deposit over op 1 (pqz-pool L3 Task 13).
mod step1;
mod tax;
/// The taxed payment's stored blobs and the sender's own read of them.
pub(crate) mod tax_blob;
/// The taxed payment's builder and its single key's signature.
pub(crate) mod tax_build;
/// The taxed payment's build read.
pub(crate) mod tax_read;
/// The rebuild of a past taxed statement.
pub(crate) mod tax_rebuild;
pub(crate) mod token_key;
pub use super::tax_read::{
    HiddenFee, KemLatest, PayReference, PaymentKemRead, PaymentKemRecord, SealTo, Served,
    TaxPayment, TermsRead,
};
pub use audit::{entry_parts, EntryParts, TaxAuditAt};
pub use cosign::{CosignLeg, CosignTerms};
pub use holder::PqzHolderKey;
pub(crate) use leg::CheckedAmount;
#[cfg(feature = "vectors")]
pub use leg::{LegCheck, OwnLeg};
/// `salt ‖ payNo`: what a payment's reference opens to.
pub use pqz_ffi::tax::Reference;
pub use second_build::{ProvenSecond, SecondShown, SecondTransfer};
pub use second_disclose::PqzSecondDisclosure;
pub use second_read::{
    PqzSecondNamed, PqzSecondRead, PqzSecondStored, SecondAt, SecondCopy, SecondEntry, SecondForm,
    SecondKey, SecondLeg, SecondTax, SecondWords, SECOND_AUDITOR_KIND,
};
pub use second_rebuild::{SecondLanded, SecondOutcome, SecondProof, SecondProven};
pub use second_sent::SecondSentAt;
pub use second_tax::{ProvenSecondTax, SecondTaxShown};
#[cfg(feature = "vectors")]
pub use step1::Step1Drawn;
pub(crate) use step1::{step1_system, OpeningTerms, SinkCredit, SinkLeg, Step1};
pub use tax::{TaxAmounts, TaxTerms};
pub use tax_blob::{
    BlobRefusal, FeeBlob, LandedTerms, MainBlob, ReferenceKeys, SentAt, SentTax, SharedFee,
    StoredEnvelope, TaxedBlob,
};
pub use tax_build::{PayEnvelope, ProvenTax, TaxShown};
pub use tax_read::{
    AuditorRead, BuildRead, KeyCache, KeyEntry, KeyRecord, PartyRead, TaxError, TokenKeyClass,
};
pub use tax_rebuild::{
    HeaderFrom, KeyAt, LandedFee, LoggedHeader, PendingAt, Predecessor, RebuildRefusal, Rebuilt,
    TaxCall, TaxRebuild,
};
pub use token_key::{AcceptTokenKeyExposure, PqzTokenKey};

// one parameter set per build (owner 2026-10-21): pqz-stmt refuses two, and silently takes n2048-kmax1024 for none
const _: () = assert!(
    crate::build::PQZ_SETS[0] as u8
        + crate::build::PQZ_SETS[1] as u8
        + crate::build::PQZ_SETS[2] as u8
        + crate::build::PQZ_SETS[3] as u8
        == 1,
    "feature pqz needs exactly one pqz-set-<set> feature"
);

/// The PQZ key's tag (CTR-PQZ-0013): `utf8` in the HKDF info, as every PQ seed.
pub const TAG: &str = "scaas.ua.pqz-mlwe.v1";
/// The command JSON's caps (spec §9.3; T15e: 4 MiB, not 1 MiB, for the raw words of a debit: up to `INLINE_MAX` pending blobs
/// of an audited 8-leg op 7, the `acc` blob or slots and the key's code, in hex, at `n2816-kmax65536` ≈ 2.3 MiB).
pub const CMD_MAX: usize = 4 << 20;
pub const CMD_DEPTH: usize = 8;
/// The balance-cache box JSON's caps: `{iv, ct}` of a plaintext up to [`crate::wallet::MAX_PT`] (1 MiB) in base64url.
pub const BOX_MAX: usize = 2 << 20;
pub const BOX_DEPTH: usize = 1;
/// The longest answer of [`PqzKey::call`]: a statement and its proof fit in the precompile's `MAX_INPUT` (in hex: twice),
/// plus the memo (at most 18 + 40·8 bytes), a debit's `ownTag` (32), the `R_REG` message and the JSON. A proof's length varies from build to build
/// (rejection sampling), so a caller sizes its buffer by this bound, never by an earlier answer.
pub const OUT_MAX: usize = 2 * pqz_ffi::MAX_INPUT + 4096;
/// The set-description JSON's caps ([`PqzSet::from_json`]).
pub const SET_MAX: usize = 1024;
const CACHE_INFO: &[u8] = b"scaas-pqz-balance-cache-v1";
const PAYMENT_TAG: &[u8] = b"scaas/pqz/v1/payment-tag";
/// CTR-PQZ-0019's HKDF salt of a transfer's `seed_enc`.
const ENC_SALT: &[u8] = b"SCAAS-PQZ-ENC-V2";

/// The explicit opt-in of [`crate::wallet::Wallet::export_pqz_leaf_raw`] (spec §8.4: the raw-digest treatment).
#[derive(Clone, Copy, Debug)]
pub struct AllowSecretExport;

/// A parameter set as a token deploys it: name, `PK` length, `proofSystemId`s (PQZH's `None` at a set without PQZH).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqzSet {
    pub name: String,
    pub pk_len: usize,
    pub pqzl_id: [u8; 32],
    pub pqzh_id: Option<[u8; 32]>,
}

impl PqzSet {
    /// `{"set", "pkLen", "pqzlId", "pqzhId"}` (ids `0x` hex, `pqzhId` null without PQZH).
    pub fn to_json(&self) -> String {
        json!({"set": self.name, "pkLen": self.pk_len, "pqzlId": to_hex(&self.pqzl_id), "pqzhId": self.pqzh_id.map(|i| to_hex(&i))})
            .to_string()
    }
    /// [`PqzSet::to_json`] back (at most [`SET_MAX`] bytes, depth 1, exactly those four fields), else `Argument`.
    pub fn from_json(json: &[u8]) -> Result<PqzSet> {
        let Value::Object(o) = bounded::json(json, SET_MAX, 1)? else {
            return Err(Error::Argument);
        };
        let f = Fields::new(&o, &["set", "pkLen", "pqzlId", "pqzhId"])?;
        let name = o
            .get("set")
            .and_then(Value::as_str)
            .ok_or(Error::Argument)?
            .to_string();
        let pk_len = usize::try_from(f.u64("pkLen")?).map_err(|_| Error::Argument)?;
        let pqzh_id = match o.get("pqzhId") {
            Some(Value::Null) => None,
            _ => Some(f.word("pqzhId")?),
        };
        Ok(PqzSet {
            name,
            pk_len,
            pqzl_id: f.word("pqzlId")?,
            pqzh_id,
        })
    }
}

/// This build's set's `K_MAX` (the credits an account holds between refreshes, `pqz-core/params/sets/<set>`; P-T16-2), the
/// opening tokens' `proofSystemId` (CTR-PQZ-0038) and a ciphertext part `v`'s length (a statement's offsets).
pub use pqz_ffi::stmt::{K_MAX, PQZL_SPLIT_ID, V_BYTES};

/// The byte lengths of a taxed payment's parts and of the longest proof the verifier takes: what a caller counts a calldata by before a
/// proof is made.
pub mod lengths {
    pub use pqz_ffi::opening::{MLKEM_CT, SEALED};
    pub use pqz_ffi::stmt::MAX_PROOF_PQZL;
    pub use pqz_ffi::tax::{ENVELOPE, SEALED_REF};
}

/// This build's parameter set.
pub fn pqz_set() -> PqzSet {
    PqzSet {
        name: pqz_ffi::stmt::SET.to_string(),
        pk_len: PK_BYTES,
        pqzl_id: PQZL_ID,
        pqzh_id: pqz_ffi::PQZH.then_some(PQZH_ID),
    }
}

/// `Ok` if `deployed` (a token's `PqzSet`) is this build's set, else `PqzSetMismatch`.
pub fn check_set(deployed: &PqzSet) -> Result<()> {
    if *deployed == pqz_set() {
        Ok(())
    } else {
        Err(Error::PqzSetMismatch)
    }
}

/// `id` if it is one of this build's `proofSystemId`s, else `PqzSetMismatch`.
pub(crate) fn system(id: &Word) -> Result<Word> {
    if *id == PQZL_ID || (pqz_ffi::PQZH && *id == PQZH_ID) {
        Ok(*id)
    } else {
        Err(Error::PqzSetMismatch)
    }
}

/// A statement's `proofSystemId` word (bytes 32..64), checked by [`system`] before the statement is parsed (pqz-stmt refuses
/// every id it does not know as a malformed statement).
#[cfg(feature = "vectors")]
fn stmt_id(stmt: &[u8]) -> Result<Word> {
    system(
        &stmt
            .get(32..64)
            .and_then(|w| w.try_into().ok())
            .ok_or(Error::Argument)?,
    )
}

/// The core's answer: its refusal of the inputs is `Argument`; a fault of this process, which says nothing of them, is
/// `InternalFault`.
fn answered<T>(r: core::result::Result<Option<T>, pqz_ffi::NodeFault>) -> Result<T> {
    r.map_err(|_| Error::InternalFault)?.ok_or(Error::Argument)
}

/// `pqzl::try_enc_win` to `pks` (each `PK` bytes, canonical) of `values` (one each), from a fresh OS-RNG seed: `u` and one `v` per
/// recipient. Public data only (the randomness is dropped).
pub fn enc(pks: &[Vec<u8>], values: &[u64]) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
    if pks.is_empty() || pks.len() != values.len() {
        return Err(Error::Argument);
    }
    let pks: Vec<&[u8; PK_BYTES]> = pks.iter().map(|p| pk_ref(p)).collect::<Result<_>>()?;
    let msgs: Vec<[u8; 16]> = values.iter().map(|&v| digits(v)).collect();
    let c = Wiped(answered(pqzl::try_enc_win(&pks, None, &msgs, &os32()?))?);
    Ok((c.0.u.to_vec(), c.0.vs.iter().map(|v| v.to_vec()).collect()))
}

/// The commands of [`PqzKey::call`], in this order (the fuzz target `pqz_cmd`, built with `vectors`, names them by index).
///
/// ARCH-POS-0013 ("never a decryption oracle", owner 2026-11-06; spec no-decryption-oracle §4.3–§4.6, T15c, T15e): no command of
/// a release build decrypts or opens a ciphertext, statement or `T` its caller chose. The decrypting commands take a named
/// location and raw storage words and rebuild every ciphertext themselves (the words to read: [`STATE_LAYOUT`] and each
/// command's line below). The raw forms, `dec` and the `raw*` commands (the vector files' `T`, statements and memos), exist only
/// under the test feature `vectors`; in a release build they are unknown commands (`Argument`, before the key is touched), and
/// their parsers do not compile (Fable P3-3, T15c2). `enc` is public, `proveRegister` and `proveKeyRecord` prove the own key.
/// `rawProveDiscloseSender` (the op 4 statement form, a caller's statement and amount: an equality test on the holder's sent
/// amounts, Fable P2-1) exists only under `vectors` too; `proveDiscloseSender` takes the entry's words (T15l).
///
/// The words commands, each `{chainUid, token, block, psid, blobs, keyRecord, …}` (+ the fields of its line):
/// - `balance {ua, account, pending, accWords, sendCounterWord, keyVersion, keyVersions, forOp7}` → `{value, p, sendCounter}`
///   (the holder's own balance of key version `keyVersion` at the `p` a debit would use: `forOp7` true for an op 7, whose
///   inline window on a PQZH token is `INLINE_MAX_PQZH`, false for op 1 / op 2);
/// - `proveTransfer {…balance, chainId, registry, beneficiaryUA?, fee, validUntilBlock, shieldIn, envelopeBinding, toUA, pkT,
///   pkA?, amount, mode}`, `proveBurn {…, amount, recipient}`, `proveRefresh {…}`,
///   `proveTransferMulti {…, legs, pkA?, mode}` → `{stmt, proof, p, ownTag}` (+ `memo` on `HASH`; `ownTag` the debit's 3h tag, the
///   typed args' `ownTag`): `T`, `p` and `sendCounter` from the words;
///   group 3g's rules (KV-8, KV-9; T15o) before any key use: a debit names its `keyVersion`, at most the registry's `current`; a
///   stale one (below `current`) only migrates (`proveTransfer` with `toUA` the debited UA, `pkT` its current key) or refreshes
///   (`proveRefresh`); `toUA` equal to the debited UA at the current version is the contract's `SelfTransfer`; every key a
///   statement names (`pk_f`, `pkT` or each leg's `pk`, `pkA`) differs from the others (the contract's `KeyReused`: one
///   randomness under one key twice would cancel the masks, and a reverted transaction's calldata is public too);
/// - `auditRead {chainId, entryRef, fromUA, sendCounter, entryPtr, leg, auditorMode, entryAuditorEpoch, auditorUASlot, auditorUA,
///   keyVersion}` on the auditor's handle → `{amount}`; refused on a token with its own key or with the opening (ABS-0017);
/// - `proveDisclose {chainId, registry, entryRef, fromUA, sendCounter, entryPtr, leg, kind, [auditorMode, entryAuditorEpoch,
///   auditorUASlot, auditorUA, keyVersion]}`, `kind` `RECEIVER_X` (the leg's owner's handle) or `AUDITOR` (the auditor's) →
///   `{stmt, proof, amount}` (op 5). An auditor read is the entry's auditor's (CTR-PQZ-0043, set-auditor spec §9, T11): the
///   entry's epoch (`entryAuditorEpoch`, at most the token's `auditorEpoch`) names the auditor UA, read at its slot
///   (`auditorUASlot`: 7 for the current epoch, `auditorUAs[epoch]` at 25 otherwise), pinned to the auditor's key version in
///   the entry's tail (`keyVersion` = `kv_a`); a handle that is not that auditor is refused before its key is used;
///   both take a pool payout by its nullifier key (PQP-0112; pqz-pool L3 Task 19): `nullifierKey`, `spendSlot`, `spendWord` (the
///   spend record's first word, `outBlob` the `entryPtr`) in the place of `fromUA`, `sendCounter` and `entryAuditorEpoch`, whose
///   `auditorEpoch` names the auditor; `entryRef` then belongs to `proveDisclose` alone;
/// - `proveDiscloseSender {chainId, registry, entryRef, fromUA, sendCounter, entryPtr, leg, legKeyRecords}` on the sender's handle
///   (`keyRecord` `fromUA`'s at the handle's version, `legKeyRecords` the registry's `pqzKey[UA_j][x]` of each version x the
///   leg may be under, 1 to 64, each code in `blobs`) → `{stmt, proof, amount, legKey}`, `legKey` the index in
///   `legKeyRecords` of the leg's version. Group 3g's additive recovery (KV-11, T15o): the entry's `u` must be this handle's
///   re-derivation (else `Argument` before any leg is tried: another version of the sender, try the next), then each listed
///   key is tried on its own, so a sender with `n` versions and a leg UA with `m` costs `n + m` tries, never `n · m`
///   (op 4 `SENDER_S`, the amount the entry's own);
/// - `openMemo {chainId, entryRef, fromUA, sendCounter, entryPtr, memo}` on the sender's handle → `{auditorOn, legs}`. On an op 16 entry
///   `auditRead`, `proveDisclose` and `openMemo` are not built: its legs are found by its record (PTX-0034), not by the blob's
///   length, and `Argument` there does not say that the entry is damaged;
/// - `pickDecoys {candidates, exclude, count, weights?, recipient?}` → `{decoys}`, with `recipient` `{decoys, legs}` (`legs` the
///   shuffled leg order to use) (T15n, CTR-UA-0029: [`super::decoys`]; op 7's decoy legs; the handle's key is not used).
///
/// Path (B), the proof path of release 3h (no-oracle spec §4.14, T20d4: `proven`), one session per handle:
/// - `provenOpen {…balance, chainId, registry, auditorUA, lastRecord?}` (`lastRecord` `{w0, w1}` of `debitRec[ua][lastDebit −
///   1]`, absent exactly when `lastDebit = 0`; `pending` exactly `[p_last, p)`; `blobs` the key's and `accBlob`'s codes) →
///   `{session, p, sendCounter, need}`: the own `v_f` checked by its `ownTag` (`K_v` from the seed, never `s`);
/// - `provenAdd {session, blobs, credits}` (each credit `{index, fromUA, sendCounter, form, record, senderPending?,
///   keyRecords?, proof?, header? | call?}`, the codes once per request) → `{accepted, refused, feeUnmatched?}`: each credit checked
///   on its own, keyless (P over the rebuilt statement with the handle's `pk` at its leg, a migration credit by re-encryption, else
///   by P); on an `OFFCHAIN` token a `call` gives `verifierFees` (the fee's rows, 0 where none precedes) and the verdict's
///   `statementHash`, which decides the fee word before the one verification (PFS-0016): `feeUnmatched` names the refused credits
///   that fit none, and is absent where there are none;
/// - `provenCancel {session}` → `{}`; `balanceProven {session}` → `{value, p, sendCounter, parts}` once every `need` index is
///   accepted (the key's one use);
/// - `proveTransferProven`, `proveTransferMultiProven`, `proveBurnProven`, `proveRefreshProven` (T20d5) `{session, chainId,
///   registry, beneficiaryUA?, fee, validUntilBlock, shieldIn, envelopeBinding, …}` (the form fields of path (A)'s command) →
///   path (A)'s output: `T` the session's checked parts with `Trivial(shieldIn)`, `p` and `sendCounter` the session's (opened
///   with `forOp7` for op 7), the materialised `acc` cross-checked against the parts below `rolled`; the session closes.
pub const COMMANDS: &[&str] = &[
    "enc",
    #[cfg(feature = "vectors")]
    "dec",
    "proveRegister",
    "proveKeyRecord",
    #[cfg(feature = "vectors")]
    "rawProveTransfer",
    #[cfg(feature = "vectors")]
    "rawProveBurn",
    #[cfg(feature = "vectors")]
    "rawProveRefresh",
    #[cfg(feature = "vectors")]
    "rawProveTransferMulti",
    "proveDiscloseSender",
    #[cfg(feature = "vectors")]
    "rawProveDisclose",
    #[cfg(feature = "vectors")]
    "rawOpenMemo",
    "balance",
    "proveTransfer",
    "proveBurn",
    "proveRefresh",
    "proveTransferMulti",
    "auditRead",
    "proveDisclose",
    "openMemo",
    #[cfg(feature = "vectors")]
    "rawProveDiscloseSender",
    "pickDecoys",
    "provenOpen",
    "provenAdd",
    "provenCancel",
    "balanceProven",
    "proveTransferProven",
    "proveTransferMultiProven",
    "proveBurnProven",
    "proveRefreshProven",
];

/// The storage layout the words commands parse (`ua-mtx-merge`, `PqzCore.Account` / `PqzStorage` in the ERC-7201 namespace
/// `scaas.pqz`, pinned by T19c in `test/v2/layout/namespaces.json`, moved by group 3g T52; `tests/facade_pqz_state.rs` compares
/// this table with the pin the forge rows carry): `(label, slot, inner, byte, width)`, `slot` in the namespace, `inner` the slot
/// inside `acct[ua][v]`, `byte` counted from the low end of the word (solc's packing). Group 3g (KV-6): the account is keyed
/// `(ua, key version)`, `sendCounter` is one per UA. Group 3h (T58, PP-2): `lastDebit` in the account's slot 2, so `accHash`,
/// `pending` and `accWords` sit one slot later; tokens of release 3h only (no-oracle spec §4.14.1, owner 2026-11-09: the reading
/// layer refuses an earlier release by name). The reading layer reads, at one block, for key version `v`:
/// - `account`: `acct[ua][v]` slots `inner` 0 to 3 (`acct = keccak256(v ‖ keccak256(ua ‖ root + 8))`, then `+ inner`), in order;
/// - `pending`: `{index, word}` for every index in `[rolled, p)`, `p = min(pendingCount, rolled + INLINE_MAX, rolled + K_MAX − 1 −
///   accUnits)` (`INLINE_MAX` 16, 10 for op 7 of a PQZH token; CTR-PQZ-0006), the word at `keccak256(index ‖ acct + 4)`:
///   `blob(160) ‖ uOff(16) ‖ vOff(16) ‖ block(64)` (`PqzCore._credit`);
/// - `accWords`: with `flags & 1` the `ACC_WORDS` slots from `acct + 5` as stored (`not()` of the packed stream), else none;
/// - `sendCounterWord`: `sendCounter[ua]` (slot 12, `keccak256(ua ‖ root + 12)`), the UA's, advanced by a debit of any version;
/// - path (B): `lastRecord` and a credit's `record`, `debitRec[ua][k]` (slot 19, `keccak256(k ‖ keccak256(ua ‖ root + 19))`, `w0`
///   then `w1` at `+ 1`; the proof's hash at `+ 2` is not read here, CTR-PQZ-0083); `confidentialFee` (slot 5), a NONE header's fee;
/// - `blobs`: `{address, code}` by `eth_getCode` of every SSTORE2 pointer used: the `acc` reference's (without `flags & 1`),
///   each pending credit's, the entry's (`entryPtr`) and the key's;
/// - `keyRecord`: the registry's `pqzKey[ua][v]` word (`UAStore.Layout` slot 2, per version: `keccak256(v ‖ keccak256(ua ‖ 2))`,
///   `ptr(160) ‖ proven(8) ‖ added(8)`), the holder's; `keyVersions`: the registry's `pqzVersions[ua]` (slot 17,
///   `keccak256(ua ‖ 17)`: `latest(64) ‖ current(64) ‖ listed(8)`); `keyVersion` the `v` read;
/// - `psid`: slot 2; `auditorMode`: slot 0 (`pqz(160) ‖ disclosureMode(8) ‖ auditorMode(8) ‖ pqzVerifyMode(8) ‖ proofStore(8) ‖
///   pqzOwnKey(8) ‖ pqzOpening(8) ‖ auditorEpoch(32) ‖ auditorList(8) ‖ pqzProofCarry(8)`); `auditorUA`: slot 7, an earlier epoch's
///   `auditorUAs[e]` slot 25 (`keccak256(e ‖ root + 25)`); `entryAuditorEpoch[entryRef]`: slot 26 (CTR-PQZ-0043), the contract's
///   `entryAuditorMeta` (ABS-0008): `epoch(32) ‖ auditorCheck(8) ‖ shared(8)`;
///   `entryPtr`: `entryPtr[entryRef]` (slot 9); `memo`: the bytes of `memos[entryRef]` (slot 10).
pub const STATE_LAYOUT: &[(&str, u64, u64, usize, usize)] = &[
    ("disclosureMode", 0, 0, 20, 1),
    ("auditorMode", 0, 0, 21, 1),
    ("psid", 2, 0, 0, 32),
    ("auditorUA", 7, 0, 0, 32),
    ("acct[U][7].pendingCount", 8, 0, 0, 8),
    ("acct[U][7].rolled", 8, 0, 8, 8),
    ("acct[U][7].floor", 8, 0, 16, 8),
    ("acct[U][7].cleared", 8, 0, 24, 8),
    ("acct[U][7].accBlob", 8, 1, 0, 20),
    ("acct[U][7].accU", 8, 1, 20, 2),
    ("acct[U][7].accV", 8, 1, 22, 2),
    ("acct[U][7].accUnits", 8, 1, 24, 4),
    ("acct[U][7].flags", 8, 1, 28, 1),
    ("acct[U][7].lastDebit", 8, 2, 0, 8),
    ("acct[U][7].accHash", 8, 3, 0, 32),
    ("acct[U][7].pending[3]", 8, 4, 0, 32),
    ("acct[U][7].accWords[0]", 8, 5, 0, 32),
    ("entryPtr[V]", 9, 0, 0, 20),
    // PFS-0011, PFS-0015: the numbers of a taxed payment's landing in its pointer word, all 0 on any other entry
    ("entryPtr[V].termsVersion", 9, 0, 20, 2),
    ("entryPtr[V].minAmtVersion", 9, 0, 22, 2),
    ("entryPtr[V].feeFloorsVersion", 9, 0, 24, 2),
    ("entryPtr[V].verifierFeeVersion", 9, 0, 26, 2),
    ("entryPtr[V].publicFee", 9, 0, 28, 1),
    ("memos[V]", 10, 0, 0, 32),
    ("sendCounter[U]", 12, 0, 0, 8),
    // the proof path (T20d4, T20d8): a NONE header's fee, a debit's record `debitRec[ua][k]` (`w0`, `w1`)
    ("confidentialFee", 5, 0, 0, 32),
    // the token's verification (T21 L83): `PRECOMPILE` 0 / `OFFCHAIN` 1, and `OFFCHAIN`'s fee in the fee word (round 3t)
    ("pqzVerifyMode", 0, 0, 22, 1),
    ("verifierFee", 20, 0, 0, 8),
    // PFS-0015: the version of the verifier fee in force and a row per version (from 1), `fee ‖ fromBlock ‖ inForceFrom`
    ("verifierFeeVersion", 22, 0, 16, 2),
    ("verifierFeeRows[E].fee", 28, 0, 0, 8),
    ("verifierFeeRows[E].fromBlock", 28, 0, 8, 8),
    ("debitRec[U][7].w0", 19, 0, 0, 32),
    ("debitRec[U][7].w1", 19, 1, 0, 32),
    // set-auditor (CTR-PQZ-0043): the token's auditor epoch, an earlier epoch's auditor, the entry's epoch
    ("auditorEpoch", 0, 0, 26, 4),
    ("auditorUAs[E]", 25, 0, 0, 32),
    ("entryAuditorMeta[V].epoch", 26, 0, 0, 4),
    // scaas-sdk T16 (owner 2026-11-19, T16-b): `proofStore` (NONE 0 / LOG 1) read as a storage word, never by `eth_call`; the
    // verifier UA and its epoch a verdict is checked against (spec §9.3)
    ("proofStore", 0, 0, 23, 1),
    ("pqzVerifierUA", 13, 0, 0, 32),
    ("pqzVerifierEpoch", 15, 0, 0, 4),
    // scaas-sdk T16 part 3: the token's key class (CTR-PQZ-0037: `OFFCHAIN` with `pqzOwnKey` the token's scope, else scope 0) and
    // the sealed opening, read by the debits' key reads
    ("pqzOwnKey", 0, 0, 24, 1),
    ("pqzOpening", 0, 0, 25, 1),
];

/// The ERC-7201 root of `scaas.pqz` (`keccak256(abi.encode(uint256(keccak256("scaas.pqz")) - 1)) & ~0xff`).
const PQZ_ROOT: Word = [
    0xda, 0x86, 0x5e, 0xc1, 0x72, 0x14, 0xf2, 0x5b, 0x93, 0xcd, 0xb1, 0x33, 0xd7, 0x19, 0xc7, 0x93,
    0x92, 0xc2, 0x90, 0xa4, 0xb9, 0x08, 0x9f, 0xd0, 0xbb, 0xa1, 0x56, 0x25, 0x6c, 0x52, 0x15, 0x00,
];

/// The namespace `scaas.pqz.pool`, and its mappings `spends` and `links` (the pin: `test/v2/layout/namespaces.json`).
const POOL_ROOT: Word = [
    0x99, 0x7b, 0x26, 0x7b, 0x15, 0x21, 0x88, 0x52, 0x16, 0x82, 0x9d, 0xbe, 0x1f, 0x28, 0xe2, 0xdd,
    0xf1, 0x0c, 0x1e, 0x4e, 0x8d, 0x7d, 0x36, 0x05, 0xae, 0x7d, 0x1a, 0x67, 0x7a, 0x88, 0x51, 0x00,
];
pub(super) const POOL_SPENDS: u64 = 129;
pub(super) const POOL_STEP_A: u64 = 130;
pub(super) const POOL_LINKS: u64 = 135;
/// `stepASecondAuditor` (SAU-0033): the step-A records made with a second auditor.
pub(super) const POOL_STEP_A_SECOND: u64 = 333;

/// `PqzCore.INLINE_MAX`, `INLINE_MAX_PQZH` (op 7 of a PQZH token), the `MAT` flag (`acc` in `accWords`).
const INLINE_MAX: u64 = 16;
const INLINE_MAX_PQZH: u64 = 10;
const MAT: u8 = 1;

/// `proveDiscloseSender`'s `legKeyRecords`: at most this many versions of the leg's owner, tried in order.
const LEG_KEYS_MAX: usize = 64;
/// The location fields every words command takes.
const LOC: &[&str] = &[
    "chainUid",
    "token",
    "block",
    "psid",
    "blobs",
    "keyRecord",
    "pqzVerifyMode",
];
/// An account's words and a debit's caller fields (the facade sets opTag, the id, `auditorOn`, `salt`, `p`, `sendCounter`).
const ACCT: &[&str] = &[
    "ua",
    "account",
    "pending",
    "accWords",
    "sendCounterWord",
    "keyVersion",
    "keyVersions",
];
const DEBIT: &[&str] = &[
    "chainId",
    "registry",
    "beneficiaryUA",
    "fee",
    "validUntilBlock",
    "shieldIn",
    "envelopeBinding",
];
/// An old entry's location.
const ENTRY: &[&str] = &["chainId", "entryRef", "fromUA", "sendCounter", "entryPtr"];
/// An auditor read's words (CTR-PQZ-0043): the token's slot 0, the entry's epoch, the auditor of that epoch at its slot, the
/// auditor's key version the entry's tail records.
const AUDITOR: &[&str] = &[
    "auditorMode",
    "entryAuditorEpoch",
    "auditorUASlot",
    "auditorUA",
    "keyVersion",
];
/// A pool payout's location for a reader without `nf` (PQP-0112; pqz-pool L3 Task 19), in the place of `fromUA`, `sendCounter` and
/// `entryAuditorEpoch`: the nullifier key of its `poolSpends` entry, the slot of that key's spend record and the word there.
const PAYOUT: &[&str] = &["nullifierKey", "spendSlot", "spendWord"];
/// The raw debits' header fields (feature `vectors`: the vector files give `T` and `p`).
#[cfg(feature = "vectors")]
const HEADER: &[&str] = &[
    "chainId",
    "token",
    "registry",
    "fromUA",
    "beneficiaryUA",
    "fee",
    "sendCounter",
    "p",
    "validUntilBlock",
    "shieldIn",
    "chainUid",
    "envelopeBinding",
];
const LEG: &[&str] = &["pk", "ua", "amount"];

/// The allow-list of `cmd`'s fields.
fn allowed(cmd: &str, field: &str) -> bool {
    let has = |l: &[&str]| l.contains(&field);
    let debit = |l: &[&str]| has(LOC) || has(ACCT) || has(DEBIT) || has(l);
    match cmd {
        "enc" => has(&["pks", "values"]),
        #[cfg(feature = "vectors")]
        "dec" => has(&["ct", "window"]),
        "proveRegister" => has(&["proofSystemId", "kind", "ua", "kemPk"]),
        "proveKeyRecord" => has(&["proofSystemId", "ua", "version"]),
        #[cfg(feature = "vectors")]
        "rawProveTransfer" => {
            has(HEADER)
                || has(&[
                    "proofSystemId",
                    "toUA",
                    "pkT",
                    "pkA",
                    "T",
                    "amount",
                    "memoHash",
                ])
        }
        #[cfg(feature = "vectors")]
        "rawProveBurn" => {
            has(HEADER) || has(&["proofSystemId", "amount", "recipient", "T", "memoHash"])
        }
        #[cfg(feature = "vectors")]
        "rawProveRefresh" => has(HEADER) || has(&["proofSystemId", "T", "memoHash"]),
        #[cfg(feature = "vectors")]
        "rawProveTransferMulti" => {
            has(HEADER) || has(&["proofSystemId", "legs", "pkA", "T", "mode", "memoHash"])
        }
        #[cfg(feature = "vectors")]
        "rawProveDiscloseSender" => has(&[
            "stmt",
            "fromUA",
            "sendCounter",
            "salt",
            "auditorOn",
            "M",
            "leg",
        ]),
        "proveDiscloseSender" => {
            has(LOC) || has(ENTRY) || has(&["registry", "leg", "legKeyRecords"])
        }
        #[cfg(feature = "vectors")]
        "rawProveDisclose" => field == "stmt",
        #[cfg(feature = "vectors")]
        "rawOpenMemo" => has(&["chainUid", "token", "fromUA", "sendCounter", "memo"]),
        "balance" => has(LOC) || has(ACCT) || field == "forOp7",
        "proveTransfer" => debit(&["toUA", "pkT", "pkA", "amount", "mode"]),
        "proveBurn" => debit(&["amount", "recipient"]),
        "proveRefresh" => debit(&[]),
        "proveTransferMulti" => debit(&["legs", "pkA", "mode"]),
        "auditRead" => has(LOC) || has(ENTRY) || has(&["ua", "leg"]) || has(AUDITOR) || has(PAYOUT),
        "proveDisclose" => {
            has(LOC)
                || has(ENTRY)
                || has(&["ua", "registry", "leg", "kind"])
                || has(AUDITOR)
                || has(PAYOUT)
        }
        "openMemo" => has(LOC) || has(ENTRY) || field == "memo",
        "pickDecoys" => has(&["candidates", "exclude", "count", "weights", "recipient"]),
        "provenOpen" => {
            has(LOC)
                || has(ACCT)
                || has(&["forOp7", "lastRecord", "auditorUA", "chainId", "registry"])
        }
        "provenAdd" => has(&["session", "blobs", "credits"]),
        "provenCancel" | "balanceProven" => field == "session",
        "proveTransferProven" => {
            field == "session" || has(DEBIT) || has(&["toUA", "pkT", "pkA", "amount", "mode"])
        }
        "proveTransferMultiProven" => {
            field == "session" || has(DEBIT) || has(&["legs", "pkA", "mode"])
        }
        "proveBurnProven" => field == "session" || has(DEBIT) || has(&["amount", "recipient"]),
        "proveRefreshProven" => field == "session" || has(DEBIT),
        // no handle (`check_proven`): no `keyRecord`, the quorum's key is `pk`, the member's record
        "checkProven" => {
            (has(LOC) && field != "keyRecord")
                || has(ACCT)
                || has(&[
                    "forOp7",
                    "lastRecord",
                    "auditorUA",
                    "chainId",
                    "registry",
                    "pk",
                    "own",
                    "credits",
                ])
        }
        _ => false,
    }
}

/// An object's fields, each on `list`, read by name and type.
struct Fields<'a>(&'a Map<String, Value>);

impl<'a> Fields<'a> {
    fn new(o: &'a Map<String, Value>, list: &[&str]) -> Result<Fields<'a>> {
        if o.keys().all(|k| list.contains(&k.as_str())) {
            Ok(Fields(o))
        } else {
            Err(Error::Argument)
        }
    }
    fn get(&self, k: &str) -> Result<&'a Value> {
        self.0.get(k).ok_or(Error::Argument)
    }
    fn has(&self, k: &str) -> bool {
        self.0.contains_key(k)
    }
    fn u64(&self, k: &str) -> Result<u64> {
        self.get(k)?.as_u64().ok_or(Error::Argument)
    }
    fn bytes(&self, k: &str) -> Result<Vec<u8>> {
        hex(self.get(k)?)
    }
    fn arr<const L: usize>(&self, k: &str) -> Result<[u8; L]> {
        self.bytes(k)?.try_into().map_err(|_| Error::Argument)
    }
    fn word(&self, k: &str) -> Result<Word> {
        self.arr(k)
    }
    fn opt_word(&self, k: &str) -> Result<Word> {
        if self.has(k) {
            self.word(k)
        } else {
            Ok([0; 32])
        }
    }
    fn list(&self, k: &str) -> Result<&'a Vec<Value>> {
        self.get(k)?.as_array().ok_or(Error::Argument)
    }
    /// An array of 32-byte words.
    fn words(&self, k: &str) -> Result<Vec<Word>> {
        self.list(k)?
            .iter()
            .map(|w| hex(w)?.try_into().map_err(|_| Error::Argument))
            .collect()
    }
    fn pk(&self, k: &str) -> Result<Vec<u8>> {
        pk(hex(self.get(k)?)?)
    }
    fn opt_pk(&self, k: &str) -> Result<Option<Vec<u8>>> {
        self.has(k).then(|| self.pk(k)).transpose()
    }
    #[cfg(feature = "vectors")]
    fn ct(&self, k: &str) -> Result<Vec<u8>> {
        let b = self.bytes(k)?;
        check_ct(&b).map_err(|_| Error::Argument)?;
        Ok(b)
    }
    #[cfg(feature = "vectors")]
    fn header(&self) -> Result<Header> {
        Ok(Header {
            chain_id: self.u64("chainId")?,
            token: self.arr("token")?,
            registry: self.arr("registry")?,
            from_ua: self.word("fromUA")?,
            beneficiary_ua: self.opt_word("beneficiaryUA")?,
            fee: self.u64("fee")?,
            send_counter: self.u64("sendCounter")?,
            p: self.u64("p")?,
            valid_until_block: self.u64("validUntilBlock")?,
            shield_in: self.u64("shieldIn")?,
            chain_uid: self.word("chainUid")?,
            envelope_binding: self.word("envelopeBinding")?,
        })
    }
    fn id(&self) -> Result<Word> {
        system(&self.word("proofSystemId")?)
    }
    /// An `R_REG` proof's `proofSystemId`: the build's PQZL id only (CTR-UA-0043, core-l0 CPZ-5); another, the PQZH id
    /// included, is `PqzSetMismatch`.
    fn reg_id(&self) -> Result<Word> {
        Some(self.id()?)
            .filter(|id| *id == PQZL_ID)
            .ok_or(Error::PqzSetMismatch)
    }
    /// The op 7 legs `{pk, ua, amount}`.
    fn legs(&self) -> Result<Vec<(Vec<u8>, Word, u64)>> {
        self.list("legs")?
            .iter()
            .map(|l| {
                let l = Fields::new(l.as_object().ok_or(Error::Argument)?, LEG)?;
                Ok((l.pk("pk")?, l.word("ua")?, l.u64("amount")?))
            })
            .collect()
    }
    /// Op 7's `mode`, no default.
    fn mode(&self) -> Result<Mode> {
        match self.get("mode")?.as_str() {
            Some("HASH") => Ok(Mode::Hash),
            Some("BUNDLE") => Ok(Mode::Bundle),
            _ => Err(Error::Argument),
        }
    }
}

fn hex(v: &Value) -> Result<Vec<u8>> {
    v.as_str().and_then(from_hex).ok_or(Error::Argument)
}

fn pk(b: Vec<u8>) -> Result<Vec<u8>> {
    check_pk(&b).map_err(|_| Error::Argument)?;
    Ok(b)
}

fn pk_ref(b: &[u8]) -> Result<&[u8; PK_BYTES]> {
    b.try_into().map_err(|_| Error::Argument)
}

/// Public stand-in key `x` of a sender's re-encryption ([`PqzKey::sender_enc`]): coefficient 0 is `x + 1`, every other zero
/// (canonical; never a registered key, which is uniform mod `q`; one equal to the leg's key makes the core refuse: `Argument`).
fn stand_in(x: usize) -> [u8; PK_BYTES] {
    let mut p = [0u8; PK_BYTES];
    if let Some(c) = p.get_mut(..8) {
        c.copy_from_slice(&(x as u64 + 1).to_be_bytes());
    }
    p
}

/// The debit header words a caller gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    chain_id: u64,
    token: [u8; 20],
    registry: [u8; 20],
    from_ua: Word,
    beneficiary_ua: Word,
    fee: u64,
    send_counter: u64,
    p: u64,
    valid_until_block: u64,
    shield_in: u64,
    chain_uid: Word,
    envelope_binding: Word,
}

fn addr(a: &[u8; 20]) -> Word {
    let mut w = [0u8; 32];
    w.iter_mut().skip(12).zip(a).for_each(|(o, b)| *o = *b);
    w
}

impl Header {
    /// `h` (opTag, id, auditorOn, `M` already set) with the given words.
    fn fill(&self, mut h: [Word; 20]) -> [Word; 20] {
        for (i, w) in [
            (H_CHAIN_ID, u64_word(self.chain_id)),
            (H_TOKEN, addr(&self.token)),
            (H_REGISTRY, addr(&self.registry)),
            (H_FROM, self.from_ua),
            (H_BENEFICIARY, self.beneficiary_ua),
            (H_FEE, u64_word(self.fee)),
            (H_SEND_COUNTER, u64_word(self.send_counter)),
            (H_P, u64_word(self.p)),
            (H_VALID_UNTIL, u64_word(self.valid_until_block)),
            (H_SHIELD_IN, u64_word(self.shield_in)),
            (H_CHAIN_UID, self.chain_uid),
            (H_ENVELOPE, self.envelope_binding),
        ] {
            if let Some(x) = h.get_mut(i) {
                *x = w;
            }
        }
        h
    }
}

/// Op 7's storage mode (`ZetherTypes.TransferMode`, a named request field with no default; owner 2026-11-06): `HASH`
/// (commit-reveal) keeps the sender memo, `memoHash = keccak256(salt ‖ sealedMemo ‖ ownTag)`; `BUNDLE` has no memo,
/// `memoHash = keccak256(ownTag)` (release 3h, `PqzCore._parseMulti`).
/// The token's `disclosureMode` decides which one a caller may use; the facade does not guess it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Hash,
    Bundle,
}

/// A relayed debit's `UAEnvelope` words as the transfer entry's calldata carries them (every field but `data`; uints and
/// addresses as ABI words).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqzEnvelope {
    pub from: Word,
    pub batch: Word,
    pub nonce: Word,
    pub valid_until: Word,
    pub mode: Word,
    pub relayer: Word,
    pub fee: Word,
    pub fee_recipient: Word,
}

/// The request's `envelopeBinding` of a relayed debit (`PqzLayer._uaEnvelopeBinding`): keccak256 of the tag
/// `SCAAS-PQZ-UA-ENVELOPE-V1`, `chainId`, `chainUid`, the token and the envelope's words, `relayer` and `feeRecipient` hashed
/// as 0 unless `mode` binds them (bits 1, 2: `MetaTxLib.canon`). A direct debit's binding is 0. T21 L44: the one copy (the
/// `pqz-read` binary reads it); T62a's rows pin it.
pub fn envelope_binding(
    chain_id: u64,
    chain_uid: &Word,
    token: &[u8; 20],
    e: &PqzEnvelope,
) -> Word {
    let keep = |bit: u8, w: &Word| if e.mode[31] & bit != 0 { *w } else { [0; 32] };
    let mut tok = [0u8; 32];
    tok[12..].copy_from_slice(token);
    crate::keccak256(
        &[
            crate::keccak256(b"SCAAS-PQZ-UA-ENVELOPE-V1"),
            u64_word(chain_id),
            *chain_uid,
            tok,
            e.from,
            e.batch,
            e.nonce,
            e.valid_until,
            e.mode,
            keep(1, &e.relayer),
            e.fee,
            keep(2, &e.fee_recipient),
        ]
        .concat(),
    )
}

/// A token's `pqzVerifyMode` (`PqzCore`: `PRECOMPILE` 0, `OFFCHAIN` 1) and, on `OFFCHAIN`, its `verifierFee` in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verification {
    Precompile,
    Offchain { verifier_fee: u64 },
}

/// The header's envelope word of a debit (`PqzCore._bindMode`), `mode` 0 for `Hash`, 1 for `Bundle`: relayed (`binding` ≠ 0)
/// `keccak256(abi.encode(binding, uint8(mode)))` on either verification; direct on `PRECOMPILE`
/// `keccak256(abi.encode(TAG_DIRECT_MODE, uint8(mode)))`; direct on `OFFCHAIN`
/// `keccak256(abi.encode(TAG_DIRECT_MODE_VF, uint8(mode), uint256(verifierFee)))`, at fee 0 too (round 3t). T21 L44: the one
/// copy (path (B) folds with it); T21 L77: the verification is named; `pqz/<set>/verifier_fee.json` `binding` pins it.
pub fn bind_mode(binding: &Word, mode: Mode, verification: Verification) -> Word {
    let m = u64_word(match mode {
        Mode::Hash => 0,
        Mode::Bundle => 1,
    });
    match verification {
        _ if *binding != [0; 32] => crate::keccak256(&[*binding, m].concat()),
        Verification::Precompile => {
            crate::keccak256(&[crate::keccak256(b"SCAAS-PQZ-DIRECT-MODE-V1"), m].concat())
        }
        Verification::Offchain { verifier_fee } => crate::keccak256(
            &[
                crate::keccak256(b"SCAAS-PQZ-DIRECT-MODE-VF-V1"),
                m,
                u64_word(verifier_fee),
            ]
            .concat(),
        ),
    }
}

/// An unwrap's envelope word (`WrappedPqzToken._envUnwrap`): `unwrapBinding = keccak256(abi.encode(TAG_UNWRAP, underlying,
/// minOut))`, relayed (`binding` ≠ 0) `keccak256(abi.encode(binding, unwrapBinding))`. The one copy (the proof path's NONE
/// header reads it too).
pub fn unwrap_envelope(binding: &Word, underlying: &[u8; 20], min_out: u64) -> Word {
    let w = crate::keccak256(
        &[
            crate::keccak256(b"SCAAS-PQZ-UNWRAP-V1"),
            addr(underlying),
            u64_word(min_out),
        ]
        .concat(),
    );
    if *binding == [0; 32] {
        w
    } else {
        crate::keccak256(&[*binding, w].concat())
    }
}

/// The auditor a payment names (ABS-0001): its UA, its key version (the one the statement's `pk_a` is) and the check flag. The
/// default, all 0, is what a debit without the auditor's copy signs, and a burn, a refresh and a pool deposit always.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NamedAuditor {
    pub ua: Word,
    pub key_version: u64,
    pub check: u8,
}

/// The typed `PqzAuth` message of a debit statement (`PqzCore.authDigest`; plan T16): `op` and the 20 header words by name,
/// `bodyHash = keccak256(stmt[640..])`, `proofHash = keccak256(proof)` (ARCH-POS-0033: signed after proving, the one signature
/// binds the proof the token hashes from calldata), then the payment's named `auditor` (ABS-0001); signed by the holder under
/// `zether-auth` in the token's domain (the header's chainId, token, chainUid). `Argument`: a statement shorter than its header,
/// an `op` other than 1, 2, 7, or an auditor named without its copy (the token's `AuditorForbidden`).
pub fn pqz_auth_message(
    op: u8,
    stmt: &[u8],
    proof: &[u8],
    auditor: &NamedAuditor,
) -> Result<Value> {
    if !matches!(op, 1 | 2 | 7) {
        return Err(Error::Argument);
    }
    auth_message(op, stmt, 640, proof, auditor)
}

/// The typed `PqzTaxAuth` message of a taxed statement (PTX-0032): [`pqz_auth_message`]'s fields, the rule block's twelve words by
/// name, the class, and `bodyHash` over the statement after header and block.
pub(crate) fn pqz_tax_auth_message(
    op: u8,
    stmt: &[u8],
    tax_class: u8,
    proof: &[u8],
    auditor: &NamedAuditor,
) -> Result<Value> {
    let head = 640 + pqz_ffi::stmt::tax::TAX_BLOCK_BYTES;
    let mut m = auth_message(op, stmt, head, proof, auditor)?;
    let words = stmt.get(640..head).ok_or(Error::Argument)?.as_chunks().0;
    let o = m.as_object_mut().ok_or(Error::InternalFault)?;
    for (i, (name, w)) in TAX_BLOCK_NAMES.iter().zip(words).enumerate() {
        let v = if (3..10).contains(&i) {
            crate::wallet::u256_to_dec(w)
        } else {
            to_hex(w)
        };
        o.insert((*name).into(), v.into());
    }
    o.insert("taxClass".into(), tax_class.into());
    Ok(m)
}

/// PTX-0001's block words, in order.
const TAX_BLOCK_NAMES: [&str; 12] = [
    "payee",
    "taxAccount",
    "feePayee",
    "taxRateLo",
    "taxFloor",
    "taxRateHi",
    "taxCap",
    "minAmt",
    "feeRateLo",
    "feeFloor",
    "payId",
    "envHash",
];

/// The header's words by name; `bodyHash` over the statement from byte `body_at`; the named `auditor`.
fn auth_message(
    op: u8,
    stmt: &[u8],
    body_at: usize,
    proof: &[u8],
    auditor: &NamedAuditor,
) -> Result<Value> {
    let body = stmt.get(body_at..).ok_or(Error::Argument)?;
    let words: Vec<Word> = stmt
        .get(..640)
        .ok_or(Error::Argument)?
        .as_chunks::<32>()
        .0
        .to_vec();
    let w = |i: usize| -> Word { words.get(i).copied().unwrap_or_default() };
    let n = |i: usize| crate::wallet::u256_to_dec(&w(i));
    let a = |i: usize| to_hex(w(i).get(12..).unwrap_or_default());
    let x = |i: usize| to_hex(&w(i));
    let auditor_on = w(14).iter().any(|b| *b != 0);
    if !auditor_on && *auditor != NamedAuditor::default() {
        return Err(Error::Argument);
    }
    Ok(
        json!({"op": op, "opTag": x(0), "psid": x(1), "chainId": n(2), "token": a(3), "registry": a(4), "from": x(5),
        "to": x(6), "beneficiary": x(7), "fee": n(8), "amount": n(9), "recipient": x(10), "sendCounter": n(11), "p": n(12),
        "validUntilBlock": n(13), "auditorOn": auditor_on, "shieldIn": n(15), "chainUid": x(16),
        "binding": x(17), "salt": n(18), "memoHash": x(19), "bodyHash": to_hex(&crate::keccak256(body)),
        "proofHash": to_hex(&crate::keccak256(proof)), "auditorUA": to_hex(&auditor.ua),
        "auditorKeyVersion": auditor.key_version.to_string(), "auditorCheck": auditor.check}),
    )
}

// ------------------------------------------------------------------------------------------------------------------------------
// Raw words → ciphertexts (spec no-decryption-oracle §4.3, §4.4): public data only, before any key use; every refusal `Argument`.
// ------------------------------------------------------------------------------------------------------------------------------

/// `n` bytes of a storage word from byte `at` counted from its low end (solc's packing).
fn lo(w: &Word, at: usize, n: usize) -> Result<&[u8]> {
    w.get(32 - at - n..32 - at).ok_or(Error::Argument)
}

pub(super) fn lo_u64(w: &Word, at: usize, n: usize) -> Result<u64> {
    Ok(lo(w, at, n)?
        .iter()
        .fold(0u64, |a, b| a << 8 | u64::from(*b)))
}

pub(super) fn lo_addr(w: &Word, at: usize) -> Result<[u8; 20]> {
    lo(w, at, 20)?.try_into().map_err(|_| Error::Argument)
}

/// Every byte of `w` above the low `used` bytes is zero (nothing else is packed there).
pub(super) fn only_low(w: &Word, used: usize) -> Result<()> {
    w.get(..32 - used)
        .filter(|h| h.iter().all(|b| *b == 0))
        .map(|_| ())
        .ok_or(Error::Argument)
}

/// The SSTORE2 codes of one request (`{address, code}`, each address once); [`Blobs::done`] refuses one that was not used.
struct Blobs(Vec<([u8; 20], Vec<u8>, bool)>);

impl Blobs {
    fn new(f: &Fields<'_>) -> Result<Blobs> {
        let mut v: Vec<([u8; 20], Vec<u8>, bool)> = Vec::new();
        for b in f.list("blobs")? {
            let b = Fields::new(b.as_object().ok_or(Error::Argument)?, &["address", "code"])?;
            let a: [u8; 20] = b.arr("address")?;
            if v.iter().any(|x| x.0 == a) {
                return Err(Error::Argument);
            }
            v.push((a, b.bytes("code")?, false));
        }
        Ok(Blobs(v))
    }
    /// The data of the SSTORE2 code at `a` (after its STOP byte).
    fn data(&mut self, a: &[u8; 20]) -> Result<&[u8]> {
        let b = self
            .0
            .iter_mut()
            .find(|x| x.0 == *a && *a != [0; 20])
            .ok_or(Error::Argument)?;
        b.2 = true;
        match b.1.split_first() {
            Some((0, d)) => Ok(d),
            _ => Err(Error::Argument),
        }
    }
    fn done(&self) -> Result<()> {
        if self.0.iter().all(|x| x.2) {
            Ok(())
        } else {
            Err(Error::Argument)
        }
    }
}

/// The registered PQZ key of the holder whose registry word `pqzKey[ua]` is `record` (`ptr ‖ proven ‖ added`): usable as the
/// token reads it (`PqzCore._usable`: proven, or the token's `pqzVerifyMode` is `OFFCHAIN`), its code `0x00 ‖ pk` of this
/// set's length (`PqzCore._keyPtr`). The caller compares it with the handle's key before any use.
fn registered_key(record: &Word, blobs: &mut Blobs, offchain: bool) -> Result<Vec<u8>> {
    only_low(record, 22)?;
    let (ptr, proven, added) = (
        lo_addr(record, 0)?,
        lo_u64(record, 20, 1)?,
        lo_u64(record, 21, 1)?,
    );
    if !(proven == 1 || proven == 0 && offchain) || added > 1 {
        return Err(Error::Argument);
    }
    pk(blobs.data(&ptr)?.to_vec())
}

/// The token's `pqzVerifyMode` as the caller read it from slot 0: `PRECOMPILE` 0 (also when absent), `OFFCHAIN` 1, else
/// `Argument`.
fn offchain(f: &Fields<'_>) -> Result<bool> {
    match f
        .has("pqzVerifyMode")
        .then(|| f.u64("pqzVerifyMode"))
        .transpose()?
    {
        None | Some(0) => Ok(false),
        Some(1) => Ok(true),
        _ => Err(Error::Argument),
    }
}

/// `u ‖ v` (64-bit lanes) of a stored entry: the packed `u` at byte `u_off`, `v` at `v_off` of the data (`PqzCt.loadBlob`); an
/// offset outside the data is refused (the contract would read zeros past the code).
pub(super) fn load(d: &[u8], u_off: usize, v_off: usize) -> Result<Vec<u8>> {
    let part = |o: usize, n: usize| d.get(o..o.checked_add(n)?).and_then(unpack);
    Ok([
        part(u_off, PKP).ok_or(Error::Argument)?,
        part(v_off, VP).ok_or(Error::Argument)?,
    ]
    .concat())
}

/// `c += x` lane-wise (`x` 64-bit lanes); the sums stay below 2^64 (at most `INLINE_MAX + 2` terms `< q < 2^54`).
fn add(c: &mut [u64], x: &[u8]) {
    c.iter_mut()
        .zip(x.as_chunks::<8>().0)
        .for_each(|(a, b)| *a += b.iter().fold(0u64, |s, y| s << 8 | u64::from(*y)));
}

/// `c += Trivial(digits(amount))`: `v[i] += Δ·digit_i` (`PqzCt.addTrivial`).
fn add_trivial(c: &mut [u64], amount: u64) {
    let delta = DELTA.unsigned_abs();
    c.iter_mut()
        .skip(PK_BYTES / 8)
        .take(16)
        .enumerate()
        .for_each(|(i, a)| *a += delta * ((amount >> (4 * i)) & 15));
}

/// The account struct `acct[ua][v]` (`PqzCore.Account`, slots 0..3 as pinned) and the UA's `sendCounter[ua]` word.
struct Acct {
    count: u64,
    rolled: u64,
    floor: u64,
    cleared: u64,
    acc_blob: [u8; 20],
    acc_u: usize,
    acc_v: usize,
    units: u64,
    flags: u8,
    send_counter: u64,
    acc_hash: Word,
    last_debit: u64,
}

/// The 4 slots of `acct[ua][v]` (3h): the counters, the `acc` reference, `lastDebit` (a `uint64`: path (A) does not use it, the
/// proof path does) and `accHash`.
fn acct(w: &[Word], counter: &Word) -> Result<Acct> {
    let [s0, s1, last_debit, s2] = w else {
        return Err(Error::Argument);
    };
    only_low(s1, 29)?;
    only_low(last_debit, 8)?;
    only_low(counter, 8)?;
    Ok(Acct {
        count: lo_u64(s0, 0, 8)?,
        rolled: lo_u64(s0, 8, 8)?,
        floor: lo_u64(s0, 16, 8)?,
        cleared: lo_u64(s0, 24, 8)?,
        acc_blob: lo_addr(s1, 0)?,
        acc_u: lo_u64(s1, 20, 2)? as usize,
        acc_v: lo_u64(s1, 22, 2)? as usize,
        units: lo_u64(s1, 24, 4)?,
        flags: lo_u64(s1, 28, 1)? as u8,
        send_counter: lo_u64(counter, 0, 8)?,
        acc_hash: *s2,
        last_debit: lo_u64(last_debit, 0, 8)?,
    })
}

/// Group 3g (KV-3, KV-8): the request's `keyVersion` and the registry's `pqzVersions[ua]` word `keyVersions` (`latest(64) ‖
/// current(64) ‖ listed(8)`): `current ≤ latest`, `listed` a bool, and `keyVersion ≤ current` (a version above current holds no
/// credited state, the contract's `KeyVersionUnknown`); whether `keyVersion` is stale (below `current`).
fn stale(f: &Fields<'_>) -> Result<bool> {
    let (v, w) = (f.u64("keyVersion")?, f.word("keyVersions")?);
    only_low(&w, 17)?;
    let (latest, current) = (lo_u64(&w, 0, 8)?, lo_u64(&w, 8, 8)?);
    if lo_u64(&w, 16, 1)? > 1 || current > latest || v > current {
        return Err(Error::Argument);
    }
    Ok(v < current)
}

/// The contract's `KeyReused` (group 3g KV-9, Codex #1): the keys a statement names are pairwise distinct, else `Argument`.
fn distinct(keys: &[&[u8]]) -> Result<()> {
    if keys
        .iter()
        .enumerate()
        .any(|(i, a)| keys.iter().skip(i + 1).any(|b| a == b))
    {
        return Err(Error::Argument);
    }
    Ok(())
}

/// `ua`'s own account from its raw words: the rebuilt `T` (`T = acc + Σ pending[rolled, p) + Trivial(shieldIn)`, reduced, as
/// `PqzCore._total` with `p ≥ rolled`), the `p` the facade chooses (CTR-PQZ-0006: `pendingCount` or the largest `p` the inline
/// window and `K_MAX` allow; never from the request), the UA's `sendCounter`, the version's registered key and whether the
/// version is stale ([`stale`]).
struct Own {
    t: Vec<u8>,
    p: u64,
    send_counter: u64,
    key: Vec<u8>,
    stale: bool,
}

/// [`Own`] of a request (`psid` first, then the words); `op7`: op 7 (its PQZH inline window); `debit`: a debit's
/// `Trivial(shieldIn)` term.
fn own(f: &Fields<'_>, op7: bool, debit: bool) -> Result<(Word, Own)> {
    let id = system(&f.word("psid")?)?;
    let shield_in = if debit { f.u64("shieldIn")? } else { 0 };
    let mut blobs = Blobs::new(f)?;
    let key = registered_key(&f.word("keyRecord")?, &mut blobs, offchain(f)?)?;
    let stale = stale(f)?;
    let a = acct(&f.words("account")?, &f.word("sendCounterWord")?)?;
    let acc_words = f.words("accWords")?;
    let pending: Vec<(u64, Word)> = f
        .list("pending")?
        .iter()
        .map(|e| {
            let e = Fields::new(e.as_object().ok_or(Error::Argument)?, &["index", "word"])?;
            Ok((e.u64("index")?, e.word("word")?))
        })
        .collect::<Result<_>>()?;
    if !(a.cleared <= a.floor && a.floor <= a.rolled && a.rolled <= a.count) {
        return Err(Error::Argument);
    }
    // unitsOf(T) = accUnits + 1 + (p − rolled) ≤ K_MAX
    let room = (K_MAX as u64)
        .checked_sub(a.units + 1)
        .ok_or(Error::Argument)?;
    let inline = if op7 && id == PQZH_ID {
        INLINE_MAX_PQZH
    } else {
        INLINE_MAX
    };
    let p = a.count.min(a.rolled.saturating_add(inline.min(room)));
    let mut c = vec![0u64; CT_BYTES / 8];
    if a.flags & MAT != 0 {
        // the slots hold not(stream word); the stream (CTP bytes) hashes to accHash
        if acc_words.len() != ACC_WORDS {
            return Err(Error::Argument);
        }
        let stream: Vec<u8> = acc_words
            .iter()
            .flat_map(|w| w.map(|b| !b))
            .take(CTP)
            .collect();
        if crate::keccak256(&stream) != a.acc_hash {
            return Err(Error::Argument);
        }
        add(&mut c, &unpack(&stream).ok_or(Error::Argument)?);
    } else if !acc_words.is_empty() {
        return Err(Error::Argument);
    } else if a.acc_blob != [0; 20] {
        add(&mut c, &load(blobs.data(&a.acc_blob)?, a.acc_u, a.acc_v)?);
    }
    // the window [rolled, p), selected by index only: exactly those, in order
    if pending.len() as u64 != p - a.rolled {
        return Err(Error::Argument);
    }
    for (k, (i, e)) in pending.iter().enumerate() {
        if *i != a.rolled + k as u64 || *e == [0; 32] {
            return Err(Error::Argument);
        }
        // `vOff == 0`: a TRIVIAL entry, its amount the low 64 bits of the blob field (never `blob == 0`)
        let v_off = lo_u64(e, 8, 2)? as usize;
        if v_off == 0 {
            add_trivial(&mut c, lo_u64(e, 12, 8)?);
        } else {
            add(
                &mut c,
                &load(
                    blobs.data(&lo_addr(e, 12)?)?,
                    lo_u64(e, 10, 2)? as usize,
                    v_off,
                )?,
            );
        }
    }
    add_trivial(&mut c, shield_in);
    blobs.done()?;
    let t = c.iter().flat_map(|x| (x % Q).to_be_bytes()).collect();
    Ok((
        id,
        Own {
            t,
            p,
            send_counter: a.send_counter,
            key,
            stale,
        },
    ))
}

/// An old entry, located by its sender's `fromUA` and `sendCounter` (the request's `entryRef` must recompute from them, and from
/// the origin the blob holds, PFS-0003):
/// `R` of its op blob (3h: the data before `P(v_f)` and the tail, [`super::pqz_path::tail`]) and the blob's shape `(G, M,
/// auditorOn)`.
struct Entry {
    r: Vec<u8>,
    g: usize,
    m: usize,
    aud: bool,
    entry_ref: Word,
    /// The auditor's key version the tail records (its last `kv`), with the copies on.
    kv_a: Option<u64>,
    /// A pool payout's: the epoch of its auditor copy, from its spend record.
    epoch: Option<u64>,
}

/// The blob and the auditor epoch of a pool payout, from its spend record's first word (`outBlob ‖ auditorEpoch ‖ w`) at
/// `nullifierKey`'s own slot; `w` is 0 beside a blob.
fn payout(f: &Fields<'_>) -> Result<(Word, u64)> {
    payout_at(
        &f.word("nullifierKey")?,
        &f.word("spendSlot")?,
        &f.word("spendWord")?,
    )
}

fn payout_at(key: &Word, slot: &Word, w: &Word) -> Result<(Word, u64)> {
    only_low(w, 24)?;
    if *slot != pool_slot(key, POOL_SPENDS) {
        return Err(Error::Argument);
    }
    Ok((addr(&lo_addr(w, 0)?), lo_u64(w, 20, 4)?))
}

fn entry(f: &Fields<'_>, blobs: &mut Blobs) -> Result<Entry> {
    if PAYOUT.iter().any(|x| f.has(x)) {
        if ["fromUA", "sendCounter", "entryAuditorEpoch"]
            .iter()
            .any(|x| f.has(x))
        {
            return Err(Error::Argument);
        }
        // a pool payout is read by the registry's key on a `PRECOMPILE` token: on an `OFFCHAIN` one no precompile admitted the
        // ciphertext (ARCH-POS-0013), by the caller's word or by the token's own slot 0. The one read there is an `auditRead` under
        // the token's own key where it has no opening, whose holder accepted what that exposes (CTR-PQZ-0037, PQP-0035);
        // `audit::of_registry` keeps the registry's key from it
        let m = TokenModes::of(&f.opt_word("auditorMode")?)?;
        let own = m.own_without_opening() && offchain(f)? && !f.has("kind");
        if !own && (offchain(f)? || m.offchain) {
            return Err(Error::Argument);
        }
        let (ptr, epoch) = payout(f)?;
        if f.word("entryPtr")? != ptr {
            return Err(Error::Argument);
        }
        // the pages name no `entryRef`: the blob's nullifier gives it, the one of this spend's key and of the caller's word
        let (chain_uid, token) = (f.word("chainUid")?, f.arr("token")?);
        let key = f.word("nullifierKey")?;
        let said = f.has("entryRef").then(|| f.word("entryRef")).transpose()?;
        let mut e = entry_at(&ptr, blobs, |o| {
            let er = paid_ref(o, &key, &chain_uid, &token)?;
            said.is_none_or(|x| x == er).then_some(er)
        })?;
        e.epoch = Some(epoch);
        return Ok(e);
    }
    let (chain_uid, token) = (f.word("chainUid")?, f.arr("token")?);
    let of = Origin::Balance {
        from_ua: f.word("fromUA")?,
        send_counter: f.u64("sendCounter")?,
    };
    let er = of.entry_ref(f.u64("chainId")?, &chain_uid, &token);
    if er != f.word("entryRef")? {
        return Err(Error::Argument);
    }
    entry_at(&f.word("entryPtr")?, blobs, |o| (*o == of).then_some(er))
}

/// The reference of the pool payout of `o`, the spend whose nullifier's key is `key`; `None` for another origin.
fn paid_ref(o: &Origin, key: &Word, chain_uid: &Word, token: &[u8; 20]) -> Option<Word> {
    let Origin::Pool { nullifier } = o else {
        return None;
    };
    let nf: Vec<u8> = nullifier.iter().flat_map(|w| w.to_be_bytes()).collect();
    (crate::keccak256(&nf) == *key).then(|| pool_entry_ref(chain_uid, token, nullifier))
}

/// The entry of the blob at `ptr`, `entry_ref` its reference from the blob's origin; `None`: the blob is another payment's.
fn entry_at(
    ptr: &Word,
    blobs: &mut Blobs,
    entry_ref: impl FnOnce(&Origin) -> Option<Word>,
) -> Result<Entry> {
    // PFS-0011, PFS-0015: four versions above the address, then the flag of the public fee
    only_low(ptr, 29)?;
    if lo_u64(ptr, 28, 1)? > 1 {
        return Err(Error::Argument);
    }
    let d = blobs.data(&lo_addr(ptr, 0)?)?;
    let t = super::pqz_path::tail(d)?;
    let er = t.origin.as_ref().and_then(entry_ref);
    entry_of(d, t.r_len, &t, er.ok_or(Error::Argument)?)
}

/// The entry of the op blob's data `d` whose `R` is `r_len` long and whose tail is `t`.
fn entry_of(d: &[u8], r_len: usize, t: &super::pqz_path::Tail, entry_ref: Word) -> Result<Entry> {
    let r = d.get(..r_len).ok_or(Error::Argument)?.to_vec();
    // `PqzCore._bundleShape`, exactly one fit (Fable P3-6)
    let (g, m, aud) = super::pqz_path::bundle_shape(r.len(), PKP, VP)?;
    let kv_a = if aud {
        Some(*t.kv.last().ok_or(Error::Argument)?)
    } else {
        None
    };
    Ok(Entry {
        r,
        g,
        m,
        aud,
        entry_ref,
        kv_a,
        epoch: None,
    })
}

impl Entry {
    fn leg_at(&self, j: usize) -> usize {
        16 + PKP * self.g + (32 + VP * (1 + self.aud as usize)) * j
    }
    /// `UA_j` of leg `j`.
    fn owner(&self, j: usize) -> Result<Word> {
        let end = self.leg_at(j + 1);
        self.r
            .get(end - 32..end)
            .and_then(|w| w.try_into().ok())
            .ok_or(Error::Argument)
    }
    /// Leg `j` as a ciphertext (`PqzCore._legOf`): `u_{g(j)} ‖ v_j`, or the auditor copy `v_{a,j}`; canonical.
    fn ct(&self, j: usize, auditor: bool) -> Result<Vec<u8>> {
        if j >= self.m || (auditor && !self.aud) {
            return Err(Error::Argument);
        }
        let u_off = 16 + PKP * (j / legs_per_group(self.aud));
        let leg = self.leg_at(j);
        let ct = load(&self.r, u_off, if auditor { leg + VP } else { leg })?;
        if coeffs_ok(&ct) {
            Ok(ct)
        } else {
            Err(Error::Argument)
        }
    }
}

/// The top byte of a token's raw slot 0, `pqzProofCarry` (CTR-PQZ-0082), as the contract can have written it: `PROOF` 0, or
/// `HASH` 1 on an `OFFCHAIN` token only; `Argument` otherwise. No read here depends on which it is.
fn proof_carry(slot0: &Word) -> Result<()> {
    match (lo_u64(slot0, 31, 1)?, lo_u64(slot0, 22, 1)?) {
        (0, _) | (1, 1) => Ok(()),
        _ => Err(Error::Argument),
    }
}

/// What a token's raw slot 0 says of its keys (CTR-PQZ-0037): `pqzVerifyMode` is `OFFCHAIN`, the key's scope is the token
/// (`pqzOwnKey`), credits carry a sealed opening (`pqzOpening`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TokenModes {
    pub(crate) offchain: bool,
    pub(crate) own_key: bool,
    pub(crate) opening: bool,
}

impl TokenModes {
    /// `Argument`: one of the three is neither 0 nor 1, or [`proof_carry`] refuses the word.
    pub(crate) fn of(slot0: &Word) -> Result<Self> {
        proof_carry(slot0)?;
        let flag = |at| match lo_u64(slot0, at, 1)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Argument),
        };
        Ok(Self {
            offchain: flag(22)?,
            own_key: flag(24)?,
            opening: flag(25)?,
        })
    }

    /// The token's key class; `Argument` for a combination no token has (CTR-PQZ-0037).
    pub(crate) fn class(&self) -> Result<TokenKeyClass> {
        match (self.offchain, self.own_key, self.opening) {
            (false, false, false) => Ok(TokenKeyClass::Registry),
            (true, false, true) => Ok(TokenKeyClass::OffchainShared),
            (true, true, opening) => Ok(TokenKeyClass::OffchainToken { opening }),
            _ => Err(Error::Argument),
        }
    }

    /// A token with its own key and no opening (CTR-PQZ-0037), whose key exists on its holder's acceptance alone.
    pub(crate) fn own_without_opening(&self) -> bool {
        self.offchain && self.own_key && !self.opening
    }
}

/// The auditor of the entry `e` (CTR-PQZ-0043, set-auditor spec §9) from raw words: `auditorMode` (slot 0, its top byte
/// as [`proof_carry`] takes it, the mode not NONE; review I1: `pqzVerifyMode`, `proofStore`, `pqzOwnKey` and `pqzOpening` are read past),
/// `entryAuditorEpoch` (the word of `entryAuditorMeta[entryRef]`, 0 when absent; ABS-0008: `epoch(32) ‖ auditorCheck(8) ‖
/// shared(8)`, `shared` set exactly on a token with `auditorList`, so an entry of a listed auditor is refused here) with an
/// epoch at most the token's `auditorEpoch`, then
/// `auditorUA` read at `auditorUASlot`, which must be that epoch's slot (7 for the current epoch, `auditorUAs[epoch]` at 25
/// otherwise), and `keyVersion` the auditor's version in the entry's tail (`kv_a`). Public data: no key is used.
fn auditor(f: &Fields<'_>, e: &Entry) -> Result<Word> {
    if Some(f.u64("keyVersion")?) != e.kv_a {
        return Err(Error::Argument);
    }
    match e.epoch {
        // before any secret: the auditor of the payout's own epoch, for two auditors can hold equal key versions (PQP-0112)
        Some(at) => auditor_at(f, at),
        None => entry_auditor(f),
    }
}

/// [`auditor`]'s words without the key version: `auditorMode`, `entryAuditorEpoch`, `auditorUASlot`, `auditorUA`, checked the
/// same way. The proven path (no-oracle §4.14.4) resolves each audited credit's and the own debit's auditor by it (Fable C1).
fn entry_auditor(f: &Fields<'_>) -> Result<Word> {
    let ew = f.word("entryAuditorEpoch")?;
    only_low(&ew, 6)?;
    if lo_u64(&ew, 4, 1)? > 2 || lo_u64(&ew, 5, 1)? != lo_u64(&f.word("auditorMode")?, 30, 1)? {
        return Err(Error::Argument);
    }
    auditor_at(f, lo_u64(&ew, 0, 4)?)
}

/// The shared auditor of epoch `at`; a pool payout's on every token (ABS-0009).
fn auditor_at(f: &Fields<'_>, at: u64) -> Result<Word> {
    if f.word("auditorUASlot")? != auditor_slot(&f.word("auditorMode")?, at)? {
        return Err(Error::Argument);
    }
    f.word("auditorUA")
}

/// Where the token keeps the auditor of epoch `at`, by its slot 0 word `w` ([`proof_carry`]).
pub(super) fn auditor_slot(w: &Word, at: u64) -> Result<Word> {
    proof_carry(w)?;
    if !matches!(lo_u64(w, 21, 1)?, 1 | 2) {
        return Err(Error::Argument);
    }
    let current = lo_u64(w, 26, 4)?;
    if at > current {
        return Err(Error::Argument);
    }
    Ok(if at == current {
        slot_add(&PQZ_ROOT, 7)
    } else {
        crate::keccak256(&[u64_word(at), slot_add(&PQZ_ROOT, 25)].concat())
    })
}

/// A pool payout's one leg as the token reads it for a disclosure (`PqzCore.disclosureBuffer`; pqz-pool L3 Task 21), from raw
/// words: whose it is, never who asks. Public data, no key.
pub(super) struct PaidLeg {
    pub(super) receiver: Word,
    /// The auditor of the payout's epoch, where the blob has its copies.
    pub(super) auditor: Option<Word>,
    /// The token carries openings (`pqzOpening`).
    pub(super) opening: bool,
    /// The scope of the PQZ keys the token reads (1 `registry`, 2 `offchain-shared`, 3 `offchain-token`).
    pub(super) scope: u8,
    e: Entry,
}

impl PaidLeg {
    /// The payout's reference, from its blob's nullifier.
    pub(super) fn entry_ref(&self) -> &Word {
        &self.e.entry_ref
    }
}

impl PaidLeg {
    /// `key`, `slot` and `word`: the nullifier key, the slot of its spend record and the word there; `code` the SSTORE2 code read
    /// at that word's pointer, whose origin must be the nullifier of `key`; `mode` the token's slot 0; `at` and `auditor` the
    /// auditor's slot and UA, read only with the copies.
    pub(super) fn of(
        (chain_uid, token): (&Word, &[u8; 20]),
        [key, slot, word]: [&Word; 3],
        code: &[u8],
        mode: &Word,
        [at, auditor]: [&Word; 2],
    ) -> Result<PaidLeg> {
        let (ptr, epoch) = payout_at(key, slot, word)?;
        let d = match code.split_first() {
            Some((0, d)) if ptr != [0; 32] => d,
            _ => return Err(Error::Argument),
        };
        let TokenModes {
            offchain,
            own_key,
            opening,
        } = TokenModes::of(mode)?;
        let t = super::pqz_path::tail(d)?;
        let of = |o| paid_ref(o, key, chain_uid, token);
        let er = t.origin.as_ref().and_then(of).ok_or(Error::Argument)?;
        // `PqzCore.rOf`: an opening token keeps `P(u_f)` and one opening per reader beside `P(v_f)`
        let more = if opening {
            PKP + t.kv.len() * crate::pqz3k::OPENING
        } else {
            0
        };
        let r_len = t.r_len.checked_sub(more).ok_or(Error::Argument)?;
        let e = entry_of(d, r_len, &t, er)?;
        if e.m != 1 {
            return Err(Error::Argument);
        }
        if e.aud && *at != auditor_slot(mode, epoch)? {
            return Err(Error::Argument);
        }
        Ok(PaidLeg {
            receiver: e.owner(0)?,
            auditor: e.aud.then_some(*auditor),
            opening,
            scope: match (offchain, own_key) {
                (false, _) => 1,
                (true, false) => 2,
                (true, true) => 3,
            },
            e,
        })
    }

    /// `(op, statement)` of the leg's disclosure of `amount` under `kind` (`OpeningKind`) against the key `pk` of its owner, `at` the
    /// statement's chain id, chain UID, token, registry and entry reference. `PqzSetMismatch` for an `id` the token's proof system
    /// is not.
    pub(super) fn disclosure(
        &self,
        id: &Word,
        at: [Word; 5],
        amount: u64,
        kind: u8,
        pk: &[u8],
    ) -> Result<(u8, Vec<u8>)> {
        let form = match kind {
            0 => Form::DiscloseSender,
            1 => Form::DiscloseReceiver,
            2 => Form::DiscloseAuditor,
            _ => return Err(Error::Argument),
        };
        if self.opening != (*id == PQZL_SPLIT_ID) {
            return Err(Error::PqzSetMismatch);
        }
        if !self.opening {
            system(id)?;
        }
        let mut words = Disclose::words(form, id);
        for (w, x) in words
            .iter_mut()
            .skip(2)
            .zip(at.into_iter().chain([u64_word(amount)]))
        {
            *w = x;
        }
        let ct = self.e.ct(0, kind == 2)?;
        let (u, v) = ct.split_at_checked(PK_BYTES).ok_or(Error::Argument)?;
        let stmt = Stmt::Disclose(Disclose {
            form,
            words,
            pk: pk_ref(pk)?,
            u,
            v,
        });
        Ok((form.op(), stmt.encode().map_err(|_| Error::Argument)?))
    }
}

/// The first slot of the record `key` in the pool's mapping `map` (`PqzPoolStore.Layout`).
pub(super) fn pool_slot(key: &Word, map: u64) -> Word {
    crate::keccak256(&[*key, slot_add(&POOL_ROOT, map)].concat())
}

/// `root + n` (mod 2^256), big-endian: a namespace slot.
fn slot_add(root: &Word, n: u64) -> Word {
    let mut o = *root;
    let mut carry = u128::from(n);
    for b in o.iter_mut().rev() {
        let t = u128::from(*b) + (carry & 0xff);
        *b = t as u8;
        carry = (carry >> 8) + (t >> 8);
    }
    o
}

/// Op 1's `memoHash`: per the request's `mode` (T15k), or (feature `vectors`, the raw debits) the vector file's word.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Memo {
    Mode(Mode),
    #[cfg(feature = "vectors")]
    Given(Word),
}

/// The op 4 / op 5 statement words of an old entry (CTR-PQZ-0014, `PqzCore._discHead`): opTag, the id, `chainId`, `chainUid`,
/// `token`, `registry`, `entryRef`; the amount (word 7) and the kind word (word 8) are the caller's to fill.
fn disc_words(
    f: &Fields<'_>,
    form: Form,
    id: &Word,
    entry_ref: &Word,
) -> Result<[Word; DISC_WORDS]> {
    let mut words = Disclose::words(form, id);
    for (i, w) in [
        (2, u64_word(f.u64("chainId")?)),
        (3, f.word("chainUid")?),
        (4, addr(&f.arr("token")?)),
        (5, addr(&f.arr("registry")?)),
        (6, *entry_ref),
    ] {
        *words.get_mut(i).ok_or(Error::Argument)? = w;
    }
    Ok(words)
}

name_alone!(Req);

/// The typed request of a command: its amounts are in no `Debug`.
#[derive(Clone, PartialEq, Eq)]
enum Req {
    Enc {
        pks: Vec<Vec<u8>>,
        values: Vec<u64>,
    },
    #[cfg(feature = "vectors")]
    Dec {
        ct: Vec<u8>,
        window: usize,
    },
    Register {
        id: Word,
        kind: u16,
        ua: Word,
        kem_pk: Option<Vec<u8>>,
    },
    KeyRecord {
        id: Word,
        ua: Word,
        version: u64,
    },
    Balance {
        t: Vec<u8>,
        p: u64,
        send_counter: u64,
    },
    Transfer {
        id: Word,
        h: Header,
        to_ua: Word,
        pk_t: Vec<u8>,
        pk_a: Option<Vec<u8>>,
        t: Vec<u8>,
        amount: u64,
        memo: Memo,
    },
    /// `memo_hash`: `None` the 3h word `keccak256(ownTag)` (no-oracle spec §4.14.5), `Some` the vector file's (feature `vectors`)
    Burn {
        id: Word,
        h: Header,
        amount: u64,
        recipient: Word,
        t: Vec<u8>,
        memo_hash: Option<Word>,
    },
    Refresh {
        id: Word,
        h: Header,
        t: Vec<u8>,
        memo_hash: Option<Word>,
    },
    /// `memo_hash`: `None` the 3h word `keccak256(memo ‖ ownTag)`, `Some` the vector file's (feature `vectors`)
    Multi {
        id: Word,
        h: Header,
        legs: Vec<(Vec<u8>, Word, u64)>,
        pk_a: Option<Vec<u8>>,
        t: Vec<u8>,
        mode: Mode,
        memo_hash: Option<Word>,
    },
    #[cfg(feature = "vectors")]
    DiscloseSender {
        stmt: Vec<u8>,
        from_ua: Word,
        send_counter: u64,
        salt: [u8; 16],
        aud: bool,
        multi: Option<(usize, usize)>,
    },
    /// Op 4 of leg `j` of the sender's own entry (`proveDiscloseSender`): the statement's words (the amount filled from the
    /// entry), the leg owner's registered keys (its versions, tried in order), the leg rebuilt from the op blob, the blob's salt
    /// and shape `(auditorOn, M)`.
    SenderLeg {
        words: [Word; DISC_WORDS],
        pk_ts: Vec<Vec<u8>>,
        ct: Vec<u8>,
        from_ua: Word,
        send_counter: u64,
        salt: [u8; 16],
        aud: bool,
        m: usize,
        j: usize,
    },
    #[cfg(feature = "vectors")]
    Disclose {
        stmt: Vec<u8>,
    },
    /// A rebuilt leg: `auditRead` (`form` `None`) or `proveDisclose` (op 5 `words`, the amount filled after decryption).
    Leg {
        form: Option<Form>,
        words: [Word; DISC_WORDS],
        ct: Vec<u8>,
        window: usize,
    },
    /// `pickDecoys` (T15n): op 7's decoys from the reading layer's candidates; no key.
    PickDecoys(super::decoys::Request),
    /// `expect`: the entry's `(auditorOn, UA_j)` the opened memo must name (`None` only for the raw form).
    OpenMemo {
        chain_uid: Word,
        token: [u8; 20],
        from_ua: Word,
        send_counter: u64,
        memo: Vec<u8>,
        expect: Option<(bool, Vec<Word>)>,
    },
    /// Path (B) (no-oracle spec §4.14.2): the session's commands.
    ProvenOpen(Box<proven::Open>),
    ProvenAdd {
        session: [u8; 16],
        blobs: proven::Codes,
        credits: Vec<proven::Credit>,
    },
    ProvenCancel([u8; 16]),
    BalanceProven([u8; 16]),
    ProvenDebit {
        session: [u8; 16],
        args: Box<proven::DebitArgs>,
    },
}

/// A words debit's header: the caller's fields, `p` and `sendCounter` from the account.
fn own_header(f: &Fields<'_>, o: &Own) -> Result<Header> {
    Ok(Header {
        chain_id: f.u64("chainId")?,
        token: f.arr("token")?,
        registry: f.arr("registry")?,
        from_ua: f.word("ua")?,
        beneficiary_ua: f.opt_word("beneficiaryUA")?,
        fee: f.u64("fee")?,
        send_counter: o.send_counter,
        p: o.p,
        valid_until_block: f.u64("validUntilBlock")?,
        shield_in: f.u64("shieldIn")?,
        chain_uid: f.word("chainUid")?,
        envelope_binding: f.word("envelopeBinding")?,
    })
}

/// The typed request and, for a words command, the registered key the handle must hold (checked before any key use).
fn req(cmd: &str, f: &Fields<'_>) -> Result<(Req, Option<Vec<u8>>)> {
    let debit = |op7: bool| -> Result<(Word, Own, Header)> {
        let (id, o) = own(f, op7, true)?;
        let h = own_header(f, &o)?;
        Ok((id, o, h))
    };
    Ok(match cmd {
        "pickDecoys" => (
            Req::PickDecoys(super::decoys::Request::from_map(f.0)?),
            None,
        ),
        "provenOpen" => {
            let (o, key) = proven::open(f)?;
            (Req::ProvenOpen(Box::new(o)), Some(key))
        }
        "provenAdd" => {
            let (blobs, credits) = proven::credits(f)?;
            (
                Req::ProvenAdd {
                    session: f.arr("session")?,
                    blobs,
                    credits,
                },
                None,
            )
        }
        "provenCancel" => (Req::ProvenCancel(f.arr("session")?), None),
        "balanceProven" => (Req::BalanceProven(f.arr("session")?), None),
        "proveTransferProven"
        | "proveTransferMultiProven"
        | "proveBurnProven"
        | "proveRefreshProven" => (
            Req::ProvenDebit {
                session: f.arr("session")?,
                args: Box::new(proven::debit_args(cmd, f)?),
            },
            None,
        ),
        "enc" => {
            let pks = f
                .list("pks")?
                .iter()
                .map(|p| pk(hex(p)?))
                .collect::<Result<_>>()?;
            let values = f
                .list("values")?
                .iter()
                .map(|v| v.as_u64().ok_or(Error::Argument));
            (
                Req::Enc {
                    pks,
                    values: values.collect::<Result<_>>()?,
                },
                None,
            )
        }
        #[cfg(feature = "vectors")]
        "dec" => {
            let window = if f.has("window") { f.u64("window")? } else { 0 };
            (
                Req::Dec {
                    ct: f.ct("ct")?,
                    window: usize::try_from(window)
                        .ok()
                        .filter(|w| *w < 4)
                        .ok_or(Error::Argument)?,
                },
                None,
            )
        }
        "proveRegister" => (
            Req::Register {
                id: f.reg_id()?,
                kind: u16::try_from(f.u64("kind")?).map_err(|_| Error::Argument)?,
                ua: f.word("ua")?,
                kem_pk: f.has("kemPk").then(|| f.bytes("kemPk")).transpose()?,
            },
            None,
        ),
        "proveKeyRecord" => (
            Req::KeyRecord {
                id: f.reg_id()?,
                ua: f.word("ua")?,
                version: f.u64("version")?,
            },
            None,
        ),
        #[cfg(feature = "vectors")]
        "rawProveTransfer" => (
            Req::Transfer {
                id: f.id()?,
                h: f.header()?,
                to_ua: f.word("toUA")?,
                pk_t: f.pk("pkT")?,
                pk_a: f.opt_pk("pkA")?,
                t: f.ct("T")?,
                amount: f.u64("amount")?,
                memo: Memo::Given(f.word("memoHash")?),
            },
            None,
        ),
        #[cfg(feature = "vectors")]
        "rawProveBurn" => (
            Req::Burn {
                id: f.id()?,
                h: f.header()?,
                amount: f.u64("amount")?,
                recipient: f.word("recipient")?,
                t: f.ct("T")?,
                memo_hash: Some(f.word("memoHash")?),
            },
            None,
        ),
        #[cfg(feature = "vectors")]
        "rawProveRefresh" => (
            Req::Refresh {
                id: f.id()?,
                h: f.header()?,
                t: f.ct("T")?,
                memo_hash: Some(f.word("memoHash")?),
            },
            None,
        ),
        #[cfg(feature = "vectors")]
        "rawProveTransferMulti" => (
            Req::Multi {
                id: f.id()?,
                h: f.header()?,
                legs: f.legs()?,
                pk_a: f.opt_pk("pkA")?,
                t: f.ct("T")?,
                mode: f.mode()?,
                memo_hash: Some(f.word("memoHash")?),
            },
            None,
        ),
        #[cfg(feature = "vectors")]
        "rawProveDiscloseSender" => {
            let multi = match (f.has("M"), f.has("leg")) {
                (false, false) => None,
                (true, true) => Some((
                    usize::try_from(f.u64("M")?).map_err(|_| Error::Argument)?,
                    usize::try_from(f.u64("leg")?).map_err(|_| Error::Argument)?,
                )),
                _ => return Err(Error::Argument),
            };
            (
                Req::DiscloseSender {
                    stmt: f.bytes("stmt")?,
                    from_ua: f.word("fromUA")?,
                    send_counter: f.u64("sendCounter")?,
                    salt: f.arr("salt")?,
                    aud: f.get("auditorOn")?.as_bool().ok_or(Error::Argument)?,
                    multi,
                },
                None,
            )
        }
        #[cfg(feature = "vectors")]
        "rawProveDisclose" => (
            Req::Disclose {
                stmt: f.bytes("stmt")?,
            },
            None,
        ),
        #[cfg(feature = "vectors")]
        "rawOpenMemo" => (
            Req::OpenMemo {
                chain_uid: f.word("chainUid")?,
                token: f.arr("token")?,
                from_ua: f.word("fromUA")?,
                send_counter: f.u64("sendCounter")?,
                memo: f.bytes("memo")?,
                expect: None,
            },
            None,
        ),
        "balance" => {
            // `forOp7`: the `p` (and value) an op 7 would use (`INLINE_MAX_PQZH` on a PQZH token), else op 1 / op 2's
            system(&f.word("psid")?)?;
            let op7 = f.get("forOp7")?.as_bool().ok_or(Error::Argument)?;
            let (_, o) = own(f, op7, false)?;
            (
                Req::Balance {
                    t: o.t,
                    p: o.p,
                    send_counter: o.send_counter,
                },
                Some(o.key),
            )
        }
        "proveTransfer" => {
            let (id, o, h) = debit(false)?;
            // KV-8 / KV-9: a stale version only migrates to its own UA; the current one never pays itself (`SelfTransfer`)
            if o.stale != (f.word("toUA")? == h.from_ua) {
                return Err(Error::Argument);
            }
            let (pk_t, pk_a) = (f.pk("pkT")?, f.opt_pk("pkA")?);
            distinct(
                &[Some(&o.key[..]), Some(&pk_t[..]), pk_a.as_deref()]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>(),
            )?;
            let r = Req::Transfer {
                id,
                h,
                to_ua: f.word("toUA")?,
                pk_t,
                pk_a,
                t: o.t,
                amount: f.u64("amount")?,
                memo: Memo::Mode(f.mode()?),
            };
            (r, Some(o.key))
        }
        "proveBurn" => {
            let (id, o, h) = debit(false)?;
            if o.stale {
                return Err(Error::Argument); // KV-8: a stale version burns nothing (its refresh is `proveRefresh`)
            }
            (
                Req::Burn {
                    id,
                    h,
                    amount: f.u64("amount")?,
                    recipient: f.word("recipient")?,
                    t: o.t,
                    memo_hash: None,
                },
                Some(o.key),
            )
        }
        "proveRefresh" => {
            let (id, o, h) = debit(false)?;
            (
                Req::Refresh {
                    id,
                    h,
                    t: o.t,
                    memo_hash: None,
                },
                Some(o.key),
            )
        }
        "proveTransferMulti" => {
            let (id, o, h) = debit(true)?;
            if o.stale {
                return Err(Error::Argument); // KV-8: no op 7 from a stale version
            }
            let pks: Vec<Vec<u8>> = f
                .legs()?
                .into_iter()
                .map(|l| l.0)
                .chain(f.opt_pk("pkA")?)
                .collect();
            distinct(
                &std::iter::once(&o.key[..])
                    .chain(pks.iter().map(|k| &k[..]))
                    .collect::<Vec<_>>(),
            )?;
            (
                Req::Multi {
                    id,
                    h,
                    legs: f.legs()?,
                    pk_a: f.opt_pk("pkA")?,
                    t: o.t,
                    mode: f.mode()?,
                    memo_hash: None,
                },
                Some(o.key),
            )
        }
        "auditRead" | "proveDisclose" => {
            let id = system(&f.word("psid")?)?;
            let mut blobs = Blobs::new(f)?;
            let key = registered_key(&f.word("keyRecord")?, &mut blobs, offchain(f)?)?;
            let e = entry(f, &mut blobs)?;
            blobs.done()?;
            let j = usize::try_from(f.u64("leg")?).map_err(|_| Error::Argument)?;
            let form = match (cmd, f.has("kind").then(|| f.get("kind").map(Value::as_str))) {
                ("auditRead", None) => None,
                ("proveDisclose", Some(Ok(Some("RECEIVER_X")))) => Some(Form::DiscloseReceiver),
                ("proveDisclose", Some(Ok(Some("AUDITOR")))) => Some(Form::DiscloseAuditor),
                _ => return Err(Error::Argument),
            };
            let auditor_read = form != Some(Form::DiscloseReceiver);
            // the role: the leg's owner, or the entry's auditor (its words only then, and the entry has the copies)
            let given = |x: &str| e.epoch.is_some() && x == "entryAuditorEpoch";
            if AUDITOR
                .iter()
                .any(|x| f.has(x) != (auditor_read && !given(x)))
                || (e.epoch.is_some() && f.has("entryRef") != form.is_some())
            {
                return Err(Error::Argument);
            }
            let holder = if auditor_read {
                auditor(f, &e)?
            } else {
                e.owner(j)?
            };
            let ct = e.ct(j, auditor_read)?;
            let window = if auditor_read {
                j % legs_per_group(true)
            } else {
                0
            };
            let mut words = Disclose::words(Form::DiscloseAuditor, &id);
            if let Some(form) = form {
                words = disc_words(f, form, &id, &e.entry_ref)?;
                *words.get_mut(8).ok_or(Error::Argument)? =
                    u64_word(if form == Form::DiscloseAuditor {
                        2 + 256 * window as u64
                    } else {
                        1
                    });
            } else if f.has("registry") {
                return Err(Error::Argument);
            }
            // `keyRecord` is `ua`'s; `ua` is the leg's owner `UA_j` or the token's auditor
            if holder != f.word("ua")? {
                return Err(Error::Argument);
            }
            (
                Req::Leg {
                    form,
                    words,
                    ct,
                    window,
                },
                Some(key),
            )
        }
        "proveDiscloseSender" => {
            let id = system(&f.word("psid")?)?;
            let mut blobs = Blobs::new(f)?;
            // `keyRecord` is `fromUA`'s (the handle's own: the sender), `legKeyRecords` the leg owner's versions (one is the
            // statement's `pk`), at most 64
            let key = registered_key(&f.word("keyRecord")?, &mut blobs, offchain(f)?)?;
            let records = f.words("legKeyRecords")?;
            if records.is_empty() || records.len() > LEG_KEYS_MAX {
                return Err(Error::Argument);
            }
            let pk_ts = records
                .iter()
                .map(|r| registered_key(r, &mut blobs, offchain(f)?))
                .collect::<Result<Vec<_>>>()?;
            let e = entry(f, &mut blobs)?;
            blobs.done()?;
            let j = usize::try_from(f.u64("leg")?).map_err(|_| Error::Argument)?;
            let ct = e.ct(j, false)?;
            let salt =
                e.r.get(..16)
                    .and_then(|x| x.try_into().ok())
                    .ok_or(Error::Argument)?;
            let r = Req::SenderLeg {
                words: disc_words(f, Form::DiscloseSender, &id, &e.entry_ref)?,
                pk_ts,
                ct,
                from_ua: f.word("fromUA")?,
                send_counter: f.u64("sendCounter")?,
                salt,
                aud: e.aud,
                m: e.m,
                j,
            };
            (r, Some(key))
        }
        "openMemo" => {
            system(&f.word("psid")?)?;
            let mut blobs = Blobs::new(f)?;
            let key = registered_key(&f.word("keyRecord")?, &mut blobs, offchain(f)?)?;
            let e = entry(f, &mut blobs)?;
            blobs.done()?;
            let memo = f.bytes("memo")?;
            // the memo of this entry: its salt the blob's, its length `16 + 2 + 40·M` for the blob's M
            if memo.get(..16) != e.r.get(..16) || memo.len() != pqz_ffi::memo::memo_len(e.m) {
                return Err(Error::Argument);
            }
            let uas = (0..e.m).map(|j| e.owner(j)).collect::<Result<_>>()?;
            let r = Req::OpenMemo {
                chain_uid: f.word("chainUid")?,
                token: f.arr("token")?,
                from_ua: f.word("fromUA")?,
                send_counter: f.u64("sendCounter")?,
                memo,
                expect: Some((e.aud, uas)),
            };
            (r, Some(key))
        }
        _ => return Err(Error::Argument),
    })
}

/// A PQZ command as the facade runs it: its name, its fields (each on the command's allow-list), their typed values and, for a
/// words command, the registered key the handle must hold. Public data only.
#[derive(Clone, PartialEq, Eq)]
pub struct PqzCmd {
    cmd: &'static str,
    v: Map<String, Value>,
    req: Req,
    key: Option<Vec<u8>>,
}

/// Prints the command's name alone: its fields and typed request hold amounts (`enc`'s `values`, a debit's `amount`; row
/// 16's class); so does [`Req`].
impl core::fmt::Debug for PqzCmd {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqzCmd")
            .field("cmd", &self.cmd)
            .finish_non_exhaustive()
    }
}

impl PqzCmd {
    /// `json` (at most [`CMD_MAX`] bytes, depth [`CMD_DEPTH`], the bounded reader) as command `cmd`: an object whose fields
    /// are all on `cmd`'s allow-list and each of its type; else `Argument` (an unknown command, a `key` or any other field
    /// not on the list, a missing field, a number other than a `u64`, a key or ciphertext of another length or not
    /// canonical, raw words that do not parse, check or rebuild) or `PqzSetMismatch` (a `proofSystemId` or `psid` not of this
    /// build).
    pub fn from_json(cmd: &str, json: &[u8]) -> Result<PqzCmd> {
        let cmd = *COMMANDS
            .iter()
            .find(|c| **c == cmd)
            .ok_or(Error::Argument)?;
        let Value::Object(v) = bounded::json(json, CMD_MAX, CMD_DEPTH)? else {
            return Err(Error::Argument);
        };
        if !v.keys().all(|k| allowed(cmd, k)) {
            return Err(Error::Argument);
        }
        let (req, key) = req(cmd, &Fields(&v))?;
        Ok(PqzCmd { cmd, v, req, key })
    }
    pub fn cmd(&self) -> &'static str {
        self.cmd
    }
    /// Test-only (feature `vectors`): what a words command rebuilt from its words, before any key use: `{T, p, sendCounter}`
    /// of an account, `{ct, window, words}` of an entry leg, `{ct, legKeys, salt, auditorOn, M, words}` of a sender's leg,
    /// `{auditorOn, uas}` a memo must name; the registered `key`.
    #[cfg(feature = "vectors")]
    pub fn vectors_rebuilt(&self) -> Value {
        let mut v = match &self.req {
            Req::Balance { t, p, send_counter } => {
                json!({"T": to_hex(t), "p": p, "sendCounter": send_counter})
            }
            Req::Transfer { h, t, .. }
            | Req::Burn { h, t, .. }
            | Req::Refresh { h, t, .. }
            | Req::Multi { h, t, .. } => {
                json!({"T": to_hex(t), "p": h.p, "sendCounter": h.send_counter})
            }
            Req::Leg {
                words, ct, window, ..
            } => {
                json!({"ct": to_hex(ct), "window": window, "words": words.iter().map(|w| to_hex(w)).collect::<Vec<_>>()})
            }
            Req::OpenMemo {
                expect: Some((aud, uas)),
                ..
            } => {
                json!({"auditorOn": aud, "uas": uas.iter().map(|w| to_hex(w)).collect::<Vec<_>>()})
            }
            Req::SenderLeg {
                words,
                pk_ts,
                ct,
                salt,
                aud,
                m,
                ..
            } => {
                json!({"ct": to_hex(ct), "legKeys": pk_ts.iter().map(|k| to_hex(k)).collect::<Vec<_>>(), "salt": to_hex(salt),
                "auditorOn": aud, "M": m, "words": words.iter().map(|w| to_hex(w)).collect::<Vec<_>>()})
            }
            _ => json!({}),
        };
        if let (Some(o), Some(k)) = (v.as_object_mut(), &self.key) {
            o.insert("key".into(), to_hex(k).into());
        }
        v
    }
    /// The fields as JSON (what [`PqzCmd::from_json`] reads back to the same command).
    pub fn to_json(&self) -> String {
        Value::Object(self.v.clone()).to_string()
    }
}

/// The randomness of one call: `rnd32` from the OS RNG and, unless given (feature `vectors`), the transfer's salt, the
/// encryption seed and the memo key derived or drawn inside.
pub struct Draw {
    rnd32: [u8; 32],
    seed_enc: Option<[u8; 32]>,
    /// The deposit's own fresh salt (step 1, which binds it in the commitment too), or the generator's; else drawn.
    salt: Option<[u8; 16]>,
    /// Step 1 of a hidden pool deposit: op 1's `memoHash` word to the folded one (PQP-0020).
    fold: Option<step1::Fold>,
    #[cfg(feature = "vectors")]
    memo_key: Option<[u8; 32]>,
}

impl Draw {
    pub(crate) fn os() -> Result<Draw> {
        Ok(Draw {
            rnd32: os32()?,
            seed_enc: None,
            salt: None,
            fold: None,
            #[cfg(feature = "vectors")]
            memo_key: None,
        })
    }
    /// A transfer's salt: fresh from the OS RNG, unless given (step 1's; feature `vectors`: the generator's).
    fn salt(&self) -> Result<[u8; 16]> {
        if let Some(s) = self.salt {
            return Ok(s);
        }
        os16()
    }
    /// The memo's key seed: `seed32` (feature `vectors`: the generator's, when given).
    fn memo_key<'a>(&'a self, seed32: &'a [u8]) -> &'a [u8] {
        #[cfg(feature = "vectors")]
        if let Some(k) = &self.memo_key {
            return k;
        }
        seed32
    }
    /// Test-only (feature `vectors`): the generator's randomness (`seed_enc`, `salt`, the memo key in place of `seed32`).
    #[cfg(feature = "vectors")]
    pub fn vectors(
        rnd32: [u8; 32],
        seed_enc: Option<[u8; 32]>,
        salt: Option<[u8; 16]>,
        memo_key: Option<[u8; 32]>,
    ) -> Draw {
        Draw {
            rnd32,
            seed_enc,
            salt,
            fold: None,
            memo_key,
        }
    }
}

pub(crate) fn os32() -> Result<[u8; 32]> {
    let mut b = [0u8; 32];
    OsRng.try_fill_bytes(&mut b).map_err(|_| Error::Rng)?;
    Ok(b)
}

fn os16() -> Result<[u8; 16]> {
    let mut b = [0u8; 16];
    OsRng.try_fill_bytes(&mut b).map_err(|_| Error::Rng)?;
    Ok(b)
}

/// A key pair rebuilt from `seed32` for one operation: `s`, `e` wiped on drop.
struct Sk(Key);

impl Drop for Sk {
    fn drop(&mut self) {
        self.0.s.zeroize();
        self.0.e.zeroize();
    }
}

/// An encryption's short vectors (the witness's randomness) wiped on drop.
struct Wiped(pqzl::Enc);

impl Drop for Wiped {
    fn drop(&mut self) {
        self.0.r.zeroize();
        self.0.e1.zeroize();
        self.0.e2.zeroize();
    }
}

struct WipedMulti(pqzl::EncMulti);

impl Drop for WipedMulti {
    fn drop(&mut self) {
        for g in &mut self.0.groups {
            g.r.zeroize();
            g.e1.zeroize();
            g.e2.zeroize();
        }
        self.0.e2.zeroize();
        self.0.e2_f.zeroize();
        self.0.e2_a.zeroize();
        self.0.e2_c.zeroize();
    }
}

/// `pqzl::try_dec_win`'s answer: the 16 digits and their noise.
type Decrypted = ([i64; 16], [i64; 16]);

/// `Σ M_i 16^i` of a decryption, as a `u64` (else `Argument`: not a balance); the noise wiped (CTR-PQZ-0014: it never leaves).
/// `InternalFault` when the core did not run, for which no ciphertext is the cause ([`pqzl::try_dec_win`], ARCH-POS-0013).
fn value(d: core::result::Result<Option<Decrypted>, pqz_ffi::NodeFault>) -> Result<u64> {
    #[cfg(feature = "vectors")]
    DECRYPTS.with(|n| n.set(n.get() + 1));
    let (m, mut noise) = answered(d)?;
    noise.zeroize();
    let v = m
        .iter()
        .rev()
        .try_fold(0i128, |a, &x| a.checked_mul(16)?.checked_add(i128::from(x)));
    v.and_then(|v| u64::try_from(v).ok()).ok_or(Error::Argument)
}

/// The amount a leg `v` carries over the sender's re-encryption of zero `v0` (the same randomness and key): each of the 16
/// coefficients `(v − v0) mod q` is `Δ·digit`, the digit counted branch-free (`digit < 16`); and whether `v` is exactly `v0 +
/// Δ·digits` (constant time). A `v` that is not the sender's encryption of some amount gives `false`.
pub(crate) fn sender_amount(v: &[u8], v0: &[u8]) -> (u64, Choice) {
    let delta = DELTA.unsigned_abs();
    let lane = |b: &[u8]| b.iter().fold(0u64, |a, x| a << 8 | u64::from(*x));
    let (mut amount, mut want) = (0u64, Vec::with_capacity(v0.len()));
    for (i, (a, z)) in v
        .as_chunks::<8>()
        .0
        .iter()
        .zip(v0.as_chunks::<8>().0)
        .enumerate()
    {
        let (a, z) = (lane(a) % Q, lane(z) % Q);
        let diff = (a + Q - z) % Q;
        let k = (1..16u64).fold(0u64, |k, t| {
            k + u64::from((!diff.ct_lt(&(t * delta))).unwrap_u8())
        });
        amount |= k << (4 * i);
        want.extend(((z + delta * k) % Q).to_be_bytes());
    }
    // a `v` cut at its end must not compare on the lanes left (Codex part A A-2, review OA-1)
    (
        amount,
        want.ct_eq(v) & Choice::from(u8::from(v.len() == v0.len())),
    )
}

/// `InternalFault` for code -1 alone: with the Rust core (this crate's) the worker or the `Ctx` was not there, before the
/// statement was looked at. Every other failure is the one `Argument` (ARCH-POS-0013), code 2 too: the prover asks for most of
/// its memory only after the witness has passed the relation, so whether it runs out can depend on what the statement's
/// ciphertext decrypts to.
fn prove_error(e: ProveError) -> Error {
    match e {
        ProveError::Pqzl(-1) => Error::InternalFault,
        _ => Error::Argument,
    }
}

#[cfg(test)]
#[test]
fn only_a_missing_worker_is_an_internal_fault() {
    assert_eq!(prove_error(ProveError::Pqzl(-1)), Error::InternalFault);
    // code 2 (memory asked for behind the relation's check) would tell of the witness: ARCH-POS-0013
    for code in [1, 2, 3, 4] {
        let e = prove_error(ProveError::Pqzl(code));
        assert_eq!(e, Error::Argument, "code {code}");
    }
    // a panic below the prover, caught, as code 2
    assert_eq!(prove_error(ProveError::Panic), Error::Argument);
}

/// CTR-PQZ-0082: `pqzProofCarry` at byte 31 of slot 0 is 0 on every token and 1 on an `OFFCHAIN` one; the readers of slot 0 take
/// both alike and refuse the rest.
#[cfg(test)]
#[test]
fn slot_0_takes_the_proof_carry_the_contract_writes() {
    for (verify, carry, ok) in [
        (0, 0, true),
        (1, 0, true),
        (1, 1, true),
        (0, 1, false),
        (0, 2, false),
        (1, 2, false),
        (1, 0x81, false),
    ] {
        let mut w = [0; 32];
        // auditorMode, pqzVerifyMode, pqzOwnKey, the auditor's epoch 1
        (w[0], w[10], w[9], w[7], w[5]) = (carry, 2, verify, 1, 1);
        let modes = TokenModes {
            offchain: verify == 1,
            own_key: true,
            opening: false,
        };
        let no = Error::Argument;
        let name = format!("pqzVerifyMode {verify}, pqzProofCarry {carry}");
        assert_eq!(TokenModes::of(&w), ok.then_some(modes).ok_or(no), "{name}");
        let slot = ok.then(|| slot_add(&PQZ_ROOT, 7)).ok_or(no);
        assert_eq!(auditor_slot(&w, 1), slot, "{name}: the auditor's slot");
    }
}

fn prove(op: u8, stmt: &[u8], wit: &[u8], rnd32: &[u8; 32]) -> Result<Vec<u8>> {
    #[cfg(feature = "vectors")]
    PROVER_CALLS.with(|n| n.set(n.get() + 1));
    let proof = pqz_ffi::prove(op, stmt, wit, rnd32).map_err(prove_error);
    #[cfg(feature = "vectors")]
    if let Some(f) = PROVED.with(|p| p.borrow_mut().take()) {
        f();
    }
    proof
}

#[cfg(feature = "vectors")]
thread_local! {
    static PROVED: core::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { core::cell::RefCell::new(None) };
    static PROVER_CALLS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    static KEY_USES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    static SENDER_TRIALS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    static VERIFIES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    static DECRYPTS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Test-only (feature `vectors`): how many ciphertexts this thread's handles decrypted (step 2 recovers its credit by
/// re-encryption and decrypts none).
#[cfg(feature = "vectors")]
pub fn vectors_decrypts() -> usize {
    DECRYPTS.with(|n| n.get())
}

/// Test-only (feature `vectors`): how many statements path (B) handed to `pqz_ffi::precompile` on this thread (T20d8: a request
/// over a bound is refused before any proof is checked).
#[cfg(feature = "vectors")]
pub fn vectors_verifies() -> usize {
    VERIFIES.with(|n| n.get())
}

/// Test-only (feature `vectors`): how many leg keys `proveDiscloseSender` tried on this thread (one re-encryption each; group
/// 3g's additive recovery: another version of the sender stops at the first, before any other leg key).
#[cfg(feature = "vectors")]
pub fn vectors_sender_trials() -> usize {
    SENDER_TRIALS.with(|n| n.get())
}

/// Test-only (feature `vectors`): how many times a handle on this thread rebuilt its key (every secret operation of a command).
/// A refusal of the words (parse, consistency, leg, role) comes before any (spec no-decryption-oracle §5: "key unused").
#[cfg(feature = "vectors")]
pub fn vectors_key_uses() -> usize {
    KEY_USES.with(|n| n.get())
}

/// Test-only (feature `vectors`): how many calls on this thread reached pqz-core's prover. A refusal of the facade's own
/// checks (a balance below the debit, a statement not of this key, a re-derived `u` / `v` that is not the statement's) must
/// come before it, which the prover's own refusal of an unsatisfied witness would hide.
#[cfg(feature = "vectors")]
pub fn vectors_prover_calls() -> usize {
    PROVER_CALLS.with(|n| n.get())
}

/// Test-only (feature `vectors`): `f` runs once, on this thread, when its next proof is made, before anything of the call that
/// asked for it ends: a test then knows that `lock()` waits for the proof, with no clock.
#[cfg(feature = "vectors")]
pub fn vectors_pause_in_prove(f: impl FnOnce() + 'static) {
    PROVED.with(|p| *p.borrow_mut() = Some(Box::new(f)));
}

/// A debit's answer with the `p` it was proven at (the transaction's `p`).
fn with_p(mut v: Value, h: &Header) -> Value {
    if let Some(o) = v.as_object_mut() {
        o.insert("p".into(), h.p.into());
    }
    v
}

fn proved(stmt: &[u8], proof: &[u8]) -> Value {
    json!({"stmt": to_hex(stmt), "proof": to_hex(proof)})
}

/// CTR-PQZ-0019: a transfer's `seed_enc` from `seed32` and the build's public words, `sendCounter` as its 32-byte statement word.
fn seed_enc(
    seed32: &[u8],
    chain_uid: &Word,
    token: &[u8; 20],
    from_ua: &Word,
    send_counter: &Word,
    salt: &[u8; 16],
) -> Result<[u8; 32]> {
    // the counter's 32-byte word exactly as the statement holds it, no width conversion (CTR-PQZ-0019; Codex part A A-1)
    let info = [&chain_uid[..], token, from_ua, send_counter, salt].concat();
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(Some(ENC_SALT), seed32)
        .expand(&info, &mut out)
        .map_err(|_| Error::Argument)?;
    Ok(out)
}

/// `ownTag` (proof-path spec §3.1 PP-3, C4; no-oracle spec §4.14.5): `K = HKDF-SHA256(seed32, "", "PQZ/owntag/v1", 32)` of the
/// debited version's seed, `ownTag = HMAC-SHA256(K, chainUid ‖ token ‖ fromUA ‖ sendCounter ‖ keccak256(P(u) ‖ P(v_f)))`, the
/// location from the debit's header `hd` (`sendCounter` its 32-byte word as it stands), `u` its `u_0` / `u′` and `v_f` in 64-bit
/// lanes, `P` the stored form.
fn own_tag(seed32: &[u8], hd: &[Word; 20], u: &[u8], v_f: &[u8]) -> Result<Word> {
    let w = |i: usize| hd.get(i).ok_or(Error::Argument);
    let parts = [
        super::pqz_pack::pack(u).ok_or(Error::Argument)?,
        super::pqz_pack::pack(v_f).ok_or(Error::Argument)?,
    ]
    .concat();
    let token = w(H_TOKEN)?.get(12..).ok_or(Error::Argument)?;
    let msg = [
        &w(H_CHAIN_UID)?[..],
        token,
        &w(H_FROM)?[..],
        &w(H_SEND_COUNTER)?[..],
        &crate::keccak256(&parts),
    ]
    .concat();
    Ok(crate::wallet::hmac_sha256(&own_tag_key(seed32)?, &msg))
}

/// `K = HKDF-SHA256(seed32, "", "PQZ/owntag/v1", 32)`.
fn own_tag_key(seed32: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    hkdf_sha256(seed32, &[], OWN_TAG_LABEL, 32)
}

/// `ownTag`'s HKDF info (proof-path spec PP-3).
const OWN_TAG_LABEL: &[u8] = b"PQZ/owntag/v1";

/// Test-only (feature `vectors`): `K` of a given seed and `HMAC-SHA256(K, message)`, so the shared KAT rows (`pq_kat.json`
/// `ownTag`) are reproduced here; a release build has no seed-taking entry.
#[cfg(feature = "vectors")]
pub fn vectors_own_tag(seed32: &[u8], message: &[u8]) -> Result<(Vec<u8>, Word)> {
    let k = own_tag_key(seed32)?;
    Ok((k.to_vec(), crate::wallet::hmac_sha256(&k, message)))
}

/// A debit's answer with its `ownTag` (the payload's `ownTag` field, a node job's `args.ownTag`).
fn with_tag(mut v: Value, tag: &Word) -> Value {
    if let Some(o) = v.as_object_mut() {
        o.insert("ownTag".into(), to_hex(tag).into());
    }
    v
}

/// `checkProven` (no-oracle spec §4.14.8; T20d7, C-PP-6), the keyless check an MPC quorum's member runs before any partial
/// decryption, with no handle (`scaas_ua_pqz_check`): `provenOpen`'s location and account fields without any key word of the
/// quorum (no `keyRecord`), `pk` (the quorum's key from the member's own record of the key generation), `own` (`{form,
/// senderPending, keyRecords, proof, header | call}` of the last debit, present exactly when `lastDebit > 0`; `form` also
/// `burn`, `refresh`, `unwrap`), `blobs` and `credits` (as `provenAdd`'s) → `{parts, sum}`: the own last debit and each credit by
/// its P with `pk` at the quorum's leg and as the own debit's `pk_f` (a source names no key the check certifies against: a
/// `keyRecords` entry of the quorum at the version checked is `Argument`; an older version's key is a sender key), the stored
/// form of the parts' sum mod `q`; any failure is `Argument` (no parts), a debit no verifier fee given fits `PqzFeeUnmatched`. The bounds of [`PqzKey::call`]: [`CMD_MAX`],
/// [`CMD_DEPTH`], at most `K_MAX` parts. Decrypts nothing, uses no key.
pub fn check_proven(request_json: &[u8]) -> Result<String> {
    let Value::Object(v) = bounded::json(request_json, CMD_MAX, CMD_DEPTH)? else {
        return Err(Error::Argument);
    };
    if !v.keys().all(|k| allowed("checkProven", k)) {
        return Err(Error::Argument);
    }
    Ok(proven::check(&proven::check_request(&Fields(&v))?)?.to_string())
}

/// A PQZ key handle (spec §8.2): the wallet's store, the generation and the slot of `seed32`, and the public `pk`; no secret
/// bytes of its own. Neither `Clone` nor `Debug`:
/// ```compile_fail,E0277
/// fn need<T: Clone>() {}
/// need::<scaas_ua::facade::pqz::PqzKey>();
/// ```
#[cfg_attr(
    not(feature = "vectors"),
    doc = "A release build (no feature `vectors`) takes no fixed randomness and no given `R_REG` message (F-01):",
    doc = "```compile_fail,E0599",
    doc = "fn f(k: &scaas_ua::facade::pqz::PqzKey) {",
    doc = "    let _ = k.vectors_call(\"enc\", b\"{}\", &scaas_ua::facade::pqz::Draw::vectors([0; 32], None, None, None));",
    doc = "}",
    doc = "```",
    doc = "```compile_fail,E0599",
    doc = "fn f(k: &scaas_ua::facade::pqz::PqzKey) {",
    doc = "    let _ = k.vectors_register_message(&[0; 32], &[0; 32], &[0; 32]);",
    doc = "}",
    doc = "```",
    doc = "nor the test-only marker that lets a `vectors` build make key handles (Codex C1, T15c2):",
    doc = "```compile_fail,E0425",
    doc = "scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);",
    doc = "```"
)]
pub struct PqzKey {
    account: u32,
    index: u32,
    /// The key version; `None`: not known here, a key rebuilt from its backup.
    version: Option<u64>,
    pk: Vec<u8>,
    secret: Handle,
    /// Path (B)'s one session (no-oracle spec §4.14.2): public sums only, never exported; dropped by a second `provenOpen`, a
    /// cancel, a closing command, the handle's drop or, at the next command, the wallet's lock.
    session: std::sync::Mutex<Option<proven::Session>>,
}

impl zeroize::ZeroizeOnDrop for PqzKey {}

fn keygen(seed32: &[u8]) -> Result<Sk> {
    let seed: &[u8; 32] = seed32.try_into().map_err(|_| Error::Argument)?;
    Ok(Sk(answered(pqzl::try_keygen(seed))?))
}

/// Op 2's encryption, statement and proof (burn, refresh), under the header's own proof system: the registry key's debit and the
/// opening token's ([`opening`]). `dr` the new balance's digits: `(stmt, proof, ownTag)`.
#[allow(clippy::too_many_arguments)]
fn own_debit(
    seed32: &[u8],
    sk: &Sk,
    d: &Draw,
    form: Form,
    mut hd: [Word; 20],
    t: &[u8],
    dr: [u8; 16],
    memo_hash: Option<&Word>,
) -> Result<(Vec<u8>, Vec<u8>, Word)> {
    let seed = Zeroizing::new(match d.seed_enc {
        Some(s) => s,
        None => os32()?,
    });
    let c = Wiped(answered(pqzl::try_enc_win(
        &[&sk.0.pk],
        None,
        &[dr],
        &seed,
    ))?);
    let v_f = c.0.vs.first().ok_or(Error::Argument)?;
    // 3h (proof-path spec C3): `memoHash = keccak256(ownTag)` on a burn, a refresh and an unwrap (the memo is empty)
    let tag = own_tag(seed32, &hd, &c.0.u[..], v_f)?;
    *hd.get_mut(H_MEMO_HASH).ok_or(Error::Argument)? = match memo_hash {
        Some(w) => *w,
        None => crate::keccak256(&tag),
    };
    let st = Debit {
        form,
        header: hd,
        pk_f: &sk.0.pk[..],
        pk_t: None,
        pk_a: None,
        t,
        u: &c.0.u[..],
        v_t: None,
        v_f,
        v_a: None,
        u_f: None,
    };
    let stmt = Stmt::Debit(st).encode().map_err(|_| Error::Argument)?;
    let wit = Zeroizing::new(wit_debit(&sk.0, &c.0, &[dr]));
    let proof = prove(form.op(), &stmt, &wit, &d.rnd32)?;
    Ok((stmt, proof, tag))
}

/// Op 3 `R_REG` over `message` of the key of `seed32` under proof system `id` (this build's): `(stmt, proof)`. The three-key handle's
/// registration (T21 O5 (b), owner decision (a): the handle runs it, no caller code sees the seed); its seed copied under the
/// store's lease by the caller.
pub(crate) fn register_proof(
    seed32: &[u8],
    id: &Word,
    message: &Word,
    rnd32: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let id = system(id)?;
    let sk = keygen(seed32)?;
    let stmt = Stmt::Register(Register {
        words: [Form::Register.op_tag(), id, *message],
        pk: &sk.0.pk[..],
    })
    .encode()
    .map_err(|_| Error::Argument)?;
    let proof = prove(
        Form::Register.op(),
        &stmt,
        &Zeroizing::new(wit_key(&sk.0)),
        rnd32,
    )?;
    Ok((stmt, proof))
}

/// [`crate::wallet::Wallet::pqz_key_version`].
pub(crate) fn derive(
    store: &Arc<SecretStore>,
    account: u32,
    index: u32,
    version: u64,
) -> Result<PqzKey> {
    use crate::wallet::derive::{hkdf_pq_version, HARDENED};
    super::release_or_unlocked()?;
    if account >= HARDENED || index >= HARDENED {
        return Err(Error::Argument);
    }
    let (secret, pk) = store.key(KeyId::Pqz(account, index, version), |seed| {
        let seed32 = hkdf_pq_version(seed, TAG, account, index, version, 32)?;
        let pk = keygen(&seed32)?.0.pk.to_vec();
        Ok((seed32, pk))
    })?;
    Ok(PqzKey {
        account,
        index,
        version: Some(version),
        pk,
        secret,
        session: Default::default(),
    })
}

/// [`derive`] at version 0 from a UA key handle's own store (zether-pool L3 Task 9: the PQZ key of a UA key's account and
/// index that `registration_build` proves with and `registration_sign` checks; no other wallet can be named).
pub(crate) fn derive_of(
    handle: &crate::wallet::Handle,
    account: u32,
    index: u32,
) -> Result<PqzKey> {
    use crate::wallet::derive::{hkdf_pq_version, HARDENED};
    super::release_or_unlocked()?;
    if account >= HARDENED || index >= HARDENED {
        return Err(Error::Argument);
    }
    let (secret, pk) = handle.derive(KeyId::Pqz(account, index, 0), |seed| {
        let seed32 = hkdf_pq_version(seed, TAG, account, index, 0, 32)?;
        let pk = keygen(&seed32)?.0.pk.to_vec();
        Ok((seed32, pk))
    })?;
    Ok(PqzKey {
        account,
        index,
        version: Some(0),
        pk,
        secret,
        session: Default::default(),
    })
}

/// A key rebuilt from an `msig`'s k-of-n backup (T16a): `seed32` into `store` by its key hash, only if `pqzl::keygen(seed32)`
/// hashes to `pqz_key_hash` (else `Argument`, nothing stored). Its `account` and `index` are `u32::MAX` (no derivation path).
pub(crate) fn install(
    store: &Arc<SecretStore>,
    seed32: &[u8; 32],
    pqz_key_hash: &[u8; 32],
) -> Result<PqzKey> {
    let pk = keygen(seed32)?.0.pk.to_vec();
    if crate::key_hash_of(crate::PQZ_SCHEME, &pk)? != Some(*pqz_key_hash) {
        return Err(Error::Argument);
    }
    let (secret, pk) = store.key(KeyId::PqzHeld(*pqz_key_hash), |_| {
        Ok((Zeroizing::new(seed32.to_vec()), pk))
    })?;
    Ok(PqzKey {
        account: u32::MAX,
        index: u32::MAX,
        version: None,
        pk,
        secret,
        session: Default::default(),
    })
}

/// The key [`install`] put in `store` under `pqz_key_hash` (`Argument` if it holds none).
pub(crate) fn held(store: &Arc<SecretStore>, pqz_key_hash: &[u8; 32]) -> Result<PqzKey> {
    super::release_or_unlocked()?;
    let (secret, pk) = store.key(KeyId::PqzHeld(*pqz_key_hash), |_| Err(Error::Argument))?;
    Ok(PqzKey {
        account: u32::MAX,
        index: u32::MAX,
        version: None,
        pk,
        secret,
        session: Default::default(),
    })
}

/// The vault v2 label of the registry-class PQZ leaf of `account` / `index` / key `version` (CLI-SGN-0055; clientkeys
/// `pqzLeafLabel`): `pqz:registry:<account>:<index>:<version>`, decimal.
pub fn pqz_leaf_label(account: u32, index: u32, version: u64) -> String {
    format!("pqz:registry:{account}:{index}:{version}")
}

impl PqzKey {
    /// The Zether worker's / `pqz-cli`'s side of CLI-SGN-0055 (clientkeys `openPqKey`): the leaf of a vault v2 JSON (bounded: 2 MiB,
    /// depth 2) sealed by [`crate::wallet::Wallet::seal_pq_key`] or clientkeys `sealPqKey`, whose label must be exactly
    /// [`pqz_leaf_label`] of `account` / `index` / `version` and whose payload is 32 bytes, into a store of its own (no wallet,
    /// no seed; wiped when the last handle drops). Every refusal is `VaultOpen` (ARCH-POS-0013: one class for a wrong unlock,
    /// another leaf, an altered or truncated vault, another vault version or parameters).
    pub fn open_leaf(
        vault_json: &[u8],
        unlock: crate::wallet::Unlock,
        account: u32,
        index: u32,
        version: u64,
    ) -> Result<PqzKey> {
        super::release_or_unlocked()?;
        let open = || {
            let vault = crate::wallet::Vault::from_json(vault_json)?;
            if vault.label() != pqz_leaf_label(account, index, version) {
                return Err(Error::VaultOpen);
            }
            let seed32 = vault.open(unlock)?;
            let pk = keygen(&seed32)?.0.pk.to_vec();
            Ok(PqzKey {
                account,
                index,
                version: Some(version),
                pk,
                secret: SecretStore::single(&seed32)?,
                session: Default::default(),
            })
        };
        open().map_err(|_| Error::VaultOpen)
    }

    /// The derivation account (`u32::MAX` for a key rebuilt from a k-of-n backup).
    pub fn account(&self) -> u32 {
        self.account
    }
    pub fn index(&self) -> u32 {
        self.index
    }
    /// The key version it was made at; `None` for a key rebuilt from a k-of-n backup, whose record names it.
    pub fn version(&self) -> Option<u64> {
        self.version
    }
    /// `pk = A·s + e`, `PK` bytes of this build's set.
    pub fn pk(&self) -> Vec<u8> {
        self.pk.clone()
    }

    /// A read lease of the key's store, for a use of `seed32` after its guard (T21 L82).
    pub(crate) fn lease(&self) -> crate::wallet::Lease<'_> {
        self.secret.lease()
    }

    /// The key's store, as an identity.
    pub(crate) fn store_id(&self) -> crate::wallet::StoreId {
        self.secret.store_id()
    }

    /// `seed32` in the clear ([`crate::wallet::Wallet::export_pqz_leaf_raw`] and the k-of-n backup under a lease only).
    pub(crate) fn leaf(&self) -> Result<Zeroizing<[u8; 32]>> {
        self.secret.with(|s| {
            s.try_into()
                .map(Zeroizing::new)
                .map_err(|_| Error::Argument)
        })?
    }

    /// `f` over `seed32` and the key pair rebuilt from it, under the store's read guard: `KeyRevoked` once the wallet was
    /// locked or freed.
    fn with_sk<T>(&self, f: impl FnOnce(&[u8], &Sk) -> Result<T>) -> Result<T> {
        #[cfg(feature = "vectors")]
        KEY_USES.with(|n| n.set(n.get() + 1));
        self.secret.with(|seed32| f(seed32, &keygen(seed32)?))?
    }

    /// `f` over the sender's side of a debit whose total ciphertext is `t`, opened with this key inside the store's guard.
    fn with_sender<T>(&self, t: &[u8], f: impl FnOnce(&opening::Sender) -> Result<T>) -> Result<T> {
        #[cfg(feature = "vectors")]
        KEY_USES.with(|n| n.set(n.get() + 1));
        self.secret.with(|seed32| {
            let seed32 = seed32.try_into().map_err(|_| Error::Argument)?;
            f(&opening::Sender::open(seed32, t)?)
        })?
    }

    /// Command `cmd` of [`COMMANDS`] on `request_json` (named fields, `0x` hex bytes, `u64` numbers) with this handle's key:
    /// its JSON answer (`enc`: `{u, vs}`; `dec`: `{value}`; a proof: `{stmt, proof}` and `message` (op 3) or `memo` (op 1 and op 7, `HASH`);
    /// `openMemo`: `{auditorOn, legs: [{amount, ua}]}`). A prover refusal (a balance below amount and fee, a statement that is not
    /// the key's) is `Argument`, no detail.
    pub fn call(&self, cmd: &str, request_json: &[u8]) -> Result<String> {
        let c = PqzCmd::from_json(cmd, request_json)?;
        audit::of_registry(&c)?;
        self.run(&c, &Draw::os()?)
    }

    fn run(&self, c: &PqzCmd, d: &Draw) -> Result<String> {
        // a words command: the handle holds the key registered for the account, leg or role the words name (before any use)
        if c.key.as_ref().is_some_and(|k| *k != self.pk) {
            return Err(Error::Argument);
        }
        let out = match &c.req {
            // no key (CTR-UA-0029: the reading layer's candidates, the OS CSPRNG)
            Req::PickDecoys(r) => return r.pick(),
            Req::ProvenOpen(o) => self.proven_open(o)?,
            Req::ProvenAdd {
                session,
                blobs,
                credits,
            } => self.proven_add(session, blobs, credits)?,
            Req::ProvenCancel(sid) => self.proven_cancel(sid)?,
            Req::BalanceProven(sid) => self.balance_proven(sid)?,
            Req::ProvenDebit { session, args } => self.proven_debit(session, args, d)?,
            Req::Enc { pks, values } => {
                let (u, vs) = enc(pks, values)?;
                json!({"u": to_hex(&u), "vs": vs.iter().map(|v| to_hex(v)).collect::<Vec<_>>()})
            }
            #[cfg(feature = "vectors")]
            Req::Dec { ct, window } => {
                let ct: &[u8; CT_BYTES] = ct.as_slice().try_into().map_err(|_| Error::Argument)?;
                json!({"value": self.with_sk(|_, sk| value(pqzl::try_dec_win(&sk.0.s, ct, *window)))?})
            }
            Req::Register {
                id,
                kind,
                ua,
                kem_pk,
            } => {
                let message = crate::pqz_reg_message(*kind, ua, &self.pk, kem_pk.as_deref())?;
                self.register(id, &message, &d.rnd32)?
            }
            Req::KeyRecord { id, ua, version } => {
                let kh = crate::key_hash_of(crate::PQZ_SCHEME, &self.pk)?.ok_or(Error::Argument)?;
                let tag = crate::purpose_tag("pqz-key")?;
                // group 3g (KV-1, KV-2): version 0 over `UAPqzKey{ua, pqzKeyHash}`, v ≥ 1 over `UAPqzKeyVersion{ua, v, pqzKeyHash}`
                let digest = match version {
                    0 => crate::ua_portable::pqz_key_digest(ua, &kh),
                    v => crate::ua_portable::pqz_key_version_digest(ua, *v, &kh),
                };
                let message = crate::ua_message(crate::PQZ_SCHEME, &tag, &digest)?;
                self.register(id, &message, &d.rnd32)?
            }
            Req::Balance { t, p, send_counter } => {
                let t: &[u8; CT_BYTES] = t.as_slice().try_into().map_err(|_| Error::Argument)?;
                json!({"value": self.with_sk(|_, sk| value(pqzl::try_dec_win(&sk.0.s, t, 0)))?, "p": p, "sendCounter": send_counter})
            }
            Req::Transfer {
                id,
                h,
                to_ua,
                pk_t,
                pk_a,
                t,
                amount,
                memo,
            } => with_p(
                self.with_sk(|seed32, sk| {
                    self.transfer(
                        seed32,
                        sk,
                        d,
                        id,
                        h,
                        to_ua,
                        pk_t,
                        pk_a.as_deref(),
                        t,
                        *amount,
                        memo,
                    )
                })?,
                h,
            ),
            Req::Burn {
                id,
                h,
                amount,
                recipient,
                t,
                memo_hash,
            } => self
                .with_sk(|seed32, sk| {
                    let mut hd = h.fill(Debit::header(Form::Burn, id));
                    *hd.get_mut(H_AMOUNT).ok_or(Error::Argument)? = u64_word(*amount);
                    *hd.get_mut(H_RECIPIENT).ok_or(Error::Argument)? = *recipient;
                    self.debit_own(
                        seed32,
                        sk,
                        d,
                        Form::Burn,
                        hd,
                        t,
                        amount.checked_add(h.fee),
                        memo_hash.as_ref(),
                    )
                })
                .map(|v| with_p(v, h))?,
            Req::Refresh {
                id,
                h,
                t,
                memo_hash,
            } => self
                .with_sk(|seed32, sk| {
                    self.debit_own(
                        seed32,
                        sk,
                        d,
                        Form::Refresh,
                        h.fill(Debit::header(Form::Refresh, id)),
                        t,
                        Some(h.fee),
                        memo_hash.as_ref(),
                    )
                })
                .map(|v| with_p(v, h))?,
            Req::Multi {
                id,
                h,
                legs,
                pk_a,
                t,
                mode,
                memo_hash,
            } => with_p(
                self.with_sk(|seed32, sk| {
                    self.multi(
                        seed32,
                        sk,
                        d,
                        id,
                        h,
                        legs,
                        pk_a.as_deref(),
                        t,
                        *mode,
                        memo_hash.as_ref(),
                    )
                })?,
                h,
            ),
            #[cfg(feature = "vectors")]
            Req::DiscloseSender {
                stmt,
                from_ua,
                send_counter,
                salt,
                aud,
                multi,
            } => {
                stmt_id(stmt)?;
                let Ok(Stmt::Disclose(s)) = parse(Form::DiscloseSender.op(), stmt) else {
                    return Err(Error::Argument);
                };
                self.with_sk(|seed32, _| {
                    self.disclose_sender(
                        seed32,
                        d,
                        stmt,
                        &s,
                        from_ua,
                        *send_counter,
                        salt,
                        *aud,
                        *multi,
                    )
                })?
            }
            Req::SenderLeg {
                words,
                pk_ts,
                ct,
                from_ua,
                send_counter,
                salt,
                aud,
                m,
                j,
            } => self.with_sk(|seed32, _| {
                self.disclose_sender_leg(
                    seed32,
                    d,
                    *words,
                    pk_ts,
                    ct,
                    from_ua,
                    *send_counter,
                    salt,
                    *aud,
                    *m,
                    *j,
                )
            })?,
            #[cfg(feature = "vectors")]
            Req::Disclose { stmt } => {
                stmt_id(stmt)?;
                let Ok(Stmt::Disclose(s)) = parse(Form::DiscloseReceiver.op(), stmt) else {
                    return Err(Error::Argument);
                };
                if s.pk != &self.pk[..] {
                    return Err(Error::Argument);
                }
                let wit = Zeroizing::new(self.with_sk(|_, sk| Ok(wit_key(&sk.0)))?);
                proved(
                    stmt,
                    &prove(Form::DiscloseReceiver.op(), stmt, &wit, &d.rnd32)?,
                )
            }
            Req::Leg {
                form,
                words,
                ct,
                window,
            } => {
                let ct: &[u8; CT_BYTES] = ct.as_slice().try_into().map_err(|_| Error::Argument)?;
                let amount =
                    self.with_sk(|_, sk| value(pqzl::try_dec_win(&sk.0.s, ct, *window)))?;
                match form {
                    None => json!({"amount": amount}),
                    Some(form) => {
                        let mut words = *words;
                        *words.get_mut(DW_AMOUNT).ok_or(Error::Argument)? = u64_word(amount);
                        let (u, v) = ct.split_at(PK_BYTES);
                        let stmt = Stmt::Disclose(Disclose {
                            form: *form,
                            words,
                            pk: &self.pk,
                            u,
                            v,
                        })
                        .encode()
                        .map_err(|_| Error::Argument)?;
                        let wit = Zeroizing::new(self.with_sk(|_, sk| Ok(wit_key(&sk.0)))?);
                        let mut out = proved(&stmt, &prove(form.op(), &stmt, &wit, &d.rnd32)?);
                        if let Some(o) = out.as_object_mut() {
                            o.insert("amount".into(), amount.into());
                        }
                        out
                    }
                }
            }
            Req::OpenMemo {
                chain_uid,
                token,
                from_ua,
                send_counter,
                memo,
                expect,
            } => self.with_sk(|seed32, _| {
                let mut hd = [[0u8; 32]; 20];
                for (i, w) in [
                    (H_CHAIN_UID, *chain_uid),
                    (H_TOKEN, addr(token)),
                    (H_FROM, *from_ua),
                    (H_SEND_COUNTER, u64_word(*send_counter)),
                ] {
                    *hd.get_mut(i).ok_or(Error::Argument)? = w;
                }
                let (aud, legs) = pqz_ffi::memo::open(seed32, &hd, memo).ok_or(Error::Argument)?;
                // the opened memo names the entry's legs (no MAC: a memo of another key or entry rebuilds other UAs); compared in
                // constant time (Fable P3-2: the opened UAs come from the key's keystream); the counts are public (the memo's length)
                if let Some((a, uas)) = expect {
                    let same = legs
                        .iter()
                        .zip(uas)
                        .fold(u8::from(*a).ct_eq(&u8::from(aud)), |c, (l, w)| {
                            c & l.1.ct_eq(w)
                        });
                    if legs.len() != uas.len() || !bool::from(same) {
                        return Err(Error::Argument);
                    }
                }
                let legs: Vec<Value> = legs
                    .iter()
                    .map(|(a, ua)| json!({"amount": a, "ua": to_hex(ua)}))
                    .collect();
                Ok(json!({"auditorOn": aud, "legs": legs}))
            })?,
        };
        Ok(out.to_string())
    }

    /// Op 3 `R_REG` over `message` with this key.
    fn register(&self, id: &Word, message: &Word, rnd32: &[u8; 32]) -> Result<Value> {
        let stmt = Stmt::Register(Register {
            words: [Form::Register.op_tag(), *id, *message],
            pk: &self.pk,
        })
        .encode()
        .map_err(|_| Error::Argument)?;
        let proof = self.with_sk(|_, sk| {
            prove(
                Form::Register.op(),
                &stmt,
                &Zeroizing::new(wit_key(&sk.0)),
                rnd32,
            )
        })?;
        let mut v = proved(&stmt, &proof);
        if let Some(o) = v.as_object_mut() {
            o.insert("message".into(), to_hex(message).into());
        }
        Ok(v)
    }

    /// The balance of `t` (this key's `T`) less `debit`, as digits, else `Argument`.
    fn rest(sk: &Sk, t: &[u8], debit: Option<u64>) -> Result<(u64, [u8; 16])> {
        let t: &[u8; CT_BYTES] = t.try_into().map_err(|_| Error::Argument)?;
        let bal = value(pqzl::try_dec_win(&sk.0.s, t, 0))?;
        let rest = debit
            .and_then(|x| bal.checked_sub(x))
            .ok_or(Error::Argument)?;
        Ok((rest, digits(rest)))
    }

    /// Op 2 (burn, refresh): `Enc(pk_f, balance − debit)` from a fresh seed (CTR-PQZ-0019: never the counter's); `memoHash =
    /// keccak256(ownTag)` (3h, the memo empty) or, feature `vectors`, the vector file's word.
    #[allow(clippy::too_many_arguments)]
    fn debit_own(
        &self,
        seed32: &[u8],
        sk: &Sk,
        d: &Draw,
        form: Form,
        hd: [Word; 20],
        t: &[u8],
        debit: Option<u64>,
        memo_hash: Option<&Word>,
    ) -> Result<Value> {
        system(hd.get(1).ok_or(Error::Argument)?)?;
        let (_, dr) = Self::rest(sk, t, debit)?;
        let (stmt, proof, tag) = own_debit(seed32, sk, d, form, hd, t, dr, memo_hash)?;
        Ok(with_tag(proved(&stmt, &proof), &tag))
    }

    /// Op 1: `Enc([pk_t, pk_f, pk_a], [amount, balance − amount − fee, amount])` from CTR-PQZ-0019's `seed_enc`; on `HASH` the
    /// sender memo in op 7's encoding with the one leg `(amount, toUA)` (`PqzCore.SEALED` = 42, T36a), on `BUNDLE` none;
    /// `memoHash = keccak256(memo ‖ ownTag)` over `u_0` and `v_f` (3h, `PqzCore._parseTransfer`; T15k, T20d2).
    #[allow(clippy::too_many_arguments)]
    fn transfer(
        &self,
        seed32: &[u8],
        sk: &Sk,
        d: &Draw,
        id: &Word,
        h: &Header,
        to_ua: &Word,
        pk_t: &[u8],
        pk_a: Option<&[u8]>,
        t: &[u8],
        amount: u64,
        memo: &Memo,
    ) -> Result<Value> {
        let form = if pk_a.is_some() {
            Form::Transfer
        } else {
            Form::Transfer0
        };
        let salt = d.salt()?;
        let mut hd = h.fill(Debit::header(form, id));
        *hd.get_mut(H_TO).ok_or(Error::Argument)? = *to_ua;
        hd.get_mut(H_SALT)
            .ok_or(Error::Argument)?
            .iter_mut()
            .skip(16)
            .zip(salt)
            .for_each(|(o, b)| *o = b);
        let sealed = match memo {
            Memo::Mode(Mode::Hash) => Some(
                pqz_ffi::memo::seal(d.memo_key(seed32), &hd, pk_a.is_some(), &[(amount, *to_ua)])
                    .ok_or(Error::Argument)?,
            ),
            _ => None,
        };
        let (_, dr) = Self::rest(sk, t, amount.checked_add(h.fee))?;
        let seed = Zeroizing::new(match d.seed_enc {
            Some(s) => s,
            None => seed_enc(
                seed32,
                &h.chain_uid,
                &h.token,
                &h.from_ua,
                &u64_word(h.send_counter),
                &salt,
            )?,
        });
        let dv = digits(amount);
        let mut pks = vec![pk_ref(pk_t)?, &*sk.0.pk];
        let mut msgs = vec![dv, dr];
        if let Some(a) = pk_a {
            pks.push(pk_ref(a)?);
            msgs.push(dv);
        }
        let c = Wiped(answered(pqzl::try_enc_win(&pks, None, &msgs, &seed))?);
        let v = |i: usize| c.0.vs.get(i).map(|v| &v[..]).ok_or(Error::Argument);
        // 3h (proof-path spec C3): `memoHash = keccak256(memo ‖ ownTag)`, the memo `salt ‖ sealedMemo` on HASH, empty on BUNDLE
        let tag = own_tag(seed32, &hd, &c.0.u[..], v(1)?)?;
        let m1 = match memo {
            #[cfg(feature = "vectors")]
            Memo::Given(w) => *w,
            Memo::Mode(_) => {
                crate::keccak256(&[sealed.as_deref().unwrap_or_default(), &tag[..]].concat())
            }
        };
        *hd.get_mut(H_MEMO_HASH).ok_or(Error::Argument)? = match &d.fold {
            Some(fold) => fold(&m1)?,
            None => m1,
        };
        let st = Debit {
            form,
            header: hd,
            pk_f: &sk.0.pk[..],
            pk_t: Some(pk_t),
            pk_a,
            t,
            u: &c.0.u[..],
            v_t: Some(v(0)?),
            v_f: v(1)?,
            v_a: pk_a.map(|_| v(2)).transpose()?,
            u_f: None,
        };
        let stmt = Stmt::Debit(st).encode().map_err(|_| Error::Argument)?;
        let wit = Zeroizing::new(wit_debit(&sk.0, &c.0, &[dv, dr]));
        let mut v = with_tag(
            proved(&stmt, &prove(form.op(), &stmt, &wit, &d.rnd32)?),
            &tag,
        );
        if let (Some(o), Some(m)) = (v.as_object_mut(), sealed) {
            o.insert("memo".into(), to_hex(&m).into());
        }
        Ok(v)
    }

    /// Op 7: `pqzl::enc_multi` from CTR-PQZ-0019's `seed_enc`, `recipientsHash` over the legs' UAs; on `HASH` the sender memo
    /// `salt ‖ sealedMemo` under `seed32`, on `BUNDLE` none; `memoHash = keccak256(memo ‖ ownTag)` over `u_0` and `v_f` (3h) or,
    /// feature `vectors`, the vector file's word.
    #[allow(clippy::too_many_arguments)]
    fn multi(
        &self,
        seed32: &[u8],
        sk: &Sk,
        d: &Draw,
        id: &Word,
        h: &Header,
        legs: &[(Vec<u8>, Word, u64)],
        pk_a: Option<&[u8]>,
        t: &[u8],
        mode: Mode,
        memo_hash: Option<&Word>,
    ) -> Result<Value> {
        let (m, aud) = (legs.len(), pk_a.is_some());
        if !built_legs(id).contains(&m) {
            return Err(Error::Argument);
        }
        let total = legs.iter().try_fold(h.fee, |a, l| a.checked_add(l.2));
        let (_, df) = Self::rest(sk, t, total)?;
        let salt = d.salt()?;
        let mut hd = h.fill(Multi::header(id, m, aud));
        *hd.get_mut(H_RECIPIENTS_HASH).ok_or(Error::Argument)? =
            crate::keccak256(&legs.iter().flat_map(|l| l.1).collect::<Vec<u8>>());
        hd.get_mut(H_SALT)
            .ok_or(Error::Argument)?
            .iter_mut()
            .skip(16)
            .zip(salt)
            .for_each(|(o, b)| *o = b);
        let memo_legs: Vec<(u64, Word)> = legs.iter().map(|l| (l.2, l.1)).collect();
        let memo_key = d.memo_key(seed32);
        let memo = match mode {
            Mode::Hash => {
                Some(pqz_ffi::memo::seal(memo_key, &hd, aud, &memo_legs).ok_or(Error::Argument)?)
            }
            Mode::Bundle => None,
        };
        let seed = Zeroizing::new(match d.seed_enc {
            Some(s) => s,
            None => seed_enc(
                seed32,
                &h.chain_uid,
                &h.token,
                &h.from_ua,
                &u64_word(h.send_counter),
                &salt,
            )?,
        });
        let d_legs: Vec<[u8; 16]> = legs.iter().map(|l| digits(l.2)).collect();
        let enc_legs: Vec<(&[u8; PK_BYTES], [u8; 16])> = legs
            .iter()
            .zip(&d_legs)
            .map(|(l, dl)| Ok((pk_ref(&l.0)?, *dl)))
            .collect::<Result<_>>()?;
        let pk_a_ref = pk_a.map(pk_ref).transpose()?;
        let c = WipedMulti(answered(pqzl::enc_multi(
            &sk.0.pk, df, &enc_legs, pk_a_ref, &seed,
        ))?);
        // 3h (proof-path spec C3): `memoHash = keccak256(memo ‖ ownTag)` over `u_0` and `v_f`, the memo empty on BUNDLE
        let tag = own_tag(
            seed32,
            &hd,
            &c.0.groups.first().ok_or(Error::Argument)?.u[..],
            &c.0.v_f[..],
        )?;
        *hd.get_mut(H_MEMO_HASH).ok_or(Error::Argument)? = match memo_hash {
            Some(w) => *w,
            None => crate::keccak256(&[memo.as_deref().unwrap_or_default(), &tag[..]].concat()),
        };
        let pks = legs
            .iter()
            .flat_map(|l| l.0.iter().copied())
            .collect::<Vec<u8>>();
        let us =
            c.0.groups
                .iter()
                .flat_map(|g| g.u.iter().copied())
                .collect::<Vec<u8>>();
        let (vs, v_as) = (c.0.v.concat(), c.0.v_a.concat());
        let st = Multi {
            header: hd,
            m,
            pk_f: &sk.0.pk[..],
            pks: &pks,
            pk_a,
            t,
            us: &us,
            vs: &vs,
            v_f: &c.0.v_f,
            v_as: aud.then_some(&v_as[..]),
        };
        let stmt = st.encode().map_err(|_| Error::Argument)?;
        let wit = Zeroizing::new(wit_multi(&sk.0, &c.0, &d_legs, df));
        let mut v = with_tag(
            proved(
                &stmt,
                &prove(pqz_ffi::stmt::OP_TRANSFER_MULTI, &stmt, &wit, &d.rnd32)?,
            ),
            &tag,
        );
        if let (Some(o), Some(memo)) = (v.as_object_mut(), memo) {
            o.insert("memo".into(), to_hex(&memo).into());
        }
        Ok(v)
    }

    /// Op 4 `SENDER_S` of leg 0 of an op 1 transfer (`multi` `None`, `aud` its auditorOn) or leg `j` of an op 7 transfer of `M`
    /// legs (`multi` `Some((M, j))`) from a caller's statement (feature `vectors`, the vector files' rows): `r, e1, e2_t`
    /// re-derived from CTR-PQZ-0019's `seed_enc` (the transfer's `fromUA`, `sendCounter`, `salt`; `chainUid` and `token` from the
    /// statement), checked against the statement's `u` and `v`.
    #[cfg(feature = "vectors")]
    #[allow(clippy::too_many_arguments)]
    fn disclose_sender(
        &self,
        seed32: &[u8],
        d: &Draw,
        stmt: &[u8],
        s: &Disclose<'_>,
        from_ua: &Word,
        send_counter: u64,
        salt: &[u8; 16],
        aud: bool,
        multi: Option<(usize, usize)>,
    ) -> Result<Value> {
        let Disclose {
            words,
            pk: pk_t,
            u,
            v,
            ..
        } = s.clone();
        let seed = self.sender_seed(seed32, d, &words, from_ua, send_counter, salt)?;
        let (mut c, i) = self.sender_enc(&seed, pk_t, aud, multi, &words, digits(s.amount()))?;
        // Fable P3-1: the re-derived `u`, `v` against the statement's in constant time (`subtle`)
        let v_eq = c.0.vs.get(i).map_or(Choice::from(0), |x| x[..].ct_eq(v));
        if !bool::from(c.0.u[..].ct_eq(u) & v_eq) {
            return Err(Error::Argument);
        }
        c.0.e2.swap(0, i);
        let wit = Zeroizing::new(wit_ds(&c.0));
        Ok(proved(
            stmt,
            &prove(Form::DiscloseSender.op(), stmt, &wit, &d.rnd32)?,
        ))
    }

    /// Op 4 `SENDER_S` of leg `j` of the handle's own entry, rebuilt from its words (T15l, Fable P2-1; spec no-decryption-oracle
    /// §4.6): `r, e1, e2_j` re-derived from CTR-PQZ-0019's `seed_enc` (`fromUA`, `sendCounter`, the blob's salt; `chainUid` and
    /// `token` the location's) by encrypting zero to the leg owner's registered key; the amount is the entry's own, read from the
    /// leg's `v` less that encryption (`Δ·digit` per coefficient, never a caller's guess); the leg's `u` and `v` must equal the
    /// re-derivation at that amount (constant time), else `Argument`. An `M = 1` entry is op 1's or op 7's (one shape, and one
    /// re-derivation: op 1 is op 7's encryption with `M = 1`, group 0's seed `seed_enc`). Group 3g's additive recovery (KV-11):
    /// `u` depends on no recipient key, so it is checked once (another version of the sender: `Argument` before any leg key),
    /// then each of the leg owner's keys `pk_ts` on its own; the first whose `v` matches is the leg's version. Then the
    /// statement (`pk` that key, `u`, `v` the leg's) and its proof: `{stmt, proof, amount, legKey}` (`legKey` its index).
    #[allow(clippy::too_many_arguments)]
    fn disclose_sender_leg(
        &self,
        seed32: &[u8],
        d: &Draw,
        mut words: [Word; DISC_WORDS],
        pk_ts: &[Vec<u8>],
        ct: &[u8],
        from_ua: &Word,
        send_counter: u64,
        salt: &[u8; 16],
        aud: bool,
        m: usize,
        j: usize,
    ) -> Result<Value> {
        let seed = self.sender_seed(seed32, d, &words, from_ua, send_counter, salt)?;
        let (u, v) = ct.split_at(PK_BYTES);
        let mut found = None;
        for (x, pk_t) in pk_ts.iter().enumerate() {
            #[cfg(feature = "vectors")]
            SENDER_TRIALS.with(|n| n.set(n.get() + 1));
            let (c, i) = self.sender_enc(&seed, pk_t, aud, Some((m, j)), &words, [0; 16])?;
            if x == 0 && !bool::from(c.0.u[..].ct_eq(u)) {
                return Err(Error::Argument);
            }
            let (amount, v_eq) = sender_amount(v, c.0.vs.get(i).ok_or(Error::Argument)?);
            if bool::from(v_eq) {
                found = Some((x, pk_t, c, i, amount));
                break;
            }
        }
        let (x, pk_t, mut c, i, amount) = found.ok_or(Error::Argument)?;
        *words.get_mut(DW_AMOUNT).ok_or(Error::Argument)? = u64_word(amount);
        let stmt = Stmt::Disclose(Disclose {
            form: Form::DiscloseSender,
            words,
            pk: pk_t,
            u,
            v,
        })
        .encode()
        .map_err(|_| Error::Argument)?;
        c.0.e2.swap(0, i);
        let wit = Zeroizing::new(wit_ds(&c.0));
        let mut out = proved(
            &stmt,
            &prove(Form::DiscloseSender.op(), &stmt, &wit, &d.rnd32)?,
        );
        if let Some(o) = out.as_object_mut() {
            o.insert("amount".into(), amount.into());
            o.insert("legKey".into(), x.into());
        }
        Ok(out)
    }

    /// CTR-PQZ-0019's `seed_enc` of the sender's transfer named by op 4's `words` (`chainUid` word 3, `token` word 4).
    fn sender_seed(
        &self,
        seed32: &[u8],
        d: &Draw,
        words: &[Word; DISC_WORDS],
        from_ua: &Word,
        send_counter: u64,
        salt: &[u8; 16],
    ) -> Result<Zeroizing<[u8; 32]>> {
        let (chain_uid, token) = (
            words.get(3).ok_or(Error::Argument)?,
            words.get(4).ok_or(Error::Argument)?,
        );
        let token: [u8; 20] = token
            .get(12..)
            .and_then(|t| t.try_into().ok())
            .ok_or(Error::Argument)?;
        Ok(Zeroizing::new(match d.seed_enc {
            Some(x) => x,
            None => seed_enc(
                seed32,
                chain_uid,
                &token,
                from_ua,
                &u64_word(send_counter),
                salt,
            )?,
        }))
    }

    /// The sender's re-encryption of the transfer's leg: op 1 (`multi` `None`: `[pk_t, pk_f, (pk_a)]`, leg 0) or op 7 group
    /// `j / per` (`multi` `Some((M, j))`), `dv` at the leg, zero elsewhere; position `x` of the other recipients holds the public
    /// [`stand_in`] key `x` (the randomness `r, e1, e2` depends on their count only; review 3w u3-4: the cores refuse one key at one
    /// window twice under one randomness, so this handle's `pk` cannot stand in for them all). The encryption and the leg's index.
    fn sender_enc(
        &self,
        seed: &[u8; 32],
        pk_t: &[u8],
        aud: bool,
        multi: Option<(usize, usize)>,
        words: &[Word; DISC_WORDS],
        dv: [u8; 16],
    ) -> Result<(Wiped, usize)> {
        let id = system(words.get(1).ok_or(Error::Argument)?)?;
        let pk_t = pk_ref(pk_t)?;
        // the recipients' count and windows, the leg's index `i` among them, the seed of its group
        let (n, i, win, seed) = match multi {
            None => (2 + aud as usize, 0, None, *seed),
            Some((m, j)) => {
                if !built_legs(&id).contains(&m) || j >= m {
                    return Err(Error::Argument);
                }
                let per = legs_per_group(aud);
                let (g, lo) = (j / per, j / per * per);
                let legs = (lo + per).min(m) - lo;
                let mut win = vec![0u8; legs + (g == 0) as usize];
                if aud {
                    win.extend((0..legs).map(|w| w as u8));
                }
                (win.len(), j - lo, Some(win), pqzl::enc_group_seed(seed, g))
            }
        };
        let others: Vec<[u8; PK_BYTES]> = (0..n).map(stand_in).collect();
        let pks: Vec<&[u8; PK_BYTES]> = others
            .iter()
            .enumerate()
            .map(|(x, s)| if x == i { pk_t } else { s })
            .collect();
        let mut msgs = vec![[0u8; 16]; n];
        *msgs.get_mut(i).ok_or(Error::Argument)? = dv;
        let seed = Zeroizing::new(seed);
        Ok((
            Wiped(answered(pqzl::try_enc_win(
                &pks,
                win.as_deref(),
                &msgs,
                &seed,
            ))?),
            i,
        ))
    }

    /// A keyed tag of `data` by which this key's holder alone knows a payment of its own again ([`store_seal`]): to anyone else
    /// it is random, and two tags of one payment show no tie.
    pub fn payment_tag(&self, data: &[u8]) -> Result<[u8; 48]> {
        self.secret
            .with(|s| store_seal::payment_tag(s, PAYMENT_TAG, data))?
    }

    /// Whether `tag` is this key's [`Self::payment_tag`] of `data`.
    pub fn is_payment_tag(&self, tag: &[u8], data: &[u8]) -> Result<bool> {
        self.secret
            .with(|s| store_seal::is_payment_tag(s, PAYMENT_TAG, tag, data))?
    }

    fn cache_key(seed32: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        let k = hkdf_sha256(seed32, &[], CACHE_INFO, 32)?;
        Ok(Zeroizing::new(
            k.as_slice().try_into().map_err(|_| Error::Argument)?,
        ))
    }

    fn cache_aad() -> Vec<u8> {
        [b"pqz-cache:", pqz_ffi::stmt::SET.as_bytes()].concat()
    }

    fn seal_box(&self, entries: &[u8], iv: &[u8; 12]) -> Result<String> {
        if entries.len() > crate::wallet::MAX_PT {
            return Err(Error::Argument);
        }
        let ct = self.secret.with(|s| {
            aead_seal(
                Alg::Aes256Gcm,
                &*Self::cache_key(s)?,
                iv,
                &Self::cache_aad(),
                entries,
            )
        })??;
        Ok(json!({"iv": Base64UrlUnpadded::encode_string(iv), "ct": Base64UrlUnpadded::encode_string(&ct)}).to_string())
    }

    /// The balance-cache box `{iv, ct}` of `entries` (the caller's bytes, at most 1 MiB) under this key, a fresh iv.
    pub fn seal_balance_cache(&self, entries: &[u8]) -> Result<String> {
        let mut iv = [0u8; 12];
        OsRng.try_fill_bytes(&mut iv).map_err(|_| Error::Rng)?;
        self.seal_box(entries, &iv)
    }

    /// The entries of a box; `Argument` for a box that is not `{iv, ct}` (base64url, a 12-byte iv), `Aead` for one that does
    /// not open under this key and set (an empty cache).
    pub fn open_balance_cache(&self, box_json: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let Value::Object(o) = bounded::json(box_json, BOX_MAX, BOX_DEPTH)? else {
            return Err(Error::Argument);
        };
        let field = |k: &str| {
            o.get(k)
                .and_then(Value::as_str)
                .and_then(|s| Base64UrlUnpadded::decode_vec(s).ok())
                .ok_or(Error::Argument)
        };
        if o.len() != 2 {
            return Err(Error::Argument);
        }
        let iv: [u8; 12] = field("iv")?.try_into().map_err(|_| Error::Argument)?;
        let ct = field("ct")?;
        self.secret.with(|s| {
            aead_open(
                Alg::Aes256Gcm,
                &*Self::cache_key(s)?,
                &iv,
                &Self::cache_aad(),
                &ct,
            )
        })?
    }
}

/// Test-only (feature `vectors`, never in a release build): pqz-core's vector keys and randomness.
#[cfg(feature = "vectors")]
impl PqzKey {
    /// A handle over `seed32` in a store of its own (the vector files key by KeyGen seed).
    pub fn vectors_from_seed32(seed32: &[u8; 32]) -> Result<PqzKey> {
        let pk = keygen(seed32)?.0.pk.to_vec();
        Ok(PqzKey {
            account: 0,
            index: 0,
            version: None,
            pk,
            secret: SecretStore::single(seed32)?,
            session: Default::default(),
        })
    }
    /// [`PqzKey::call`] at the given randomness.
    pub fn vectors_call(&self, cmd: &str, request_json: &[u8], d: &Draw) -> Result<String> {
        self.run(&PqzCmd::from_json(cmd, request_json)?, d)
    }
    /// Op 3 over a given `message` (the vector files' `R_REG` is the self-test's): `(stmt, proof)`.
    pub fn vectors_register_message(
        &self,
        id: &Word,
        message: &Word,
        rnd32: &[u8; 32],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let v = self.register(&system(id)?, message, rnd32)?;
        let get = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .and_then(from_hex)
                .ok_or(Error::Argument)
        };
        Ok((get("stmt")?, get("proof")?))
    }
    /// [`PqzKey::seal_balance_cache`] at a given iv.
    pub fn vectors_seal_balance_cache(&self, entries: &[u8], iv: &[u8; 12]) -> Result<String> {
        self.seal_box(entries, iv)
    }
}
