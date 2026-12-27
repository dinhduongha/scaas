// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0053's issuance check ("One seed for both", Codex RR-8) and ZAP-0074's published-request row (zether-pool L3
//! Task 12): a handle issues a payment request, and signs a `UAPaymentRequestRecord`, only when the KEM public key it
//! rebuilds for `(ua, 1, version)` hashes to the registry's `kemPkHash` the caller read (`KemHashMismatch`) and the
//! address is its own `a_k` of that version and `k` (`Argument`). The record's `kemPkHash` word (ZAP-0054, owner
//! 2026-12-13): the rebuilt key's hash, or zero when the caller asks for it by passing a zero word, no other value
//! (`KemHashMismatch`, nothing signed); an `msig` cosigner signs the issuing member's record when its word is zero or the
//! version's registered hash. On a view handle (ZAP-0087) the KEM seed is the export's and `a_k` its `o` and
//! `ivkSeed_v`'s; the check is the same. The dedications and the gap limit are the SDK's.
//!
//! **One rule for both families** (the PQZ design's PQP-0090 is this rule with family 2; pqz-pool L3 controller call 6,
//! Task 6): [`Issuer`] takes the family and an `a_k` of the family's width (32 B for family 1, 8 `u64be` words for
//! family 2), and [`Issuer::sign_current`] adds ZAP-0054's `seq` (the token's current `paymentRequestCount`). This file
//! is compiled under either pool feature as `wallet::issue` (`wallet/mod.rs`; the Zether pool reaches it as
//! `pool::issue`); the Zether handle's `Issuer` impl is in `pool.rs`, its calls here under `zether`. UNAUDITED.
#[cfg(feature = "zether")]
use super::ZetherPoolSpend;
use crate::ua_portable::{purpose_payment_kem, PaymentRequestRecord};
use crate::wallet::eip712::to_hex;
use crate::wallet::{Error, RecordCustody, Result, UaKey};
use serde_json::{json, Value};

type Word = [u8; 32];

/// What the signer of a published request was shown (ZAP-0075's published-request row, zether-pool L3 Task 19): the
/// chain, the token, the version, `k` and `kemPkHash`; with `kemPkHash` zero, `zero_limit`: ZAP-0054's stated limit was
/// shown (the request names no key: a payment made on it can be undeliverable). The other lines are the caller's text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestShown {
    pub chain_uid: Word,
    pub token: [u8; 20],
    pub version: u64,
    pub k: u32,
    pub kem_pk_hash: Word,
    pub zero_limit: bool,
    /// The statement "this address is not derived from this wallet's own seed" ([`NotOwnSeed`]), shown exactly when it
    /// holds; `None` when the signing key's wallet derives the record's address itself (owner ruling 2026-12-23).
    pub not_own_seed: Option<NotOwnSeed>,
}

/// Why a published request's address is not the signing wallet's own (owner ruling 2026-12-23, beside ZAP-0087's
/// comparison of `check`): the signing key's wallet derives another address for the request's UA, chain, token,
/// version and `k` from its own seed (`Differs`), or holds no seed to derive one (`NoSeed`). Not a refusal: the call signs
/// once the shown terms hold the statement, as any checked term.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotOwnSeed {
    Differs,
    NoSeed,
}

/// The statement due for a record of address `a_k` when the signing wallet's own seed gives `own` (`None`: no seed).
pub(crate) fn not_own_seed(own: Option<&[u8]>, a_k: &[u8]) -> Option<NotOwnSeed> {
    match own {
        None => Some(NotOwnSeed::NoSeed),
        Some(a) if a == a_k => None,
        Some(_) => Some(NotOwnSeed::Differs),
    }
}

/// The shown terms those of the record `r`, the stated limit shown when its `kemPkHash` is zero (`Argument`); `k = 0`
/// `Argument` first, for every signer of a record: no request's (every payer refuses it), and the slot is write-once (Codex
/// P3-9, review MD-3).
pub(crate) fn request_shown(s: &RequestShown, r: &PaymentRequestRecord) -> Result<()> {
    if r.k == 0 {
        return Err(Error::Argument);
    }
    if s.chain_uid != r.chain_uid {
        return Err(Error::Argument);
    }
    if s.token != r.token {
        return Err(Error::Argument);
    }
    if s.version != r.kem_version {
        return Err(Error::Argument);
    }
    if s.k != r.k {
        return Err(Error::Argument);
    }
    if s.kem_pk_hash != r.kem_pk_hash {
        return Err(Error::Argument);
    }
    if r.kem_pk_hash == [0; 32] && !s.zero_limit {
        return Err(Error::Argument);
    }
    Ok(())
}

/// What a handle that issues requests gives the check: its pool, its payment KEM family, its payment KEM key of a
/// version, its `a_k`.
pub(crate) trait Issuer {
    fn pool(&self) -> (Word, Word, [u8; 20]);
    fn family(&self) -> u8;
    fn kem_pk(&self, version: u64) -> Result<Vec<u8>>;
    fn addr(&self, version: u64, k: u32) -> Result<Vec<u8>>;
    /// `key` is of this handle's wallet store ([`crate::wallet::one_store`]): the request's address is this handle's seed's, so
    /// another wallet's key would publish, under its UA, an address its own seed cannot spend from. An imported view handle has
    /// no wallet's store: nothing to compare (its impl).
    fn one_wallet(&self, key: &UaKey) -> Result<()>;
    /// The address `key`'s own wallet derives from its seed for this handle's UA, chain and token at `(version, k)`, under
    /// that store's lease; `None` for a wallet that holds no seed.
    fn own_seed_address(&self, key: &UaKey, version: u64, k: u32) -> Result<Option<Vec<u8>>>;

    /// The rebuilt key and `a_k` of `(version, k)`, `k ≥ 1`, once the key's hash is `registered`.
    fn checked(&self, version: u64, k: u32, registered: &Word) -> Result<(Vec<u8>, Vec<u8>)> {
        if k == 0 {
            return Err(Error::Argument);
        }
        let kem_pk = self.kem_pk(version)?;
        if crate::keccak256(&kem_pk) != *registered {
            return Err(Error::KemHashMismatch);
        }
        Ok((kem_pk, self.addr(version, k)?))
    }

    /// ZAP-0076's request form (the named fields `wire::request_check` reads; PQP-0115's for family 2) of
    /// `(version, k)`.
    fn issue(&self, version: u64, k: u32, registered: &Word) -> Result<Value> {
        let (kem_pk, a_k) = self.checked(version, k, registered)?;
        let (ua, chain_uid, token) = self.pool();
        Ok(json!({
            "chainUid": to_hex(&chain_uid),
            "token": to_hex(&token),
            "recipient": to_hex(&ua),
            "family": to_hex(&[self.family()]),
            "kemVersion": to_hex(&version.to_be_bytes()),
            "kemPkHash": to_hex(registered),
            "kemPk": to_hex(&kem_pk),
            "k": to_hex(&k.to_be_bytes()),
            "aK": to_hex(&a_k),
        }))
    }

    /// `key`'s signature of the record `r` once it passed the check and `shown` equals it (the UA's own key, or an
    /// `msig` member's), `key` of this handle's wallet store (`Argument` first); `shown.not_own_seed` the statement due
    /// when `key`'s wallet derives another address, or none ([`NotOwnSeed`]).
    fn sign(
        &self,
        key: &UaKey,
        r: &PaymentRequestRecord,
        registered: &Word,
        shown: &RequestShown,
    ) -> Result<Vec<u8>> {
        self.one_wallet(key)?;
        let (ua, chain_uid, token) = self.pool();
        if (r.ua, r.family, r.chain_uid, r.token) != (ua, self.family(), chain_uid, token) {
            return Err(Error::Argument);
        }
        let (_, a_k) = self.checked(r.kem_version, r.k, registered)?;
        if r.a_k != a_k {
            return Err(Error::Argument);
        }
        if r.kem_pk_hash != [0; 32] && r.kem_pk_hash != *registered {
            return Err(Error::KemHashMismatch);
        }
        request_shown(shown, r)?;
        // the address against the signing wallet's own seed (owner ruling 2026-12-23): another, or none to compare with,
        // signs only once the shown terms say so; a statement shown when none is due is refused as any other term
        let own = self.own_seed_address(key, r.kem_version, r.k)?;
        if shown.not_own_seed != not_own_seed(own.as_deref(), &r.a_k) {
            return Err(Error::Argument);
        }
        signed(key, r)
    }

    /// [`Issuer::sign`] of a record whose `seq` is `count`, the token's current `paymentRequestCount(ua, family, token)`
    /// as the caller read it (ZAP-0053 "One seed for both", ZAP-0054: the record's position in the token's list), else
    /// `Argument`, nothing signed.
    fn sign_current(
        &self,
        key: &UaKey,
        r: &PaymentRequestRecord,
        registered: &Word,
        shown: &RequestShown,
        count: u32,
    ) -> Result<Vec<u8>> {
        if r.seq != count {
            return Err(Error::Argument);
        }
        self.sign(key, r, registered, shown)
    }
}

/// The record's signature: under `PURPOSE_PAYMENT_KEM` by the UA's own key, or as a member of the `msig` `r.ua`.
fn signed(key: &UaKey, r: &PaymentRequestRecord) -> Result<Vec<u8>> {
    if key.ua() == Some(r.ua) {
        let digest = r.digest().map_err(|_| Error::Argument)?;
        return key.sign_ua(&purpose_payment_kem(), &digest);
    }
    key.sign_member(&r.ua, &r.message(0x0120).map_err(|_| Error::Argument)?)
}

#[cfg(feature = "zether")]
impl ZetherPoolSpend {
    /// A payment request of this handle's UA under payment KEM `version` at `k ≥ 1`, in ZAP-0076's named fields, issued
    /// only when this seed's key of `(ua, 1, version)` hashes to `registered`, the registry's `kemPkHash` the caller read
    /// (`KemHashMismatch`; `k = 0` `Argument`).
    pub fn issue_request(&self, version: u64, k: u32, registered: &Word) -> Result<Value> {
        self.issue(version, k, registered)
    }

    /// `key`'s signature of the published request `r` (`setPaymentRequest`) after the issuance check: `r.seq` the
    /// token's current `paymentRequestCount` `count` the caller read (ZAP-0054, `Argument`), `r` of this handle's UA,
    /// family 1 and pool, its `a_k` this seed's of `(kemVersion, k)` (`Argument`), the key's hash `registered` and
    /// `r.kem_pk_hash` that hash or zero (`KemHashMismatch`), then `shown` equal to `r` (ZAP-0075, `Argument`). The UA's
    /// own key signs under `PURPOSE_PAYMENT_KEM`; another key as a member of the `msig` `r.ua`.
    pub fn sign_payment_request(
        &self,
        key: &UaKey,
        r: &PaymentRequestRecord,
        registered: &Word,
        shown: &RequestShown,
        count: u32,
    ) -> Result<Vec<u8>> {
        self.sign_current(key, r, registered, shown, count)
    }
}

impl UaKey {
    /// As a cosigner of the `msig` `r.ua`: the member signature of the record the issuing member built, when its
    /// `kemPkHash` is zero or `registered`, the version's registered hash the caller read (`KemHashMismatch`), and
    /// `shown` equals it (ZAP-0075, `Argument`); `k = 0` `Argument` ([`request_shown`]). `count`: the token's current
    /// `paymentRequestCount` as this cosigner read it, the record's `seq` (ZAP-0054, `Argument`): a record signed for a later
    /// position is one anybody lands later. `custody`: the `msig` as this cosigner read it and the building member's
    /// attestation of `r` (role 3), verified here (`Argument`; ZAP-0053, PQP-0090). Either family.
    pub fn cosign_payment_request(
        &self,
        r: &PaymentRequestRecord,
        registered: &Word,
        shown: &RequestShown,
        custody: &RecordCustody<'_>,
        count: u32,
    ) -> Result<Vec<u8>> {
        if r.seq != count {
            return Err(Error::Argument);
        }
        // a zero `registered`: no version published, `UAPaymentRequestVersion` whatever the word (B-03)
        if *registered == [0; 32] || (r.kem_pk_hash != [0; 32] && r.kem_pk_hash != *registered) {
            return Err(Error::KemHashMismatch);
        }
        request_shown(shown, r)?;
        custody.of_request(r, registered)?;
        self.sign_member(&r.ua, &r.message(0x0120).map_err(|_| Error::Argument)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// B6: an address the signing wallet derives itself needs no statement; another is `Differs`, and a wallet with no
    /// seed to compare with is `NoSeed`, never taken as equal.
    #[test]
    fn not_own_seed_tells_differs_from_no_seed() {
        let a = [7u8; 32];
        assert_eq!(not_own_seed(Some(&a), &a), None, "its own");
        assert_eq!(
            not_own_seed(Some(&[8; 32]), &a),
            Some(NotOwnSeed::Differs),
            "another seed's"
        );
        assert_eq!(
            not_own_seed(None, &a),
            Some(NotOwnSeed::NoSeed),
            "no seed to compare with"
        );
    }
}
