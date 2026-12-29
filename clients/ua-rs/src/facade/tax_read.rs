// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What every route's builder of a taxed payment takes alike (PTX-0011, PTX-0043; ZTX-0004, ZTX-0005): the payment a buyer asks
//! for, how the build read was served, the terms, and the payment KEM key an envelope is sealed to with the check of its stored
//! record. No route's key, ciphertext or proof is here. This library reads nothing from a network. UNAUDITED.
use crate::pay::PayMeta;
use crate::tax::{StatedTax, TaxClass, TaxRefusal};
use crate::ua_portable::{
    check_payment_kem_record_current, Accepted as Slots, Members, MsigAt, UASig,
};
use crate::wallet::kem_pk_check;

type Word = [u8; 32];
const MSIG: u16 = 0x0120;

/// Who served the read (ARCH-POS-0015), one answer for all of it at one block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Served {
    /// A node the user named, or the default one, alone.
    NamedOrDefault,
    /// One discovered node alone: never enough to encrypt to.
    Discovered,
    /// The same answer from `agreed` of the `asked` nodes.
    Agreed { asked: u32, agreed: u32 },
}
impl Served {
    /// A strict majority of at least three nodes.
    pub(super) fn majority(self) -> bool {
        matches!(self, Self::Agreed { asked, agreed }
            if asked >= 3 && agreed <= asked && u64::from(agreed) * 2 > u64::from(asked))
    }
    pub(super) fn enough(self) -> bool {
        self == Self::NamedOrDefault || self.majority()
    }
}

/// The token's tax terms in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TermsRead {
    pub classes: Vec<TaxClass>,
    pub min_amt: u64,
    pub fee_rate_lo: u32,
    pub fee_floor: u64,
}

/// A recipient's payment KEM record at the version `paymentKemLatest` names, with what its signature is checked against
/// ([`check_payment_kem_record_current`]'s parameters).
#[derive(Clone, Copy)]
pub struct PaymentKemRecord<'a> {
    pub version: u64,
    pub kem_pk: &'a [u8],
    /// `paymentKemAt`'s `kemPkHash`: the hash of the key's bytes, or the record is refused.
    pub kem_pk_hash: Word,
    pub sig: &'a UASig,
    pub kind: u16,
    pub key_data: &'a [u8],
    pub members: &'a Members<'a>,
    pub at: &'a MsigAt<'a>,
    pub accepted: Option<&'a Slots<'a>>,
}

/// `paymentKemLatest`'s answer, with `paymentKemCount` telling version 0 from none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KemLatest {
    NonePublished,
    Version(u64),
}

/// A recipient's payment KEM of the payment's own family (`pqz-pool` or `zether-pool`).
#[derive(Clone, Copy)]
pub struct PaymentKemRead<'a> {
    pub ua: Word,
    pub latest: Option<KemLatest>,
    pub record: Option<PaymentKemRecord<'a>>,
}

/// The payment's reference: the block's `payId` and who can read the `payNo` it commits to.
#[derive(Clone, PartialEq, Eq)]
pub enum PayReference {
    /// No reference: `payId` 0.
    None,
    /// `payId` of a `PayMeta` the payer hands over off chain.
    HandedOver { pay_id: Word },
    /// `meta`'s `salt ‖ payNo`, sealed in the payment.
    Sealed { meta: PayMeta, to: SealTo },
}

/// Who reads a sealed reference. On a token with the opening only [`Self::PaymentGroup`]; on any other only an envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealTo {
    /// The payee, the tax account's holder and the auditor: one ciphertext for all of them.
    PaymentGroup,
    /// An envelope to the payee.
    Payee,
    /// An envelope to the payee and one to the tax account.
    PayeeAndTaxAccount,
}

/// A hidden fee: who is paid it (a relayer's UA, as the relayer named it) and how much. An amount of 0 is no fee leg.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HiddenFee {
    pub payee: Word,
    pub amount: u128,
}

/// The payment a buyer asks for, in shielded units. The tax account, the auditor and the terms are the read's, never the caller's.
#[derive(Clone, PartialEq, Eq)]
pub struct TaxPayment {
    pub payee: Word,
    pub net: u128,
    pub tax: u128,
    /// The tax the seller's invoice states, and the class the buyer named, if any.
    pub stated: StatedTax,
    pub class: Option<u8>,
    pub hidden_fee: Option<HiddenFee>,
    /// Where the token leaves the auditor's copy to the payer: whether to give it.
    pub audited: bool,
    pub reference: PayReference,
}

/// A payment KEM record whose signature was verified, for the next payment to its UA. Public bytes only: a wallet may keep it in
/// a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KemEntry {
    pub chain_uid: Word,
    pub registry: [u8; 20],
    pub ua: Word,
    pub family: u8,
    pub version: u64,
    pub key_data: Vec<u8>,
    pub kem_pk: Vec<u8>,
    pub sig: UASig,
}

/// The checked payment KEM records a wallet keeps between payments (ZTX-0005). It saves the check of a record and never a read:
/// an entry serves only a read that gives the same record, every byte of it, under the same version. An `msig`'s record, which
/// chain state judges, is not kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KemCache {
    entries: Vec<KemEntry>,
    /// those of `entries` that came from a file and were not checked here yet
    imported: Vec<KemEntry>,
    #[cfg(feature = "vectors")]
    checks: usize,
}

impl KemCache {
    /// The kept entries, for the wallet's file.
    pub fn entries(&self) -> &[KemEntry] {
        &self.entries
    }
    /// The entries of the wallet's file. Each is checked in full at its first use here: a file says nothing of who wrote it.
    pub fn from_entries(entries: Vec<KemEntry>) -> Self {
        Self {
            imported: entries.clone(),
            entries,
            #[cfg(feature = "vectors")]
            checks: 0,
        }
    }
    /// Test-only (feature `vectors`): how many record signatures were verified through this cache.
    #[cfg(feature = "vectors")]
    pub fn vectors_checks(&self) -> usize {
        self.checks
    }
    fn checked(&self, e: &KemEntry) -> bool {
        self.entries.contains(e) && !self.imported.contains(e)
    }
    fn keep(&mut self, e: KemEntry) {
        self.imported.retain(|x| *x != e);
        self.entries.retain(|x| {
            (x.chain_uid, x.registry, x.ua, x.family) != (e.chain_uid, e.registry, e.ua, e.family)
        });
        self.entries.push(e);
    }
}

/// The payment KEM key of `family` an envelope to `ua` is sealed to: the version published last, its stored record's signature
/// verified here, or once before for the same record (`cache`). `at`: the chain UID and the registry the read is of.
/// `PayEnvelopeNoKey`: none published. `PayEnvelopeKeyUnverified`: a record of another version, one whose `kemPkHash` is not its
/// key's (looked at before the cache), one whose signature does not
/// verify or cannot be decided, or an `msig`'s without the agreement of a majority of at least three nodes.
pub(crate) fn payment_kem(
    reads: &[PaymentKemRead],
    served: Served,
    at: (&Word, &[u8; 20]),
    ua: &Word,
    family: u8,
    cache: &mut KemCache,
) -> core::result::Result<(u64, Vec<u8>), TaxRefusal> {
    let mut found = reads.iter().filter(|p| p.ua == *ua);
    let (Some(p), None) = (found.next(), found.next()) else {
        return Err(TaxRefusal::ReadUnverified);
    };
    let latest = match p.latest.ok_or(TaxRefusal::ReadUnverified)? {
        KemLatest::NonePublished => return Err(TaxRefusal::PayEnvelopeNoKey),
        KemLatest::Version(v) => v,
    };
    let r = p.record.ok_or(TaxRefusal::ReadUnverified)?;
    let unverified = TaxRefusal::PayEnvelopeKeyUnverified;
    let hashed = crate::keccak256(r.kem_pk) == r.kem_pk_hash;
    if r.version != latest || !hashed || (r.kind == MSIG && !served.majority()) {
        return Err(unverified);
    }
    let entry = KemEntry {
        chain_uid: *at.0,
        registry: *at.1,
        ua: *ua,
        family,
        version: latest,
        key_data: r.key_data.to_vec(),
        kem_pk: r.kem_pk.to_vec(),
        sig: r.sig.clone(),
    };
    if r.kind == MSIG || !cache.checked(&entry) {
        #[cfg(feature = "vectors")]
        {
            cache.checks += 1;
        }
        check_payment_kem_record_current(
            r.kind, r.key_data, ua, family, latest, r.kem_pk, r.sig, r.members, r.at, r.accepted,
        )
        .map_err(|_| unverified)?;
        kem_pk_check(r.kem_pk).map_err(|_| unverified)?;
        if r.kind != MSIG {
            cache.keep(entry);
        }
    }
    Ok((latest, r.kem_pk.to_vec()))
}
