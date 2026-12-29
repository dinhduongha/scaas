// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What the pool's taxed payment tests share beside `ztax`: alice's notes in the pool of the same token, and a proven payment from
//! one. Proofs over an INSECURE seeded test string. UNAUDITED.
#![allow(dead_code)] // each test file uses a part
use crate::ztax::*;
use scaas_ua::facade::tax_read::{KemCache, TaxPayment};
use scaas_ua::facade::zether_pool::keys::PoolKeys;
use scaas_ua::facade::zether_pool::tree::TreeState;
use scaas_ua::facade::zether_pool::typed::PoolDomain;
use scaas_ua::facade::zether_tax::*;
use scaas_ua::wallet::{
    DepositShown, NoteOpening, PoolTaxArgs, PoolTaxPayment, PublicDepositArgs, ZetherPoolSpend,
};
use std::sync::OnceLock;

/// The value of a note.
pub const V: u64 = 1_000;

pub fn keys() -> &'static PoolKeys {
    static K: OnceLock<PoolKeys> = OnceLock::new();
    K.get_or_init(PoolKeys::vectors_test_string)
}
pub fn domain(x: &World) -> PoolDomain {
    PoolDomain {
        contract: x.token(),
        chain_id: 31337,
        chain_uid: x.chain_uid(),
    }
}
/// alice's pool.
pub fn spend(x: &World) -> ZetherPoolSpend {
    let at = (x.alice.ua(), x.chain_uid(), x.token());
    x.w.zether_pool_spend(at.0, at.1, at.2).unwrap()
}

/// A public deposit of [`V`] to its own pool.
pub struct Landed {
    pub leaf: Word,
    pub label: Word,
    pub salt: [u8; 16],
    pub nonce: u64,
}
pub fn deposit(x: &World, h: &ZetherPoolSpend, nonce: u64, creator: bool) -> Landed {
    let args = PublicDepositArgs {
        domain: &domain(x),
        denomination: V,
        payee: None,
        nonce,
        valid_until_block: 1,
        creator,
        dummy: false,
    };
    let shown = DepositShown {
        amount: V,
        fee: 0,
        auditor: false,
        payee: None,
        group_terms: false,
        attesting: None,
    };
    let p = h.deposit_public(&args, &shown, None).unwrap();
    Landed {
        leaf: p.leaf,
        label: p.label,
        salt: h_salt(&p.fields["salt"]),
        nonce,
    }
}
fn h_salt(v: &serde_json::Value) -> [u8; 16] {
    h(v).try_into().unwrap()
}
pub fn own(l: &Landed) -> NoteOpening<'static> {
    NoteOpening::Deposit {
        v: V,
        label: l.label,
        source: 2,
        nonce: l.nonce,
        salt: l.salt,
    }
}

/// A relayed payment at public fee 5 from the note at `index` of `pages`.
pub fn args<'a>(
    from: &'a TreeState,
    pages: &'a [&'a [u8]],
    index: u32,
    opening: NoteOpening<'a>,
    creator: bool,
) -> PoolTaxArgs<'a> {
    PoolTaxArgs {
        creator,
        auditor_link: false,
        auditor_epoch: 3,
        index,
        from,
        pages,
        path: None,
        opening,
        association: None,
        relayer: [0; 32],
        fee: 5,
        valid_until_block: 1_000_000,
        payee: None,
    }
}

/// `p` over `r` from the one note `l` of an otherwise empty tree.
pub fn pay(
    h: &ZetherPoolSpend,
    l: &Landed,
    creator: bool,
    r: &ZetherBuildRead,
    p: &TaxPayment,
) -> Result<PoolTaxPayment, ZetherTaxError> {
    let (from, page) = (TreeState::empty(), l.leaf);
    let pages = [&page[..]];
    let a = args(&from, &pages, 0, own(l), creator);
    h.pay_with_tax(keys(), &a, r, p, &mut KemCache::default(), None)
}
