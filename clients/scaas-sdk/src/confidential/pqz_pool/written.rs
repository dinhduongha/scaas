// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool records of the tests as the token writes them, one function for each contract entry (`PqzPoolWithdrawLib`,
//! `PqzPoolExitLib`, `PqzPoolTaxLib`, `PqzPoolDepositLib`): what an entry does not write stays zero here, so no test reads a field
//! that no chain has. A later entry of a key is written over its record, as the views show it at every place of the log. UNAUDITED.
#![allow(dead_code, clippy::panic)]
use super::door::W;
use super::pages::abi::PqzPoolLinkRecord as Link;
use super::pages::{
    Deposit, Digest, El, Spend, HIDDEN, LANDED, LINKS, POOL_ROOT, SPENDS, STEPS_A, SUNK,
};
use crate::confidential::words::{add, map_slot};
use alloy::primitives::Address;
use scaas_ua::facade::pqz_pack::{PKP, VP};

/// `source` of a public deposit.
const PUBLIC: u8 = 2;

/// What every first spend writes of a note.
#[derive(Clone, Copy, Default)]
pub(super) struct First {
    pub key: W,
    pub change: u32,
    pub fee: u64,
    pub salt: [u8; 16],
    /// under `CREATOR` alone
    pub v_memo: [u64; 2],
}

/// What a first spend with the auditor's link writes beside it.
#[derive(Clone, Default)]
pub(super) struct Linked {
    pub commit: Digest,
    pub fee: u64,
    /// the token's auditor epoch at its landing
    pub epoch: u32,
    pub fee_recipient: W,
}

fn first(f: First, kind: u8, link: Option<&Linked>) -> Spend {
    let mut s = Spend::default();
    (s.key, s.spendEvent) = (f.key.into(), kind);
    let n = &mut s.nullifier;
    (n.kind, n.changeIndex, n.fee, n.vMemo) = (kind, f.change, f.fee, f.v_memo);
    n.salt = f.salt.into();
    if let Some(l) = link {
        n.feeRecipient = l.fee_recipient.into();
        s.link = Link {
            linkCommit: l.commit.clone(),
            feeL: l.fee,
            auditorEpoch: l.epoch,
            ..Link::default()
        };
    }
    s
}

/// The storage word at `slot` of what `s` holds (`PqzPoolStore`'s `Spend`, `StepA` and `Link`), if it is one of theirs.
pub(super) fn word(s: &Spend, slot: &W) -> Option<W> {
    // a word's fields, the first one lowest
    let packed = |fields: &[&[u8]]| {
        let mut w = [0; 32];
        let low = fields.iter().flat_map(|f| f.iter().rev());
        w.iter_mut().rev().zip(low).for_each(|(w, b)| *w = *b);
        w
    };
    let (n, a, l) = (&s.nullifier, &s.stepA, &s.link);
    let memo = n.vMemo.map(u64::to_be_bytes);
    let spend = [
        packed(&[
            n.outBlob.as_slice(),
            &n.auditorEpoch.to_be_bytes(),
            &n.w.to_be_bytes(),
        ]),
        packed(&[
            n.salt.as_slice(),
            &n.fee.to_be_bytes(),
            &n.changeIndex.to_be_bytes(),
            &[n.kind],
        ]),
        packed(&[&memo[0], &memo[1]]),
        n.recipient.0,
        n.feeRecipient.0,
    ];
    let step_a = [
        a.cw.w0.to_be_bytes(),
        a.cw.w1.to_be_bytes(),
        a.recipient.0,
        packed(&[
            a.wMemo.as_slice(),
            &a.feeB.to_be_bytes(),
            &a.auditorEpoch.to_be_bytes(),
            &[a.consumed.into()],
        ]),
    ];
    let link = [
        l.linkCommit.w0.to_be_bytes(),
        l.linkCommit.w1.to_be_bytes(),
        packed(&[
            l.blob.as_slice(),
            &l.feeL.to_be_bytes(),
            &l.auditorEpoch.to_be_bytes(),
        ]),
        packed(&[
            &[l.linked.into()],
            &l.keyVersion.to_be_bytes(),
            &l.pqzVerifierEpoch.to_be_bytes(),
        ]),
        l.proofHash.0,
    ];
    let of = |map: u64, words: &[W]| {
        let at = map_slot(&s.key.0, &add(&POOL_ROOT, map));
        let mut all = words.iter().zip(0..);
        all.find(|(_, i)| add(&at, *i) == *slot).map(|(w, _)| *w)
    };
    of(SPENDS, &spend)
        .or_else(|| of(STEPS_A, &step_a))
        .or_else(|| of(LINKS, &link))
}

/// `mtxPoolWithdraw`: the payee is in the record only with the link.
pub(super) fn withdraw(f: First, w: u64, to: W, link: Option<&Linked>) -> Spend {
    let mut s = first(f, 1, link);
    s.nullifier.w = w;
    if link.is_some() {
        s.nullifier.recipient = to.into();
    }
    s
}

/// `mtxPoolWithdrawHidden`, the merged form: the payee is in the blob alone.
pub(super) fn merged(f: First, blob: Address, epoch: u32) -> Spend {
    let mut s = first(f, 1, None);
    (s.nullifier.outBlob, s.nullifier.auditorEpoch) = (blob, epoch);
    s
}

/// What step A writes of the payout it owes; `epoch` the token's auditor epoch at its landing.
#[derive(Clone, Default)]
pub(super) struct Owed {
    pub cw: Digest,
    pub to: W,
    pub w_memo: [u8; 8],
    pub fee_b: u64,
    pub epoch: u32,
}

/// `mtxPoolWithdrawStepA`.
pub(super) fn step_a(f: First, o: &Owed, link: Option<&Linked>) -> Spend {
    let mut s = first(f, 3, link);
    let a = &mut s.stepA;
    (a.cw, a.recipient, a.feeB, a.auditorEpoch) = (o.cw.clone(), o.to.into(), o.fee_b, o.epoch);
    a.wMemo = o.w_memo.into();
    s
}

/// `mtxPoolWithdrawStepB` (event 5), or the taxed one (event 6): the payout under step A's epoch.
pub(super) fn step_b(s: &mut Spend, event: u8, blob: Address) {
    s.spendEvent = event;
    (s.nullifier.outBlob, s.nullifier.auditorEpoch) = (blob, s.stepA.auditorEpoch);
    s.stepA.consumed = true;
}

/// `mtxPoolLink`: `of` the landed record, its `keyVersion` that of its epoch's auditor, its proof's hash on every
/// token (CTR-PQZ-0083), the verifier epoch that of the verdict on an `OFFCHAIN` one (PFS-0031).
pub(super) fn link(s: &mut Spend, of: &Link) {
    s.spendEvent = 4;
    let l = &mut s.link;
    (l.blob, l.keyVersion, l.linked) = (of.blob, of.keyVersion, true);
    (l.proofHash, l.pqzVerifierEpoch) = (of.proofHash, of.pqzVerifierEpoch);
}

/// The first spend `s` made with a second auditor (SAU-0033): its kind and event alone differ, a step A's or a merged payout's. The
/// built page has no words of such a step A; they stand in a page of their own.
pub(super) fn seconded(s: &mut Spend) {
    let (kind, event) = match s.nullifier.kind {
        3 => (4, 7),
        1 if !s.nullifier.outBlob.is_zero() => (5, 9),
        k => panic!("no second auditor on kind {k}"),
    };
    (s.nullifier.kind, s.spendEvent) = (kind, event);
}

/// `mtxPoolRagequit` paid out in public.
pub(super) fn ragequit(key: W, salt: [u8; 16], amount: u64) -> Spend {
    let f = First {
        key,
        salt,
        ..First::default()
    };
    let mut s = first(f, 2, None);
    s.nullifier.w = amount;
    s
}

/// `mtxPoolRagequit` paid out hidden, to its depositor.
pub(super) fn ragequit_hidden(key: W, salt: [u8; 16], blob: Address, epoch: u32) -> Spend {
    let mut s = ragequit(key, salt, 0);
    (s.nullifier.outBlob, s.nullifier.auditorEpoch) = (blob, epoch);
    s
}

/// The code of a payout's blob (`_payoutBlob`, op 1's layout) on a token without openings: `u` and each `v` packed, `versions` the
/// payee's key version and, with the auditor's copy, the auditor's; its origin (PFS-0003) the nullifier `nf`.
pub(super) fn payout_blob(
    nf: &El,
    salt: [u8; 16],
    u: &[u8],
    vs: &[&[u8]],
    to: W,
    versions: &[u64],
) -> Vec<u8> {
    credit_blob(&[&nf[..], &[2]].concat(), salt, u, vs, to, versions)
}

/// The origin of the payment `counter` of `from`'s balance, a step 1 among them (`PqzCore._origin`, PFS-0003).
pub(super) fn from_balance(from: &W, counter: u64) -> Vec<u8> {
    [&from[..], &counter.to_be_bytes(), &[1]].concat()
}

/// The code of op 1's blob on a token without openings (`PqzCore._transferBlob`, `_putTail`): the salt, `u`, a `v` for each reader, whom
/// it is for, the sender's `v` and the own tag, here 0 as a payout's are, the versions, the origin, their count.
pub(super) fn credit_blob(
    origin: &[u8],
    salt: [u8; 16],
    u: &[u8],
    vs: &[&[u8]],
    to: W,
    versions: &[u64],
) -> Vec<u8> {
    assert!(u.len() == PKP && vs.iter().all(|v| v.len() == VP) && vs.len() == versions.len());
    let mut b = [&[0u8][..], &salt, u, &vs.concat(), &to].concat();
    b.extend([0; VP + 32]);
    versions.iter().for_each(|v| b.extend(v.to_be_bytes()));
    b.extend(origin.iter().chain(&[versions.len() as u8]));
    b
}

/// The main blob of a payment with tax (`PqzPoolTaxLib`) on a token without openings, with no fee, envelope or reference: each leg its
/// copies and its account, `terms` the class's words as the call has them, `versions` the seller's, the tax account's and, with the
/// auditor's copies, the auditor's; its origin (PFS-0003) the nullifier `nf`.
pub(super) fn taxed_blob(
    nf: &El,
    (salt, u): ([u8; 16], &[u8]),
    legs: [(&[&[u8]], W); 2],
    (pay_id, terms): (W, [u8; 44]),
    versions: &[u64],
) -> Vec<u8> {
    let copies = |v: &[&[u8]]| v.len() == versions.len() - 1 && v.iter().all(|v| v.len() == VP);
    assert!(u.len() == PKP && legs.iter().all(|l| copies(l.0)));
    let mut b = [&[0u8][..], &salt, u].concat();
    for (v, to) in legs {
        b.extend([&v.concat()[..], &to].concat());
    }
    b.extend([&pay_id[..], &terms, &[0; 32]].concat());
    versions.iter().for_each(|v| b.extend(v.to_be_bytes()));
    b.extend([&nf[..], &[2, versions.len() as u8]].concat());
    b
}

/// `mtxPoolDepositPublic`: its commitment is the precommitment.
pub(super) fn public_deposit(
    depositor: W,
    commitment: Digest,
    salt: [u8; 16],
    denomination: u64,
    leaf: u32,
) -> Deposit {
    Deposit {
        depositor: depositor.into(),
        commitment,
        salt: salt.into(),
        denomination,
        leafIndex: leaf,
        source: PUBLIC,
        status: LANDED,
        ..Deposit::default()
    }
}

/// `mtxPoolDepositHidden`, step 1: `entry` op 1's reference, `counter` and `version` the depositor's.
pub(super) fn hidden_deposit(
    depositor: W,
    commitment: Digest,
    salt: [u8; 16],
    (entry, counter, version): (W, u64, u64),
) -> Deposit {
    Deposit {
        depositor: depositor.into(),
        entryRef: entry.into(),
        commitment,
        salt: salt.into(),
        sendCounter: counter,
        keyVersion: version,
        source: HIDDEN,
        status: SUNK,
        ..Deposit::default()
    }
}

/// `mtxPoolDepositComplete`: its number goes to the completion log beside it, its proof's hash to the record (CTR-PQZ-0083).
pub(super) fn complete(d: &mut Deposit, leaf: u32) {
    (d.leafIndex, d.status) = (leaf, LANDED);
    d.proofHash = [0xf0; 32].into();
}
