// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A built payment with a second auditor as the token stores it (SAU-0038): the blobs out of its statement, its openings and its keys'
//! versions, and the entry's words. The layouts are held to the contracts' own rows by `pqz_second_read.rs`.
use crate::pqz_chain::pack;
use pqz_ffi::stmt::aud2::{parse_aud2, OP_TRANSFER_TAX_AUD2, S_AUD2};
use pqz_ffi::stmt::{Word, H_CHAIN_UID, H_FROM, H_SALT, H_SEND_COUNTER, H_TOKEN, S_AUD};
use scaas_ua::facade::pqz::{SecondAt, SecondTax, TaxedBlob};
use scaas_ua::facade::pqz_path::entry_ref;

/// Bytes a blob holds at most (`PqzCore.PQZ_BLOB_MAX`): a transfer above it stands in two.
const BLOB_MAX: usize = 65_535;

pub struct Landed {
    pub chain_id: u64,
    pub uid: Word,
    pub token: [u8; 20],
    pub entry_ref: Word,
    pub slot0: Word,
    pub slot2: Word,
    pub second_auditor: Word,
    pub meta: Word,
    pub pay_id: Word,
    pub auditor: Option<Word>,
    pub main: Vec<u8>,
    pub other: Option<Vec<u8>>,
    pub record: Option<TaxedBlob>,
    pub split: bool,
}

/// What a landing takes beside the statement.
pub struct Parts<'a> {
    pub chain_id: u64,
    /// The raw slots of the token.
    pub slot0: Word,
    pub slot2: Word,
    /// The legs' owners in leg order, the state's auditor, C.
    pub legs: &'a [Word],
    pub auditor: Option<Word>,
    pub second_auditor: Word,
    pub version: &'a dyn Fn(&Word) -> u64,
    pub own_tag: Word,
    pub openings: &'a [Vec<u8>],
    pub sealed_ref: Option<&'a [u8]>,
}

fn u64_of(w: &Word) -> u64 {
    u64::from_be_bytes(w[24..].try_into().unwrap())
}

impl Landed {
    pub fn of(op: u8, stmt: &[u8], p: &Parts) -> Self {
        let t = parse_aud2(op, stmt).unwrap();
        let (h, taxed) = (&t.header, op == OP_TRANSFER_TAX_AUD2);
        let token: [u8; 20] = h[H_TOKEN][12..].try_into().unwrap();
        let (from, counter) = (h[H_FROM], u64_of(&h[H_SEND_COUNTER]));
        let origin = [&from[..], &counter.to_be_bytes(), &[1]].concat();
        let (aud, m) = (t.pk_a.is_some(), t.legs());
        // a leg as every blob holds it
        let leg = |j: usize| {
            let copy = |v: Option<&[u8]>| v.map(pack).unwrap_or_default();
            let v = [copy(Some(t.v(j))), copy(t.v_a(j)), copy(t.v_c(j))].concat();
            [v, p.legs[j].to_vec()].concat()
        };
        let end = |legs: core::ops::Range<usize>, second: bool| {
            let mut kv: Vec<u64> = p.legs[legs].iter().map(p.version).collect();
            kv.extend(p.auditor.as_ref().map(p.version));
            kv.extend(second.then(|| (p.version)(&p.second_auditor)));
            let bytes: Vec<u8> = kv.iter().flat_map(|v| v.to_be_bytes()).collect();
            [bytes, origin.clone(), vec![0x80 | kv.len() as u8]].concat()
        };
        let own = [t.u_f.map(pack).unwrap_or_default(), pack(t.v_f)].concat();
        let salt = &h[H_SALT][16..];
        let (mut form, mut two, mut record, mut other) =
            (1 + u128::from(t.form.split), false, None, None);
        let main = if taxed {
            form = 3;
            let fee = t.block.unwrap().fee_payee != [0; 32];
            two = !t.form.split && t.form.place[1].0 != 0;
            let shared = fee && t.form.place[2].0 == 0;
            let here = if two { 1 } else { 2 + usize::from(shared) };
            // the payment group's openings: the payee's, the tax account's, the auditor's, C's
            let mine = p.openings.len().min(3 + usize::from(aud));
            let rest = &p.openings[mine..];
            other = (here < m).then(|| {
                let b = [vec![0], pack(t.u(here)), (here..m).flat_map(leg).collect()].concat();
                [b, rest.concat(), end(here..m, false)].concat()
            });
            record = Some(TaxedBlob {
                part: 1,
                pool: false,
                fee_shared: shared,
                opening: t.form.split,
                auditor_on: aud,
                fee_leg: fee,
                envelope0: false,
                envelope1: false,
                sealed_ref: p.sealed_ref.is_some(),
                tax_class: 1,
                auditor_epoch: 1,
                auditor_ua: p.auditor.unwrap_or_default(),
                other: [0; 20],
            });
            let legs: Vec<u8> = (0..here).flat_map(leg).collect();
            let r = [
                &[0][..],
                salt,
                &pack(t.u(0)),
                &legs,
                &t.pay_id,
                p.sealed_ref.unwrap_or_default(),
            ];
            let own = [own, p.openings[..mine].concat(), p.own_tag.to_vec()].concat();
            [r.concat(), own, end(0..here, true)].concat()
        } else {
            let each = if aud { S_AUD2 } else { S_AUD };
            let groups = |g: core::ops::Range<usize>| {
                let us: Vec<u8> = g.clone().flat_map(|g| pack(t.u(g * each))).collect();
                let legs = g.start * each..(g.end * each).min(m);
                (legs.clone(), [us, legs.flat_map(leg).collect()].concat())
            };
            let own = [own, p.openings.concat(), p.own_tag.to_vec()].concat();
            let whole = |g: core::ops::Range<usize>| {
                let (legs, b) = groups(g);
                [&[0][..], salt, &b, &own, &end(legs, true)].concat()
            };
            let all = m.div_ceil(each);
            let one = whole(0..all);
            if one.len() > BLOB_MAX {
                two = true;
                let (legs, b) = groups(all.div_ceil(2)..all);
                other = Some([&[0][..], &b, &end(legs, true)].concat());
                whole(0..all.div_ceil(2))
            } else {
                one
            }
        };
        // index 5, block 77
        let lo = 5u128 | u128::from(aud) << 64 | (m as u128) << 66 | form << 74 | 77 << 82;
        let mut meta = [0; 32];
        if two && !taxed {
            meta[13] = 1 << 2;
        }
        meta[16..].copy_from_slice(&lo.to_be_bytes());
        let uid = h[H_CHAIN_UID];
        Self {
            chain_id: p.chain_id,
            uid,
            token,
            entry_ref: entry_ref(p.chain_id, &uid, &token, &from, counter),
            slot0: p.slot0,
            slot2: p.slot2,
            second_auditor: p.second_auditor,
            meta,
            pay_id: t.pay_id,
            auditor: p.auditor,
            main,
            other,
            record,
            split: two && taxed,
        }
    }

    pub fn at(&self) -> SecondAt<'_> {
        SecondAt {
            chain_id: self.chain_id,
            chain_uid: self.uid,
            token: self.token,
            slot0: self.slot0,
            slot2: self.slot2,
            entry_ref: self.entry_ref,
            second_auditor: self.second_auditor,
            second_auditor_meta: self.meta,
            pay_id: self.pay_id,
            list_word: Some(self.entry_ref),
            auditor_ua: self.auditor,
            code: &self.main,
            other: self.other.as_deref(),
            tax: self.record.as_ref().map(|record| SecondTax {
                record,
                split: self.split,
            }),
        }
    }
}
