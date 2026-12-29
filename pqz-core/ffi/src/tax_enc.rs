// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed payment's encryption (spec 2026-12-22-pqz-taxed-payment PTX-0022; feature `prove`): legs grouped by trust, one
//! `(r, e1)` per group, no group's seed an input of another. UNAUDITED.
//!
//! ```text
//! seed_grp(g) = SHAKE256("SCAAS-PQZ-ENC-TAXGRP-V1" ‖ seed_enc ‖ be4(g) ‖ (UA_j ‖ keccak256(pk_j)) of the group's legs)[0..32)
//! S = 0:  payment Enc([payee, tax, pk_f, (pk_a, pk_a)], seed_enc)   fee Enc([fee, (pk_a)], seed_enc_1)     (CTR-PQZ-0019)
//! S = 1:  payment Enc([payee, tax, (pk_a, pk_a)], seed_grp(1))      fee Enc([fee, (pk_a)], seed_grp(2))
//!         own     Enc([pk_f], seed_enc)
//! ```
//!
//! `Enc` draws `r`, `e1`, then each `e2` in that order; the auditor's copy of a group's i-th leg is at window i, all else
//! at window 0.
//!
//! With the second auditor C (spec 2026-12-27-second-auditor, SAU-0024, SAU-0028) the payee's group has one `v` more, the payee's
//! digits on `pk_c` at window 0, its `e2` drawn last. The groups are the set's generated form: at n2048-kmax1024 without the
//! opening and with both auditors the payee's leg is a group alone, the tax account's and the fee payee's the other. This module is the raw encryption, without the per-payment seal guard, so it is never `pub` in a
//! production build.
use crate::opening::keccak;
use crate::pqzl::{self as pl, EncMulti, NodeFault, PK_BYTES};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

/// A leg of a taxed payment: the reader's UA and PQZ key, its amount's digits (secret, the caller's to clear).
#[derive(Clone, Copy)]
pub struct Leg<'a> {
    pub ua: &'a [u8; 32],
    pub pk: &'a [u8; PK_BYTES],
    pub d: [u8; 16],
}

/// `seed_grp(g)` of `parent` (`seed_enc`; the pool payout's `seed_pay`) for the group `g` (1 payment, 2 fee) of `legs`.
pub fn grp_seed(parent: &[u8; 32], g: u32, legs: &[Leg]) -> [u8; 32] {
    let mut h = Shake256::default();
    h.update(b"SCAAS-PQZ-ENC-TAXGRP-V1");
    h.update(parent);
    h.update(&g.to_be_bytes());
    for l in legs {
        h.update(l.ua);
        h.update(&keccak(&[&l.pk[..]]));
    }
    let mut out = [0; 32];
    h.finalize_xof().read(&mut out);
    out
}

/// The two auditors a payment is also encrypted to: the state's, a copy of every leg, and the payer's second one, a copy of the
/// payee's leg alone.
#[derive(Clone, Copy, Default)]
pub struct Auditors<'a> {
    pub state: Option<&'a [u8; PK_BYTES]>,
    pub second: Option<&'a [u8; PK_BYTES]>,
}

/// No two of `keys` have equal bytes (PTX-0012 `EQUAL_KEYS`), whatever their groups.
pub fn distinct(keys: &[&[u8; PK_BYTES]]) -> bool {
    (1..keys.len()).all(|k| !keys[..k].contains(&keys[k]))
}

/// One group from its seed: the legs, then `own` (the sender's new balance, when the group holds it), then the auditor's
/// copy of leg i at window i, then with `pk_c` the second auditor's copy of leg 0 at window 0. Appends the group and its legs' and copies' ciphertexts to `out`.
/// `Ok(None)`: `Enc` refuses the inputs. `Err(NodeFault)`: it did not run (no worker, no memory), which says nothing of them.
pub fn enc_group(
    out: &mut EncMulti,
    legs: &[Leg],
    own: Option<(&[u8; PK_BYTES], [u8; 16])>,
    pk_a: Option<&[u8; PK_BYTES]>,
    pk_c: Option<&[u8; PK_BYTES]>,
    seed: &[u8; 32],
) -> Result<Option<()>, NodeFault> {
    let n = legs.len();
    let pk_c = pk_c.filter(|_| n > 0);
    let cap = n + own.is_some() as usize + pk_a.map_or(0, |_| n) + pk_c.is_some() as usize;
    // the digits (secret), at their final capacity and cleared before the drop
    let (mut pks, mut msgs) = (Vec::with_capacity(cap), Vec::with_capacity(cap));
    let mut win = vec![0u8; cap];
    for l in legs {
        pks.push(l.pk);
        msgs.push(l.d);
    }
    if let Some((pk, d)) = own {
        pks.push(pk);
        msgs.push(d);
    }
    let a0 = pks.len();
    if let Some(a) = pk_a {
        for (i, l) in legs.iter().enumerate() {
            win[a0 + i] = i as u8;
            pks.push(a);
            msgs.push(l.d);
        }
    }
    let c0 = pks.len();
    if let Some(c) = pk_c {
        pks.push(c); // window 0, the payee's
        msgs.push(legs[0].d);
    }
    debug_assert_eq!(msgs.capacity(), cap);
    let c = pl::try_enc_win(&pks, Some(&win), &msgs, seed);
    msgs.iter_mut().for_each(|m| pl::clear(m));
    let Some(c) = c? else {
        return Ok(None);
    };
    out.v.extend_from_slice(&c.vs[..n]);
    out.e2.extend_from_slice(&c.e2[..n]);
    if own.is_some() {
        (out.v_f, out.e2_f) = (c.vs[n], c.e2[n]);
    }
    out.v_a.extend_from_slice(&c.vs[a0..c0]);
    out.e2_a.extend_from_slice(&c.e2[a0..c0]);
    out.v_c.extend_from_slice(&c.vs[c0..]);
    out.e2_c.extend_from_slice(&c.e2[c0..]);
    out.groups.push(c);
    Ok(Some(()))
}

/// The legs of each leg group of a payment from a balance: the payee and the tax account, then the fee payee; with a second
/// auditor the set's generated form's (SAU-0024), empty where it generates none.
pub fn balance_groups(split: bool, legs: usize, a: &Auditors) -> [std::ops::Range<usize>; 2] {
    let first = match a.second {
        None => 2,
        Some(_) => {
            let op = pqz_stmt::aud2::OP_TRANSFER_TAX_AUD2;
            let f = pqz_stmt::aud2::aud2_form(op, split, legs, legs == 3, a.state.is_some());
            match f {
                Some(f) => f.place.iter().filter(|p| p.0 == 0).count(),
                None => return [0..0, 0..0],
            }
        }
    };
    [0..first, first..legs]
}

/// The encryption of a form `(split, legs.len() == 3, a.state.is_some())`: `legs` the payee, the tax account and, with a hidden
/// fee, the fee payee; `d_f` the new balance. The groups come in the statement's order (`u_pay`, `[u_fee]` or `[u_tax]`, `[u_f]`).
/// `Ok(None)`, the verdict on the inputs: another number of legs, two equal keys among all the statement names (compared before
/// any draw), or `Enc`'s own refusal. `Err(NodeFault)`: a fault of this process, no verdict (Codex T4-2); what was encrypted
/// before it is cleared, its ciphertexts too ([`EncMulti`]'s drop).
#[cfg_attr(not(feature = "test-hooks"), allow(dead_code))] // the tests' entry: the builder calls the one for both auditors
pub fn enc_tax(
    split: bool,
    pk_f: &[u8; PK_BYTES],
    d_f: [u8; 16],
    legs: &[Leg],
    pk_a: Option<&[u8; PK_BYTES]>,
    seed_enc: &[u8; 32],
) -> Result<Option<EncMulti>, NodeFault> {
    let a = Auditors {
        state: pk_a,
        second: None,
    };
    enc_tax_aud2(split, pk_f, d_f, legs, a, seed_enc)
}

/// [`enc_tax`] to both auditors of `a`; a second one's key is among the keys compared.
pub fn enc_tax_aud2(
    split: bool,
    pk_f: &[u8; PK_BYTES],
    d_f: [u8; 16],
    legs: &[Leg],
    a: Auditors,
    seed_enc: &[u8; 32],
) -> Result<Option<EncMulti>, NodeFault> {
    if !matches!(legs.len(), 2 | 3) {
        return Ok(None);
    }
    let keys: Vec<_> = std::iter::once(pk_f)
        .chain(legs.iter().map(|l| l.pk))
        .chain(a.state)
        .chain(a.second)
        .collect();
    if !distinct(&keys) {
        return Ok(None);
    }
    let mut out = empty();
    let groups = balance_groups(split, legs.len(), &a);
    if groups[0].is_empty() {
        return Ok(None);
    }
    for (g, js) in groups.into_iter().enumerate() {
        if js.is_empty() {
            continue;
        }
        let legs = &legs[js];
        let mut seed = if split {
            grp_seed(seed_enc, 1 + g as u32, legs)
        } else {
            pl::enc_group_seed(seed_enc, g)
        };
        let own = (g == 0 && !split).then_some((pk_f, d_f));
        let pk_c = a.second.filter(|_| g == 0);
        let done = enc_group(&mut out, legs, own, a.state, pk_c, &seed);
        pl::clear(&mut seed);
        if done?.is_none() {
            return Ok(None);
        }
    }
    let own = Some((pk_f, d_f));
    if split && enc_group(&mut out, &[], own, None, None, seed_enc)?.is_none() {
        return Ok(None);
    }
    Ok(Some(out))
}

/// The pool's taxed payout (spec 2026-12-22-pqz-pool-taxed-payment PPX-0012): the legs whose randomness each group holds. The
/// fee leg shares the payment group on a registry-key token where the set's group rule (CTR-PQZ-0026) admits three legs, and
/// has its own on an opening token and where the rule does not.
pub fn pool_groups(split: bool, legs: usize, aud: bool) -> [std::ops::Range<usize>; 2] {
    let first = if !split && legs <= pqz_stmt::legs_per_group(aud) {
        legs
    } else {
        2
    };
    [0..first, first..legs]
}

/// [`pool_groups`] of `a`: with a second auditor SAU-0028's shape ([`pqz_stmt::pool::aud2_tax_shape`]), empty at a set without a
/// pool.
pub fn pool_groups_aud2(split: bool, legs: usize, a: &Auditors) -> [std::ops::Range<usize>; 2] {
    let aud = a.state.is_some();
    if a.second.is_none() {
        return pool_groups(split, legs, aud);
    }
    let shape = pqz_stmt::pool::aud2_tax_shape(split, legs == 3, aud);
    shape.map_or([0..0, 0..0], |n| {
        let first = n.leg_groups()[0];
        [0..first, first..legs]
    })
}

/// The encryption of a pool payout: no sender leg, every group from `seed_pay` by [`grp_seed`] on both key classes, each auditor
/// copy at the window of its leg's index in its group. Answers and order as [`enc_tax`].
#[cfg_attr(not(feature = "test-hooks"), allow(dead_code))] // the tests' entry: the builder calls the one for both auditors
pub fn enc_tax_pool(
    split: bool,
    legs: &[Leg],
    pk_a: Option<&[u8; PK_BYTES]>,
    seed_pay: &[u8; 32],
) -> Result<Option<EncMulti>, NodeFault> {
    let a = Auditors {
        state: pk_a,
        second: None,
    };
    enc_tax_pool_aud2(split, legs, a, seed_pay)
}

/// [`enc_tax_pool`] to both auditors of `a`, in the shape of [`pool_groups_aud2`].
pub fn enc_tax_pool_aud2(
    split: bool,
    legs: &[Leg],
    a: Auditors,
    seed_pay: &[u8; 32],
) -> Result<Option<EncMulti>, NodeFault> {
    if !matches!(legs.len(), 2 | 3) {
        return Ok(None);
    }
    let keys = legs.iter().map(|l| l.pk);
    let keys: Vec<_> = keys.chain(a.state).chain(a.second).collect();
    if !distinct(&keys) {
        return Ok(None);
    }
    let mut out = empty();
    let groups = pool_groups_aud2(split, legs.len(), &a);
    if groups[0].is_empty() {
        return Ok(None);
    }
    for (g, js) in groups.into_iter().enumerate() {
        if js.is_empty() {
            continue;
        }
        let legs = &legs[js];
        let mut seed = grp_seed(seed_pay, 1 + g as u32, legs);
        let pk_c = a.second.filter(|_| g == 0);
        let done = enc_group(&mut out, legs, None, a.state, pk_c, &seed);
        pl::clear(&mut seed);
        if done?.is_none() {
            return Ok(None);
        }
    }
    Ok(Some(out))
}

/// a payment's ciphertexts before the first group, at full capacity: a grown buffer would free a copy of the noise uncleared
pub(crate) fn empty() -> EncMulti {
    EncMulti {
        groups: Vec::with_capacity(3),
        v: Vec::with_capacity(3),
        e2: Vec::with_capacity(3),
        v_f: [0; 128],
        e2_f: [0; 16],
        v_a: Vec::with_capacity(3),
        e2_a: Vec::with_capacity(3),
        v_c: Vec::with_capacity(1),
        e2_c: Vec::with_capacity(1),
    }
}
