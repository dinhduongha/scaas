//! Prover-API witness layouts (pqz.h; plan R3: not consensus) and a fixture with one honest instance of every
//! statement form for a given `proofSystemId`, built from seeds through the core (KeyGen, Enc) and `pqz-stmt` (the
//! statement builder): the tests, the bench and the wasm32 byte-equality run use it, natively and in wasm32 alike.
//!
//! The scenario mirrors `pqz_bench.c` `setup()`: balance 1,000,000 in `T` (to `pk_f`), a transfer of 123,456 with
//! fee 7 (auditor on, and off), a burn of 123,456 with fee 7, a refresh (fee 7), the registration of `pk_f`, and the
//! disclosures of the transfer's receiver leg by the sender, the receiver and the auditor. Op 7 (`multi_cases`, P6-ANON
//! S3): every built `(M, auditorOn)` of the id, the same `T`, the last leg real (123,456), the others decoys (0), fee 7
//! with the auditor and 0 without; `recipientsHash` over the legs' UAs, the sender memo (`crate::memo`) and its hash.
use pqz_stmt::*;

use crate::pqzl::{self, Key};
use crate::selftest::digits;

pub const BALANCE: u64 = 1_000_000;
pub const VALUE: u64 = 123_456;
pub const FEE: u64 = 7;

/// `int8` vector bytes
pub fn put_i8(out: &mut Vec<u8>, v: &[i8]) {
    out.extend(v.iter().map(|&x| x as u8));
}
/// `int16` little-endian vector bytes
pub fn put_i16(out: &mut Vec<u8>, v: &[i16]) {
    v.iter()
        .for_each(|x| out.extend_from_slice(&x.to_le_bytes()));
}

/// `s ‖ e` of `k` (3N bytes) appended to `w`
fn put_key(w: &mut Vec<u8>, k: &Key) {
    put_i8(w, &k.s[..]);
    put_i16(w, &k.e[..]);
}

/// Witness of `R_REG` / `R_DR`: `s ‖ e` (6,144 B).
pub fn wit_key(k: &Key) -> Vec<u8> {
    let mut w = Vec::with_capacity(3 * pqzl::N);
    put_key(&mut w, k);
    w
}

/// Witness of a debit (`R_TX`, `R_TX0`, `R_BURN`): `s_f ‖ e_f ‖ r ‖ e1 ‖ e2_j… ‖ digits…` (`R_TX`: e2_t, e2_f, e2_a,
/// d, d'; `R_TX0`: e2_t, e2_f, d, d'; `R_BURN`: e2_f, d'). One buffer of the final length (early audit 2026-12-02,
/// PQH-3): a growing one would free a copy of `s_f ‖ e_f` uncleared.
pub fn wit_debit(kf: &Key, c: &pqzl::Enc, digit_vecs: &[[u8; 16]]) -> Vec<u8> {
    let mut w = Vec::with_capacity(6 * pqzl::N + 32 * c.e2.len() + 16 * digit_vecs.len());
    put_key(&mut w, kf);
    put_i8(&mut w, &c.r[..]);
    put_i16(&mut w, &c.e1[..]);
    c.e2.iter().for_each(|e| put_i16(&mut w, e));
    digit_vecs.iter().for_each(|d| w.extend_from_slice(d));
    debug_assert_eq!(w.len(), w.capacity());
    w
}

/// Witness of `R_TXM` (pqz.h `PQZ_TXM_WIT_BYTES`): `s_f ‖ e_f ‖ (r_g ‖ e1_g)_{g<G} ‖ e2_j (j < M) ‖ e2_f ‖
/// [e2_{a,j} (j < M)] ‖ [e2_{c,j}, the second auditor's] ‖ d_j (j < M) ‖ d'`. One buffer of the final length (PQH-3, as
/// [`wit_debit`]).
pub fn wit_multi(kf: &Key, c: &pqzl::EncMulti, d_legs: &[[u8; 16]], d_f: [u8; 16]) -> Vec<u8> {
    let mut w = Vec::with_capacity(
        3 * pqzl::N * (1 + c.groups.len())
            + 32 * (c.e2.len() + 1 + c.e2_a.len() + c.e2_c.len())
            + 16 * (d_legs.len() + 1),
    );
    put_key(&mut w, kf);
    for g in &c.groups {
        put_i8(&mut w, &g.r[..]);
        put_i16(&mut w, &g.e1[..]);
    }
    c.e2.iter()
        .chain([&c.e2_f])
        .chain(&c.e2_a)
        .chain(&c.e2_c)
        .for_each(|e| put_i16(&mut w, e));
    d_legs
        .iter()
        .chain([&d_f])
        .for_each(|d| w.extend_from_slice(d));
    debug_assert_eq!(w.len(), w.capacity());
    w
}

/// `R_TXM` witness bytes
pub const fn multi_wit_len(m: usize, aud: bool) -> usize {
    3 * pqzl::N * (1 + groups(m, aud)) + 32 * (m + 1 + aud as usize * m) + 16 * (m + 1)
}

/// `recipientsHash = keccak256(UA_0 ‖ … ‖ UA_{M−1})` (32-byte words, leg order; P6-ANON §4)
pub fn recipients_hash(uas: &[Word]) -> Word {
    let parts: Vec<&[u8]> = uas.iter().map(|u| &u[..]).collect();
    crate::selftest::keccak(&parts)
}

/// Witness of `R_DS`: `r ‖ e1 ‖ e2_t`.
pub fn wit_ds(c: &pqzl::Enc) -> Vec<u8> {
    let mut w = Vec::with_capacity(3 * pqzl::N + 32);
    put_i8(&mut w, &c.r[..]);
    put_i16(&mut w, &c.e1[..]);
    put_i16(&mut w, &c.e2[0]);
    w
}

fn pk(k: &Key) -> &[u8] {
    &k.pk[..]
}

pub struct Case {
    pub form: Form,
    pub stmt: Vec<u8>,
    pub wit: Vec<u8>,
}

impl Case {
    pub fn op(&self) -> u8 {
        self.form.op()
    }
}

fn header(form: Form, id: &Word, amount: u64) -> [Word; 20] {
    let mut h = Debit::header(form, id);
    let zero = zero_words(form);
    for (i, w) in h.iter_mut().enumerate().skip(2) {
        if ![H_FEE, H_AMOUNT, H_AUDITOR_ON, H_SALT].contains(&i) && !zero.iter().any(|z| z.0 == i) {
            *w = u64_word(0x2277_6000 + i as u64);
        }
    }
    h[H_FEE] = u64_word(FEE);
    h[H_AMOUNT] = u64_word(amount);
    if matches!(form, Form::Transfer | Form::Transfer0) {
        h[H_SALT][16..].copy_from_slice(&[0xA5; 16]);
    }
    h
}

fn disc(form: Form, id: &Word, kind: u64, pk: &[u8], u: &[u8], v: &[u8]) -> Option<Vec<u8>> {
    let mut words = Disclose::words(form, id);
    for (i, w) in words.iter_mut().enumerate().take(DW_AMOUNT).skip(2) {
        *w = u64_word(0x2277_6100 + i as u64);
    }
    words[DW_AMOUNT] = u64_word(VALUE);
    words[DW_KIND] = u64_word(kind);
    Stmt::Disclose(Disclose {
        form,
        words,
        pk,
        u,
        v,
    })
    .encode()
    .ok()
}

/// One honest case per form, in `pqz_stmt::FORMS` order; `None` if the core fails.
pub fn cases(id: &Word) -> Option<Vec<Case>> {
    let (kf, kt, ka) = (
        pqzl::keygen(&[0x46; 32])?,
        pqzl::keygen(&[0x54; 32])?,
        pqzl::keygen(&[0x41; 32])?,
    );
    let bal = pqzl::enc(&[&kf.pk], &[digits(BALANCE)], &[0x10; 32])?;
    let mut t = bal.u.to_vec();
    t.extend_from_slice(&bal.vs[0]);
    let rest = BALANCE - VALUE - FEE;
    let (dv, dr) = (digits(VALUE), digits(rest));
    let tx = pqzl::enc(&[&kt.pk, &kf.pk, &ka.pk], &[dv, dr, dv], &[0x11; 32])?;
    let tx0 = pqzl::enc(&[&kt.pk, &kf.pk], &[dv, dr], &[0x12; 32])?;
    let burn = pqzl::enc(&[&kf.pk], &[dr], &[0x13; 32])?;
    let refresh = pqzl::enc(&[&kf.pk], &[digits(BALANCE - FEE)], &[0x14; 32])?;
    let debit =
        |form: Form, amount: u64, c: &pqzl::Enc, pk_t: Option<&[u8]>, pk_a: Option<&[u8]>| {
            let tr = matches!(form, Form::Transfer | Form::Transfer0);
            let d = Debit {
                form,
                header: header(form, id, amount),
                pk_f: pk(&kf),
                pk_t,
                pk_a,
                t: &t,
                u: &c.u[..],
                v_t: tr.then(|| &c.vs[0][..]),
                v_f: &c.vs[tr as usize][..],
                v_a: pk_a.map(|_| &c.vs[2][..]),
                u_f: None,
            };
            Stmt::Debit(d).encode().ok()
        };
    let reg = Register {
        words: [Form::Register.op_tag(), *id, [0x37; 32]],
        pk: pk(&kf),
    };
    let out = vec![
        Case {
            form: Form::Transfer,
            stmt: debit(Form::Transfer, 0, &tx, Some(pk(&kt)), Some(pk(&ka)))?,
            wit: wit_debit(&kf, &tx, &[dv, dr]),
        },
        Case {
            form: Form::Transfer0,
            stmt: debit(Form::Transfer0, 0, &tx0, Some(pk(&kt)), None)?,
            wit: wit_debit(&kf, &tx0, &[dv, dr]),
        },
        Case {
            form: Form::Burn,
            stmt: debit(Form::Burn, VALUE, &burn, None, None)?,
            wit: wit_debit(&kf, &burn, &[dr]),
        },
        Case {
            form: Form::Refresh,
            stmt: debit(Form::Refresh, 0, &refresh, None, None)?,
            wit: wit_debit(&kf, &refresh, &[digits(BALANCE - FEE)]),
        },
        Case {
            form: Form::Register,
            stmt: Stmt::Register(reg).encode().ok()?,
            wit: wit_key(&kf),
        },
        Case {
            form: Form::DiscloseSender,
            stmt: disc(Form::DiscloseSender, id, 0, pk(&kt), &tx.u[..], &tx.vs[0])?,
            wit: wit_ds(&tx),
        },
        Case {
            form: Form::DiscloseReceiver,
            stmt: disc(Form::DiscloseReceiver, id, 1, pk(&kt), &tx.u[..], &tx.vs[0])?,
            wit: wit_key(&kt),
        },
        Case {
            form: Form::DiscloseAuditor,
            stmt: disc(Form::DiscloseAuditor, id, 2, pk(&ka), &tx.u[..], &tx.vs[2])?,
            wit: wit_key(&ka),
        },
    ];
    debug_assert!(out
        .iter()
        .zip(FORMS)
        .all(|(c, f)| c.form == f && c.stmt.len() == f.stmt_len() && c.wit.len() == f.wit_len()));
    Some(out)
}

/// The fixture's `pqzKeySeed` for the memo
pub const MEMO_KEY_SEED: [u8; 32] = [0x4d; 32];

/// Leg j's UA in the fixture (12 zero bytes ‖ a 20-byte address)
pub fn leg_ua(j: usize) -> Word {
    u64_word(0x2277_7000 + j as u64)
}

/// One honest op 7 statement of `(M, auditorOn)`.
pub struct MultiCase {
    pub m: usize,
    pub aud: bool,
    pub stmt: Vec<u8>,
    pub wit: Vec<u8>,
    /// the sender memo whose keccak256 is the header's `memoHash`
    pub memo: Vec<u8>,
}

impl MultiCase {
    pub fn op(&self) -> u8 {
        OP_TRANSFER_MULTI
    }
    /// `TransferMulti<M>` / `TransferMulti<M>_0` (auditor off)
    pub fn name(&self) -> String {
        format!(
            "TransferMulti{}{}",
            self.m,
            if self.aud { "" } else { "_0" }
        )
    }
}

/// The op 7 shapes of `id` with M ≤ `max_m`: auditor on first, M ascending.
pub fn multi_shapes(id: &Word, max_m: usize) -> Vec<(usize, bool)> {
    [true, false]
        .iter()
        .flat_map(|&a| {
            built_legs(id)
                .iter()
                .filter(|&&m| m <= max_m)
                .map(move |&m| (m, a))
        })
        .collect()
}

/// One honest op 7 case (`None` if the core fails or `(M, auditorOn)` is not built for `id`).
pub fn multi_case(id: &Word, m: usize, aud: bool) -> Option<MultiCase> {
    if !built_legs(id).contains(&m) {
        return None;
    }
    let (kf, ka) = (pqzl::keygen(&[0x46; 32])?, pqzl::keygen(&[0x41; 32])?);
    let keys: Vec<Key> = (0..m)
        .map(|j| pqzl::keygen(&[0x60 + j as u8; 32]))
        .collect::<Option<_>>()?;
    let bal = pqzl::enc(&[&kf.pk], &[digits(BALANCE)], &[0x10; 32])?;
    let mut t = bal.u.to_vec();
    t.extend_from_slice(&bal.vs[0]);
    let fee = if aud { FEE } else { 0 };
    let amounts: Vec<u64> = (0..m).map(|j| if j == m - 1 { VALUE } else { 0 }).collect();
    let d_legs: Vec<[u8; 16]> = amounts.iter().map(|&a| digits(a)).collect();
    let d_f = digits(BALANCE - VALUE - fee);
    let legs: Vec<(&[u8; pqzl::PK_BYTES], [u8; 16])> = keys
        .iter()
        .map(|k| &*k.pk)
        .zip(d_legs.iter().copied())
        .collect();
    let seed = [0x70 ^ m as u8 ^ ((aud as u8) << 7); 32];
    let c = pqzl::enc_multi(&kf.pk, d_f, &legs, aud.then_some(&*ka.pk), &seed).ok()??;

    let mut h = Multi::header(id, m, aud);
    for (i, w) in h.iter_mut().enumerate().skip(2) {
        if ![H_FEE, H_AMOUNT, H_AUDITOR_ON, H_SALT, H_LEGS].contains(&i) {
            *w = u64_word(0x2277_6000 + i as u64);
        }
    }
    h[H_FEE] = u64_word(fee);
    h[H_SALT][16..].copy_from_slice(&[0xA5; 16]);
    let uas: Vec<Word> = (0..m).map(leg_ua).collect();
    h[H_RECIPIENTS_HASH] = recipients_hash(&uas);
    let legs_memo: Vec<(u64, Word)> = amounts.iter().copied().zip(uas).collect();
    let memo = crate::memo::seal(&MEMO_KEY_SEED, &h, aud, &legs_memo)?;
    h[H_MEMO_HASH] = crate::selftest::keccak(&[&memo]);

    let pks = keys.iter().map(|k| &k.pk[..]).collect::<Vec<_>>().concat();
    let us = c
        .groups
        .iter()
        .map(|g| &g.u[..])
        .collect::<Vec<_>>()
        .concat();
    let (vs, v_as) = (c.v.concat(), c.v_a.concat());
    let st = Multi {
        header: h,
        m,
        pk_f: &kf.pk[..],
        pks: &pks,
        pk_a: aud.then_some(&ka.pk[..]),
        t: &t,
        us: &us,
        vs: &vs,
        v_f: &c.v_f,
        v_as: aud.then_some(&v_as[..]),
    };
    let stmt = st.encode().ok()?;
    let wit = wit_multi(&kf, &c, &d_legs, d_f);
    debug_assert!(stmt.len() == multi_len(m, aud) && wit.len() == multi_wit_len(m, aud));
    Some(MultiCase {
        m,
        aud,
        stmt,
        wit,
        memo,
    })
}

/// Every op 7 shape of `id` with M ≤ `max_m` (`multi_shapes` order).
pub fn multi_cases(id: &Word, max_m: usize) -> Option<Vec<MultiCase>> {
    multi_shapes(id, max_m)
        .into_iter()
        .map(|(m, a)| multi_case(id, m, a))
        .collect()
}

/// The taxed cases' KeyGen seeds: the sender, the payee, the tax account, the fee payee, the auditor.
pub const TAX_SEEDS: [[u8; 32]; 5] = [[0x46; 32], [0x60; 32], [0x61; 32], [0x62; 32], [0x41; 32]];
/// the net, the tax, the hidden fee
pub const TAX_AMOUNTS: [u64; 3] = [1000, 100, 13];
/// the seed of the sender's total
pub const TAX_SIGMA_SEED: [u8; 32] = [0x10; 32];
/// the `seed_enc` of a form's case
pub const fn tax_seed_enc((s, f, a): (bool, bool, bool)) -> [u8; 32] {
    [0x90 | (s as u8) << 2 | (f as u8) << 1 | a as u8; 32]
}

/// One honest taxed payment of the relation (op 16, `R_TX_TAX`; spec 2026-12-22-pqz-taxed-payment) of a form `(S, F, A)`.
pub struct TaxCase {
    pub form: (bool, bool, bool),
    pub stmt: Vec<u8>,
    pub wit: Vec<u8>,
    /// the sender memo. The header's `memoHash` is its keccak256 alone, **a stand-in** that no relation reads: a token hashes
    /// `memo ‖ ownTag ‖ [the openings' hash]` (CTR-PQZ-0034), so nothing may take that word from here
    pub memo: Vec<u8>,
    /// with `A`: the reference sealed, the group's (`S = 1`) or the payee's envelope (`S = 0`), whose hash is the block's
    /// `envHash`; empty without `A`
    pub sealed: Vec<u8>,
}

/// The form `(S, F, A)`'s case: a net of 1,000, a tax of 100 (exactly 10 %), with `F` a hidden fee of 13 (at least 1 %), a public
/// fee of 7, from `BALANCE`; with `A` a reference too (its `payId` and `envHash` in the block), sealed for the group or in the
/// payee's envelope. Built through the seal guard, on a table of its own.
pub fn tax_case(form: (bool, bool, bool)) -> Option<TaxCase> {
    tax_build(form, None, &tax_seed_enc(form))
}

/// [`tax_case`]; with `second` its form of op 19, C's key [`AUD2_SEED`] and its opening KEM key's seed `[0x75; 96]`.
fn tax_build(
    form: (bool, bool, bool),
    second: Option<&'static aud2::Aud2Form>,
    seed_enc: &[u8; 32],
) -> Option<TaxCase> {
    use crate::tax::{EnvelopeTo, Party, Payment, Reference, Source};
    let (split, fee_leg, aud) = form;
    let kc = second.map_or(Some(None), |_| pqzl::keygen(&AUD2_SEED).map(Some))?;
    let kem_c = crate::opening::open_kem_pk(&[0x75; 96]);
    let kf = pqzl::keygen(&TAX_SEEDS[0])?;
    let ks = TAX_SEEDS[1..]
        .iter()
        .map(pqzl::keygen)
        .collect::<Option<Vec<_>>>()?;
    let kems = [0x71, 0x72, 0x73, 0x74].map(|b| crate::opening::open_kem_pk(&[b; 96]));
    let uas: [Word; 4] = [leg_ua(0), leg_ua(1), leg_ua(2), [0xA0; 32]];
    let party = |i: usize| Party {
        ua: &uas[i],
        key_version: 1,
        pk: &ks[i].pk,
        kem_pk: &kems[i],
    };
    let m = 2 + fee_leg as usize;
    let amounts = &TAX_AMOUNTS[..m];
    let d: Vec<[u8; 16]> = amounts.iter().map(|&a| digits(a)).collect();
    let d_f = digits(BALANCE - FEE - amounts.iter().sum::<u64>());
    let legs: Vec<_> = (0..m).map(|j| (party(j), d[j])).collect();
    let bal = pqzl::enc(&[&kf.pk], &[digits(BALANCE)], &TAX_SIGMA_SEED)?;
    let sigma = [&bal.u[..], &bal.vs[0]].concat();

    let mut h = match second {
        Some(f) => aud2::Aud2::header(f),
        None => tax::Tax::header(split, aud),
    };
    for (i, w) in h.iter_mut().enumerate().skip(2) {
        if ![H_FEE, H_AMOUNT, H_AUDITOR_ON, H_SALT, H_TO, H_RECIPIENT].contains(&i) {
            *w = u64_word(0x2277_6000 + i as u64);
        }
    }
    h[H_FEE] = u64_word(FEE);
    h[H_SALT][16..].copy_from_slice(&[0xA5; 16]);
    let chain = h[H_CHAIN_UID];
    let token: [u8; 20] = h[H_TOKEN][12..].try_into().ok()?;
    let reference = aud.then_some(Reference {
        salt: [0x5A; 32],
        pay_no: [0x9A; 32],
    });
    let pay_id = reference.map_or([0; 32], |r| r.pay_id());
    let to_payee = [EnvelopeTo {
        role: 0,
        ua: &uas[0],
        kem_version: 1,
        kem_pk: &kems[0],
    }];
    let b = crate::opening::Sealer::new()
        .build_tax(
            seed_enc,
            &Payment {
                chain_uid: &chain,
                token: &token,
                split,
                source: Source::Balance { pk_f: &kf.pk, d_f },
                legs: &legs,
                auditor: aud.then(|| party(3)),
                second: kc.as_ref().map(|k| Party {
                    ua: &AUD2_UA,
                    key_version: 1,
                    pk: &k.pk,
                    kem_pk: &kem_c,
                }),
                pay_id: &pay_id,
                reference,
                envelopes: if aud && !split { &to_payee } else { &[] },
            },
        )
        .ok()?;
    let sealed = b
        .sealed_ref
        .clone()
        .or_else(|| b.envelopes.first().cloned());
    let c = b.enc;
    let named: Vec<(u64, Word)> = amounts.iter().copied().zip(uas).collect();
    let memo = crate::memo::seal(&MEMO_KEY_SEED, &h, aud, &named)?;
    h[H_MEMO_HASH] = crate::selftest::keccak(&[&memo]);
    let on = fee_leg as u64;
    let block = tax::TaxBlock {
        payee: uas[0],
        tax_account: uas[1],
        fee_payee: if fee_leg { uas[2] } else { [0; 32] },
        tax_rate_lo: 100_000,
        tax_rate_hi: 100_000,
        min_amt: 500,
        fee_rate_lo: 10_000 * on,
        pay_id,
        env_hash: b.env_hash,
        ..Default::default()
    };
    let (vs, v_as) = (c.v.concat(), c.v_a.concat());
    let v_c = c.v_c.concat();
    let pks: Vec<u8> = ks[..m].iter().flat_map(|k| pk(k).to_vec()).collect();
    let us: Vec<u8> = c.groups[..c.groups.len() - split as usize]
        .iter()
        .flat_map(|g| g.u.to_vec())
        .collect();
    let u_f = split.then(|| c.groups.last().map(|g| &g.u[..])).flatten();
    let stmt = match (second, &kc) {
        (Some(form), Some(kc)) => aud2::Aud2 {
            form,
            header: h,
            pay_id,
            block: Some(block),
            pk_f: pk(&kf),
            pks: &pks,
            pk_a: aud.then(|| pk(&ks[3])),
            pk_c: pk(kc),
            t: &sigma,
            us: &us,
            u_f,
            vs: &vs,
            v_f: &c.v_f,
            v_as: aud.then_some(&v_as[..]),
            v_cs: &v_c,
        }
        .encode(),
        _ => tax::Tax {
            header: h,
            block,
            pk_f: pk(&kf),
            pk_payee: pk(&ks[0]),
            pk_tax: pk(&ks[1]),
            pk_fee: fee_leg.then(|| pk(&ks[2])),
            pk_a: aud.then(|| pk(&ks[3])),
            sigma: &sigma,
            u_pay: &c.groups[0].u[..],
            u_fee: fee_leg.then(|| &c.groups[1].u[..]),
            u_f,
            vs: &vs,
            v_f: &c.v_f,
            v_as: aud.then_some(&v_as[..]),
        }
        .encode(),
    }
    .ok()?;
    let wit = wit_multi(&kf, &c, &d, d_f);
    Some(TaxCase {
        form,
        stmt,
        wit,
        memo,
        sealed: sealed.unwrap_or_default(),
    })
}

/// C's KeyGen seed and UA in the cases with the second auditor
pub const AUD2_SEED: [u8; 32] = [0x43; 32];
pub const AUD2_UA: Word = [0xC0; 32];
/// op 18's amounts in leg order: every leg another one
pub const AUD2_AMOUNTS: [u64; 8] = [123_456, 78, 9_012, 0, 345, 6, 7_890, 12];
/// op 18's payId in the cases
pub const AUD2_PAY_ID: Word = [0x66; 32];
/// the `seed_enc` of the set's form `i`
pub const fn aud2_seed_enc(i: usize) -> [u8; 32] {
    [0xC0 + i as u8; 32]
}

/// One honest payment with the second auditor (spec 2026-12-27-second-auditor), of the set's form `i` ([`aud2::AUD2_FORMS`]).
pub struct Aud2Case {
    pub form: &'static aud2::Aud2Form,
    pub stmt: Vec<u8>,
    pub wit: Vec<u8>,
    /// as [`TaxCase::memo`]; empty on `R_TXS2`
    pub memo: Vec<u8>,
    /// as [`TaxCase::sealed`]; empty on op 18
    pub sealed: Vec<u8>,
}

/// Op 19's case is [`tax_case`] with C; op 18's pays [`AUD2_AMOUNTS`] from `BALANCE`, a public fee of 7.
pub fn aud2_case(i: usize) -> Option<Aud2Case> {
    let form = aud2::AUD2_FORMS.get(i)?;
    let seed = aud2_seed_enc(i);
    if form.op == aud2::OP_TRANSFER_TAX_AUD2 {
        let c = tax_build((form.split, form.fee, form.aud), Some(form), &seed)?;
        return Some(Aud2Case {
            form,
            stmt: c.stmt,
            wit: c.wit,
            memo: c.memo,
            sealed: c.sealed,
        });
    }
    let (m, aud) = (form.place.len(), form.aud);
    let (kf, ka) = (pqzl::keygen(&[0x46; 32])?, pqzl::keygen(&[0x41; 32])?);
    let kc = pqzl::keygen(&AUD2_SEED)?;
    let keys: Vec<Key> = (0..m)
        .map(|j| pqzl::keygen(&[0x60 + j as u8; 32]))
        .collect::<Option<_>>()?;
    let bal = pqzl::enc(&[&kf.pk], &[digits(BALANCE)], &[0x10; 32])?;
    let t = [&bal.u[..], &bal.vs[0]].concat();
    let amounts = &AUD2_AMOUNTS[..m];
    let d: Vec<[u8; 16]> = amounts.iter().map(|&a| digits(a)).collect();
    let d_f = digits(BALANCE - FEE - amounts.iter().sum::<u64>());

    let mut h = aud2::Aud2::header(form);
    for (i, w) in h.iter_mut().enumerate().skip(2) {
        if ![H_FEE, H_AMOUNT, H_AUDITOR_ON, H_SALT, H_LEGS].contains(&i) {
            *w = u64_word(0x2277_6000 + i as u64);
        }
    }
    h[H_FEE] = u64_word(FEE);
    h[H_SALT][16..].copy_from_slice(&[0xA5; 16]);
    let pk_a = aud.then_some(&*ka.pk);
    let mut memo = Vec::new();
    let c = if form.split {
        let to = h[H_TO];
        let s = crate::opening::enc_split_aud2(
            &kf.pk,
            d_f,
            &to,
            &keys[0].pk,
            d[0],
            pk_a,
            &kc.pk,
            &seed,
        );
        multi_of(s.ok()??)
    } else {
        let uas: Vec<Word> = (0..m).map(leg_ua).collect();
        h[H_RECIPIENTS_HASH] = recipients_hash(&uas);
        let named: Vec<(u64, Word)> = amounts.iter().copied().zip(uas).collect();
        memo = crate::memo::seal(&MEMO_KEY_SEED, &h, aud, &named)?;
        h[H_MEMO_HASH] = crate::selftest::keccak(&[&memo]);
        let legs: Vec<_> = keys.iter().map(|k| &*k.pk).zip(d.iter().copied()).collect();
        pqzl::enc_multi_aud2(&kf.pk, d_f, &legs, pk_a, &kc.pk, &seed).ok()??
    };
    let own = form.split as usize;
    let pks: Vec<u8> = keys.iter().flat_map(|k| pk(k).to_vec()).collect();
    let us: Vec<u8> = c.groups[..c.groups.len() - own]
        .iter()
        .flat_map(|g| g.u.to_vec())
        .collect();
    let (vs, v_as, v_cs) = (c.v.concat(), c.v_a.concat(), c.v_c.concat());
    let stmt = aud2::Aud2 {
        form,
        header: h,
        pay_id: AUD2_PAY_ID,
        block: None,
        pk_f: pk(&kf),
        pks: &pks,
        pk_a: aud.then(|| pk(&ka)),
        pk_c: pk(&kc),
        t: &t,
        us: &us,
        u_f: form.split.then(|| &c.groups[1].u[..]),
        vs: &vs,
        v_f: &c.v_f,
        v_as: aud.then_some(&v_as[..]),
        v_cs: &v_cs,
    }
    .encode()
    .ok()?;
    Some(Aud2Case {
        form,
        stmt,
        wit: wit_multi(&kf, &c, &d, d_f),
        memo,
        sealed: Vec::new(),
    })
}

/// A split encryption with C in [`wit_multi`]'s order: the leg's group, then the sender's own.
fn multi_of(s: crate::opening::Split) -> pqzl::EncMulti {
    let n = s.leg.vs.len();
    let take = |e: &pqzl::Enc| pqzl::Enc {
        u: e.u.clone(),
        vs: e.vs.clone(),
        r: e.r.clone(),
        e1: e.e1.clone(),
        e2: e.e2.clone(),
        ctr: e.ctr,
    };
    let (leg, own) = (take(&s.leg), take(&s.own));
    pqzl::EncMulti {
        v: vec![leg.vs[0]],
        e2: vec![leg.e2[0]],
        v_f: own.vs[0],
        e2_f: own.e2[0],
        v_a: leg.vs[1..n - 1].to_vec(),
        e2_a: leg.e2[1..n - 1].to_vec(),
        v_c: vec![leg.vs[n - 1]],
        e2_c: vec![leg.e2[n - 1]],
        groups: vec![leg, own],
    }
}

/// C's disclosure of its own copies (SAU-0050, op 5 under the second auditor's id, kind word `3 + 256·w`): the first and the last
/// window of a group, of the eight-leg payment without the state's auditor; the last leg of four with that auditor; the payee's of a
/// taxed payment with the fee leg and that auditor. (the payment's form, its leg, the case)
pub fn aud2_disclose_cases() -> Option<Vec<(&'static aud2::Aud2Form, usize, Case)>> {
    let form = Form::DiscloseAuditor2;
    let kc = pqzl::keygen(&AUD2_SEED)?;
    [
        ("aud2m80", 0, AUD2_AMOUNTS[0]),
        (
            "aud2m80",
            crate::stmt::S_AUD - 1,
            AUD2_AMOUNTS[crate::stmt::S_AUD - 1],
        ),
        ("aud2m41", 3, AUD2_AMOUNTS[3]),
        ("aud2t011", 0, TAX_AMOUNTS[0]),
    ]
    .into_iter()
    .map(|(of, j, amount)| {
        let i = aud2::AUD2_FORMS.iter().position(|f| f.name == of)?;
        let (of, c) = (&aud2::AUD2_FORMS[i], aud2_case(i)?);
        let s = aud2::parse_aud2(of.op, &c.stmt).ok()?;
        let kind = 3 + 256 * of.place[j].1 as u64;
        let mut stmt = disc(form, &aud2::PQZL_AUD2_ID, kind, pk(&kc), s.u(j), s.v_c(j)?)?;
        stmt[32 * DW_AMOUNT..][..32].copy_from_slice(&u64_word(amount));
        let wit = wit_key(&kc);
        Some((of, j, Case { form, stmt, wit }))
    })
    .collect()
}

/// The four forms of a tax id (`split`: `PQZL_TAX_SPLIT_ID`), `(F, A)` ascending.
pub fn tax_cases(split: bool) -> Option<Vec<TaxCase>> {
    [(false, false), (false, true), (true, false), (true, true)]
        .into_iter()
        .map(|(f, a)| tax_case((split, f, a)))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The op 7 shapes of the digest lines: M ≤ 4, the frozen set (`expected-results.json` `ffi.digest_lines`, from when
/// both backends proved M ≤ 4 on wasm32). The Rust backend's wasm32 M = 8 prove is checked by the vectors' wasm32
/// replay (`vectors/replay_wasm.mjs`: proved again, byte-equal).
const DIGEST_MAX_LEGS: usize = 4;

/// One JSON line per form of `id`, then per op 7 shape with M ≤ `DIGEST_MAX_LEGS`: keccak256 of statement, witness and
/// proof (`rnd32` = 0x33…, the tests' value), the proof length, and the precompile's verdict. Native (test
/// `digest_lines`) and wasm32 (`wasm/`) must print the same lines: byte-equal fixtures and proofs, the same verdicts.
/// `wasm_view`: a PQZL shape above `WASM_PQZL_MAX_LEGS` (the C backend: set.toml `[pqzl_c] wasm_max_legs`, below 4
/// since the R0 review fix) is wasm32's `Statement(Legs)` refusal, so native prints that line without proving and the
/// diff checks that wasm32 refuses exactly those shapes (review R0 fix round m8; the Rust backend's limit 8 leaves every
/// line proved). Without it native proves every shape (`tests/verify_only.rs` fill determinism).
pub fn digest_lines(id: &Word, wasm_view: bool) -> String {
    if *id == crate::PQZH_ID && !crate::PQZH {
        return String::new(); // PQZH not in this build (parameter set without PQZH)
    }
    let sys = if *id == PQZL_ID { "PQZL" } else { "PQZH" };
    let forms = cases(id)
        .unwrap_or_default()
        .into_iter()
        .map(|c| (format!("{:?}", c.form), c.op(), c.stmt, c.wit, 0));
    let multi = multi_cases(id, DIGEST_MAX_LEGS)
        .unwrap_or_default()
        .into_iter()
        .map(|c| (c.name(), c.op(), c.stmt, c.wit, c.m));
    let mut s = String::new();
    for (name, op, stmt, wit, m) in forms.chain(multi) {
        let k = |b: &[u8]| hex(&crate::selftest::keccak(&[b]));
        let refused = wasm_view
            && !cfg!(target_arch = "wasm32")
            && *id == PQZL_ID
            && m > crate::pqzl::WASM_PQZL_MAX_LEGS;
        let proved = if refused {
            Err(crate::ProveError::Statement(crate::Reject::Legs))
        } else {
            crate::prove(op, &stmt, &wit, &[0x33; 32])
        };
        let (pf, len, ok) = match proved {
            Ok(p) => (
                k(&p),
                p.len(),
                crate::precompile(&input(op, &stmt, &p)) == Ok(crate::VALID),
            ),
            Err(e) => (format!("{e:?}"), 0, false),
        };
        s += &format!(
            "{{\"sys\": \"{sys}\", \"form\": \"{name}\", \"stmt\": \"{}\", \"wit\": \"{}\", \"proof\": \"{pf}\", \"proof_len\": {len}, \"valid\": {ok}}}\n",
            k(&stmt),
            k(&wit)
        );
    }
    s
}

/// The pool length table's line (pqz-pool L1 Task 24): its row count and keccak256, and op 15's answer (`pool_digest`,
/// zero without a pool; L0+L1 review cx V-6), native = wasm32 (run.sh's digest diff)
pub fn pool_rows_line() -> String {
    let b = crate::pool_rows_bytes();
    let d = crate::selftest::pool_digest().map_or_else(|e| format!("{e:?}"), |d| hex(&d));
    format!(
        "{{\"poolRows\": {}, \"keccak\": \"{}\", \"digest\": \"{d}\"}}\n",
        b.len() / 37,
        hex(&crate::selftest::keccak(&[&b]))
    )
}

/// The self-test hash and its parts as one JSON line.
pub fn selftest_line() -> String {
    match crate::selftest::report() {
        Some(r) => format!(
            "{{\"selftest\": \"{}\", \"kat_digest\": \"{}\", \"a_digest\": \"{}\", \"results\": {:?}, \"precompile\": \"{}\"}}\n",
            hex(&r.hash),
            hex(&r.kat_digest),
            hex(&r.a_digest),
            r.results,
            hex(&crate::precompile(&[6, 0, 0, 0, 0]).unwrap_or_default())
        ),
        None => "{\"selftest\": null}\n".into(),
    }
}

/// Early audit 2026-12-02, PQH-3: each witness holding `s_f ‖ e_f` is built in one buffer of its final length, so no
/// growth frees a copy of the key uncleared: `len == capacity ==` the layout's length, for every debit shape and every
/// built `R_TXM` shape.
#[cfg(test)]
mod witness_tests {
    use super::*;

    #[test]
    fn witnesses_are_built_in_place() {
        let k = |s: u8| pqzl::keygen(&[s; 32]).expect("keygen");
        let (kf, ka) = (k(1), k(2));
        let legs: Vec<Key> = (3..3 + 8).map(k).collect();
        let pks: Vec<&[u8; pqzl::PK_BYTES]> = legs.iter().map(|l| &*l.pk).collect();
        // R_TX (e2_t, e2_f, e2_a; d, d'), R_TX0 (e2_t, e2_f; d, d'), R_BURN (e2_f; d')
        for (n, digits) in [(3, 2), (2, 2), (1, 1)] {
            let c = pqzl::enc(&pks[..n], &vec![[1u8; 16]; n], &[5; 32]).expect("enc");
            let w = wit_debit(&kf, &c, &vec![[2u8; 16]; digits]);
            assert_eq!(w.len(), 6 * pqzl::N + 32 * n + 16 * digits);
            assert_eq!(w.capacity(), w.len(), "wit_debit, {n} e2: grown");
        }
        for (m, aud) in [(1, false), (1, true), (4, false), (4, true), (8, true)] {
            let lg: Vec<(&[u8; pqzl::PK_BYTES], [u8; 16])> =
                pks[..m].iter().map(|p| (*p, [3u8; 16])).collect();
            let c = pqzl::enc_multi(&kf.pk, [4; 16], &lg, aud.then_some(&*ka.pk), &[6; 32])
                .expect("no fault")
                .expect("enc_multi");
            let w = wit_multi(&kf, &c, &vec![[3u8; 16]; m], [4; 16]);
            assert_eq!(w.len(), multi_wit_len(m, aud), "M = {m}, auditor {aud}");
            assert_eq!(
                w.capacity(),
                w.len(),
                "wit_multi M = {m}, auditor {aud}: grown"
            );
        }
    }
}
