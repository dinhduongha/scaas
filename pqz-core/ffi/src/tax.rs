// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A taxed confidential payment's build (spec 2026-12-22-pqz-taxed-payment PTX-0022; feature `prove`): the encryption, the
//! sealed openings of an opening token and the guard "one `seed_enc` seals one payment". UNAUDITED.
//!
//! ```text
//! coins   = SHAKE256("SCAAS-PQZ-OPEN-TAX-COINS-V1" ‖ seed_grp(g) ‖ u8(role) ‖ u8(leg) ‖ keccak256(kemPk))[0..64)
//! kek     = HKDF-SHA256(ikm = ss, salt = ∅, info = "SCAAS-PQZ-OPEN-TAX-KEK-V1" ‖ u8(role) ‖ u8(leg)), 32 B
//! opening = mlkemCt ‖ x25519Eph ‖ AES-256-GCM(kek, 0^96, seed_grp(g), aad)                                   (1,648 B)
//! aad     = chainUid ‖ token(20) ‖ ua ‖ be8(keyVersion) ‖ keccak256(P(u_g) ‖ P(v))      v: the auditor's, its copies of
//!                                                                                      the group in leg order
//! ```
//!
//! Role 0 a recipient, `leg` its index in the payment (0 the payee, 1 the tax account, 2 the fee payee); role 1 the auditor,
//! `leg` the group's number (1 payment, 2 fee). KEM scheme 1, as [`crate::opening`].
//!
//! The guard's fingerprint of a payment, kept in memory only:
//!
//! ```text
//! keccak256("SCAAS-PQZ-SEAL-GUARD-TAX-V1" ‖ chainUid ‖ token(20) ‖ form ‖ [P(u_f)] ‖ P(v_f) ‖ P(u_pay) ‖ [P(u_fee)]
//!           ‖ (party_j ‖ P(v_j) ‖ [P(v_a,j)]) in leg order ‖ [party_a] ‖ payId)
//! form    = u8(S) ‖ u8(F) ‖ u8(A), each 0 or 1                       (what each bracket holds follows from these three bytes)
//! party   = ua ‖ keccak256(pk) ‖ be8(keyVersion) ‖ [keccak256(openKem) with S = 1]
//! ```
use crate::opening::{keccak, open_from, pack, seal_to, Role, SealError, Sealer};
use crate::pqzl::{self as pl, EncMulti, PK_BYTES};
use crate::tax_enc::{self, enc_tax, grp_seed};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

/// One reader of a taxed payment: its UA, its PQZ key at `key_version`, its opening KEM key (`S = 1`; not read otherwise).
#[derive(Clone, Copy)]
pub struct Party<'a> {
    pub ua: &'a [u8; 32],
    pub key_version: u64,
    pub pk: &'a [u8; PK_BYTES],
    pub kem_pk: &'a [u8],
}

/// A taxed payment to build. The digits are secret and the caller's to clear.
#[derive(Clone, Copy)]
pub struct Payment<'a> {
    pub chain_uid: &'a [u8; 32],
    pub token: &'a [u8; 20],
    /// `S`: an opening token
    pub split: bool,
    /// the sender's key and its new balance's digits
    pub pk_f: &'a [u8; PK_BYTES],
    pub d_f: [u8; 16],
    /// the payee, the tax account and, with a hidden fee, the fee payee, each with its amount's digits
    pub legs: &'a [(Party<'a>, [u8; 16])],
    pub auditor: Option<Party<'a>>,
    /// the block word, 0 without a reference
    pub pay_id: &'a [u8; 32],
}

/// One sealed opening and who reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    pub role: Role,
    /// the recipient's leg; the auditor's group number
    pub leg: u8,
    pub bytes: Vec<u8>,
}

/// A built payment: the groups in the statement's order (`u_pay`, `[u_fee]`, `[u_f]`); with `S = 1` its openings, group by
/// group, the recipients in leg order, then the auditor.
pub struct Built {
    pub enc: EncMulti,
    pub openings: Vec<Opening>,
}

/// The encapsulation coins of an opening: `m ‖ e`.
fn coins(seed_grp: &[u8; 32], role: Role, leg: u8, kem_pk: &[u8]) -> [u8; 64] {
    let mut h = Shake256::default();
    h.update(b"SCAAS-PQZ-OPEN-TAX-COINS-V1");
    h.update(seed_grp);
    h.update(&[role as u8, leg]);
    h.update(&keccak(&[kem_pk]));
    let mut c = [0; 64];
    h.finalize_xof().read(&mut c);
    c
}

/// The `info` of an opening's `kek`.
fn kek_info(role: Role, leg: u8) -> Vec<u8> {
    [&b"SCAAS-PQZ-OPEN-TAX-KEK-V1"[..], &[role as u8, leg]].concat()
}

fn aad(p: &Payment, who: &Party, u: &[u8; PK_BYTES], vs: &[[u8; 128]]) -> Vec<u8> {
    let vs: Vec<u8> = vs.iter().flat_map(|v| pack(v)).collect();
    [
        &p.chain_uid[..],
        p.token,
        who.ua,
        &who.key_version.to_be_bytes(),
        &keccak(&[&pack(&u[..]), &vs]),
    ]
    .concat()
}

/// A group's number and legs: 1 the payment's (payee, tax account), 2 the fee's.
fn groups(legs: usize) -> impl Iterator<Item = (u8, std::ops::Range<usize>)> {
    [(1, 0..2), (2, 2..legs)]
        .into_iter()
        .filter(|(_, r)| !r.is_empty())
}

fn raw_legs<'a>(p: &Payment<'a>) -> Vec<tax_enc::Leg<'a>> {
    p.legs
        .iter()
        .map(|&(w, d)| tax_enc::Leg {
            ua: w.ua,
            pk: w.pk,
            d,
        })
        .collect()
}

/// The payment's fingerprint (this module's doc): every input of the build `seed_enc` fixes.
fn fingerprint(p: &Payment, c: &EncMulti) -> [u8; 32] {
    let party = |w: &Party| {
        let kem = p.split.then(|| keccak(&[w.kem_pk]));
        [
            &w.ua[..],
            &keccak(&[&w.pk[..]]),
            &w.key_version.to_be_bytes(),
            kem.as_ref().map_or(&[], |k| &k[..]),
        ]
        .concat()
    };
    let (fee, aud) = (p.legs.len() == 3, p.auditor.is_some());
    let mut b = b"SCAAS-PQZ-SEAL-GUARD-TAX-V1".to_vec();
    b.extend_from_slice(p.chain_uid);
    b.extend_from_slice(p.token);
    b.extend_from_slice(&[p.split as u8, fee as u8, aud as u8]);
    if p.split {
        b.extend(pack(&c.groups[1 + fee as usize].u[..]));
    }
    b.extend(pack(&c.v_f));
    b.extend(pack(&c.groups[0].u[..]));
    if fee {
        b.extend(pack(&c.groups[1].u[..]));
    }
    for (j, (w, _)) in p.legs.iter().enumerate() {
        b.extend(party(w));
        b.extend(pack(&c.v[j]));
        if aud {
            b.extend(pack(&c.v_a[j]));
        }
    }
    if let Some(a) = &p.auditor {
        b.extend(party(a));
    }
    b.extend_from_slice(p.pay_id);
    keccak(&[&b])
}

/// The openings of an opening token's payment, each group's seed derived here from `seed_enc`.
fn openings(p: &Payment, c: &EncMulti, seed_enc: &[u8; 32]) -> Option<Vec<Opening>> {
    let mut legs = raw_legs(p);
    let mut out = Vec::new();
    let mut ok = true;
    for (g, js) in groups(p.legs.len()) {
        let mut seed = grp_seed(seed_enc, g as u32, &legs[js.clone()]);
        let u = &c.groups[g as usize - 1].u;
        let mut one = |role: Role, leg: u8, who: &Party, vs: &[[u8; 128]]| {
            let mut cn = coins(&seed, role, leg, who.kem_pk);
            let o = seal_to(
                who.kem_pk,
                &cn,
                &kek_info(role, leg),
                &seed,
                &aad(p, who, u, vs),
            );
            pl::clear(&mut cn);
            ok &= o.is_some();
            out.extend(o.map(|bytes| Opening { role, leg, bytes }));
        };
        for j in js.clone() {
            one(Role::Recipient, j as u8, &p.legs[j].0, &c.v[j..j + 1]);
        }
        if let Some(a) = &p.auditor {
            one(Role::Auditor, g, a, &c.v_a[js]);
        }
        pl::clear(&mut seed);
    }
    legs.iter_mut().for_each(|l| pl::clear(&mut l.d));
    ok.then_some(out)
}

/// Whether `seed_enc` gives every `u` of `c`: the build again with zero digits, `u` being a function of the seeds alone.
fn gives_u(p: &Payment, c: &EncMulti, seed_enc: &[u8; 32]) -> bool {
    let mut legs = raw_legs(p);
    legs.iter_mut().for_each(|l| pl::clear(&mut l.d));
    let pk_a = p.auditor.map(|a| a.pk);
    let Some(mut e) = enc_tax(p.split, p.pk_f, [0; 16], &legs, pk_a, seed_enc) else {
        return false;
    };
    let ok =
        e.groups.len() == c.groups.len() && e.groups.iter().zip(&c.groups).all(|(a, b)| a.u == b.u);
    // the zero-digit ciphertexts are the payment's masks
    let vs = e.v.iter_mut().chain(&mut e.v_a).chain([&mut e.v_f]);
    vs.for_each(|v| pl::clear(v));
    e.groups
        .iter_mut()
        .flat_map(|g| &mut g.vs)
        .for_each(|v| pl::clear(v));
    ok
}

impl Sealer {
    /// Builds a taxed payment from `seed_enc`: the encryption of its form and, with `S = 1`, its openings. **One `seed_enc`
    /// builds one payment:** the same payment again gives the same bytes, any other is [`SealError::SeedReused`], in every
    /// form, also when nothing is sealed. `Refused`: not two or three legs, two equal keys (compared before any draw), an
    /// opening KEM key that is not scheme 1. Nothing is returned, and the seed is not recorded, on any error.
    pub fn build_tax(&mut self, seed_enc: &[u8; 32], p: &Payment) -> Result<Built, SealError> {
        let mut legs = raw_legs(p);
        let pk_a = p.auditor.map(|a| a.pk);
        let enc = enc_tax(p.split, p.pk_f, p.d_f, &legs, pk_a, seed_enc);
        legs.iter_mut().for_each(|l| pl::clear(&mut l.d));
        self.seal_tax(seed_enc, p, enc.ok_or(SealError::Refused)?)
    }

    /// The guard and the seals over a payment's ciphertexts.
    fn seal_tax(
        &mut self,
        seed_enc: &[u8; 32],
        p: &Payment,
        enc: EncMulti,
    ) -> Result<Built, SealError> {
        let fp = fingerprint(p, &enc);
        let key = self.admit(seed_enc, &fp)?;
        if !gives_u(p, &enc, seed_enc) {
            return Err(SealError::Refused);
        }
        let openings = if p.split {
            openings(p, &enc, seed_enc).ok_or(SealError::Refused)?
        } else {
            Vec::new()
        };
        self.record(key, fp);
        Ok(Built { enc, openings })
    }

    /// Test hook: [`Sealer::build_tax`]'s guard over ciphertexts the caller gives.
    #[cfg(feature = "test-hooks")]
    pub fn seal_tax_hook(
        &mut self,
        seed_enc: &[u8; 32],
        p: &Payment,
        enc: EncMulti,
    ) -> Result<Built, SealError> {
        self.seal_tax(seed_enc, p, enc)
    }
}

/// The coins and the `kek` info of an opening, for tests.
#[cfg(feature = "test-hooks")]
pub fn opening_inputs(
    seed_grp: &[u8; 32],
    role: Role,
    leg: u8,
    kem_pk: &[u8],
) -> ([u8; 64], Vec<u8>) {
    (coins(seed_grp, role, leg, kem_pk), kek_info(role, leg))
}

/// The guard's fingerprint, for tests.
#[cfg(feature = "test-hooks")]
pub fn fingerprint_hook(p: &Payment, c: &EncMulti) -> [u8; 32] {
    fingerprint(p, c)
}

/// The group seed an opening of a payment carries, opened with the reader's opening KEM seed: `None` for every failure. The holder
/// check on a taxed credit (re-derive, re-encrypt, compare) is its caller's; a seed alone accepts nothing.
#[cfg_attr(not(feature = "test-hooks"), allow(dead_code))]
pub(crate) fn open_opening(
    open_kem_seed: &[u8; 96],
    p: &Payment,
    c: &EncMulti,
    o: &Opening,
) -> Option<[u8; 32]> {
    let (who, g, vs) = match o.role {
        Role::Recipient => {
            let j = o.leg as usize;
            let v = c.v.get(j..j + 1)?;
            (p.legs.get(j)?.0, j / 2, v)
        }
        Role::Auditor => {
            let (_, js) = groups(p.legs.len()).find(|(g, _)| *g == o.leg)?;
            (p.auditor?, o.leg as usize - 1, c.v_a.get(js)?)
        }
    };
    let aad = aad(p, &who, &c.groups.get(g)?.u, vs);
    let info = kek_info(o.role, o.leg);
    let mut pt = open_from(open_kem_seed, who.kem_pk, &o.bytes, &info, &aad)?;
    let out = pt.as_slice().try_into().ok();
    pl::clear(&mut pt);
    out
}

/// Test hook: the seed one opening of a built payment carries.
#[cfg(feature = "test-hooks")]
pub fn open_opening_hook(
    open_kem_seed: &[u8; 96],
    p: &Payment,
    c: &EncMulti,
    o: &Opening,
) -> Option<[u8; 32]> {
    open_opening(open_kem_seed, p, c, o)
}
