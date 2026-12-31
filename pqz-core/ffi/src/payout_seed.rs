// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The parent seeds of a pool payout with the second auditor C (spec 2026-12-27-second-auditor SAU-0026, SAU-0028; feature
//! `prove`). The payouts without C derive theirs in the wallet (PQP-0064, PPX-0013). UNAUDITED.
//!
//! ```text
//! spent    = chainUid ‖ token(20) ‖ nf(64) ‖ salt(16)            key(p) = keccak256(pk_p) ‖ be64(kv_p)
//! seed_out = HKDF(fvkSeed, "SCAAS-PQZ-POOL-OUT-AUD2-V1" ‖ spent ‖ recipient ‖ key(R) ‖ key(a) ‖ auditorUA ‖ secondAuditorUA ‖ key(c)
//!            ‖ keccak256(kem_R) ‖ [keccak256(kem_a)] ‖ keccak256(kem_c))              the KEM key hashes on an opening token only
//! seed_pay = HKDF(fvkSeed, "SCAAS-PQZ-POOL-TAX-OUT-AUD2-V1" ‖ spent ‖ (UA ‖ key) per leg ‖ key(a) ‖ secondAuditorUA ‖ key(c)
//!            ‖ [keccak256(kem_c)])
//! ```
//!
//! Without the state's copy `pk_a` is empty, `kv_a` 0 and `auditorUA` 0. So every key and version the payout encrypts to is in
//! its seed: a step B proved again after one of them moved has fresh randomness.
use crate::opening::keccak;
use crate::tax::Party;
use hkdf::Hkdf;
use sha2::Sha256;

/// A spent note's inputs; `salt` this build's own.
#[derive(Clone, Copy)]
pub struct Spent<'a> {
    pub chain_uid: &'a [u8; 32],
    pub token: &'a [u8; 20],
    /// the nullifier's eight `be8` words
    pub nf: &'a [u8; 64],
    pub salt: &'a [u8; 16],
}

impl Spent<'_> {
    fn bytes(&self) -> Vec<u8> {
        [&self.chain_uid[..], self.token, self.nf, self.salt].concat()
    }
}

fn key(p: Option<&Party>) -> Vec<u8> {
    let (pk, kv) = p.map_or((&[][..], 0), |p| (&p.pk[..], p.key_version));
    [&keccak(&[pk])[..], &kv.to_be_bytes()].concat()
}

fn expand(fvk_seed: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    Hkdf::<Sha256>::new(None, fvk_seed)
        .expand(info, &mut out)
        .expect("HKDF length");
    out
}

/// `seed_out` of a merged payout (op 21) or an untaxed step B (op 20); `opening` the token's opening flag. Secret, the caller's
/// to clear.
pub fn seed_out(
    fvk_seed: &[u8; 32],
    spent: &Spent,
    opening: bool,
    to: &Party,
    auditor: Option<&Party>,
    second: &Party,
) -> [u8; 32] {
    let mut info = [&b"SCAAS-PQZ-POOL-OUT-AUD2-V1"[..], &spent.bytes(), to.ua].concat();
    info.extend(key(Some(to)));
    info.extend(key(auditor));
    info.extend(auditor.map_or(&[0; 32], |a| a.ua));
    info.extend(second.ua);
    info.extend(key(Some(second)));
    if opening {
        for p in std::iter::once(to).chain(auditor).chain([second]) {
            info.extend(keccak(&[p.kem_pk]));
        }
    }
    expand(fvk_seed, &info)
}

/// `seed_pay` of a taxed step B (op 22), `legs` in leg order.
pub fn seed_pay(
    fvk_seed: &[u8; 32],
    spent: &Spent,
    opening: bool,
    legs: &[Party],
    auditor: Option<&Party>,
    second: &Party,
) -> [u8; 32] {
    let mut info = [&b"SCAAS-PQZ-POOL-TAX-OUT-AUD2-V1"[..], &spent.bytes()].concat();
    for l in legs {
        info.extend(l.ua);
        info.extend(key(Some(l)));
    }
    info.extend(key(auditor));
    info.extend(second.ua);
    info.extend(key(Some(second)));
    if opening {
        info.extend(keccak(&[second.kem_pk]));
    }
    expand(fvk_seed, &info)
}
