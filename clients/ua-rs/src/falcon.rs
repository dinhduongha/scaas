// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Feature `pq`: Falcon-padded-512 / -1024 through the vendored falcon-rs 0.4.0, feature `round3` (its re-export of the
//! audited falcon-rs 0.3.1, `fpemu`; [`soft`], CLI-UAL-0066), on every target: one pure-Rust Falcon for native and wasm32
//! (owner 2026-11-28, ARCH-POS-0030). It replaced the vendored PQClean C (`clients/ua-rs/legacy/pqclean-falcon-seeded/`) with the
//! same keys and signatures: the PQClean digests of tests/fndsa/sign.rs and every Falcon vector stay. Every length is checked
//! here before the bytes reach falcon-rs. UNAUDITED.

/// The parameters of one degree: log2 of the degree, public key, secret key and padded signature lengths.
#[derive(Clone, Copy)]
pub(crate) struct Params {
    pub logn: u8,
    pub pk: usize,
    #[cfg_attr(not(feature = "wallet"), allow(dead_code))]
    pub sk: usize,
    pub sig: usize,
}

pub(crate) const FNDSA512: Params = Params {
    logn: 9,
    pk: 897,
    sk: 1281,
    sig: 666,
};
pub(crate) const FNDSA1024: Params = Params {
    logn: 10,
    pk: 1793,
    sk: 2305,
    sig: 1280,
};
/// The keygen seed (clientkeys' 48-byte `pqSeed`).
#[cfg_attr(not(feature = "wallet"), allow(dead_code))]
pub(crate) const SEED_LEN: usize = 48;
/// A signature's randomness: the 40-byte nonce, then the 48-byte seed of the sampler.
#[cfg_attr(not(feature = "wallet"), allow(dead_code))]
pub(crate) const RND_LEN: usize = 88;

/// Whether this build has Falcon: every build with `pq` (falcon-rs on every target since the PQClean C left).
#[cfg_attr(not(feature = "wallet"), allow(dead_code))]
pub(crate) const AVAILABLE: bool = true;

mod soft;

/// The key pair of a 48-byte seed into `pk` and `sk` (exactly `p.pk` / `p.sk` bytes); `Argument` on a wrong length,
/// `FalconKeygenCap` when falcon-rs gave up after its 1,000 attempts where PQClean looped on (FR-9).
#[cfg(feature = "wallet")]
pub(crate) fn keypair(
    p: Params,
    seed: &[u8],
    pk: &mut [u8],
    sk: &mut [u8],
) -> Result<(), crate::wallet::Error> {
    use crate::wallet::Error;
    if seed.len() != SEED_LEN || pk.len() != p.pk || sk.len() != p.sk {
        return Err(Error::Argument);
    }
    match soft::keypair(p.logn.into(), seed, pk, sk) {
        0 => Ok(()),
        soft::KEYGEN_CAP => Err(Error::FalconKeygenCap),
        _ => Err(Error::Argument),
    }
}

/// The padded signature of `m` with `sk` and `rnd` (88 bytes) into `sig` (exactly `p.sig` bytes); `false` on a wrong length
/// or a secret key falcon-rs does not decode.
#[cfg(feature = "wallet")]
pub(crate) fn sign(p: Params, sk: &[u8], m: &[u8], rnd: &[u8], sig: &mut [u8]) -> bool {
    if sk.len() != p.sk || rnd.len() != RND_LEN || sig.len() != p.sig {
        return false;
    }
    soft::sign(p.logn.into(), sk, m, rnd, sig)
}

/// Whether `sig` is a valid padded signature of `m` under `pk`: exactly `p.sig` bytes (PQClean alone also took the
/// signature without its padding) and a `p.pk`-byte key.
pub(crate) fn verify(p: Params, pk: &[u8], m: &[u8], sig: &[u8]) -> bool {
    if pk.len() != p.pk || sig.len() != p.sig {
        return false;
    }
    soft::verify(p.logn.into(), pk, m, sig)
}
