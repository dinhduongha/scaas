// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Key derivation exactly as clientkeys (spec §4; `seed.js`, `uakey.js`, `zether.js`, `pq.js`), held to keys.json: BIP-32
//! secp256k1 (`bip32`), SLIP-10 ed25519 (hardened steps only) and nist256p1 (non-hardened steps and both retries, as
//! slip-0010.md), EIP-2333 with the curve order and salt as parameters, and the PQ seeds `HKDF-SHA256(seed, "scaas.ua.pq.v1",
//! utf8(tag) ‖ be32(account) ‖ be32(index))`. The UA tree is `m/22776'/0'/<account>'/<kindNo>'/<i>'`; the EIP-2333 UA paths
//! `m/254/0/<account>/<kindNo>` (salt `SCAAS-UA-BN254-v1`) and `m/12381/0/<account>/<kindNo>` have no index level: index 0
//! only. `account`, `index` and `coinType` are below 2^31 (`Argument`). Public only under feature `vectors` (each returns a
//! secret). The pairing kinds' public keys come from `pairing` (`scaas_ct::secret_mul`, T3c), the PQ kinds' key pairs from
//! `pqsign`. UNAUDITED.
use super::{Error, Network, Result};
use crate::kind_tag_string;
use ark_ff::{BigInteger, PrimeField};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use p256::elliptic_curve::ff::{Field, PrimeField as _};
use p256::elliptic_curve::sec1::ToSec1Point;
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

pub const HARDENED: u32 = 0x8000_0000;
/// The UA tree's purpose (owner 2026-11-05).
pub const UA_PURPOSE: u32 = 22776;
pub const BN254_SALT: &[u8] = b"SCAAS-UA-BN254-v1";
pub const BLS_SALT: &[u8] = b"BLS-SIG-KEYGEN-SALT-";
const PQ_SALT: &[u8] = b"scaas.ua.pq.v1";

/// A SLIP-10 curve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    Ed25519,
    Nist256p1,
}

fn range(v: u32) -> Result<u32> {
    if v < HARDENED {
        Ok(v)
    } else {
        Err(Error::Argument)
    }
}

fn hmac512(key: &[u8], parts: &[&[u8]]) -> Result<Zeroizing<[u8; 64]>> {
    let mut m = Hmac::<Sha512>::new_from_slice(key).map_err(|_| Error::Argument)?;
    for p in parts {
        m.update(p);
    }
    let mut r = m.finalize().into_bytes();
    let out = Zeroizing::new(
        AsRef::<[u8]>::as_ref(&r)
            .try_into()
            .map_err(|_| Error::Argument)?,
    );
    AsMut::<[u8]>::as_mut(&mut r).zeroize();
    Ok(out)
}

fn halves(i: &[u8; 64]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let (mut l, mut r) = (Zeroizing::new([0u8; 32]), Zeroizing::new([0u8; 32]));
    for (n, b) in i.iter().enumerate() {
        if let Some(x) = if n < 32 {
            l.get_mut(n)
        } else {
            r.get_mut(n - 32)
        } {
            *x = *b;
        }
    }
    (l, r)
}

/// A P-256 scalar in `[1, n)`, else `None` (`0` or `≥ n`).
fn p256_key(b: &[u8; 32]) -> Option<p256::Scalar> {
    Option::<p256::Scalar>::from(p256::Scalar::from_repr((*b).into()))
        .filter(|s| !bool::from(s.is_zero()))
}

fn p256_compressed(k: &[u8; 32]) -> Result<Vec<u8>> {
    let sk = p256::SecretKey::from_slice(k).map_err(|_| Error::Argument)?;
    Ok(sk.public_key().to_sec1_point(true).as_bytes().to_vec())
}

/// SLIP-10 `(key ‖ chainCode)` at `path` (hardened steps carry [`HARDENED`]). ed25519: hardened steps only (`Argument`).
/// nist256p1: master `IL = 0 or ≥ n` → `I = HMAC(key, I)`; child `IL ≥ n or k = 0` → `data = 0x01 ‖ IR ‖ ser32(i)`; a
/// non-hardened step hashes the parent's compressed public key.
pub fn slip10(curve: Curve, seed: &[u8], path: &[u32]) -> Result<Zeroizing<[u8; 64]>> {
    let key: &[u8] = match curve {
        Curve::Ed25519 => b"ed25519 seed",
        Curve::Nist256p1 => b"Nist256p1 seed",
    };
    let mut i = hmac512(key, &[seed])?;
    while curve == Curve::Nist256p1 && p256_key(&halves(&i).0).is_none() {
        i = hmac512(key, &[&i[..]])?;
    }
    for &c in path {
        let ser = c.to_be_bytes();
        let (k, cc) = halves(&i);
        let mut data = Zeroizing::new(if c & HARDENED != 0 {
            [&[0u8][..], &k[..], &ser].concat()
        } else if curve == Curve::Nist256p1 {
            [&p256_compressed(&k)?[..], &ser].concat()
        } else {
            return Err(Error::Argument);
        });
        i = loop {
            let next = hmac512(&cc[..], &[&data])?;
            if curve == Curve::Ed25519 {
                break next;
            }
            let (il, ir) = halves(&next);
            let child = p256_key(&il)
                .zip(p256_key(&k))
                .map(|(a, b)| a + b)
                .filter(|s| !bool::from(s.is_zero()));
            if let Some(s) = child {
                let mut out = Zeroizing::new([0u8; 64]);
                for (n, b) in s.to_repr().iter().chain(ir.iter()).enumerate() {
                    if let Some(x) = out.get_mut(n) {
                        *x = *b;
                    }
                }
                break out;
            }
            *data = [&[1u8][..], &ir[..], &ser].concat();
        };
    }
    Ok(i)
}

/// BIP-32 secp256k1 private key at `path`.
pub fn bip32(seed: &[u8], path: &[u32]) -> Result<Zeroizing<[u8; 32]>> {
    let mut p = ::bip32::DerivationPath::default();
    for &c in path {
        p.push(::bip32::ChildNumber(c));
    }
    let x = ::bip32::XPrv::derive_from_path(seed, &p).map_err(|_| Error::Argument)?;
    Ok(Zeroizing::new(x.to_bytes()))
}

fn scalar32<F: PrimeField>(f: &F) -> Result<Zeroizing<[u8; 32]>> {
    let v = Zeroizing::new(f.into_bigint().to_bytes_be());
    Ok(Zeroizing::new(
        v.as_slice().try_into().map_err(|_| Error::Argument)?,
    ))
}

/// EIP-2333 `HKDF_mod_r(IKM)` with the curve order of `F` and the salt `salt0`.
fn hkdf_mod_r<F: PrimeField>(ikm: &[u8], salt0: &[u8]) -> Result<F> {
    let ikm0 = Zeroizing::new([ikm, &[0u8]].concat());
    let mut salt = Sha256::digest(salt0);
    loop {
        let mut okm = Zeroizing::new([0u8; 48]);
        Hkdf::<Sha256>::new(Some(&salt), &ikm0)
            .expand(&[0, 48], &mut okm[..])
            .map_err(|_| Error::Argument)?;
        let sk = F::from_be_bytes_mod_order(&okm[..]);
        if !sk.is_zero() {
            return Ok(sk);
        }
        salt = Sha256::digest(salt);
    }
}

/// EIP-2333 `parent_SK_to_lamport_PK`.
fn lamport_pk<F: PrimeField>(parent: &F, index: u32) -> Result<[u8; 32]> {
    let ikm = scalar32(parent)?;
    let not_ikm = Zeroizing::new(ikm.map(|b| !b));
    let mut h = Sha256::new();
    for k in [&ikm[..], &not_ikm[..]] {
        let mut okm = Zeroizing::new(vec![0u8; 255 * 32]);
        Hkdf::<Sha256>::new(Some(&index.to_be_bytes()), k)
            .expand(&[], &mut okm)
            .map_err(|_| Error::Argument)?;
        for c in okm.chunks(32) {
            h.update(Sha256::digest(c));
        }
    }
    Ok(h.finalize().into())
}

/// EIP-2333: the key at `path` (no hardened steps) from `seed` (≥ 32 bytes), over the order of `F` with `salt`; 32 bytes
/// big-endian.
pub fn eip2333<F: PrimeField>(
    seed: &[u8],
    path: &[u32],
    salt: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    if seed.len() < 32 {
        return Err(Error::Argument);
    }
    let mut sk = hkdf_mod_r::<F>(seed, salt)?;
    for &i in path {
        let child = hkdf_mod_r::<F>(&lamport_pk(&sk, i)?, salt)?;
        sk.zeroize();
        sk = child;
    }
    let out = scalar32(&sk);
    sk.zeroize();
    out
}

/// The PQ seed of `tag` (pq.js `pqSeed`).
pub fn hkdf_pq(
    seed: &[u8],
    tag: &str,
    account: u32,
    index: u32,
    len: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    hkdf_pq_version(seed, tag, account, index, 0, len)
}

/// [`hkdf_pq`] of key version `version` (CTR-PQZ-0013 with group 3g's C8; pq.js `pqzKeySeed`): version 0 is [`hkdf_pq`]'s `info`,
/// every version v ≥ 1 appends `be64(v)` (the map stays injective, today's keys stay).
pub fn hkdf_pq_version(
    seed: &[u8],
    tag: &str,
    account: u32,
    index: u32,
    version: u64,
    len: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let v = version.to_be_bytes();
    let info = [
        tag.as_bytes(),
        &account.to_be_bytes(),
        &index.to_be_bytes(),
        if version == 0 { &[] } else { &v[..] },
    ]
    .concat();
    let mut out = Zeroizing::new(vec![0u8; len]);
    Hkdf::<Sha256>::new(Some(PQ_SALT), seed)
        .expand(&info, &mut out)
        .map_err(|_| Error::Argument)?;
    Ok(out)
}

fn head(s: Zeroizing<[u8; 64]>) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(s.iter().take(32).copied().collect())
}

/// The secret of UA kind `kind` at `account` / `index` from the 64-byte seed: 32 bytes (the curve kinds), the 32- or 48-byte
/// HKDF seed (the PQ kinds). `Argument` for a kind not derived from the seed (a native kind, `webauthn-p256`, FROST shares,
/// `msig`, `zether-bls12381`), an out-of-range value, or index ≠ 0 on an EIP-2333 kind.
pub fn ua_secret(seed: &[u8], kind: u16, account: u32, index: u32) -> Result<Zeroizing<Vec<u8>>> {
    range(account)?;
    range(index)?;
    crate::kind_info(kind)?;
    let tree = [
        UA_PURPOSE | HARDENED,
        HARDENED,
        account | HARDENED,
        u32::from(kind) | HARDENED,
        index | HARDENED,
    ];
    let eip = |root: u32| {
        if index == 0 {
            Ok([root, 0, account, u32::from(kind)])
        } else {
            Err(Error::Argument)
        }
    };
    Ok(match kind {
        0x0101 => head(slip10(Curve::Nist256p1, seed, &tree)?),
        0x0102 => head(slip10(Curve::Ed25519, seed, &tree)?),
        0x0103 | 0x0108 | 0x0110 => Zeroizing::new(bip32(seed, &tree)?.to_vec()),
        0x0104 | 0x0107 | 0x0112 => {
            Zeroizing::new(eip2333::<ark_bn254::Fr>(seed, &eip(254)?, BN254_SALT)?.to_vec())
        }
        // 0x0121: a bls12381-multi member key, 0x0106-format, on its own path (CTR-UA-0010 layer 1; spec 2026-11-19 §0 B10)
        0x0105 | 0x0106 | 0x0121 => {
            Zeroizing::new(eip2333::<ark_bls12_381::Fr>(seed, &eip(12381)?, BLS_SALT)?.to_vec())
        }
        0x0130 | 0x0131 | 0x0134 => hkdf_pq(seed, &kind_tag_string(kind)?, account, index, 32)?,
        0x0132 | 0x0133 | 0x0135 => hkdf_pq(seed, &kind_tag_string(kind)?, account, index, 48)?,
        _ => return Err(Error::Argument),
    })
}

fn tail(b: &[u8]) -> Result<Vec<u8>> {
    b.get(1..).map(<[u8]>::to_vec).ok_or(Error::Argument)
}

fn arr32(s: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    Ok(Zeroizing::new(s.try_into().map_err(|_| Error::Argument)?))
}

fn ed25519_public(s: &[u8]) -> Result<Vec<u8>> {
    Ok(ed25519_dalek::SigningKey::from_bytes(&*arr32(s)?)
        .verifying_key()
        .to_bytes()
        .to_vec())
}

fn secp_public(s: &[u8], compressed: bool) -> Result<Vec<u8>> {
    let sk = k256::SecretKey::from_slice(s).map_err(|_| Error::Argument)?;
    Ok(sk
        .public_key()
        .to_sec1_point(compressed)
        .as_bytes()
        .to_vec())
}

/// The key data of UA kind `kind` from its secret (accounts.md §1.6 forms; a MuSig2 participant: its individual key).
/// `KindUnavailable` for Falcon on a build without it.
pub fn ua_key_data(kind: u16, s: &[u8]) -> Result<Vec<u8>> {
    match kind {
        0x0101 => {
            let sk = p256::SecretKey::from_slice(s).map_err(|_| Error::Argument)?;
            tail(sk.public_key().to_sec1_point(false).as_bytes())
        }
        0x0102 => ed25519_public(s),
        0x0103 => Ok(k256::schnorr::SigningKey::from_slice(s)
            .map_err(|_| Error::Argument)?
            .verifying_key()
            .to_bytes()
            .to_vec()),
        0x0108 => tail(&secp_public(s, false)?),
        0x0110 => secp_public(s, true),
        // the pairing kinds and the musig2-bn254 participant: `scaas_ct::secret_mul` (T3c)
        0x0104..=0x0107 | 0x0112 => super::pairing::key_data(kind, s),
        // a bls12381-multi member: its individual 0x0106-format key (spec 2026-11-19 §0 B10)
        0x0121 => super::pairing::key_data(0x0106, s),
        // Falcon: the seeded round-3 keygen (MD-8, equal to clientkeys' per T0; falcon-rs, CLI-UAL-0066)
        0x0130..=0x0135 => Ok(super::pqsign::keypair(kind, s)?.1),
        _ => Err(Error::Argument),
    }
}

/// What the store keeps for UA kind `kind` from its secret, and the key data: the secret itself, or for a PQ kind the key
/// its signer rebuilds per call (`pqsign::keypair`: one keygen per handle, not per signature).
pub fn ua_key(kind: u16, s: Zeroizing<Vec<u8>>) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    if super::pqsign::is_pq(kind) {
        return super::pqsign::keypair(kind, &s);
    }
    let key_data = ua_key_data(kind, &s)?;
    Ok((s, key_data))
}

/// The secret of `network`'s key `index` (clientkeys `deriveKey`): BIP-32 or SLIP-10 ed25519 at the network's SLIP-44 path,
/// `coin_type` in place of the network's coin type.
pub fn native_secret(
    seed: &[u8],
    network: Network,
    index: u32,
    coin_type: Option<u32>,
    change: u32,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut path = network.path(range(index)?, change);
    if let (Some(c), Some(p)) = (coin_type, path.get_mut(1)) {
        *p = range(c)? | HARDENED;
    }
    Ok(match network.scheme() {
        super::NativeScheme::Ed25519 => head(slip10(Curve::Ed25519, seed, &path)?),
        super::NativeScheme::Secp256k1Ecdsa | super::NativeScheme::Bip340Taproot => {
            Zeroizing::new(bip32(seed, &path)?.to_vec())
        }
        super::NativeScheme::Sr25519 => return Err(Error::Argument),
    })
}

/// The public key of a native key: the compressed secp256k1 key or the ed25519 key (clientkeys `publicKey`).
pub fn native_public(network: Network, s: &[u8]) -> Result<Vec<u8>> {
    match network.scheme() {
        super::NativeScheme::Ed25519 => ed25519_public(s),
        super::NativeScheme::Secp256k1Ecdsa | super::NativeScheme::Bip340Taproot => {
            secp_public(s, true)
        }
        super::NativeScheme::Sr25519 => Err(Error::Argument),
    }
}

/// The BIP-86 key-path output of an x-only internal key (BIP-341, no script tree: no Merkle root in the tweak).
pub struct TaprootOutput {
    pub tweak: [u8; 32],
    pub output_key: [u8; 32],
}

const TAP_TWEAK: &[u8] = b"TapTweak";

/// `t = int(H_TapTweak(x(P)))`, `Q = lift_x(x(P)) + t·G` (one function for the address and the signer); `Argument` for `t ≥ n`,
/// `Q = ∞` or an `x` not on the curve.
pub fn taproot_tweak(internal_x: &[u8; 32]) -> Result<TaprootOutput> {
    use k256::elliptic_curve::PrimeField as _;
    let tag = Sha256::digest(TAP_TWEAK);
    let tweak: [u8; 32] = Sha256::new()
        .chain_update(tag)
        .chain_update(tag)
        .chain_update(internal_x)
        .finalize()
        .into();
    let t = Option::<k256::Scalar>::from(k256::Scalar::from_repr(tweak.into()))
        .ok_or(Error::Argument)?;
    let p = k256::PublicKey::from_sec1_bytes(&[&[2u8][..], internal_x].concat())
        .map_err(|_| Error::Argument)?;
    let q = (p.to_projective() + k256::ProjectivePoint::GENERATOR * t).to_affine();
    let enc = k256::PublicKey::from_affine(q)
        .map_err(|_| Error::Argument)?
        .to_sec1_point(true);
    let b = enc.as_bytes();
    Ok(TaprootOutput {
        tweak,
        output_key: b
            .get(1..33)
            .ok_or(Error::Argument)?
            .try_into()
            .map_err(|_| Error::Argument)?,
    })
}

/// A Bitcoin key's witness program (spec §5.1): `(0, HASH160(pk))` for P2WPKH, `(1, x(Q))` for P2TR; `None` elsewhere.
pub fn witness_program(network: Network, public_key: &[u8]) -> Option<(u8, Vec<u8>)> {
    use ripemd::Digest as _;
    match network {
        Network::BitcoinP2wpkh => Some((
            0,
            ripemd::Ripemd160::digest(Sha256::digest(public_key)).to_vec(),
        )),
        Network::BitcoinP2tr => Some((
            1,
            taproot_tweak(public_key.get(1..)?.try_into().ok()?)
                .ok()?
                .output_key
                .to_vec(),
        )),
        _ => None,
    }
}

/// Lower-case hex.
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// EIP-55 checksummed `0x…` address of an uncompressed secp256k1 key `04 ‖ x ‖ y`.
fn eip55(uncompressed: &[u8]) -> Result<String> {
    let h = hex(
        crate::keccak256(uncompressed.get(1..).ok_or(Error::Argument)?)
            .get(12..)
            .ok_or(Error::Argument)?,
    );
    let check = hex(&crate::keccak256(h.as_bytes()));
    let mut out = String::from("0x");
    for (c, k) in h.chars().zip(check.chars()) {
        out.push(if k > '7' { c.to_ascii_uppercase() } else { c });
    }
    Ok(out)
}

/// `bytes` as 5-bit groups, the last one zero-padded (bech32 `toWords`, RFC 4648 base32).
fn groups5(bytes: &[u8]) -> Vec<u8> {
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for b in bytes {
        acc = ((acc << 8) | u32::from(*b)) & 0xfff;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 31) as u8);
    }
    out
}

fn alphabet(a: &[u8; 32], groups: impl IntoIterator<Item = u8>) -> String {
    groups
        .into_iter()
        .filter_map(|g| a.get(usize::from(g & 31)).map(|c| char::from(*c)))
        .collect()
}

/// BIP-173 bech32 of `data` under `hrp`.
fn bech32(hrp: &str, data: &[u8]) -> String {
    bech32_words(hrp, groups5(data), 1)
}

/// BIP-173 / BIP-350 segwit address (spec §5.1): data `[version] ‖ convertbits(program, 8, 5)`, checksum constant 1 (bech32, v0)
/// or `0x2bc830a3` (bech32m, v1 to v16).
pub fn segwit_address(hrp: &str, version: u8, program: &[u8]) -> String {
    let words = [&[version][..], &groups5(program)].concat();
    bech32_words(hrp, words, if version == 0 { 1 } else { 0x2bc8_30a3 })
}

fn bech32_words(hrp: &str, words: Vec<u8>, constant: u32) -> String {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk = 1u32;
    let expanded = hrp
        .bytes()
        .map(|c| c >> 5)
        .chain([0])
        .chain(hrp.bytes().map(|c| c & 31));
    for v in expanded.chain(words.iter().copied()).chain([0; 6]) {
        let top = chk >> 25;
        chk = ((chk & 0x1ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk ^= constant;
    let sum = (0..6).map(|i| ((chk >> (5 * (5 - i))) & 31) as u8);
    format!(
        "{hrp}1{}",
        alphabet(
            b"qpzry9x8gf2tvdw0s3jn54khce6mua7l",
            words.into_iter().chain(sum)
        )
    )
}

/// Stellar StrKey `G…` of an ed25519 key: base32 of `version ‖ key ‖ crc16-xmodem (little-endian)`; 35 bytes, so no padding.
fn strkey(pk: &[u8]) -> String {
    let body = [&[6u8 << 3][..], pk].concat();
    let mut crc = 0u16;
    for b in &body {
        crc ^= u16::from(*b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    alphabet(
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
        groups5(&[&body[..], &crc.to_le_bytes()].concat()),
    )
}

/// The address of a native key from its public key (clientkeys `describe`): EIP-55 (`evm`, `hedera_ecdsa`), bech32
/// `cosmos` of RIPEMD-160(SHA-256(compressed key)), Sui `0x` BLAKE2b-256(`0x00 ‖ key`), Aptos `0x` SHA3-256(`key ‖ 0x00`),
/// Stellar StrKey, Solana base58, NEAR `hex(key)`; `None` for `ton` and `hedera_ed25519` (clientkeys prints none).
pub fn native_address(
    network: Network,
    coin_type: Option<u32>,
    public_key: &[u8],
) -> Option<String> {
    use sha3::Digest as _;
    match network {
        Network::BitcoinP2wpkh | Network::BitcoinP2tr => {
            let (v, program) = witness_program(network, public_key)?;
            Some(segwit_address(
                if coin_type == Some(1) { "tb" } else { "bc" },
                v,
                &program,
            ))
        }
        Network::Evm | Network::HederaEcdsa => {
            let pk = k256::PublicKey::from_sec1_bytes(public_key).ok()?;
            eip55(pk.to_sec1_point(false).as_bytes()).ok()
        }
        Network::Cosmos => {
            use ripemd::Digest as _;
            Some(bech32(
                "cosmos",
                &ripemd::Ripemd160::digest(Sha256::digest(public_key)),
            ))
        }
        Network::Sui => {
            use blake2::Digest as _;
            Some(format!(
                "0x{}",
                hex(&blake2::Blake2b::<blake2::digest::consts::U32>::digest(
                    [&[0u8][..], public_key].concat()
                ))
            ))
        }
        Network::Aptos => Some(format!(
            "0x{}",
            hex(&sha3::Sha3_256::digest([public_key, &[0u8]].concat()))
        )),
        Network::Stellar => Some(strkey(public_key)),
        Network::Solana => Some(bs58::encode(public_key).into_string()),
        // NEAR's implicit account id: the 64 lower-case hex digits of the ed25519 key
        Network::Near => Some(hex(public_key)),
        // Polkadot: SS58 prefix 0 (`ss58_address` for any other)
        Network::Polkadot => super::substrate::ss58(public_key, 0).ok(),
        Network::Ton | Network::HederaEd25519 => None,
    }
}
