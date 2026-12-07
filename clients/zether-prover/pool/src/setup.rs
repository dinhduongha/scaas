// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0041, ZAP-0042 (2): the powers of `τ` (G1 and G2), a contribution and its update checks, as `kzg-ceremony-specs`:
//! a contribution multiplies power `i` by `s^i` in G1 and in G2 and publishes `[s]_2`; the checks are the first power's
//! pairing `e([τ′]_1, [1]_2) = e([τ]_1, [s]_2)` and a random linear combination of consecutive powers in G1 and in G2;
//! `s = 0` and identity points refused. The release uses the EIP-4844 2^15 sub-transcript as published, with no
//! contribution of ours (ARCH-POS-0031's Change, owner 2026-12-06); `contribute` is kept for a later release that adds
//! one. Transcript files: the EIP-4844 `transcript.json` layout (`numG1Powers`, `numG2Powers`, `powersOfTau.G1Powers`,
//! `G2Powers`, compressed points as `0x` hex), and ours for a contribution (one such object, with `"s2"`). UNAUDITED.

use crate::plonk::Srs;
use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::pairing::Pairing;
use ark_ec::{AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::{One, UniformRand, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

/// ZAP-0009's `POOL_TRANSCRIPT_SHA256`: the sha256 of the release's final transcript, the file
/// `smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json` (32,768 G1 and 65 G2 points in this crate's form,
/// [`powers_json`]), which [`extract`] makes from the EIP-4844 ceremony's `transcript.json`. The one pin: clients fetch
/// exactly this file, and only a file with this hash is labelled `"release"` (reviews Z-13, R5-1).
pub const POOL_TRANSCRIPT_SHA256: [u8; 32] = [
    0xfc, 0xb5, 0xf5, 0x7e, 0x70, 0x53, 0x17, 0x62, 0x00, 0xfd, 0xa8, 0x78, 0x35, 0xcd, 0x63, 0x5b,
    0x21, 0x8f, 0x7c, 0x27, 0x53, 0xaa, 0x7f, 0x36, 0xae, 0x1a, 0x7d, 0xfa, 0x3c, 0xb5, 0x77, 0x06,
];

/// The provenance of the release string, not a release pin (ZAP-0042; review R5-1): the sha256 of the EIP-4844 ceremony's
/// final `transcript.json` as published (`ethereum/kzg-ceremony` at 38185acb, its Git LFS oid; 253,714,449 bytes), the
/// only input [`extract`] accepts.
pub const EIP4844_TRANSCRIPT_SHA256: [u8; 32] = [
    0x8e, 0xd1, 0xc7, 0x38, 0x57, 0xe7, 0x7a, 0xe9, 0x8e, 0xa2, 0x3e, 0x36, 0xcd, 0xcf, 0x82, 0x8c,
    0xcb, 0xf3, 0x2b, 0x42, 0x3f, 0xdd, 0xc7, 0x48, 0x0d, 0xe6, 0x58, 0xf9, 0xd1, 0x16, 0xc8, 0x48,
];

/// `extract --check`'s compare: the extraction made now and the committed file, byte for byte (review R6-2).
pub fn same_extraction(made: &str, committed: &[u8]) -> bool {
    made.as_bytes() == committed
}

/// The release's final transcript from the EIP-4844 `transcript.json` (its sha256 [`EIP4844_TRANSCRIPT_SHA256`], refused
/// otherwise): its 2^15 sub-transcript in this crate's form, byte for byte deterministic (review R5-1).
pub fn extract(upstream: &[u8]) -> Result<String, SetupError> {
    use sha2::{Digest, Sha256};
    if <[u8; 32]>::from(Sha256::digest(upstream)) != EIP4844_TRANSCRIPT_SHA256 {
        return Err(SetupError::Transcript("not the EIP-4844 transcript.json"));
    }
    Ok(powers_json(&eip4844_powers(upstream, 1 << 15, "release")?, None) + "\n")
}

/// The label of a string whose file hashes to `sha256`: `"release"` for [`POOL_TRANSCRIPT_SHA256`], otherwise
/// `"sha256:<hex>"`, its own name.
pub fn label_of(sha256: &[u8; 32]) -> String {
    if *sha256 == POOL_TRANSCRIPT_SHA256 {
        "release".into()
    } else {
        format!("sha256:{}", hex::encode(sha256))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupError {
    /// A contribution's secret is 0.
    ZeroSecret,
    /// An identity point in the update or as `[s]_2`.
    Identity,
    /// The update's power counts differ from the previous string's, or fewer than two powers.
    Shape,
    /// The generators moved, or `e([τ′]_1, [1]_2) ≠ e([τ]_1, [s]_2)`.
    FirstPower,
    /// The G1 powers are not consecutive.
    G1Chain,
    /// The G2 powers are not consecutive.
    G2Chain,
    /// A key row differs from the key the generator makes for its `circuitId` from this string.
    KeyMismatch(u8),
    /// A circuit or the key generator refused.
    Circuit,
    /// A transcript file could not be read (named).
    Transcript(&'static str),
}

/// The powers `[τ^i]_1`, `[τ^j]_2` and where they come from (`test-insecure`, `release`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Powers {
    pub g1: Vec<G1Affine>,
    pub g2: Vec<G2Affine>,
    pub label: String,
}

/// A contribution: the updated powers and `[s]_2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Update {
    pub powers: Powers,
    pub s2: G2Affine,
}

/// `[x^i]_1` for `i < n` (the test string).
#[cfg(feature = "test-hooks")]
fn powers_g1(x: Fr, n: usize) -> Vec<G1Affine> {
    let mut xi = Fr::one();
    let v: Vec<G1Projective> = (0..n)
        .map(|_| {
            let p = G1Affine::generator() * xi;
            xi *= x;
            p
        })
        .collect();
    G1Projective::normalize_batch(&v)
}

#[cfg(feature = "test-hooks")]
fn powers_g2(x: Fr, n: usize) -> Vec<G2Affine> {
    let mut xi = Fr::one();
    let v: Vec<G2Projective> = (0..n)
        .map(|_| {
            let p = G2Affine::generator() * xi;
            xi *= x;
            p
        })
        .collect();
    G2Projective::normalize_batch(&v)
}

impl Powers {
    /// The reference string the PLONK keys take (Jellyfish's: the G1 powers, `[1]_2`, `[τ]_2`); fewer than two powers
    /// in either group is `Shape` (review Z-12, Z-25).
    pub fn srs(&self) -> Result<Srs, SetupError> {
        shape_ok(self)?;
        Ok(Srs {
            powers_of_g: self.g1.clone(),
            h: self.g2[0],
            beta_h: self.g2[1],
            powers_of_h: self.g2[..2].to_vec(),
        })
    }

    /// Test only: an INSECURE string from a seeded `τ` (`n1` G1 and `n2` G2 powers), labelled `test-insecure`.
    #[cfg(feature = "test-hooks")]
    pub fn test_insecure(n1: usize, n2: usize, seed: u64) -> Powers {
        let tau = Fr::rand(&mut ChaCha20Rng::seed_from_u64(seed));
        Powers {
            g1: powers_g1(tau, n1),
            g2: powers_g2(tau, n2),
            label: "test-insecure".into(),
        }
    }
}

/// At least two powers in each group (the first power's check and `[τ]_2`).
fn shape_ok(t: &Powers) -> Result<(), SetupError> {
    (t.g1.len() >= 2 && t.g2.len() >= 2)
        .then_some(())
        .ok_or(SetupError::Shape)
}

/// A contribution with the secret `s` (drawn by the caller on its offline machine; `s = 0` refused). The powers of `s`
/// and this copy of `s` are wiped before it returns (review Z-4; ZAP-0041 "`s` destroyed"); the caller wipes its own.
/// The update is labelled `contribution`, never its input's label: a changed string is not the release (review CX56 C-1).
pub fn contribute(t: &Powers, s: Fr) -> Result<Update, SetupError> {
    use zeroize::{Zeroize, Zeroizing};
    let mut s = s;
    if s.is_zero() {
        return Err(SetupError::ZeroSecret);
    }
    let g1 = t.g1.len();
    let g2 = t.g2.len();
    let mut si = Fr::one();
    // sized once: no growth leaves a power of `s` in a freed buffer
    let mut scale = Zeroizing::new(Vec::with_capacity(g1.max(g2)));
    for _ in 0..g1.max(g2) {
        scale.push(si);
        si *= s;
    }
    si.zeroize();
    let p1: Vec<G1Projective> = t.g1.iter().zip(scale.iter()).map(|(p, x)| *p * x).collect();
    let p2: Vec<G2Projective> = t.g2.iter().zip(scale.iter()).map(|(p, x)| *p * x).collect();
    let s2 = (G2Affine::generator() * s).into_affine();
    s.zeroize();
    Ok(Update {
        powers: Powers {
            g1: G1Projective::normalize_batch(&p1),
            g2: G2Projective::normalize_batch(&p2),
            label: "contribution".into(),
        },
        s2,
    })
}

/// The random linear combinations of consecutive powers: `Σ ρ_i·[τ^(i+1)]_1` against `Σ ρ_i·[τ^i]_1` under `[τ]_2`,
/// and likewise in G2 under `[τ]_1`.
fn chains_ok(next: &Powers) -> Result<(), SetupError> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed)
        .map_err(|_| SetupError::Transcript("the operating system's generator"))?;
    let rng = &mut ChaCha20Rng::from_seed(seed);
    let (n1, n2) = (next.g1.len() - 1, next.g2.len() - 1);
    let rho: Vec<Fr> = (0..n1.max(n2)).map(|_| Fr::rand(rng)).collect();
    let l1 = G1Projective::msm(&next.g1[..n1], &rho[..n1]).expect("lengths");
    let r1 = G1Projective::msm(&next.g1[1..], &rho[..n1]).expect("lengths");
    if Bls12_381::pairing(r1, next.g2[0]) != Bls12_381::pairing(l1, next.g2[1]) {
        return Err(SetupError::G1Chain);
    }
    let l2 = G2Projective::msm(&next.g2[..n2], &rho[..n2]).expect("lengths");
    let r2 = G2Projective::msm(&next.g2[1..], &rho[..n2]).expect("lengths");
    if Bls12_381::pairing(next.g1[0], r2) != Bls12_381::pairing(next.g1[1], l2) {
        return Err(SetupError::G2Chain);
    }
    Ok(())
}

/// ZAP-0041's update checks of `next` over `prev` with the contribution's `[s]_2`.
pub fn verify_update(prev: &Powers, next: &Powers, s2: &G2Affine) -> Result<(), SetupError> {
    if next.g1.len() != prev.g1.len()
        || next.g2.len() != prev.g2.len()
        || next.g1.len() < 2
        || next.g2.len() < 2
    {
        return Err(SetupError::Shape);
    }
    if s2.is_zero() || next.g1.iter().any(|p| p.is_zero()) || next.g2.iter().any(|p| p.is_zero()) {
        return Err(SetupError::Identity);
    }
    if next.g1[0] != prev.g1[0]
        || next.g2[0] != prev.g2[0]
        || Bls12_381::pairing(next.g1[1], next.g2[0]) != Bls12_381::pairing(prev.g1[1], *s2)
    {
        return Err(SetupError::FirstPower);
    }
    chains_ok(next)
}

fn hex_of<T: CanonicalSerialize>(p: &T) -> String {
    let mut b = Vec::new();
    p.serialize_compressed(&mut b).expect("serialises");
    format!("0x{}", hex::encode(b))
}

fn point_of<T: CanonicalDeserialize + CanonicalSerialize + AffineRepr>(
    v: &serde_json::Value,
) -> Result<T, SetupError> {
    let h = v
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .ok_or(SetupError::Transcript("a point's 0x hex"))?;
    // the compressed width first, before any decoding (review CX2 A-4)
    if h.len() != 2 * T::zero().compressed_size() {
        return Err(SetupError::Transcript("a point's length"));
    }
    let b = hex::decode(h).map_err(|_| SetupError::Transcript("a point's hex"))?;
    // compressed, ZCash flags (EIP-4844's encoding), on the curve and in the subgroup
    let p = T::deserialize_compressed(&b[..])
        .map_err(|_| SetupError::Transcript("a point off the curve or the subgroup"))?;
    // exactly the compressed form (48 B in G1, 96 B in G2), no byte past it (review Z-12)
    if p.compressed_size() != b.len() {
        return Err(SetupError::Transcript("a point's length"));
    }
    Ok(p)
}

/// From the shape alone, before any point is decoded (reviews Z-12, CX2 A-4, CX3 A-1): the declared counts are the
/// lists' lengths and each group has the two powers the keys need.
fn shape_first(n1: Option<u64>, n2: Option<u64>, l1: usize, l2: usize) -> Result<(), SetupError> {
    if n1 != Some(l1 as u64) || n2 != Some(l2 as u64) || l1 < 2 || l2 < 2 {
        return Err(SetupError::Shape);
    }
    Ok(())
}

/// The sub-transcript with `n1` G1 powers of an EIP-4844 `transcript.json` (its `transcripts` list; every other field,
/// the contributions' witnesses included, skipped unread).
pub fn eip4844_powers(json: &[u8], n1: usize, label: &str) -> Result<Powers, SetupError> {
    #[derive(serde::Deserialize)]
    struct File {
        transcripts: Vec<Sub>,
    }
    #[derive(serde::Deserialize)]
    struct Sub {
        #[serde(rename = "numG1Powers")]
        n: usize,
        #[serde(rename = "numG2Powers")]
        n2: usize,
        #[serde(rename = "powersOfTau")]
        pot: Pot,
    }
    #[derive(serde::Deserialize)]
    struct Pot {
        #[serde(rename = "G1Powers")]
        g1: Vec<serde_json::Value>,
        #[serde(rename = "G2Powers")]
        g2: Vec<serde_json::Value>,
    }
    let f: File = serde_json::from_slice(json).map_err(|_| SetupError::Transcript("JSON"))?;
    let sub = f
        .transcripts
        .into_iter()
        .find(|t| t.n == n1)
        .ok_or(SetupError::Transcript("no sub-transcript of that size"))?;
    shape_first(
        Some(sub.n as u64),
        Some(sub.n2 as u64),
        sub.pot.g1.len(),
        sub.pot.g2.len(),
    )?;
    Ok(Powers {
        g1: sub.pot.g1.iter().map(point_of).collect::<Result<_, _>>()?,
        g2: sub.pot.g2.iter().map(point_of).collect::<Result<_, _>>()?,
        label: label.into(),
    })
}

/// One string or update as an EIP-4844 sub-transcript object (with `"s2"` for an update).
pub fn powers_json(t: &Powers, s2: Option<&G2Affine>) -> String {
    let mut o = serde_json::json!({
        "numG1Powers": t.g1.len(),
        "numG2Powers": t.g2.len(),
        "powersOfTau": {
            "G1Powers": t.g1.iter().map(hex_of).collect::<Vec<_>>(),
            "G2Powers": t.g2.iter().map(hex_of).collect::<Vec<_>>(),
        },
    });
    if let Some(s) = s2 {
        o["s2"] = hex_of(s).into();
    }
    serde_json::to_string_pretty(&o).expect("JSON")
}

/// The string and, for an update, `[s]_2` of [`powers_json`]'s output.
pub fn powers_from_json(
    json: &[u8],
    label: &str,
) -> Result<(Powers, Option<G2Affine>), SetupError> {
    let v: serde_json::Value =
        serde_json::from_slice(json).map_err(|_| SetupError::Transcript("JSON"))?;
    // the shape first (the declared counts and minima, reviews Z-12, CX2 A-4, CX3 A-1), then `s2`, then the lists'
    // points: no list point is decoded before a malformed `s2` is refused (review CX4 A-1)
    let pot = &v["powersOfTau"];
    let list = |k: &str| {
        pot[k]
            .as_array()
            .ok_or(SetupError::Transcript("powersOfTau lists"))
    };
    let (g1, g2) = (list("G1Powers")?, list("G2Powers")?);
    shape_first(
        v["numG1Powers"].as_u64(),
        v["numG2Powers"].as_u64(),
        g1.len(),
        g2.len(),
    )?;
    let s2 = match v.get("s2") {
        Some(s) => Some(point_of(s)?),
        None => None,
    };
    let t = Powers {
        g1: g1.iter().map(point_of).collect::<Result<_, _>>()?,
        g2: g2.iter().map(point_of).collect::<Result<_, _>>()?,
        label: label.into(),
    };
    Ok((t, s2))
}
