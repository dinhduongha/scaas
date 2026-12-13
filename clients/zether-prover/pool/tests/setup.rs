// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0041, ZAP-0042, ZAP-0009: the update checks of a contribution, the deterministic key generator and the key digests'
//! preimages, over an INSECURE seeded test SRS (feature `test-hooks`; every row it gives is marked `test-insecure`).
//! UNAUDITED.
#![cfg(feature = "test-hooks")]

use ark_bls12_381::{Fr, G1Affine, G2Affine};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{One, Zero};
use std::sync::OnceLock;
use zether_pool::circuit::withdraw::{self, Variant, WithdrawPublic};
use zether_pool::keys::{
    check_row, keys, preimage_plonk, rows_json, solidity, KeyRow, KEY_TAG_PLONK,
};
use zether_pool::setup::{
    contribute, eip4844_powers, powers_from_json, powers_json, verify_update, Powers, SetupError,
};

/// A small test string for the update checks (64 G1 and 8 G2 powers).
fn small() -> Powers {
    Powers::test_insecure(64, 8, 2)
}

/// The test string the keys are made from (the largest circuit's `n + 3` powers), made once.
fn big() -> &'static Powers {
    static P: OnceLock<Powers> = OnceLock::new();
    P.get_or_init(|| Powers::test_insecure(16_384 + 3, 2, 1))
}

fn rows() -> &'static Vec<KeyRow> {
    static R: OnceLock<Vec<KeyRow>> = OnceLock::new();
    R.get_or_init(|| keys(big()).unwrap())
}

/// A valid update accepted; a skipped power (in G1, in G2), a wrong `[s]_2`, `s = 0` and an identity point refused.
#[test]
fn update_checks() {
    let t = small();
    let u = contribute(&t, Fr::from(5u64)).unwrap();
    assert_eq!(
        verify_update(&t, &u.powers, &u.s2),
        Ok(()),
        "the valid update"
    );
    // review CX56 C-1: an update changes the string, so it never keeps the release label
    let mut r = t.clone();
    r.label = "release".into();
    assert_eq!(
        contribute(&r, Fr::from(5u64)).unwrap().powers.label,
        "contribution",
        "an update of the release string kept its label"
    );
    let mut g1 = u.powers.clone();
    g1.g1[10] = g1.g1[11];
    assert_eq!(
        verify_update(&t, &g1, &u.s2),
        Err(SetupError::G1Chain),
        "a skipped G1 power"
    );
    let mut g2 = u.powers.clone();
    g2.g2[4] = g2.g2[5];
    assert_eq!(
        verify_update(&t, &g2, &u.s2),
        Err(SetupError::G2Chain),
        "a skipped G2 power"
    );
    let wrong = (G2Affine::generator() * Fr::from(6u64)).into_affine();
    assert_eq!(
        verify_update(&t, &u.powers, &wrong),
        Err(SetupError::FirstPower),
        "a wrong [s]_2"
    );
    assert_eq!(
        contribute(&t, Fr::zero()).err(),
        Some(SetupError::ZeroSecret),
        "s = 0"
    );
    let mut id = u.powers.clone();
    id.g1[3] = G1Affine::zero();
    assert_eq!(
        verify_update(&t, &id, &u.s2),
        Err(SetupError::Identity),
        "an identity G1 power"
    );
    assert_eq!(
        verify_update(&t, &u.powers, &G2Affine::zero()),
        Err(SetupError::Identity),
        "an identity [s]_2"
    );
    // the contribution itself: power i times s^i
    let s = Fr::from(5u64);
    let mut si = Fr::one();
    for i in 0..8 {
        assert_eq!(u.powers.g1[i], (t.g1[i] * si).into_affine());
        si *= s;
    }
}

/// Two runs over one test SRS: byte-identical key rows.
#[test]
fn keys_deterministic() {
    let again = keys(big()).unwrap();
    assert_eq!(rows().len(), 19);
    assert_eq!(&again, rows());
    assert_eq!(rows_json(&again, big()), rows_json(rows(), big()));
}

/// Circuits 0 and 1 give other digests.
#[test]
fn digest_moves_with_circuit() {
    assert_eq!((rows()[0].circuit_id, rows()[1].circuit_id), (0, 1));
    assert_ne!(rows()[0].digest, rows()[1].digest);
    assert_ne!(rows()[0].preimage, rows()[1].preimage);
}

/// One `circuitId`, key, row and bases held fixed, one committed value's role varied: the preimage differs in that
/// `u8(role)` byte only, at ZAP-0009's offset, and the digest differs.
#[test]
fn digest_moves_with_role() {
    let v = Variant {
        hidden: true,
        creator: false,
        association: false,
        link: false,
    };
    let (c, cm) = withdraw::build(v, &WithdrawPublic::default(), None).unwrap();
    let rows_j: Vec<u32> = cm.iter().map(|k| k.row).collect();
    let srs = big().srs().unwrap();
    let (_, vk) = zether_pool::plonk::preprocess(&srs, &c, &rows_j).unwrap();
    let a = preimage_plonk(8, &vk, &cm);
    let mut other = cm.clone();
    other[0].role = 3;
    let b = preimage_plonk(8, &vk, &other);
    // tag ‖ u8(id) ‖ u64 domain ‖ u64 inputs ‖ u32 + 5 sigma ‖ u32 + 13 selector ‖ u32 + 5 k ‖ g ‖ h ‖ βh ‖ u32(n)
    let at = KEY_TAG_PLONK.len()
        + 1
        + 8
        + 8
        + (4 + 5 * 128)
        + (4 + 13 * 128)
        + (4 + 5 * 32)
        + 128
        + 256
        + 256
        + 4;
    assert_eq!(a[at], 2, "role w");
    assert_eq!(b[at], 3);
    let diff: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
    assert_eq!(diff, [at], "only the role byte");
    assert_eq!(a, rows()[8].preimage, "the generator's preimage");
    use sha2::{Digest, Sha256};
    assert_ne!(Sha256::digest(&a)[..], Sha256::digest(&b)[..]);
}

/// A key row checked against another `circuitId` is refused; checked against its own, accepted.
#[test]
fn other_variant_key_refused() {
    let t = big();
    assert_eq!(check_row(t, &rows()[1]), Ok(()));
    let relabelled = KeyRow {
        circuit_id: 0,
        ..rows()[1].clone()
    };
    assert_eq!(check_row(t, &relabelled), Err(SetupError::KeyMismatch(0)));
}

/// Rows from the test SRS carry `"srs": "test-insecure"`.
#[test]
fn test_srs_marked() {
    let json = rows_json(rows(), big());
    assert_eq!(json.matches("\"srs\": \"test-insecure\"").count(), 19);
    assert!(!json.contains("\"srs\": \"release\""));
}

/// L2 Task 9: the written key libraries hold every row's preimage and digest, by `circuitId` in order, and `srs()`
/// answers the string's label. `ZETHER_POOL_SOL_OUT=<dir>` also writes the files there, for `forge fmt --check` and a build.
#[test]
fn solidity_writer_roundtrip() {
    let files = solidity(rows(), &big().label);
    let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "ZetherPoolKeys.sol",
            "ZetherPoolKeysPart0.sol",
            "ZetherPoolKeysPart1.sol",
            "ZetherPoolKeysPart2.sol"
        ]
    );
    if let Ok(dir) = std::env::var("ZETHER_POOL_SOL_OUT") {
        for (n, t) in &files {
            std::fs::write(format!("{dir}/{n}"), t).unwrap();
        }
    }
    let src: String = files.iter().map(|(_, t)| t.as_str()).collect();
    let mut got = Vec::new();
    let mut lines = src.lines().map(str::trim);
    while let Some(l) = lines.next() {
        let Some(id) = l
            .strip_prefix("if (circuitId == ")
            .and_then(|s| s.strip_suffix(") {"))
        else {
            continue;
        };
        assert_eq!(lines.next(), Some("return ("));
        let pre = lines.next().unwrap();
        let pre = pre
            .strip_prefix("hex\"")
            .unwrap()
            .strip_suffix("\",")
            .unwrap();
        let dig = lines.next().unwrap().strip_prefix("0x").unwrap();
        got.push((
            id.parse::<u8>().unwrap(),
            hex::decode(pre).unwrap(),
            hex::decode(dig).unwrap(),
        ));
    }
    let want: Vec<_> = rows()
        .iter()
        .map(|r| (r.circuit_id, r.preimage.clone(), r.digest.to_vec()))
        .collect();
    assert_eq!(got, want);
    assert!(src.contains("return \"test-insecure\";"));
}

/// A-12 (Fable FZ-9): every selector commitment of every built key 0–18 is live.
#[test]
fn selector_commitments_live() {
    for r in rows() {
        // u64 domain ‖ u64 inputs ‖ u32 + 5 sigma, then u32(13) and the selectors
        let at = 8 + 8 + 4 + 5 * 128 + 4;
        for i in 0..13 {
            let q = &r.vk_bytes[at + 128 * i..at + 128 * (i + 1)];
            assert!(
                q.iter().any(|b| *b != 0),
                "circuit {}: selector {i} is the identity",
                r.circuit_id
            );
        }
    }
}

/// Review Z-12, Z-25 (Codex A-13, X-7, C-10, E-12; Fable A-8): a string too short for the keys, a declared count other
/// than the list's, and a point with bytes past its compressed form are named errors, never a panic or a silent read.
#[test]
fn malformed_strings_refused() {
    let short = Powers {
        g2: small().g2[..1].to_vec(),
        ..small()
    };
    assert_eq!(
        std::panic::catch_unwind(|| keys(&short).map(|_| ())).ok(),
        Some(Err(SetupError::Shape)),
        "a string of one G2 power reached the key generator"
    );
    let good = powers_json(&small(), None);
    assert!(powers_from_json(good.as_bytes(), "t").is_ok());
    let mut v: serde_json::Value = serde_json::from_str(&good).unwrap();
    v["numG2Powers"] = 9.into();
    assert_eq!(
        powers_from_json(v.to_string().as_bytes(), "t").map(|_| ()),
        Err(SetupError::Shape),
        "a declared G2 count other than the list's read"
    );
    let mut v: serde_json::Value = serde_json::from_str(&good).unwrap();
    let p = v["powersOfTau"]["G1Powers"][3]
        .as_str()
        .unwrap()
        .to_string();
    v["powersOfTau"]["G1Powers"][3] = format!("{p}00").into();
    assert_eq!(
        powers_from_json(v.to_string().as_bytes(), "t").map(|_| ()),
        Err(SetupError::Transcript("a point's length")),
        "a point with a trailing byte read"
    );
    let eip = |n1: usize, g1: usize| {
        let s = small();
        serde_json::json!({"transcripts": [{
        "numG1Powers": n1, "numG2Powers": s.g2.len(),
        "powersOfTau": {
            "G1Powers": s.g1[..g1].iter().map(hexc).collect::<Vec<_>>(),
            "G2Powers": s.g2.iter().map(hexc).collect::<Vec<_>>(),
        }}]})
        .to_string()
    };
    assert!(eip4844_powers(eip(64, 64).as_bytes(), 64, "t").is_ok());
    assert_eq!(
        eip4844_powers(eip(64, 40).as_bytes(), 64, "t").map(|_| ()),
        Err(SetupError::Shape),
        "an EIP-4844 sub-transcript shorter than its numG1Powers read"
    );
}

fn hexc<T: ark_serialize::CanonicalSerialize>(p: &T) -> String {
    let mut b = Vec::new();
    p.serialize_compressed(&mut b).unwrap();
    format!("0x{}", hex::encode(b))
}

/// Review Z-25 (Fable A-8): the bases of a row the string is too short for, or a row past the domain, are `None`,
/// never an index panic.
#[test]
fn bases_checked() {
    let srs = small().srs().unwrap();
    let n = 32;
    assert!(zether_pool::plonk::cp::bases(&srs, n, 3).is_some());
    assert!(
        zether_pool::plonk::cp::bases(&srs, 64, 3).is_none(),
        "a 64-row domain from 64 powers"
    );
    assert!(
        zether_pool::plonk::cp::bases(&srs, n, n as u32).is_none(),
        "row n of an n-row domain"
    );
}

/// Review CX2 A-3 (Codex round 2): a raw string with no `[τ]_2` power, or a domain size whose `n + 2` overflows, is an
/// error from the public preprocessing and bases entries, never a panic (overflow-checked builds included).
#[test]
fn raw_strings_checked() {
    use jf_relation::{Circuit, PlonkCircuit};
    let mut srs = small().srs().unwrap();
    assert!(
        std::panic::catch_unwind(|| zether_pool::plonk::cp::bases(&srs, usize::MAX, 0)).ok()
            == Some(None),
        "a domain of usize::MAX rows"
    );
    assert!(
        std::panic::catch_unwind(|| zether_pool::plonk::cp::bases(
            &srs,
            1usize << (usize::BITS - 1),
            0
        ))
        .ok()
            == Some(None),
        "a domain of 2^(BITS - 1) rows"
    );
    let mut c = PlonkCircuit::<Fr>::new_turbo_plonk();
    let a = c.create_public_variable(Fr::from(3u64)).unwrap();
    c.mul(a, a).unwrap();
    c.finalize_for_arithmetization().unwrap();
    assert!(zether_pool::plonk::preprocess(&srs, &c, &[]).is_ok());
    srs.powers_of_h.clear();
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        zether_pool::plonk::preprocess(&srs, &c, &[]).is_err()
    }));
    assert_eq!(
        r.ok(),
        Some(true),
        "a string without [τ]_2 preprocessed or panicked"
    );
}

/// Review CX2 A-4 (Codex round 2): a reader refuses from the shape alone before decoding: a point of the wrong width
/// before its hex, a declared count other than the list's before any point.
#[test]
fn shape_refused_before_decoding() {
    let good = powers_json(&small(), None);
    let mut v: serde_json::Value = serde_json::from_str(&good).unwrap();
    v["powersOfTau"]["G1Powers"][3] = format!("0x{}", "zz".repeat(49)).into();
    assert_eq!(
        powers_from_json(v.to_string().as_bytes(), "t").map(|_| ()),
        Err(SetupError::Transcript("a point's length")),
        "a 49-byte G1 point decoded before its width was checked"
    );
    let mut v: serde_json::Value = serde_json::from_str(&good).unwrap();
    v["numG1Powers"] = 65.into();
    v["powersOfTau"]["G1Powers"][0] = "0xzz".into();
    assert_eq!(
        powers_from_json(v.to_string().as_bytes(), "t").map(|_| ()),
        Err(SetupError::Shape),
        "points read before the declared count was compared"
    );
    let s = small();
    let mut g1: Vec<String> = s.g1.iter().map(hexc).collect();
    g1[0] = "0xzz".into();
    let eip = serde_json::json!({"transcripts": [{
        "numG1Powers": 64, "numG2Powers": s.g2.len(),
        "powersOfTau": {"G1Powers": g1[..40].to_vec(), "G2Powers": s.g2.iter().map(hexc).collect::<Vec<_>>()}}]})
    .to_string();
    assert_eq!(
        eip4844_powers(eip.as_bytes(), 64, "t").map(|_| ()),
        Err(SetupError::Shape),
        "an EIP-4844 sub-transcript's points read before its count was compared"
    );
}

/// Review CX3 A-1 (Codex round 3): both readers refuse a string whose declared counts are its lists' but below the
/// two-power minimum, and an update whose count is wrong, from the shape alone: no point decoded first, `s2` included.
#[test]
fn minima_and_s2_after_the_shape() {
    let s = small();
    let not_a_point = format!("0x{}", "ff".repeat(48));
    let good = powers_json(&s, None);
    let mut v: serde_json::Value = serde_json::from_str(&good).unwrap();
    v["numG2Powers"] = 1.into();
    v["powersOfTau"]["G2Powers"] = serde_json::json!([hexc(&s.g2[0])]);
    v["powersOfTau"]["G1Powers"][5] = not_a_point.clone().into();
    assert_eq!(
        powers_from_json(v.to_string().as_bytes(), "t").map(|_| ()),
        Err(SetupError::Shape),
        "a one-power G2 list: points decoded before the minimum"
    );
    let mut g1: Vec<String> = s.g1.iter().map(hexc).collect();
    g1[5] = not_a_point;
    let eip = serde_json::json!({"transcripts": [{
        "numG1Powers": 64, "numG2Powers": 1,
        "powersOfTau": {"G1Powers": g1, "G2Powers": [hexc(&s.g2[0])]}}]})
    .to_string();
    assert_eq!(
        eip4844_powers(eip.as_bytes(), 64, "t").map(|_| ()),
        Err(SetupError::Shape),
        "an EIP-4844 one-power G2 list: points decoded before the minimum"
    );
    let mut v: serde_json::Value = serde_json::from_str(&good).unwrap();
    v["numG1Powers"] = 65.into();
    v["s2"] = "0xzz".into();
    assert_eq!(
        powers_from_json(v.to_string().as_bytes(), "t").map(|_| ()),
        Err(SetupError::Shape),
        "s2 decoded before the declared count was compared"
    );
}

/// Review CX4 A-1 (Codex round 4): an update of a valid shape is read shape, then `s2`, then the lists: a malformed
/// `s2` is refused before any power is decoded (its error, not a later list point's).
#[test]
fn s2_before_the_lists() {
    let mut v: serde_json::Value = serde_json::from_str(&powers_json(&small(), None)).unwrap();
    v["s2"] = format!("0x{}", "ff".repeat(95)).into();
    v["powersOfTau"]["G1Powers"][5] = format!("0x{}", "ff".repeat(48)).into();
    assert_eq!(
        powers_from_json(v.to_string().as_bytes(), "t").map(|_| ()),
        Err(SetupError::Transcript("a point's length")),
        "the lists decoded before a malformed s2"
    );
}

/// Review R5-1: `extract` takes only the published EIP-4844 `transcript.json` (its sha256 the provenance constant).
#[test]
fn extract_refuses_another_file() {
    assert_eq!(
        zether_pool::setup::extract(b"{\"transcripts\": []}"),
        Err(SetupError::Transcript("not the EIP-4844 transcript.json")),
        "an input other than the published transcript extracted"
    );
}
