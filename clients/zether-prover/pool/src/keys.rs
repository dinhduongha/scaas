// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0009, ZAP-0042 (3): the deterministic key generator. From one string, per `circuitId` 0–18 (19 keys built: 16
//! withdraw, 2 ragequit, 1 CP-PLONK deposit; circuit 19, LegoGroth16, is PLANNED, ZAP-0043), the witness-free circuit's
//! verifying key, its commitment bases and ZAP-0009's digest preimage:
//! `"SCAAS-ZETHER-POOL-KEY-PLONK-V1" ‖ u8(circuitId) ‖ u64be(domain size) ‖ u64be(public input count) ‖` the sigma
//! commitments, the selector commitments and the coset constants `k` (each list `u32be(len)` first, `jf-plonk` 0.8.0's
//! `VerifyingKey` order) `‖ G1(g) ‖ G2(h) ‖ G2(β·h) ‖ u32be(n) ‖ (u8(role) ‖ u32be(j) ‖ G1(B_1))* ‖ G1(B_2) ‖
//! G1(B_3)` (the last two absent when nothing is committed); `digest = sha256(preimage)`. Every point in its EVM form
//! (G1 128 B, G2 256 B, EIP-2537), every scalar `Fr32be`. UNAUDITED.

use crate::circuit::deposit::{self, DepositPublic};
use crate::circuit::ragequit::{self, RagequitPublic};
use crate::circuit::withdraw::{self, Variant, WithdrawPublic};
use crate::plonk::cp::Committed;
use crate::plonk::{fr_bytes, g1_bytes, preprocess, ProvingKey, Srs, VerifyingKey};
use crate::setup::{Powers, SetupError};
use ark_bls12_381::{Fr, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use jf_relation::PlonkCircuit;
use sha2::{Digest, Sha256};

pub const KEY_TAG_PLONK: &[u8] = b"SCAAS-ZETHER-POOL-KEY-PLONK-V1";

/// The circuits the generator builds: the 16 withdraws, the two ragequits, the CP-PLONK deposit.
pub const BUILT: core::ops::RangeInclusive<u8> = 0..=18;

/// ZAP-0009's `POOL_KEY_DIGESTS[0..18]`: each built circuit's key digest under the release string (the release's final
/// transcript `srs/eip4844-2p15.json`, the EIP-4844 2^15 sub-transcript extracted, whose sha256 is
/// `setup::POOL_TRANSCRIPT_SHA256`), as `keys-release.json` holds them (Task 17 Step 3; review R6-5).
pub const POOL_KEY_DIGESTS: [[u8; 32]; 19] = [
    // circuit 0
    hex32("aea904caca5bc1a5f2084a9e2f5387a205f01d03ca3175ecfabd6214fe827962"),
    // circuit 1
    hex32("a39e2de6896e8bac40a3dc5743a7fa9e6bbd8b36a1869117a51c490ce749e330"),
    // circuit 2
    hex32("ed31b9f1e19582b3698e588b322cb89de89c1fb00eac06c6f289b50398a054ac"),
    // circuit 3
    hex32("a795a0f31c9a05046d8cbfc2221a36ffa6a594ef8375a757fef1316b175ba108"),
    // circuit 4
    hex32("06bb68c48409ccb53afd76cd85b56d9d9e38e12025136362b297eb98a1ee0ec1"),
    // circuit 5
    hex32("68e13769532a3b0354df24b4a58beeb59a19a96560db9d6407973ec19a661280"),
    // circuit 6
    hex32("9b2303abbb5903efb651aa8ca2cf493bc7d0e2b0705db9067de2e793a31d1b31"),
    // circuit 7
    hex32("c2357a499d8a9bc40b99416194b6468bf767ed08a0d8c867f7c43df938411c1f"),
    // circuit 8
    hex32("7bb2e92e9412f9fbe0f5fa3b552d45c69a72e1357abd306f7676ad4ee890dfe2"),
    // circuit 9
    hex32("4c9ba5ec278b3dbe4b9f0c6d1709ab15c2edf4f4c8dc625ade028aa03e340818"),
    // circuit 10
    hex32("f3abc3f8691d6938077d47217d39fec78276a6cdbd56a2f04909a2d73daca6c8"),
    // circuit 11
    hex32("22e9556aa4d8ae9c7d8466b803b77475c90fdd6792646c96f15ef59b1b480dbd"),
    // circuit 12
    hex32("34666fed37d317cff2f22db8afff068394cc539e3f901d55bc33289350fac6cd"),
    // circuit 13
    hex32("cea9fab13657ad036032636f7924701174286edef0c0fec6583999111d1d2518"),
    // circuit 14
    hex32("d3b77c53ade5e2566ffc59c7fa2033ed3522ce7e4a5fef3d476f584d91dddbbc"),
    // circuit 15
    hex32("f484677abfca77d2161059d9db76e08d0d646660c9be988ee60c643bf1560455"),
    // circuit 16
    hex32("1558496143f1c03a94d1d142e13c15aa30c4157458d607dea89556a24c86150c"),
    // circuit 17
    hex32("97e5d6ee5fe84155d27c39478dae3270de5e23ab47c575748aad3c975761e6a1"),
    // circuit 18
    hex32("02e02fd315b05cf8e9840b4e284932e18dabde83048579a55d305aef16f609b8"),
];

/// A 64-digit hex string as 32 bytes, at compile time.
const fn hex32(h: &str) -> [u8; 32] {
    let b = h.as_bytes();
    assert!(b.len() == 64);
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nib(b[2 * i]) << 4) | nib(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nib(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("a lower-case hex digit"),
    }
}

/// One key: its bytes (`u64be(domain) ‖ u64be(inputs) ‖` the three lists `‖ G1(g) ‖ G2(h) ‖ G2(β·h)`), its
/// commitment list (`u32be(n) ‖ …`, the bases), ZAP-0009's preimage and its sha256.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRow {
    pub circuit_id: u8,
    pub vk_bytes: Vec<u8>,
    pub bases: Vec<u8>,
    pub preimage: Vec<u8>,
    pub digest: [u8; 32],
}

/// EIP-2537's G2: `x = x0 ‖ x1`, `y = y0 ‖ y1`, each part 64 bytes (16 zero bytes, then 48 big-endian); `O` zeros.
pub fn g2_bytes(p: &G2Affine) -> [u8; 256] {
    let mut out = [0u8; 256];
    if let Some((x, y)) = p.xy() {
        for (i, c) in [x.c0, x.c1, y.c0, y.c1].iter().enumerate() {
            out[64 * i + 16..64 * (i + 1)].copy_from_slice(&c.into_bigint().to_bytes_be());
        }
    }
    out
}

fn list(out: &mut Vec<u8>, items: Vec<Vec<u8>>) {
    out.extend((items.len() as u32).to_be_bytes());
    items.into_iter().for_each(|i| out.extend(i));
}

fn vk_bytes(vk: &VerifyingKey) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend((vk.domain_size as u64).to_be_bytes());
    b.extend((vk.num_inputs as u64).to_be_bytes());
    list(
        &mut b,
        vk.sigma_comms
            .iter()
            .map(|p| g1_bytes(p).to_vec())
            .collect(),
    );
    list(
        &mut b,
        vk.selector_comms
            .iter()
            .map(|p| g1_bytes(p).to_vec())
            .collect(),
    );
    list(&mut b, vk.k.iter().map(|k| fr_bytes(k).to_vec()).collect());
    b.extend(g1_bytes(&vk.open_key.g));
    b.extend(g2_bytes(&vk.open_key.h));
    b.extend(g2_bytes(&vk.open_key.beta_h));
    b
}

fn bases_bytes(vk: &VerifyingKey, committed: &[Committed]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend((committed.len() as u32).to_be_bytes());
    for (c, base) in committed.iter().zip(&vk.cp_bases) {
        b.push(c.role);
        b.extend(c.row.to_be_bytes());
        b.extend(g1_bytes(&base.0));
    }
    if let Some(base) = vk.cp_bases.first() {
        b.extend(g1_bytes(&base.1));
        b.extend(g1_bytes(&base.2));
    }
    b
}

/// ZAP-0009's PLONK preimage of `circuitId` `id`'s key with its committed values (role and row, ZAP-0064's order).
pub fn preimage_plonk(id: u8, vk: &VerifyingKey, committed: &[Committed]) -> Vec<u8> {
    let mut p = KEY_TAG_PLONK.to_vec();
    p.push(id);
    p.extend(vk_bytes(vk));
    p.extend(bases_bytes(vk, committed));
    p
}

/// The witness-free circuit of `id` (the key generator's) and its committed values.
fn circuit(id: u8) -> Result<(PlonkCircuit<Fr>, Vec<Committed>), SetupError> {
    let r = match id {
        0..=15 => {
            let v = Variant {
                hidden: id & 8 != 0,
                creator: id & 4 != 0,
                association: id & 2 != 0,
                link: id & 1 != 0,
            };
            withdraw::build(v, &WithdrawPublic::default(), None)
        }
        16 | 17 => ragequit::build(id == 17, &RagequitPublic::default(), None).map(|c| (c, vec![])),
        18 => deposit::build(&DepositPublic::default(), None).map(|(c, k)| (c, vec![k])),
        _ => return Err(SetupError::Circuit),
    };
    r.map_err(|_| SetupError::Circuit)
}

/// The proving and verifying keys of `circuitId` `id` from its witness-free circuit, with its committed values; both
/// keys carry `id` and ZAP-0009's digest ([`VerifyingKey::circuit_id`], [`VerifyingKey::digest`]).
pub fn preprocess_id(
    srs: &Srs,
    id: u8,
) -> Result<(ProvingKey, VerifyingKey, Vec<Committed>), SetupError> {
    let (c, cm) = circuit(id)?;
    let rows: Vec<u32> = cm.iter().map(|k| k.row).collect();
    let (mut pk, mut vk) = preprocess(srs, &c, &rows).map_err(|_| SetupError::Circuit)?;
    let digest = Sha256::digest(preimage_plonk(id, &vk, &cm)).into();
    vk.id = Some((id, digest, cm.iter().map(|k| k.role).collect()));
    pk.vk.id = vk.id.clone();
    Ok((pk, vk, cm))
}

/// The gate count of `circuitId` `id` before padding (ZAP-0034).
pub fn num_gates(id: u8) -> Result<usize, SetupError> {
    match id {
        0..=15 => withdraw::num_gates(Variant {
            hidden: id & 8 != 0,
            creator: id & 4 != 0,
            association: id & 2 != 0,
            link: id & 1 != 0,
        })
        .map_err(|_| SetupError::Circuit),
        16 | 17 => Ok(ragequit::num_gates(id == 17)),
        18 => Ok(deposit::num_gates()),
        _ => Err(SetupError::Circuit),
    }
}

fn key_row(srs: &Srs, id: u8) -> Result<KeyRow, SetupError> {
    let (_, vk, cm) = preprocess_id(srs, id)?;
    let preimage = preimage_plonk(id, &vk, &cm);
    Ok(KeyRow {
        circuit_id: id,
        vk_bytes: vk_bytes(&vk),
        bases: bases_bytes(&vk, &cm),
        digest: Sha256::digest(&preimage).into(),
        preimage,
    })
}

/// The key rows of every built circuit from the string `t`.
pub fn keys(t: &Powers) -> Result<Vec<KeyRow>, SetupError> {
    let srs = t.srs()?;
    BUILT.map(|id| key_row(&srs, id)).collect()
}

/// A key row against the key the generator makes for its `circuitId` from `t` (`KeyMismatch`).
pub fn check_row(t: &Powers, row: &KeyRow) -> Result<(), SetupError> {
    if key_row(&t.srs()?, row.circuit_id)? != *row {
        return Err(SetupError::KeyMismatch(row.circuit_id));
    }
    Ok(())
}

fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

/// The key vectors, one row per circuit, each marked with its string's label (`"srs"`).
pub fn rows_json(rows: &[KeyRow], t: &Powers) -> String {
    let v: Vec<_> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "circuitId": r.circuit_id,
                "srs": t.label,
                "vk": hx(&r.vk_bytes),
                "bases": hx(&r.bases),
                "preimage": hx(&r.preimage),
                "digest": hx(&r.digest),
            })
        })
        .collect();
    serde_json::to_string_pretty(&v).expect("JSON")
}

/// The key libraries' grouping (ZAP-0009: at least two, each under the library line): `circuitId`s `[lo, hi)` per part
/// library, as the test-SRS libraries (`test/zether/pool/harness/gen_test_keys.py`); the build measures and pins it.
pub const KEY_PARTS: [(u8, u8); 3] = [(0, 7), (7, 13), (13, 19)];

/// L2 Task 9 (ZAP-0009): the key libraries of `rows` (every built circuit, in order), one file each, as `(file name,
/// text)`: the dispatcher `ZetherPoolKeys.sol` (`srs()` answers `label`, `keyBytes` and `keyDigest` by `circuitId`) and
/// `ZetherPoolKeysPart<n>.sol` per [`KEY_PARTS`] entry, each key served as its digest preimage and its digest. One
/// library a file, named as its library (the link-closure walker reads `out/<name>.sol/<name>.json`). In `forge fmt`'s
/// form.
pub fn solidity(rows: &[KeyRow], label: &str) -> Vec<(String, String)> {
    assert!(
        rows.iter().map(|r| r.circuit_id).eq(BUILT),
        "the rows of every built circuit, in order"
    );
    let head = |imports: String| {
        format!(
            "// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

{imports}
// GENERATED by `zether-pool-setup keys --solidity` (clients/zether-prover/pool) from the key rows of the string
// \"{label}\": do not edit; regenerate.
"
        )
    };
    let imports: String = (0..KEY_PARTS.len())
        .map(|n| {
            format!("import {{ZetherPoolKeysPart{n}}} from \"./ZetherPoolKeysPart{n}.sol\";\n")
        })
        .collect();
    let mut d = head(imports)
        + &format!(
            "
/// @title The Zether pool's key libraries (ZAP-0009): circuits 0-18, each key served as its digest preimage (ZAP-0009's
///        bytes) and the digest its row reports; the token checks the bytes' sha256 against `POOL_KEY_DIGESTS`.
library ZetherPoolKeys {{
    error NoKey(uint8 circuitId);

    /// The string the keys come from (`\"release\"`: the EIP-4844 transcript `POOL_TRANSCRIPT_SHA256` names).
    function srs() external pure returns (string memory) {{
        return \"{label}\";
    }}

    function keyBytes(uint8 circuitId) external pure returns (bytes memory preimage) {{
        (preimage,) = _key(circuitId);
    }}

    function keyDigest(uint8 circuitId) external pure returns (bytes32 digest) {{
        (, digest) = _key(circuitId);
    }}

    function _key(uint8 circuitId) private pure returns (bytes memory, bytes32) {{
"
        );
    for (n, (_, hi)) in KEY_PARTS.iter().enumerate() {
        d += &format!(
            "        if (circuitId < {hi}) return ZetherPoolKeysPart{n}.key(circuitId);\n"
        );
    }
    d += "        revert NoKey(circuitId);\n    }\n}\n";
    let mut files = vec![("ZetherPoolKeys.sol".to_string(), d)];
    for (n, (lo, hi)) in KEY_PARTS.iter().enumerate() {
        let mut p = head("import {ZetherPoolKeys} from \"./ZetherPoolKeys.sol\";\n".into())
            + &format!(
                "\n/// @title The Zether pool's keys of circuits {lo}-{} (ZAP-0009), served through `ZetherPoolKeys`.
library ZetherPoolKeysPart{n} {{
    function key(uint8 circuitId) external pure returns (bytes memory preimage, bytes32 digest) {{\n",
                hi - 1
            );
        for r in &rows[*lo as usize..*hi as usize] {
            p += &format!(
                "        if (circuitId == {}) {{\n            return (\n                hex\"{}\",\n                \
                 0x{}\n            );\n        }}\n",
                r.circuit_id,
                hex::encode(&r.preimage),
                hex::encode(r.digest)
            );
        }
        p += "        revert ZetherPoolKeys.NoKey(circuitId);\n    }\n}\n";
        files.push((format!("ZetherPoolKeysPart{n}.sol"), p));
    }
    files
}
