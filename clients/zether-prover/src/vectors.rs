//! Deterministic vector files for S2 (zether-design §14) and S4 (R33 keys). Regenerate with
//! `zether-cli vectors vectors/`; `tests/vectors.rs` fails when the committed files drift.

#[cfg(feature = "bn254")]
use ark_ff::BigInteger;
#[cfg(feature = "bn254")]
use ark_ff::PrimeField;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::{json, Value};

use crate::api::{hx, prove_burn_json, prove_transfer_json, prove_transfer_multi_json};
use crate::bulletproofs::Gens;
#[cfg(feature = "bn254")]
use crate::curve::Bn254;
use crate::curve::{decode_scalar, encode_point, encode_scalar, zether_kind, Bls12381, Fr, ZCurve};
use crate::elgamal::encrypt;
#[cfg(feature = "bn254")]
use crate::keys::{derive_child_sk, derive_master_sk};
use crate::keys::{seed_from_mnemonic, ZetherKey, USE_CONF, USE_DISCLOSURE};
use crate::schnorr::{
    self, entry_ref, open_chaum_pedersen, open_sender, open_sender_cp, Entry, OpeningKind,
};
use crate::transcript::{hash_to_scalar, Op, Transcript};
use crate::zether::{
    self, BurnProof, BurnStatement, MultiTransferStatement, TransferProof, TransferStatement,
};
#[cfg(feature = "test-hooks")]
use crate::{
    curve::{keccak256, ua_of},
    elgamal::Ciphertext,
    tax::{self, Block, TaxStatement, W64},
    tax_fixtures as fixtures,
};
#[cfg(feature = "test-hooks")]
use ark_ff::Zero;

pub const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const CHAIN: u64 = 31337;
/// `chainUid` of the vectors (the forge tests' `UID_`): every chain-bound digest carries it (CTR-ZTH-0036).
const CHAIN_UID: &str = "0x24e43dcbfc9624b23bf89409acd104d6e5671e2c41d8c192373d65519321c464";
const TOKEN: &str = "0x5fbdb2315678afecb367f032d93f642f64180aa3";
/// > 2^44 and a transfer > 2^32 (limits D1/D5): the Solidity side checks both through these files.
const BAL: u64 = (1 << 44) + 1_000_000;
const AMOUNT: u64 = (1 << 33) + 250_000;

fn h32(b: &[u8; 32]) -> String {
    hx(b)
}

fn transcript_json<C: ZCurve>(t: &Transcript) -> Value {
    let mut ops = vec![];
    let mut challenges = vec![];
    for (op, st) in t.ops.iter().zip(&t.states) {
        match op {
            Op::Absorb { label, data } => ops.push(json!({"absorb": label, "data": hx(data)})),
            Op::Challenge { label } => {
                ops.push(json!({"challenge": label}));
                challenges.push(hx(&encode_scalar::<C>(&hash_to_scalar::<C>(st))));
            }
        }
    }
    json!({
        "curve": C::NAME,
        "init": h32(&Transcript::new().state()),
        "ops": ops,
        "states": t.states.iter().map(h32).collect::<Vec<_>>(),
        "challenges": challenges,
    })
}

fn seed() -> [u8; 64] {
    *seed_from_mnemonic(MNEMONIC, "").unwrap()
}

fn key_json(account: u32, key_use: u32) -> Value {
    json!({"seed": hx(&seed()), "coin": 60, "account": account, "use": key_use})
}

fn conf<C: ZCurve>(account: u32) -> ZetherKey<C> {
    ZetherKey::<C>::conf(&seed(), 60, account).unwrap()
}

fn per_curve<C: ZCurve>(files: &mut Vec<(String, Value)>, transcripts: &mut Vec<Value>) {
    let gens = Gens::<C>::new();
    let mut rng = ChaCha20Rng::seed_from_u64(0x5a37_4e72);
    let (from, to) = (conf::<C>(0), conf::<C>(1));
    let aud =
        ZetherKey::<C>::conf(&seed_from_mnemonic(MNEMONIC, "auditor").unwrap()[..], 60, 0).unwrap();
    let acc = encrypt(&from.y, BAL, &Fr::<C>::from(0x1234_5678_9abc_def0u64)).expect("a key");
    let acc_j = json!({"C": hx(&encode_point::<C>(&acc.c)), "D": hx(&encode_point::<C>(&acc.d))});
    let base = json!({
        "curve": C::NAME, "key": key_json(0, USE_CONF), "chainId": CHAIN, "chainUid": CHAIN_UID, "token": TOKEN,
        "sendCounter": 3, "accSeq": 5, "validUntilBlock": 1_000_000, "acc": acc_j, "balance": BAL, "includeWitness": true,
    });
    let with = |extra: Value| {
        let mut v = base.clone();
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    };

    // transfer: auditor on, relayed, inner fee to a beneficiary.
    let req = with(json!({
        "yTo": hx(&to.encoded_y()), "yAud": hx(&aud.encoded_y()), "auditorUA": hx(&aud.ua()), "auditorCheck": 0,
        "amount": AMOUNT, "fee": 300,
        "beneficiary": hx(&[0x22; 32]), "envelopeBinding": hx(&[0x33; 32]),
    }));
    let mut tv = prove_transfer_json::<C, _>(&gens, &req, &mut rng).unwrap();
    tv["expect"] = json!(true);
    tv["request"] = req;
    let st = TransferStatement::<C>::decode(
        &hex::decode(&tv["statement"].as_str().unwrap()[2..]).unwrap(),
    )
    .unwrap();
    let p = TransferProof::<C>::decode(&hex::decode(&tv["proof"].as_str().unwrap()[2..]).unwrap())
        .unwrap();
    let t = zether::verify_transfer(&gens, &st, &p).unwrap();
    transcripts
        .push(json!({"name": format!("transfer_{}", C::NAME), "case": transcript_json::<C>(&t)}));

    // disclosure of that transfer, four kinds. SENDER_CP (and the multi legs below) draw from their own
    // RNG so the files after this one keep their bytes.
    let s = decode_scalar::<C>(&hex::decode(&tv["witness"]["s"].as_str().unwrap()[2..]).unwrap())
        .unwrap();
    let token: [u8; 20] = hex::decode(&TOKEN[2..]).unwrap().try_into().unwrap();
    let uid: [u8; 32] = hex::decode(&CHAIN_UID[2..]).unwrap().try_into().unwrap();
    let mut cp_rng = ChaCha20Rng::seed_from_u64(0x5e9d_e7c9);
    let e = Entry {
        chain_id: CHAIN,
        chain_uid: uid,
        token,
        entry_ref: entry_ref(CHAIN, &uid, &token, &from.ua(), 3),
        index: 0,
        y_t: st.y_t,
        c_out: st.c_out,
        d_out: st.d_out,
        y_a: st.y_a,
        c_aud: st.c_aud,
        d_aud: st.d_out, // the single format: the auditor copy is under `s`
    };
    let amount = AMOUNT;
    let openings = [
        (OpeningKind::SenderS, open_sender::<C>(&s)),
        (
            OpeningKind::ReceiverX,
            open_chaum_pedersen(&e, amount, OpeningKind::ReceiverX, &to, &mut rng).unwrap(),
        ),
        (
            OpeningKind::Auditor,
            open_chaum_pedersen(&e, amount, OpeningKind::Auditor, &aud, &mut rng).unwrap(),
        ),
        (
            OpeningKind::SenderCp,
            open_sender_cp(&e, amount, &s, &mut cp_rng).unwrap(),
        ),
    ];
    let mut cases = disclosure_cases(&e, amount, &openings);
    files.push((format!("transfer_{}.json", C::NAME), tv));

    // transfer: auditor off, direct, no inner fee.
    let req = with(json!({"yTo": hx(&to.encoded_y()), "amount": 1, "fee": 0}));
    let mut tv = prove_transfer_json::<C, _>(&gens, &req, &mut rng).unwrap();
    tv["expect"] = json!(true);
    tv["request"] = req;
    files.push((format!("transfer_noaud_{}.json", C::NAME), tv));

    // burn.
    let req = with(json!({
        "amount": 400_000, "recipient": "0x4444444444444444444444444444444444444444", "fee": 300,
        "beneficiary": hx(&[0x22; 32]), "envelopeBinding": hx(&[0x33; 32]),
    }));
    let mut bv = prove_burn_json::<C, _>(&gens, &req, &mut rng).unwrap();
    bv["expect"] = json!(true);
    bv["request"] = req;
    let st =
        BurnStatement::<C>::decode(&hex::decode(&bv["statement"].as_str().unwrap()[2..]).unwrap())
            .unwrap();
    let p =
        BurnProof::<C>::decode(&hex::decode(&bv["proof"].as_str().unwrap()[2..]).unwrap()).unwrap();
    let t = zether::verify_burn(&gens, &st, &p).unwrap();
    transcripts
        .push(json!({"name": format!("burn_{}", C::NAME), "case": transcript_json::<C>(&t)}));
    files.push((format!("burn_{}.json", C::NAME), bv));

    // Schnorr over the portable PoP message (UA-8 P1, typed in typed-signing P4; no PQZ key or KEM record), fixed k.
    let d = schnorr::zether_registration_digest::<C>(&from.ua());
    let msg = schnorr::ua_message::<C>(&schnorr::pop_tag(), &d);
    let k = Fr::<C>::from(0xcafe_f00d_u64);
    let (r, e, z) = schnorr::sign_with_k::<C>(&from.x, &msg, &k);
    let mut sig = encode_point::<C>(&r);
    sig.extend(encode_scalar::<C>(&z));
    schnorr::verify::<C>(&from.y, &msg, &sig).unwrap();
    files.push((
        format!("schnorr_{}.json", C::NAME),
        json!({
            "x": hx(&encode_scalar::<C>(&from.x)), "Y": hx(&from.encoded_y()), "msg": hx(&msg),
            "k": hx(&encode_scalar::<C>(&k)), "R": hx(&encode_point::<C>(&r)), "e": hx(&encode_scalar::<C>(&e)),
            "z": hx(&encode_scalar::<C>(&z)), "sig": hx(&sig),
        }),
    ));

    // multi-recipient: one real recipient and two decoys (amount 0), auditor on, direct, inner fee, a decoy fee of 7 per leg
    // (statement fee 300 + 3 · 7), commit-reveal (named: a BUNDLE token's default is `bundle`).
    let (d1, d2) = (conf::<C>(2), conf::<C>(3));
    let req = with(json!({
        "recipients": [{"yTo": hx(&d1.encoded_y()), "amount": 0}, {"yTo": hx(&to.encoded_y()), "amount": AMOUNT},
                       {"yTo": hx(&d2.encoded_y()), "amount": 0}],
        "yAud": hx(&aud.encoded_y()), "auditorUA": hx(&aud.ua()), "auditorCheck": 0, "fee": 300, "decoyFee": 7, "beneficiary": hx(&[0x22; 32]),
        "mode": "compact"
    }));
    let mut mv = prove_transfer_multi_json::<C, _>(&gens, &req, &mut rng).unwrap();
    mv["expect"] = json!(true);
    mv["request"] = req;
    // disclosure of leg j = 1 (the real recipient): the challenge binds j.
    let st = MultiTransferStatement::<C>::decode(
        &hex::decode(&mv["statement"].as_str().unwrap()[2..]).unwrap(),
    )
    .unwrap();
    let s = decode_scalar::<C>(&hex::decode(&mv["witness"]["s"].as_str().unwrap()[2..]).unwrap())
        .unwrap();
    let leg = &st.legs[1];
    let e = Entry {
        chain_id: CHAIN,
        chain_uid: uid,
        token,
        entry_ref: entry_ref(CHAIN, &uid, &token, &from.ua(), 3),
        index: 1,
        y_t: leg.y_t,
        c_out: leg.c_out,
        d_out: st.d_out,
        y_a: st.y_a,
        c_aud: leg.c_aud,
        d_aud: leg.d_aud, // its own `t_j` (review C0-1)
    };
    let openings = [
        (OpeningKind::SenderS, open_sender::<C>(&s)),
        (
            OpeningKind::ReceiverX,
            open_chaum_pedersen(&e, amount, OpeningKind::ReceiverX, &to, &mut cp_rng).unwrap(),
        ),
        (
            OpeningKind::Auditor,
            open_chaum_pedersen(&e, amount, OpeningKind::Auditor, &aud, &mut cp_rng).unwrap(),
        ),
        (
            OpeningKind::SenderCp,
            open_sender_cp(&e, amount, &s, &mut cp_rng).unwrap(),
        ),
    ];
    cases.extend(disclosure_cases(&e, amount, &openings));
    files.push((
        format!("disclosure_{}.json", C::NAME),
        json!({"curve": C::NAME, "cases": cases}),
    ));
    files.push((format!("transfer_multi_{}.json", C::NAME), mv));

    // multi-recipient, M = 1, auditor off, no fee, BUNDLE.
    let req =
        with(json!({"recipients": [{"yTo": hx(&to.encoded_y()), "amount": 1}], "mode": "bundle"}));
    let mut mv = prove_transfer_multi_json::<C, _>(&gens, &req, &mut rng).unwrap();
    mv["expect"] = json!(true);
    mv["request"] = req;
    files.push((format!("transfer_multi_noaud_{}.json", C::NAME), mv));
}

fn disclosure_cases<C: ZCurve>(
    e: &Entry<C>,
    amount: u64,
    openings: &[(OpeningKind, Vec<u8>)],
) -> Vec<Value> {
    openings
        .iter()
        .map(|(kind, opening)| {
            schnorr::verify_opening(e, amount, *kind, opening).unwrap();
            json!({
                "entryRef": hx(&e.entry_ref), "chainId": CHAIN, "chainUid": CHAIN_UID, "token": TOKEN, "index": e.index,
                "amount": amount,
                "kind": *kind as u8, "Yt": hx(&encode_point::<C>(&e.y_t)), "Cout": hx(&encode_point::<C>(&e.c_out)),
                "Dout": hx(&encode_point::<C>(&e.d_out)), "Ya": hx(&encode_point::<C>(&e.y_a)),
                "Caud": hx(&encode_point::<C>(&e.c_aud)), "Daud": hx(&encode_point::<C>(&e.d_aud)), "opening": hx(opening),
                "expect": true,
            })
        })
        .collect()
}

fn r33_curve<C: ZCurve>() -> Value {
    let mut rng = ChaCha20Rng::seed_from_u64(33);
    let s = seed();
    let mut keys = vec![];
    for account in [0u32, 1] {
        for key_use in [USE_CONF, USE_DISCLOSURE] {
            let k = ZetherKey::<C>::derive(&s, 60, account, key_use).unwrap();
            let mut v = json!({
                "path": format!("m/{}/60/{}/{}", C::PATH_ROOT, account, key_use),
                "x": hx(&encode_scalar::<C>(&k.x)), "Y": hx(&k.encoded_y()), "UA": hx(&k.ua()),
            });
            if key_use == USE_CONF {
                // the portable PoP (UA-8 P1: no chain, chainUid or registry; no PQZ key or KEM record), over the typed
                // `UARegistration` (typed-signing TS-D3); `popDigest` is the typed `UAPortableRecord` digest
                let pop = schnorr::zether_pop(&k, &mut rng).unwrap();
                schnorr::verify_pop(&k.y, &pop).unwrap();
                let rd = schnorr::zether_registration_digest::<C>(&k.ua());
                v["pop"] = json!({
                    "kind": zether_kind::<C>(), "popDigest": hx(&schnorr::zether_record_digest::<C>(&k.ua())),
                    "registrationDigest": hx(&rd), "uaMsg": hx(&schnorr::ua_message::<C>(&schnorr::pop_tag(), &rd)), "pop": hx(&pop),
                });
            }
            keys.push(v);
        }
    }
    json!({"curve": C::NAME, "salt": String::from_utf8_lossy(C::KEYGEN_SALT), "keys": keys})
}

#[cfg(feature = "bn254")]
fn dec(b: &[u8]) -> String {
    let mut v = b.to_vec();
    let mut out = Vec::new();
    while v.iter().any(|&x| x != 0) {
        let mut rem = 0u32;
        for x in v.iter_mut() {
            let cur = (rem << 8) | *x as u32;
            *x = (cur / 10) as u8;
            rem = cur % 10;
        }
        out.push(b'0' + rem as u8);
    }
    out.reverse();
    if out.is_empty() {
        "0".into()
    } else {
        String::from_utf8(out).unwrap()
    }
}

#[cfg(feature = "bn254")]
fn eip2333_bn254() -> Value {
    let cases = [
        ("c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04", 0u32),
        ("3141592653589793238462643383279502884197169399375105820974944592", 3141592653),
        ("0099ff991111002299dd7744ee3355bbdd8844115566cc55663355668888cc00", 4294967295),
        ("d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3", 42),
    ];
    let out: Vec<Value> = cases
        .iter()
        .map(|(s, i)| {
            let m = derive_master_sk::<Bn254>(&hex::decode(s).unwrap()).unwrap();
            let c = derive_child_sk::<Bn254>(&m, *i);
            json!({"seed": format!("0x{s}"), "master_SK": dec(&m.into_bigint().to_bytes_be()),
                   "child_index": i, "child_SK": dec(&c.into_bigint().to_bytes_be())})
        })
        .collect();
    json!(out)
}

/// R33 input rules as the JSON API applies them, for S4's `clientkeys/src/zether.js` to match:
/// which path indices are accepted (and the key they give), and the NFKD passphrase rule.
fn r33_inputs() -> Value {
    let coins = [
        json!(0),
        json!(60),
        json!(4294967295u64),
        json!(4294967296u64),
        json!(-1),
        json!(1.5),
        json!("60"),
        json!("+60"),
        json!("060"),
        json!("4294967296"),
        json!("-1"),
        json!("6 0"),
        json!(""),
        json!(null),
        json!(true),
        json!([60]),
    ];
    let index_cases: Vec<Value> = coins
        .into_iter()
        .map(|coin| {
            let req = json!({"curve": "bls12381", "key": {"seed": hx(&seed()), "coin": coin, "account": 0}});
            match crate::api::call("keygen", &req.to_string()) {
                Ok(out) => json!({"coin": coin, "ok": true, "Y": serde_json::from_str::<Value>(&out).unwrap()["Y"]}),
                Err(_) => json!({"coin": coin, "ok": false}),
            }
        })
        .collect();
    let pass = "m\u{1ead}t kh\u{1ea9}u";
    json!({
        "index_rule": "integer (JSON number or decimal string) in [0, 2^32 - 1]; anything else is an error",
        "seed": hx(&seed()), "curve": "bls12381", "account": 0, "index_cases": index_cases,
        "passphrase": {"mnemonic": MNEMONIC, "passphrase_nfc": pass,
                       "seed": hx(&seed_from_mnemonic(MNEMONIC, pass).unwrap()[..])},
    })
}

/// All vector files, `(file name, content)`.
pub fn generate() -> Vec<(String, Value)> {
    let mut files = vec![];
    let mut transcripts = vec![];
    #[cfg(feature = "bn254")]
    per_curve::<Bn254>(&mut files, &mut transcripts);
    per_curve::<Bls12381>(&mut files, &mut transcripts);
    files.push(("transcript_s3.json".into(), json!({"cases": transcripts})));
    #[allow(unused_mut)]
    let mut r33 = json!({
        "mnemonic": MNEMONIC, "passphrase": "", "seed": hx(&seed()), "coin": 60,
        "uses": {"conf": USE_CONF, "disclosure": USE_DISCLOSURE},
        "bls12381": r33_curve::<Bls12381>(),
    });
    #[cfg(feature = "bn254")]
    {
        r33["bn254"] = r33_curve::<Bn254>();
        r33["eip2333_bn254_variant"] = eip2333_bn254();
    }
    files.push(("r33_keys.json".into(), r33));
    files.push(("r33_inputs.json".into(), r33_inputs()));
    files.push(("envelope.json".into(), envelope_vector()));
    files
}

/// A relayed `mtxConfidentialTransfer` envelope (CTR-ZTH-0034): its binding and digest through the JSON API, for the forge KAT.
fn envelope_vector() -> Value {
    let mut req = json!({
        "chainId": CHAIN, "chainUid": CHAIN_UID, "token": TOKEN,
        "meta": {"from": "0x".to_string() + &"aa".repeat(20), "data": "0xdeadbeef",
                 "batch": "0x".to_string() + &"01".repeat(32), "nonce": 7, "validUntil": 1_800_000_000u64,
                 "mode": 0x21, "relayer": "0x".to_string() + &"bb".repeat(20), "fee": 1000,
                 "feeRecipient": "0x".to_string() + &"cc".repeat(20)},
    });
    let out: Value =
        serde_json::from_str(&crate::api::call("envelope", &req.to_string()).unwrap()).unwrap();
    req["binding"] = out["binding"].clone();
    req["digest"] = out["digest"].clone();
    req
}

/// Set-auditor A3 (CTR-ZTH-0095, spec §5.2): the auditor's proof of possession, `smartcontracts/vectors/zether/auditor_pop.json`
/// (`zether-cli auditor-pop <path>`; never by hand). Each row: the key `x` (zether-prover `r33_keys.json`'s `m/12381/60/0/8`
/// and `m/12381/60/1/8`), its `Y`, a digest `d`, the nonce `k` (explicit, vectors only), `R`, `c`, `z` and `pop = R ‖ be32(z)`;
/// `refused`: the same rows' proofs broken one way each (`z + r`, `R` off the curve, another `d`, a byte too many), every one
/// refused by `ZetherLib.popHolds` and [`schnorr::verify_auditor_pop`]. `listConsent` (ABS-0006): the same proof over the
/// token's typed `AuditorListConsent`, built from the row's named fields. `directBinding` (ABS-0011): the binding word of a
/// direct payment per auditor and flag.
pub fn auditor_pop() -> Value {
    type C = Bls12381;
    let xs = [
        "25f771eaad146dd5c0a479073adf0bdcef837123e5e61770d13bd5f8a9e3e1d9",
        "2592aae4a72ff35d24196d8aa5fbf03bb270d3a83056fa7a6b31fb8700bb882e",
    ];
    let g = crate::curve::generator::<C>();
    let mut rows = Vec::new();
    let mut refused = Vec::new();
    for (i, xh) in xs.iter().enumerate() {
        let x = decode_scalar::<C>(&hex::decode(xh).expect("hex")).expect("scalar");
        let y = g * x;
        let d = crate::curve::keccak256(format!("scaas set-auditor pop vector {i}").as_bytes());
        let k = hash_to_scalar::<C>(&crate::curve::keccak256(
            format!("scaas set-auditor pop nonce {i}").as_bytes(),
        ));
        let pop = schnorr::auditor_pop_with_k::<C>(&x, &d, &k);
        let pl = crate::curve::point_len::<C>();
        let r = crate::curve::decode_point::<C>(&pop[..pl]).expect("R");
        let c = schnorr::auditor_pop_challenge::<C>(&d, &y, &r);
        rows.push(json!({"x": hx(&encode_scalar::<C>(&x)), "y": hx(&encode_point::<C>(&y)), "d": hx(&d), "k": hx(&encode_scalar::<C>(&k)),
            "R": hx(&pop[..pl]), "c": hx(&encode_scalar::<C>(&c)), "z": hx(&pop[pl..]), "pop": hx(&pop)}));
        let order = crate::curve::order_be::<C>();
        let mut z_high = pop.clone();
        let mut carry = 0u16;
        for j in (0..32).rev() {
            let t = u16::from(z_high[pl + j]) + u16::from(order[j]) + carry;
            z_high[pl + j] = t as u8;
            carry = t >> 8;
        }
        let mut r_off = pop.clone();
        r_off[pl - 1] ^= 1;
        let other_d =
            crate::curve::keccak256(format!("scaas set-auditor pop vector {i} other").as_bytes());
        let mut long = pop.clone();
        long.push(0);
        for (name, p, dd) in [
            ("z + r", z_high, d),
            ("R off the curve", r_off, d),
            (
                "a proof for another d",
                schnorr::auditor_pop_with_k::<C>(&x, &other_d, &k),
                d,
            ),
            ("one byte too many", long, d),
        ] {
            refused.push(
                json!({"name": name, "y": hx(&encode_point::<C>(&y)), "d": hx(&dd), "pop": hx(&p)}),
            );
        }
    }
    let uid: [u8; 32] = hex::decode(&CHAIN_UID[2..]).unwrap().try_into().unwrap();
    let token: [u8; 20] = hex::decode(&TOKEN[2..]).unwrap().try_into().unwrap();
    let (mut list, mut direct) = (Vec::new(), Vec::new());
    for (i, xh) in xs.iter().enumerate() {
        let x = decode_scalar::<C>(&hex::decode(xh).expect("hex")).expect("scalar");
        let y = g * x;
        let ua = crate::curve::ua_of::<C>(&y);
        let m = json!({"token": TOKEN, "auditor": hx(&ua), "keyVersion": 0, "chainUid": CHAIN_UID});
        let t = crate::typed::typed_digest("AuditorListConsent", CHAIN, &uid, &token, &m)
            .expect("a typed op");
        let d: [u8; 32] = hex::decode(&t["digest"].as_str().unwrap()[2..])
            .unwrap()
            .try_into()
            .unwrap();
        let k = hash_to_scalar::<C>(&crate::curve::keccak256(
            format!("scaas auditor list consent nonce {i}").as_bytes(),
        ));
        list.push(json!({"x": hx(&encode_scalar::<C>(&x)), "y": hx(&encode_point::<C>(&y)), "chainId": CHAIN,
            "chainUid": CHAIN_UID, "token": TOKEN, "auditor": hx(&ua), "keyVersion": 0, "d": hx(&d),
            "pop": hx(&schnorr::auditor_pop_with_k::<C>(&x, &d, &k))}));
        for check in 0..3 {
            let word = crate::envelope::NamedAuditor { ua, check }.binding();
            direct.push(json!({"auditorUA": hx(&ua), "auditorCheck": check, "word": hx(&word)}));
        }
    }
    json!({"_comment": "set-auditor A3 (CTR-ZTH-95, spec §5.2): the auditor's Schnorr proof of possession over its AuditorConsent digest d, pop = R ‖ be32(z), c = hashToScalar(keccak256(\"SCAAS-ZETHER-AUDITOR-POP-V1\" ‖ d ‖ G ‖ Y ‖ R)), [z]G − R − [c]Y = O; listConsent: the same proof over the typed AuditorListConsent of the row's fields (ABS-6); directBinding: keccak256(abi.encode(keccak256(\"SCAAS-ZETHER-AUDITOR-V1\"), auditorUA, auditorCheck)) (ABS-11); written by zether-cli auditor-pop (zether-prover src/vectors.rs), never by hand; read by zether-prover tests/auditor_pop.rs and smartcontracts/evm/test/zether/ZetherAuditor.t.sol. UNAUDITED.",
        "curve": "bls12381", "rows": rows, "refused": refused, "listConsent": list, "directBinding": direct})
}

/// ZAP-0079's rows of this crate under `smartcontracts/vectors/zether-pool/` (`zether-cli pool-vectors <dir>`):
/// `derive.json` (`poolId`, `H_pool`, labels; ZAP-0005, ZAP-0006, ZAP-0024) and `transfer_pool.json` (the transfer under both
/// pool opTags with `envelopeBinding = statementDigest`, overview §2). The statement digest is a fixed test word until
/// the entries exist (plan 2026-12-02-zether-anonymity-l0, controller call 6). UNAUDITED.
pub fn pool() -> Vec<(String, Value)> {
    use crate::pool::{h_pool, h_pool_bytes, label, pool_id, DepositSource, H_POOL_DST};
    use crate::zether::{
        op_tag_pool_deposit, prepare_pool_deposit, prove_pool_deposit, Binding, Header,
        TransferMode,
    };
    use ark_ff::Zero;
    let uid: [u8; 32] = hex::decode(&CHAIN_UID[2..]).unwrap().try_into().unwrap();
    let token: [u8; 20] = hex::decode(&TOKEN[2..]).unwrap().try_into().unwrap();
    let mut pairs = vec![(uid, token)];
    pairs.extend((1u8..4).map(|i| ([i; 32], [i.wrapping_mul(37); 20])));
    let from = conf::<Bls12381>(0);
    let labels: Vec<Value> = [DepositSource::Hidden, DepositSource::Public]
        .into_iter()
        .flat_map(|s| [0u64, 3, u64::MAX].map(|n| (s, n)))
        .map(|(s, n)| json!({
            "chainUid": CHAIN_UID, "token": TOKEN, "depositor": hx(&from.ua()), "source": s as u8, "nonce": n.to_string(),
            "label": hx(&label(&uid, &token, &from.ua(), s, n)),
        }))
        .collect();
    // review R2-4: the UA of a Zether key (CTR-UA-0022), which the pool crate reproduces for a hidden withdraw
    let zether_uas: Vec<Value> = [0u32, 1, 2]
        .iter()
        .map(|&a| {
            let k = conf::<Bls12381>(a);
            json!({"y": hx(&crate::curve::encode_point::<Bls12381>(&k.y)), "ua": hx(&k.ua())})
        })
        .collect();
    let derive = json!({
        "comment": "Generated by zether-cli pool-vectors (clients/zether-prover/src/vectors.rs), do not edit. UNAUDITED.",
        "hPoolDst": String::from_utf8(H_POOL_DST.to_vec()).unwrap(),
        "pools": (pairs).iter().map(|(u, t)| json!({
            "chainUid": hx(u), "token": hx(t), "poolId": hx(&pool_id(u, t)), "hPool": hx(&h_pool_bytes(u, t)),
        })).collect::<Vec<_>>(),
        "labels": labels,
        "zetherUas": zether_uas,
    });
    let gens = Gens::<Bls12381>::new();
    let acc = encrypt(
        &from.y,
        BAL,
        &Fr::<Bls12381>::from(0x1234_5678_9abc_def0u64),
    )
    .expect("a key");
    let digest = [0x5d; 32];
    let header = Header {
        chain_id: CHAIN,
        chain_uid: uid,
        token,
        binding: Binding::Direct,
        send_counter: 3,
        acc_seq: 5,
        fee: 0,
        beneficiary: [0; 32],
        amount: 0,
        recipient: [0; 32],
        salt: [0; 16],
        memo_hash: [0; 32],
        valid_until_block: 1_000_000,
    };
    let mut rng = ChaCha20Rng::seed_from_u64(0x9001_d3b0);
    let transfers: Vec<Value> = TransferMode::ALL
        .iter()
        .map(|&mode| {
            let prep = prepare_pool_deposit(
                &from,
                header.clone(),
                mode,
                h_pool(&uid, &token),
                AMOUNT,
                crate::curve::G::<Bls12381>::zero(),
                acc,
                BAL,
                &mut rng,
            )
            .unwrap();
            let (st, p, w) = prove_pool_deposit(&gens, prep, digest, &mut rng).unwrap();
            json!({
                "mode": mode.name(), "opTag": hx(&op_tag_pool_deposit(mode == TransferMode::Bundle)),
                "statementDigest": hx(&digest), "ctxSource": "test-word", "key": key_json(0, USE_CONF),
                "hPool": hx(&h_pool_bytes(&uid, &token)), "amount": AMOUNT, "balance": BAL,
                "statement": hx(&st.encode()), "proof": hx(&p.encode()), "memo": hx(&w.memo),
                "expect": true, "plainDecoder": "BadStatement(opTag)",
            })
        })
        .collect();
    vec![
        ("derive.json".into(), derive),
        (
            "transfer_pool.json".into(),
            json!({
                "comment": "Generated by zether-cli pool-vectors (clients/zether-prover/src/vectors.rs), do not edit. UNAUDITED.",
                "curve": "bls12381", "transfers": transfers,
            }),
        ),
    ]
}

/// zether-pool L2 Task 18 (the L2 plan's controller call 6 and its call of 2026-12-09): the hidden deposit rows' transfers,
/// made by this crate's `prepare_pool_deposit` / `prove_pool_deposit` on the state a forge fixture wrote
/// (`smartcontracts/vectors/zether-pool/entries-fixture.json`). `prove` false: each row's transfer prepared from its
/// seed (statement, memo, `s`, `C_out`, `D_out`), what the fixture's next pass digests; `prove` true: the same preparation,
/// then the proof under the pool `opTag` over the row's statement digest `D`, which the fixture computed (no EIP-712 here).
/// Test keys only. UNAUDITED.
pub fn pool_entries(fixture: &Value, prove: bool) -> Result<Value, String> {
    use crate::curve::decode_point;
    use crate::pool::h_pool;
    use crate::zether::{prepare_pool_deposit, prove_pool_deposit, Binding, Header, TransferMode};
    use ark_ff::Zero;
    fn bytes(v: &Value, k: &str) -> Result<Vec<u8>, String> {
        let s = v[k].as_str().ok_or(format!("{k}: missing"))?;
        hex::decode(s.trim_start_matches("0x")).map_err(|_| format!("{k}: not hex"))
    }
    fn arr<const N: usize>(v: &Value, k: &str) -> Result<[u8; N], String> {
        bytes(v, k)?
            .try_into()
            .map_err(|_| format!("{k}: not {N} bytes"))
    }
    fn num(v: &Value, k: &str) -> Result<u64, String> {
        v[k].as_u64().ok_or(format!("{k}: missing"))
    }
    let gens = Gens::<Bls12381>::new();
    let mut rows = vec![];
    for r in fixture["rows"].as_array().ok_or("rows: missing")? {
        let name = r["name"].as_str().ok_or("name: missing")?;
        let uid: [u8; 32] = arr(r, "chainUid")?;
        let token: [u8; 20] = arr(r, "token")?;
        let key = ZetherKey::<Bls12381>::from_secret(
            decode_scalar::<Bls12381>(&bytes(r, "x")?).map_err(|e| format!("{name}: x {e:?}"))?,
        )
        .map_err(|e| format!("{name}: key {e:?}"))?;
        let acc = crate::elgamal::Ciphertext {
            c: decode_point::<Bls12381>(&bytes(r, "accC")?)
                .map_err(|e| format!("{name}: accC {e:?}"))?,
            d: decode_point::<Bls12381>(&bytes(r, "accD")?)
                .map_err(|e| format!("{name}: accD {e:?}"))?,
        };
        let mode = TransferMode::from_name(r["mode"].as_str().unwrap_or("")).ok_or("mode")?;
        let header = Header {
            chain_id: num(r, "chainId")?,
            chain_uid: uid,
            token,
            binding: Binding::Direct,
            send_counter: num(r, "sendCounter")?,
            acc_seq: num(r, "accSeq")?,
            fee: num(r, "fee")?,
            beneficiary: arr(r, "beneficiary")?,
            amount: 0,
            recipient: [0; 32],
            salt: [0; 16],
            memo_hash: [0; 32],
            valid_until_block: num(r, "validUntilBlock")?,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(0x7d18_0000 + num(r, "seed")?);
        let prep = prepare_pool_deposit(
            &key,
            header,
            mode,
            h_pool(&uid, &token),
            num(r, "v")?,
            crate::curve::G::<Bls12381>::zero(),
            acc,
            num(r, "balance")?,
            &mut rng,
        )
        .map_err(|e| format!("{name}: prepare {e:?}"))?;
        let mut row = json!({"name": name});
        if prove {
            let d: [u8; 32] =
                arr(r, "D").map_err(|e| format!("{name}: {e} (run the fixture's second pass)"))?;
            let (st, p, w) = prove_pool_deposit(&gens, prep, d, &mut rng)
                .map_err(|e| format!("{name}: prove {e:?}"))?;
            row["statement"] = json!(hx(&st.encode()));
            row["memo"] = json!(hx(&w.memo));
            row["proof"] = json!(hx(&p.encode()));
            row["D"] = json!(hx(&d));
            // the transfer's opening `s` (`C_out = v·G + s·H_pool`, `D_out = s·G`), which the deposit's Σ link proves
            row["s"] = json!(hx(&encode_scalar::<Bls12381>(&w.s)));
        } else {
            row["statement"] = json!(hx(&prep.statement().encode()));
            row["memo"] = json!(hx(prep.memo()));
        }
        rows.push(row);
    }
    Ok(json!({
        "comment": "Generated by zether-cli pool-entries (clients/zether-prover/src/vectors.rs pool_entries), do not edit: zether-prover's transfer of each hidden deposit row of entries-fixture.json, under the pool opTag over the row's statement digest D. Test keys only. UNAUDITED.",
        "rows": rows,
    }))
}

/// The taxed payment's files in `smartcontracts/vectors/zether/` (spec 2026-12-22-zether-taxed-payment §6.7), `(name, value)`:
/// `zether-cli tax-vectors <dir> [--check]`. Behind `test-hooks`: its negatives come from the provers that skip a check.
#[cfg(feature = "test-hooks")]
pub fn tax() -> Vec<(String, Value)> {
    let gens = Gens::<Bls12381>::wide();
    let (proofs, transcript) = tax_proofs(&gens);
    vec![
        ("generators_ext_bls12381.json".into(), tax_generators()),
        ("tax_ids.json".into(), tax_ids()),
        ("tax_ranges.json".into(), tax_ranges()),
        ("tax_proofs.json".into(), proofs),
        ("tax_transcript.json".into(), transcript),
        ("tax_negative.json".into(), tax_negative(&gens)),
        ("tax_wrap.json".into(), tax_wrap(&gens)),
    ]
}

/// ZTX-0013: the extension's points, its own hash, and where each slot of the 128-wide list is read from.
#[cfg(feature = "test-hooks")]
fn tax_generators() -> Value {
    let (blob, ext) = (Gens::<Bls12381>::new().blob(), Gens::<Bls12381>::blob_ext());
    let pts: Vec<String> = ext.as_chunks::<128>().0.iter().map(|p| hx(p)).collect();
    let run = |slot: u32, store: &str, at: u32| json!({"slot": slot, "store": store, "at": at, "count": 64});
    json!({
        "_comment": "ZTX-0013: the generators G_64 … G_127, H_64 … H_127 of the 128-bit range proofs; blobExt = G ‖ H (128 points, 16,384 B). slotOrder: the 128-wide list G_0 … G_127 ‖ H_0 … H_127 as runs of points of the two stores, `blob` the built one (h ‖ U ‖ G_0 … G_63 ‖ H_0 … H_63, 130 points, blobKeccak unchanged); the two are never read end to end. Generated by zether-cli tax-vectors; do not edit. UNAUDITED.",
        "curve": "bls12381",
        "blobKeccak": hx(&keccak256(&blob)),
        "blobExtKeccak": hx(&keccak256(&ext)),
        "G": pts[..64],
        "H": pts[64..],
        "slotOrder": [run(0, "blob", 2), run(64, "blobExt", 0), run(128, "blob", 66), run(192, "blobExt", 64)],
    })
}

#[cfg(feature = "test-hooks")]
pub(crate) fn block_json(b: &Block) -> Value {
    json!({
        "payee": hx(&b.payee), "taxAccount": hx(&b.tax_account), "feePayee": hx(&b.fee_payee),
        "taxRateLo": b.tax_rate_lo.to_string(), "taxFloor": b.tax_floor.to_string(),
        "taxRateHi": b.tax_rate_hi.to_string(), "taxCap": b.tax_cap.to_string(), "minAmt": b.min_amt.to_string(),
        "feeRateLo": b.fee_rate_lo.to_string(), "feeFloor": b.fee_floor.to_string(),
        "payId": hx(&b.pay_id), "envHash": hx(&b.env_hash),
    })
}

/// A statement for its layout alone (no proof): every point and every word another value, the party words the keys' UAs.
#[cfg(feature = "test-hooks")]
fn tax_layout(fee_leg: bool, auditor: bool) -> TaxStatement<Bls12381> {
    use crate::zether::{Binding, Header, Leg};
    let point = |i: u64| crate::curve::generator::<Bls12381>() * Fr::<Bls12381>::from(1_000 + i);
    let copy = |i| if auditor { point(i) } else { Zero::zero() };
    let word = |i: u8| keccak256(&[b"scaas.vectors.ztax.word".as_slice(), &[i]].concat());
    let legs: Vec<_> = (0..2 + u64::from(fee_leg))
        .map(|j| Leg {
            y_t: point(10 + 4 * j),
            c_out: point(11 + 4 * j),
            c_aud: copy(12 + 4 * j),
            d_aud: copy(13 + 4 * j),
        })
        .collect();
    let ua = |j: usize| {
        legs.get(j)
            .map_or([0; 32], |l: &Leg<_>| ua_of::<Bls12381>(&l.y_t))
    };
    TaxStatement {
        header: Header {
            chain_id: CHAIN,
            chain_uid: hex::decode(&CHAIN_UID[2..])
                .expect("hex")
                .try_into()
                .expect("32"),
            token: [0x5f; 20],
            binding: match (fee_leg, auditor) {
                (true, _) => Binding::Relayed(word(0)),
                (false, false) => Binding::Direct,
                (false, true) => Binding::Unwrap(
                    crate::envelope::NamedAuditor {
                        ua: ua_of::<Bls12381>(&copy(2)),
                        check: 1,
                    }
                    .binding(),
                ),
            },
            send_counter: 7,
            acc_seq: 11,
            fee: 3,
            beneficiary: word(1),
            amount: 0,
            recipient: [0; 32],
            salt: word(2)[..16].try_into().expect("16"),
            memo_hash: word(3),
            valid_until_block: 1_000_000,
        },
        block: Block {
            payee: ua(0),
            tax_account: ua(1),
            fee_payee: ua(2),
            tax_rate_lo: 80_000,
            tax_floor: 5,
            tax_rate_hi: 100_000,
            tax_cap: W64 - 1,
            min_amt: 500,
            fee_rate_lo: if fee_leg { 10_000 } else { 0 },
            fee_floor: if fee_leg { 7 } else { 0 },
            pay_id: word(4),
            env_hash: word(5),
        },
        tax_class: 9,
        y_f: point(1),
        y_a: copy(2),
        acc: Ciphertext {
            c: point(3),
            d: point(4),
        },
        d_out: point(5),
        c_deb: point(6),
        legs,
    }
}

/// ZTX-0010 and ZTX-0011: the two constants with their preimages, and the statement's bytes per form `(F, A)`.
#[cfg(feature = "test-hooks")]
fn tax_ids() -> Value {
    let row = |(f, a): (bool, bool)| {
        let st = tax_layout(f, a);
        let h = &st.header;
        let binding = |b| match b {
            zether::Binding::Relayed(b) | zether::Binding::Unwrap(b) => b,
            zether::Binding::Direct => [0; 32],
        };
        let p = |p: &crate::curve::G<Bls12381>| hx(&encode_point::<Bls12381>(p));
        json!({
            "feeLeg": f, "auditorOn": a,
            "header": {"chainId": h.chain_id.to_string(), "chainUid": hx(&h.chain_uid), "token": hx(&h.token), "relayed": f,
                "envelopeBinding": hx(&binding(h.binding)), "sendCounter": h.send_counter.to_string(),
                "accSeq": h.acc_seq.to_string(), "fee": h.fee.to_string(), "beneficiary": hx(&h.beneficiary),
                "salt": hx(&h.salt), "memoHash": hx(&h.memo_hash), "validUntilBlock": h.valid_until_block.to_string()},
            "words": block_json(&st.block), "taxClass": st.tax_class,
            "yFrom": p(&st.y_f), "yAuditor": p(&st.y_a), "accC": p(&st.acc.c), "accD": p(&st.acc.d),
            "dOut": p(&st.d_out), "cDeb": p(&st.c_deb),
            "legs": st.legs.iter().map(|l| json!({"yTo": p(&l.y_t), "cOut": p(&l.c_out), "cAud": p(&l.c_aud), "dAud": p(&l.d_aud)})).collect::<Vec<_>>(),
            "statement": hx(&st.encode()),
        })
    };
    let rows = [(false, false), (false, true), (true, false), (true, true)].map(row);
    json!({
        "_comment": "ZTX-0010: proofSystemIdTax = keccak256(label ‖ \"/tax\"), opTag = keccak256(opTagLabel). statements (ZTX-0011): the statement's bytes per form, a layout only (its points satisfy no relation and it has no proof). Generated by zether-cli tax-vectors; do not edit. UNAUDITED.",
        "curve": "bls12381",
        "label": std::str::from_utf8(Bls12381::PROOF_SYSTEM_LABEL).expect("ascii"),
        "proofSystemIdTax": hx(&tax::proof_system_id_tax::<Bls12381>()),
        "opTagLabel": std::str::from_utf8(tax::OP_TAG_LABEL).expect("ascii"),
        "opTag": hx(&tax::op_tag_tax()),
        "statements": rows,
    })
}

/// The settings of ZTX-0013: its mode table, then those outside it. `(id, [ρ_lo, T_lo, ρ_hi, T_hi], minAmt, fee words)`.
#[cfg(feature = "test-hooks")]
pub(crate) fn tax_settings() -> Vec<(&'static str, Block)> {
    let max = W64 - 1;
    let b = |t: [u128; 4], min_amt, fee: Option<[u128; 2]>| Block {
        payee: [1; 32],
        tax_account: [2; 32],
        fee_payee: if fee.is_some() { [3; 32] } else { [0; 32] },
        tax_rate_lo: t[0],
        tax_floor: t[1],
        tax_rate_hi: t[2],
        tax_cap: t[3],
        min_amt,
        fee_rate_lo: fee.map_or(0, |f| f[0]),
        fee_floor: fee.map_or(0, |f| f[1]),
        ..Block::default()
    };
    let (t1, t2, open, t3) = (
        [80_000, 0, 80_000, 0],
        [80_000, 0, 100_000, 0],
        [80_000, 0, 1_000_000, max],
        [0, 5, 1_000_000, max],
    );
    let (c, d) = (Some([0, 7]), Some([10_000, 0]));
    vec![
        ("T1 exact", b(t1, 0, None)),
        ("T2 within bounds", b(t2, 0, None)),
        ("T2 without an upper rate", b(open, 0, None)),
        ("T3 above a floor", b(t3, 0, None)),
        ("T1 exact, fee (c)", b(t1, 500, c)),
        ("T2 within bounds, fee (c)", b(t2, 500, c)),
        ("T2 without an upper rate, fee (c)", b(open, 500, c)),
        ("T3 above a floor, fee (c)", b(t3, 500, c)),
        ("T1 exact, fee (d)", b(t1, 500, d)),
        ("T2 within bounds, fee (d)", b(t2, 500, d)),
        ("T2 without an upper rate, fee (d)", b(open, 500, d)),
        ("T3 above a floor, fee (d)", b(t3, 500, d)),
        (
            "a lower rate of 0 with a cap",
            b([0, 5, 100_000, 9], 0, None),
        ),
        ("exact with a floor", b([80_000, 5, 80_000, 5], 0, None)),
        (
            "T2 with equal rates, floor and cap",
            b([90_000, 0, 90_000, 0], 0, None),
        ),
        ("an exact rate of 0", b([0, 0, 0, 0], 0, None)),
        ("an exact rate of 0 with a floor", b([0, 5, 0, 5], 0, None)),
        (
            "uncapped T2 with a lower rate of 0",
            b([0, 0, 1_000_000, max], 0, None),
        ),
        (
            "a lower rate with a floor",
            b([80_000, 5, 1_000_000, max], 0, None),
        ),
        (
            "the full rate, the cap one below",
            b([80_000, 0, 1_000_000, max - 1], 0, None),
        ),
        (
            "the cap at the top, the rate one below",
            b([80_000, 0, 999_999, max], 0, None),
        ),
        ("both fee floors 0", b(t3, 0, Some([0, 0]))),
        ("both fee floors", b(t3, 0, Some([10_000, 7]))),
        (
            "every word at its top",
            b(
                [1_000_000, max, 1_000_000, max],
                max,
                Some([1_000_000, max]),
            ),
        ),
    ]
}

/// ZTX-0013: the range list per block, written from the predicates.
#[cfg(feature = "test-hooks")]
fn tax_ranges() -> Value {
    let rows: Vec<Value> = tax_settings()
        .into_iter()
        .map(|(id, b)| {
            let l = b.ranges().expect("a block in range");
            let ranges: Vec<Value> = l
                .iter()
                .map(|r| {
                    let fr = |v: i128| hx(&encode_scalar::<Bls12381>(&tax::fr_of::<Bls12381>(v)));
                    let ints = [r.v[0], r.v[1], r.v[2], i128::from(r.vb), r.g];
                    json!({"row": r.row, "width": r.width, "on": ints.map(|v| v.to_string()), "scalars": ints.map(fr)})
                })
                .collect();
            json!({"id": id, "words": block_json(&b), "wide": tax::is_wide(&l), "ranges": ranges})
        })
        .collect();
    json!({
        "_comment": "ZTX-0013: which range proofs a block carries, in wire order: the table row, the width, and the commitment as integer coefficients `on` [V_0, V_1, V_2, V_b, G], `scalars` the same mod r. wide: the fold is over 128 generators (else over the first 64). Generated by zether-cli tax-vectors from the predicates; do not edit. UNAUDITED.",
        "rows": rows,
    })
}

#[cfg(feature = "test-hooks")]
pub(crate) fn pair_json(p: &fixtures::Pair) -> Value {
    json!({"statement": hx(&p.0), "proof": hx(&p.1)})
}

/// The KEM seed `d ‖ z ‖ sk_X` of a test recipient and its scheme 1 key.
#[cfg(feature = "test-hooks")]
pub(crate) fn tax_kem(i: u8) -> ([u8; 96], Vec<u8>) {
    let word = |j: u8| keccak256(&[b"scaas.vectors.ztax.kem".as_slice(), &[i, j]].concat());
    let seed: [u8; 96] = [word(0), word(1), word(2)].concat().try_into().expect("96");
    let pk = crate::tax_build::kem_public_key(&seed);
    (seed, pk)
}

/// §6.7: a payment per row of ZTX-0013's mode table with the auditor on, then the other forms `(F, A)`, a tax of 0 and one
/// payment with both envelopes; and the challenges of one proof per form (ZTX-0014).
#[cfg(feature = "test-hooks")]
fn tax_proofs(gens: &Gens<Bls12381>) -> (Value, Value) {
    use crate::tax::{Amounts, PPM};
    let settings = tax_settings();
    let least = |b: &Block| {
        let n = b.min_amt.max(1_234_567);
        let f = b.fee_rate_lo * n / PPM + b.fee_floor;
        Amounts {
            n,
            t: b.tax_rate_lo * n / PPM + b.tax_floor,
            f: if b.fee_leg() { f } else { 0 },
            fee: 0,
        }
    };
    let mut rows: Vec<(String, Block, Amounts, bool, bool)> = settings[..12]
        .iter()
        .map(|(id, b)| (id.to_string(), b.clone(), least(b), true, false))
        .collect();
    let (t1, t1c) = (settings[0].1.clone(), settings[4].1.clone());
    let with_fee = Amounts {
        fee: 25,
        ..least(&t1)
    };
    rows.push((
        "T1 exact, no auditor copies, a public fee".into(),
        t1.clone(),
        with_fee,
        false,
        false,
    ));
    rows.push((
        "T1 exact, fee (c), no auditor copies".into(),
        t1c,
        least(&settings[4].1),
        false,
        false,
    ));
    rows.push((
        "a tax of 0".into(),
        t1.clone(),
        Amounts {
            n: 9,
            ..Amounts::default()
        },
        true,
        false,
    ));
    rows.push((
        "T1 exact, both envelopes".into(),
        t1,
        least(&settings[0].1),
        false,
        true,
    ));
    // T1 at an exact rate of 0 with a floor (review OK-2): no row 5, row 6 alone at 64 bits, Z = 10^6·(T_hi − T) = 0
    let (id, zero_rate) = settings
        .iter()
        .find(|(id, _)| *id == "an exact rate of 0 with a floor")
        .expect("a setting");
    rows.push((
        id.to_string(),
        zero_rate.clone(),
        least(zero_rate),
        true,
        false,
    ));
    let forms = [
        "T1 exact",
        "T1 exact, fee (d)",
        "T1 exact, no auditor copies, a public fee",
        "T1 exact, fee (c), no auditor copies",
    ];
    let mut transcripts = Vec::new();
    let rows: Vec<Value> = rows
        .into_iter()
        .enumerate()
        .map(|(i, (id, b, a, auditor, envelopes))| {
            let (row, tr) = tax_row(gens, &id, &b, a, auditor, envelopes, i as u64);
            if forms.contains(&id.as_str()) {
                transcripts.push(tr);
            }
            row
        })
        .collect();
    let proofs = json!({
        "_comment": "Z_TX_TAX (ZTX-0010 to ZTX-0014): per row the call's named arguments (ZTX-0021), the header's other inputs, the statement, the witness, the proof, the stored record R, memo and tax record (ZTX-0023). Test keys only (m/12381/60/i/7 of the seed 0x07 × 64). Generated by zether-cli tax-vectors; do not edit. UNAUDITED.",
        "curve": "bls12381",
        "rows": rows,
    });
    let transcript = json!({
        "_comment": "ZTX-0014: the challenges of one proof of tax_proofs.json per form (F, A), in order, with the transcript's state after each; foldRho = the merged check's weight, from the fork after sigma.c that absorbs the whole proof (\"fold.proof\", \"fold.rho\"). Generated by zether-cli tax-vectors; do not edit. UNAUDITED.",
        "curve": "bls12381",
        "rows": transcripts,
    });
    (proofs, transcript)
}

#[cfg(feature = "test-hooks")]
fn tax_row(
    gens: &Gens<Bls12381>,
    id: &str,
    b: &Block,
    a: crate::tax::Amounts,
    auditor: bool,
    envelopes: bool,
    seed: u64,
) -> (Value, Value) {
    use crate::tax_build::{EnvelopeTo, PayRef, Role};
    let mut p = fixtures::payment(b, a, auditor, 1_000);
    let word = |s: &str| keccak256(format!("scaas.vectors.ztax.{s}").as_bytes());
    let reference = PayRef {
        salt: word("salt"),
        pay_no: word("payNo"),
    };
    let kems = [
        (Role::Payee, 3u64, tax_kem(1)),
        (Role::TaxAccount, 4, tax_kem(2)),
    ];
    p.block.pay_id = reference.pay_id();
    if envelopes {
        p.reference = Some(reference.clone());
        p.envelopes = kems
            .iter()
            .map(|(role, kem_version, (_, pk))| EnvelopeTo {
                role: *role,
                kem_version: *kem_version,
                kem_pk: pk.clone(),
            })
            .collect();
    }
    let k = fixtures::key(0);
    let mut rng = ChaCha20Rng::seed_from_u64(0x7a74_6178 + seed);
    let t =
        crate::tax_proof::prove_tax(gens, &k, &p, &mut rng).unwrap_or_else(|e| panic!("{id}: {e}"));
    let (st, w) = (&t.statement, &t.witness);
    let (stmt, proof) = (st.encode(), t.proof.encode());
    let tr =
        crate::tax_proof::verify_tax(gens, &stmt, &proof).unwrap_or_else(|e| panic!("{id}: {e}"));
    let pt = |p: &crate::curve::G<Bls12381>| hx(&encode_point::<Bls12381>(p));
    let sc = |s: &Fr<Bls12381>| hx(&encode_scalar::<Bls12381>(s));
    let all = |v: &[Fr<Bls12381>]| v.iter().map(sc).collect::<Vec<_>>();
    let leg = |j: usize| {
        let o = hx(&[0; 128]);
        st.legs.get(j).map_or(json!({"yTo": o, "cOut": o, "cAud": o, "dAud": o}), |l| {
            json!({"yTo": pt(&l.y_t), "cOut": pt(&l.c_out), "cAud": pt(&l.c_aud), "dAud": pt(&l.d_aud)})
        })
    };
    let env = |r: Role| t.envelopes.iter().find(|e| e.role == r);
    let env_bytes = |r| hx(env(r).map_or(&[][..], |e| &e.bytes));
    let env_version = |r| env(r).map_or(0, |e| e.kem_version).to_string();
    let (h, bl) = (&st.header, &st.block);
    let binding = match h.binding {
        zether::Binding::Relayed(b) => b,
        _ => [0; 32],
    };
    let amounts = [a.n, a.t, a.f].map(|v| v.to_string());
    let n_ch = tr
        .ops
        .iter()
        .zip(&tr.states)
        .filter_map(|(op, st)| match op {
            Op::Challenge { label } => Some(json!({"label": label, "state": hx(st),
            "value": sc(&hash_to_scalar::<Bls12381>(st))})),
            Op::Absorb { .. } => None,
        });
    let transcript = json!({
        "of": id, "feeLeg": b.fee_leg(), "auditorOn": auditor,
        "foldRho": sc(&crate::tax_proof::hooks::fold_rho(gens, &stmt, &proof).expect("a valid proof")),
        "challenges": n_ch.collect::<Vec<_>>(),
    });
    let row = json!({
        "id": id, "feeLeg": b.fee_leg(), "auditorOn": auditor,
        "context": {"chainId": h.chain_id.to_string(), "chainUid": hx(&h.chain_uid), "token": hx(&h.token), "relayed": auditor,
            "envelopeBinding": hx(&binding), "fee": h.fee.to_string(), "auditorKey": pt(&st.y_a), "accC": pt(&st.acc.c),
            "accD": pt(&st.acc.d), "fromUA": hx(&k.ua()), "balance": p.balance.to_string()},
        "args": {
            "accSeq": h.acc_seq.to_string(), "sendCounter": h.send_counter.to_string(),
            "validUntilBlock": h.valid_until_block.to_string(), "salt": hx(&h.salt), "beneficiaryUA": hx(&h.beneficiary),
            "yFrom": pt(&st.y_f), "dOut": pt(&st.d_out), "cDeb": pt(&st.c_deb), "sealedMemo": hx(&w.memo[16..]),
            "net": leg(0), "tax": leg(1), "relayFee": leg(2), "taxClass": st.tax_class,
            "taxRateLo": bl.tax_rate_lo.to_string(), "taxFloor": bl.tax_floor.to_string(),
            "taxRateHi": bl.tax_rate_hi.to_string(), "taxCap": bl.tax_cap.to_string(), "minAmt": bl.min_amt.to_string(),
            "feeRateLo": bl.fee_rate_lo.to_string(), "feeFloor": bl.fee_floor.to_string(), "payId": hx(&bl.pay_id),
            "envelopePayee": env_bytes(Role::Payee), "kemVersionPayee": env_version(Role::Payee),
            "envelopeTax": env_bytes(Role::TaxAccount), "kemVersionTax": env_version(Role::TaxAccount)},
        "words": block_json(bl),
        "statement": hx(&stmt), "proof": hx(&proof),
        "witness": {"x": sc(&w.x), "s": sc(&w.s), "N": amounts[0], "T": amounts[1], "F": amounts[2], "v": all(&w.v),
            "t": all(&w.t), "bPrime": sc(&w.b_prime), "gammaV": all(&w.gamma_v), "gammaB": sc(&w.gamma_b)},
        "reference": if envelopes { json!({"salt": hx(&reference.salt), "payNo": hx(&reference.pay_no),
            "kemSeeds": kems.iter().map(|k| hx(&k.2.0)).collect::<Vec<_>>()}) } else { Value::Null },
        "record": hx(&st.record()), "memo": hx(&w.memo),
        "entryRef": hx(&entry_ref(h.chain_id, &h.chain_uid, &h.token, &k.ua(), h.send_counter)),
        "taxedEntry": {"fromUA": hx(&k.ua()), "sendCounter": h.send_counter.to_string(), "taxClass": st.tax_class,
            "feeLeg": b.fee_leg(), "auditorOn": auditor, "envelopePayee": env(Role::Payee).is_some(),
            "envelopeTax": env(Role::TaxAccount).is_some(), "payId": hx(&bl.pay_id)},
    });
    (row, transcript)
}

/// A check's name in the files: `taxFloor`, `equalKeys`, or `range 2` for a proof of ZTX-0013's table.
#[cfg(feature = "test-hooks")]
pub(crate) fn check_name(c: tax::Check) -> String {
    match c {
        tax::Check::Range(row) => format!("range {row}"),
        tax::Check::Shift(row) => format!("shift {row}"),
        tax::Check::Sigma(e) => format!("sigma {e:?}"),
        c => {
            let mut s = format!("{c:?}");
            s[..1].make_ascii_lowercase();
            s
        }
    }
}

#[cfg(feature = "test-hooks")]
pub(crate) fn case_json(c: &fixtures::Case) -> Value {
    json!({"id": c.id, "check": check_name(c.check), "bad": pair_json(&c.bad), "control": pair_json(&c.control)})
}

/// Cases that share a control name it by its place in `controls`, each written once.
#[cfg(feature = "test-hooks")]
pub(crate) fn cases_sharing(l: Vec<fixtures::Case>) -> Value {
    let mut controls: Vec<&fixtures::Pair> = Vec::new();
    let mut rows = Vec::new();
    for c in &l {
        let at = controls
            .iter()
            .position(|p| **p == c.control)
            .unwrap_or_else(|| {
                controls.push(&c.control);
                controls.len() - 1
            });
        rows.push(json!({"id": c.id, "check": check_name(c.check), "bad": pair_json(&c.bad), "control": at}));
    }
    json!({"controls": controls.into_iter().map(pair_json).collect::<Vec<_>>(), "rows": rows})
}

/// ZTX-0011, ZTX-0015, ZTX-0016: per decoder rule, per rule line and per pair of equal keys a negative beside its control.
#[cfg(feature = "test-hooks")]
fn tax_negative(gens: &Gens<Bls12381>) -> Value {
    let list = |l: Vec<fixtures::Case>| l.iter().map(case_json).collect::<Vec<_>>();
    json!({
        "_comment": "Z_TX_TAX negatives. Each `bad` is a statement with a proof made over it by a prover that skips every check: refused, and accepted by a verifier without `check` alone. decoder (ZTX-0011): a word out of its range, the control the word at its top. rule (ZTX-0015): one amount one unit outside a line, or the balance one short; `range k` = the range proof of ZTX-0013's row k. equalKeys (ZTX-0016): party i holds the key of party j, 0 the sender, 1 the payee, 2 the tax account, 3 the fee payee. sigma (ZTX-0012): one value wrong that one equation of the Σ part ties. shape (ZTX-0016, CTR-ZTH-0037): D_out, a key or D_aud_j = O, an auditor copy two legs share, any auditor field without the auditor. In those three `control` is an index into `controls`. shift (ZTX-0013): a range proof of rows 1 to 3 made for its commitment without the shift the statement's words give it. No row breaks a rule of the token alone. Generated by zether-cli tax-vectors; do not edit. UNAUDITED.",
        "curve": "bls12381",
        "decoder": list(fixtures::decoder_cases(gens, None)),
        "rule": list(fixtures::rule_cases(gens, None)),
        "equalKeys": cases_sharing(fixtures::equal_key_cases(gens, None)),
        "sigma": cases_sharing(fixtures::sigma_cases(gens, None)),
        "shape": cases_sharing(fixtures::shape_cases(gens, None)),
        "shift": list(fixtures::shift_cases(gens, None)),
    })
}

/// ZTX-0015's wraparound rows.
#[cfg(feature = "test-hooks")]
fn tax_wrap(gens: &Gens<Bls12381>) -> Value {
    let rows: Vec<Value> = fixtures::wrap_cases(gens, None)
        .iter()
        .map(|(c, value)| {
            let mut v = case_json(c);
            v["value"] = json!(hx(&encode_scalar::<Bls12381>(value)));
            v
        })
        .collect();
    json!({
        "_comment": "ZTX-0015: a leg that is the field element `value`, no small integer, whose bound difference is 5 mod r. C_acc is fabricated (an encryption of b' + N + T + F + fee mod r with b' = 17), so the verifier is called on it directly. Refused by the leg's own range proof (`check`) and accepted by a verifier without it. Generated by zether-cli tax-vectors; do not edit. UNAUDITED.",
        "curve": "bls12381",
        "rows": rows,
    })
}
