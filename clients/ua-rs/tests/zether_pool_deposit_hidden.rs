// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 16 (3/3): the hidden deposit's checked call (ZAP-0074's hidden-deposit row, ZAP-0075's, ZAP-0015,
//! ZAP-0073's two steps, ZAP-0068). Under `vectors`: the 7 rows of `entries.json` reproduced byte for byte from their
//! fixture (`entries-fixture.json`; the transfer at zether-cli's seed, the deposit proof at the generator's), the
//! product call proved over a holder's account words (`smartcontracts/vectors/zether/state.json`, the `r33_keys.json`
//! wallet) and accepted by the pool crate's verifier and zether-prover's, signed only after the proofs, no nonce from
//! the caller, any beneficiary. In every cell: each shown term changed by one, another sink key, a replaced request
//! refused before the key is used. UNAUDITED.
use scaas_ua::facade::zether::ZetherKey;
use scaas_ua::facade::zether_pool::keys::PoolKeys;
use scaas_ua::facade::zether_pool::typed::{PayeeTerms, PoolDomain};
use scaas_ua::facade::zether_pool::wire::{request_check, PaymentRequest};
use scaas_ua::wallet::{
    DepositShown, Error, HiddenDeposit, HiddenDepositArgs, Wallet, ZetherPoolSpend,
};
use serde_json::{json, Value};

type Word = [u8; 32];

fn read(path: &str) -> Value {
    let p = format!("{}/../{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("{p}"))).unwrap()
}

fn hw(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}

fn state() -> Value {
    read("../smartcontracts/vectors/zether/state.json")
}

/// zether-prover's vector wallet (r33_keys.json): alice `m/12381/60/0/7`, bob `/1/7`.
fn wallet() -> Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let r = read("zether-prover/vectors/r33_keys.json");
    Wallet::from_mnemonic(
        r["mnemonic"].as_str().unwrap(),
        r["passphrase"].as_str().unwrap(),
    )
    .unwrap()
}

fn key_uses() -> usize {
    #[cfg(feature = "vectors")]
    return scaas_ua::facade::zether::vectors_key_uses();
    #[cfg(not(feature = "vectors"))]
    0
}

/// The state rows' token on their chain.
struct Pool {
    rows: Value,
    domain: PoolDomain,
    h_pool: [u8; 128],
}

fn pool() -> Pool {
    let rows = state();
    let domain = PoolDomain {
        contract: h(&rows["token"]).try_into().unwrap(),
        chain_id: rows["chainId"].as_u64().unwrap(),
        chain_uid: h(&rows["chainUid"]).try_into().unwrap(),
    };
    let h_pool = zether_prover::pool::h_pool_bytes(&domain.chain_uid, &domain.contract);
    Pool {
        rows,
        domain,
        h_pool,
    }
}

fn alice(w: &Wallet) -> ZetherKey {
    w.zether_key(60, 0, 7).unwrap()
}

fn spend(w: &Wallet, p: &Pool, ua: Word) -> ZetherPoolSpend {
    w.zether_pool_spend(ua, p.domain.chain_uid, p.domain.contract)
        .unwrap()
}

/// Alice's account words as read (balance 843 at `accSeq` 1, `sendCounter` 3) and her sealed cache box.
fn account(p: &Pool, k: &ZetherKey) -> Value {
    let a = p.rows["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"].as_str().unwrap().starts_with("alice"))
        .unwrap();
    let id = format!(
        "{}:{}",
        hw(&k.ua()),
        p.rows["token"].as_str().unwrap().to_lowercase()
    );
    let entries = json!({ id: {"balance": "843", "accSeq": a["view"]["accSeq"]} });
    let bx: Value = serde_json::from_str(
        &k.seal_balance_cache(entries.to_string().as_bytes())
            .unwrap(),
    )
    .unwrap();
    json!({"family": "evm", "block": p.rows["block"], "psid": p.rows["psid"], "ua": hw(&k.ua()),
        "account": a["account"], "accountData": a["accountData"], "cacheBox": bx})
}

const AMOUNT: u64 = 100;

fn args<'a>(
    p: &'a Pool,
    account: &'a Value,
    payee: Option<&'a PaymentRequest>,
) -> HiddenDepositArgs<'a> {
    HiddenDepositArgs {
        domain: &p.domain,
        amount: AMOUNT,
        payee,
        compact: false,
        h_pool: &p.h_pool,
        auditor: None,
        fee: 0,
        beneficiary: [0; 32],
        valid_until_block: 1_000_000,
        creator: false,
        dummy: false,
        account,
    }
}

fn shown(payee: Option<PayeeTerms>) -> DepositShown {
    DepositShown {
        amount: AMOUNT,
        fee: 0,
        auditor: false,
        payee,
        group_terms: false,
        attesting: None,
    }
}

/// The payee: UA `0x0108` at account 1 of the wallet, its request of version 1 at `k` on the pool's token.
fn payee_json(w: &Wallet, p: &Pool, k: u32) -> Value {
    let ua =
        scaas_ua::derive_ua(0x0108, &w.ua_key(0x0108, 1, 0).unwrap().key_data(), false).unwrap();
    let registered = w.payment_kem_key(ua, 1, 1).unwrap().kem_pk_hash();
    spend(w, p, ua).issue_request(1, k, &registered).unwrap()
}

fn checked(p: &Pool, f: &Value) -> PaymentRequest {
    request_check(f, &p.domain.chain_uid, &p.domain.contract).unwrap()
}

fn terms(r: &PaymentRequest) -> PayeeTerms {
    PayeeTerms {
        recipient: r.recipient(),
        kem_version: r.kem_version(),
        kem_pk_hash: r.kem_pk_hash(),
        k: r.k(),
        a_k: r.a_k(),
    }
}

/// The pool's keys: the test string under `vectors`; the release transcript otherwise (never built by a refusal).
fn keys() -> PoolKeys {
    #[cfg(feature = "vectors")]
    return PoolKeys::vectors_test_string();
    #[cfg(not(feature = "vectors"))]
    PoolKeys::from_transcript(
        &std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json"
        ))
        .unwrap(),
    )
    .unwrap()
}

fn refused(what: &str, r: Result<HiddenDeposit, Error>, before: usize) {
    assert_eq!(r.err(), Some(Error::Argument), "{what}");
    assert_eq!(
        key_uses(),
        before,
        "{what}: the key unused, nothing proved or signed"
    );
}

/// A shown amount, fee, auditor choice and payee each changed by one: refused before the key is used. Under `vectors`
/// the equal terms are built (the control).
#[test]
fn shown_terms_changed_by_one_refused() {
    let (w, p) = (wallet(), pool());
    let k = alice(&w);
    let hd = spend(&w, &p, k.ua());
    let acct = account(&p, &k);
    let ks = keys();
    let req = checked(&p, &payee_json(&w, &p, 1));
    let equal = shown(Some(terms(&req)));
    let mut amount = equal;
    amount.amount += 1;
    let mut fee = equal;
    fee.fee = 1;
    let mut auditor = equal;
    auditor.auditor = true;
    let mut recipient = equal;
    recipient.payee.as_mut().unwrap().recipient[31] ^= 1;
    let a = args(&p, &acct, Some(&req));
    let before = key_uses();
    for (name, s) in [
        ("amount", amount),
        ("fee", fee),
        ("auditor", auditor),
        ("payee", recipient),
        ("self", shown(None)),
    ] {
        refused(name, hd.deposit_hidden(&k, &ks, &a, &s), before);
    }
    refused(
        "a payee shown for a self-deposit",
        hd.deposit_hidden(&k, &ks, &args(&p, &acct, None), &equal),
        before,
    );
    let bob = w.zether_key(60, 1, 7).unwrap();
    refused(
        "another Zether key than the handle's UA",
        hd.deposit_hidden(&bob, &ks, &a, &equal),
        before,
    );
    #[cfg(feature = "vectors")]
    {
        let d = hd.deposit_hidden(&k, &ks, &a, &equal).unwrap();
        assert!(
            d.outgoing.is_some(),
            "LINEAGE, another owner: its outgoing entry"
        );
        assert_eq!(format!("{d:?}"), "HiddenDeposit { .. }", "its name alone");
    }
}

/// ZAP-0073: a sink key other than the token's `H_pool` (another token's) refused before anything is encrypted to it.
#[test]
fn sink_key_other_than_h_pool_refused() {
    let (w, p) = (wallet(), pool());
    let k = alice(&w);
    let hd = spend(&w, &p, k.ua());
    let acct = account(&p, &k);
    let ks = keys();
    let other = zether_prover::pool::h_pool_bytes(&p.domain.chain_uid, &[0x44; 20]);
    let mut a = args(&p, &acct, None);
    a.h_pool = &other;
    let before = key_uses();
    refused(
        "another token's sink key",
        hd.deposit_hidden(&k, &ks, &a, &shown(None)),
        before,
    );
}

/// ZAP-0075: the request's `kemPk` and matching `kemPkHash`, or its `k` alone, replaced after the terms were given:
/// refused, nothing proved, sealed or signed.
#[test]
fn deposit_refused_on_replaced_kem_key_or_k() {
    let (w, p) = (wallet(), pool());
    let k = alice(&w);
    let hd = spend(&w, &p, k.ua());
    let acct = account(&p, &k);
    let ks = keys();
    let f = payee_json(&w, &p, 1);
    let given = terms(&checked(&p, &f));
    let payee_ua =
        scaas_ua::derive_ua(0x0108, &w.ua_key(0x0108, 1, 0).unwrap().key_data(), false).unwrap();
    let v2 = w.payment_kem_key(payee_ua, 1, 2).unwrap();
    let mut kem = f.clone();
    kem["kemPk"] = hw(&v2.kem_pk()).into();
    kem["kemPkHash"] = hw(&v2.kem_pk_hash()).into();
    let mut kk = f.clone();
    kk["k"] = "0x00000002".into();
    let before = key_uses();
    for (name, g) in [("kemPk", kem), ("k", kk)] {
        let replaced = checked(&p, &g);
        refused(
            name,
            hd.deposit_hidden(
                &k,
                &ks,
                &args(&p, &acct, Some(&replaced)),
                &shown(Some(given)),
            ),
            before,
        );
    }
}

#[cfg(feature = "vectors")]
mod proving {
    use super::*;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use scaas_ua::wallet::{vectors_deposit_hidden_row, DepositBytes};
    use std::sync::OnceLock;
    use zether_pool::sigma::{verify_deposit_bytes, DepositStmtBytes, Domain};
    use zether_prover::curve::{decode_point, Bls12381};
    use zether_prover::zether::{
        verify_transfer_multi, MultiTransferProof, MultiTransferStatement,
    };

    /// Review F-5: the word `w + r` (BLS12-381's scalar order), the same scalar mod `r` and not canonical (ZAP-0036).
    fn plus_r(w: &[u8]) -> [u8; 32] {
        let r = hex::decode("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001")
            .unwrap();
        let (mut out, mut carry) = ([0u8; 32], 0u16);
        for i in (0..32).rev() {
            let s = u16::from(w[i]) + u16::from(r[i]) + carry;
            out[i] = s as u8;
            carry = s >> 8;
        }
        assert_eq!(carry, 0, "w + r fits 32 bytes");
        out
    }

    const HEADER: usize = 512;
    const PT: usize = 128;

    /// The verifying key of circuit 18 of the test string, made apart from the facade's keys.
    fn vk18() -> &'static zether_pool::plonk::VerifyingKey {
        static VK: OnceLock<zether_pool::plonk::VerifyingKey> = OnceLock::new();
        VK.get_or_init(|| {
            let p = zether_pool::setup::Powers::test_insecure(
                16_384 + 3,
                2,
                zether_pool::kat::SRS_SEED,
            );
            zether_pool::keys::preprocess_id(&p.srs().unwrap(), 18)
                .unwrap()
                .1
        })
    }

    fn c_out(t: &[u8]) -> [u8; 128] {
        t[HEADER + 6 * PT + 32 + PT..HEADER + 6 * PT + 32 + 2 * PT]
            .try_into()
            .unwrap()
    }
    fn d_out(t: &[u8]) -> [u8; 128] {
        t[HEADER + 4 * PT..HEADER + 5 * PT].try_into().unwrap()
    }

    fn stmt(d: &PoolDomain, out: &HiddenDeposit, h_pool: &[u8; 128]) -> DepositStmtBytes {
        DepositStmtBytes {
            domain: Domain {
                chain_uid: d.chain_uid,
                chain_id: d.chain_id,
                token: d.contract,
            },
            digest: out.statement_digest,
            h_pool: *h_pool,
            c_out: c_out(&out.transfer),
            d_out: d_out(&out.transfer),
            label: out.label,
            depositor: h(&out.fields["depositor"]).try_into().unwrap(),
            entry_ref: out.entry_ref,
        }
    }

    fn transfer_verifies(out: &HiddenDeposit) -> bool {
        let st = MultiTransferStatement::<Bls12381>::decode_pool(&out.transfer).unwrap();
        let pr = MultiTransferProof::<Bls12381>::decode(&out.transfer_proof, 1).unwrap();
        verify_transfer_multi(&zether_prover::bulletproofs::Gens::new(), &st, &pr).is_ok()
    }

    fn ua_msg(digest: &Word) -> Word {
        zether_prover::schnorr::ua_message::<Bls12381>(
            &zether_prover::schnorr::purpose_tag("zether-pool"),
            digest,
        )
    }

    /// The forge fixture's delivery (`PoolEntryFixture.t.sol` `_delivery`, `_deliveryOf`): `creatorMemo`'s last byte the
    /// token's separator's first on the tail-byte row.
    fn delivery(r: &Value) -> Value {
        let name = r["name"].as_str().unwrap();
        if !name.starts_with("creator_delivery") {
            return json!({"kemScheme": 0, "kemCt": "0x", "sealedNote": "0x", "creatorMemo": "0x"});
        }
        let fill =
            |n: usize, b: u8| -> Vec<u8> { (0..n).map(|i| b.wrapping_add(i as u8)).collect() };
        let mut memo = fill(49, 0xc4);
        if name == "creator_delivery_tail_byte" {
            let sep = Domain {
                chain_uid: h(&r["chainUid"]).try_into().unwrap(),
                chain_id: r["chainId"].as_u64().unwrap(),
                token: h(&r["token"]).try_into().unwrap(),
            }
            .separator();
            *memo.last_mut().unwrap() = sep[0];
        }
        json!({"kemScheme": 1, "kemCt": hw(&fill(1600, 0x6b)), "sealedNote": hw(&fill(93, 0x5e)), "creatorMemo": hw(&memo)})
    }

    fn row_out(keys: &PoolKeys, r: &Value, seed: Option<[u8; 32]>) -> HiddenDeposit {
        let x: Word = h(&r["x"]).try_into().unwrap();
        let zk = ZetherKey::vectors_from_secret(&x).unwrap();
        let mut rng = ChaCha20Rng::seed_from_u64(0x7d18_0000 + r["seed"].as_u64().unwrap());
        vectors_deposit_hidden_row(&zk, keys, r, &delivery(r), &mut rng, seed).unwrap()
    }

    fn sigma_eq(name: &str, o: &DepositBytes, e: &Value) {
        let s = &e["sigma"];
        for (f, got) in [
            ("a1", &o.a1[..]),
            ("a2", &o.a2[..]),
            ("zV", &o.z_v[..]),
            ("zS", &o.z_s[..]),
            ("zR0", &o.z_r0[..]),
            ("zR1", &o.z_r1[..]),
        ] {
            assert_eq!(hw(got), s[f], "{name}: sigma.{f}");
        }
        assert_eq!(hw(&o.pok), s["pok"]["bytes"], "{name}: sigma.pok");
        assert_eq!(hw(&o.ccp), e["cCp"], "{name}: cCp");
        assert_eq!(hw(&o.proof), e["depositProof"], "{name}: depositProof");
        assert_eq!(hw(&o.leaf), e["leaf"], "{name}: the proof's leaf");
    }

    /// The 7 rows of `entries.json` (row 6 the re-laid delivery of L2's E-2 among them), each byte for byte from its
    /// fixture: the transfer, its memo and proof, `D`, the label, leaf and `entryRef`, the deposit proof, `cCp`, Σ and
    /// PoK; the honest rows accepted by the pool crate's verifier, the forged one (`wv != v`) refused.
    #[test]
    fn entries_rows_reproduced() {
        let _ = wallet();
        let fix = read("../smartcontracts/vectors/zether-pool/entries-fixture.json");
        let ent = read("../smartcontracts/vectors/zether-pool/entries.json");
        let (fr, er) = (
            fix["rows"].as_array().unwrap(),
            ent["rows"].as_array().unwrap(),
        );
        assert_eq!((fr.len(), er.len()), (7, 7), "the count");
        let keys = PoolKeys::vectors_test_string();
        for (i, (r, e)) in fr.iter().zip(er).enumerate() {
            let name = r["name"].as_str().unwrap();
            assert_eq!(e["name"], name);
            assert_eq!(e["seed"], 100 + i as u64);
            let out = row_out(&keys, r, Some([100 + i as u8; 32]));
            assert_eq!(
                hw(&out.statement_digest),
                r["D"],
                "{name}: D, the fixture's"
            );
            assert_eq!(hw(&out.statement_digest), e["D"], "{name}: D");
            assert_eq!(hw(&out.transfer), e["statement"], "{name}: statement");
            assert_eq!(hw(&out.memo), e["memo"], "{name}: memo");
            assert_eq!(
                hw(&out.transfer_proof),
                e["transferProof"],
                "{name}: transferProof"
            );
            assert_eq!(hw(&out.label), e["label"], "{name}: label");
            assert_eq!(hw(&out.leaf), e["leaf"], "{name}: leaf");
            assert_eq!(hw(&out.entry_ref), e["entryRef"], "{name}: entryRef");
            assert_eq!(out.fields["depositor"], e["depositor"], "{name}: depositor");
            assert_eq!(hw(&c_out(&out.transfer)), e["C_out"], "{name}: C_out");
            assert_eq!(hw(&d_out(&out.transfer)), e["D_out"], "{name}: D_out");
            sigma_eq(name, &out.deposit, e);
            let h_pool: [u8; 128] = h(&e["H_pool"]).try_into().unwrap();
            let d = PoolDomain {
                contract: h(&r["token"]).try_into().unwrap(),
                chain_id: r["chainId"].as_u64().unwrap(),
                chain_uid: h(&r["chainUid"]).try_into().unwrap(),
            };
            let verdict = verify_deposit_bytes(vk18(), &stmt(&d, &out, &h_pool), &out.deposit);
            if r["wv"] == r["v"] {
                assert_eq!(verdict, Ok(()), "{name}: verified");
            } else {
                assert!(verdict.is_err(), "{name}: the forged row refused");
                assert_eq!(e["refusedAt"], "deposit 2 cCp");
            }
        }
    }

    /// ZAP-0068: the product prover's draws are its own: two proofs of one statement (the same transfer, `D`, leaf and
    /// label) share no Σ or PoK nonce and no PLONK blinding.
    #[test]
    fn no_nonce_from_caller() {
        let _ = wallet();
        let fix = read("../smartcontracts/vectors/zether-pool/entries-fixture.json");
        let keys = PoolKeys::vectors_test_string();
        let r = &fix["rows"][0];
        let (a, b) = (row_out(&keys, r, None), row_out(&keys, r, None));
        assert_eq!(a.transfer, b.transfer, "one statement");
        assert_eq!(a.statement_digest, b.statement_digest);
        assert_ne!(a.deposit.a1, b.deposit.a1, "the Σ nonces");
        assert_ne!(a.deposit.a2, b.deposit.a2);
        assert_ne!(a.deposit.pok[..128], b.deposit.pok[..128], "the PoK nonces");
        assert_ne!(a.deposit.proof, b.deposit.proof, "the PLONK blinding");
        assert_ne!(a.deposit.ccp, b.deposit.ccp, "the CP blinders");
    }

    /// The product's own call, every draw the operating system's: two hidden deposits of one form share no salt, no part of
    /// the transfer's proof and no point of the deposit's. With an auditor: without one two of its points are `O` by format.
    #[test]
    fn two_product_deposits_share_nothing() {
        let (w, p) = (wallet(), pool());
        let k = alice(&w);
        let hd = spend(&w, &p, k.ua());
        let acct = account(&p, &k);
        let ks = keys();
        let y_aud = h(&p.rows["auditorY"]);
        let mut form = args(&p, &acct, None);
        form.auditor = Some(&y_aud);
        let mut seen = shown(None);
        seen.auditor = true;
        let [a, b] = [(); 2].map(|()| hd.deposit_hidden(&k, &ks, &form, &seen).unwrap());
        assert_ne!(a.leaf, b.leaf, "the note's own salt");
        assert_ne!(a.transfer, b.transfer, "the transfer's salt");
        let points = |o: &HiddenDeposit| {
            let d = &o.deposit;
            [
                &d.ccp[..],
                &d.a1,
                &d.a2,
                &d.pok[..128],
                &d.proof[..13 * 128],
            ]
            .concat()
        };
        for (what, x, y) in [
            (
                "transfer",
                a.transfer_proof.clone(),
                b.transfer_proof.clone(),
            ),
            ("deposit", points(&a), points(&b)),
        ] {
            assert_eq!(x.len(), y.len());
            for (i, (x, y)) in x.chunks(128).zip(y.chunks(128)).enumerate() {
                assert_ne!(x, y, "{what}: part {i} of two product deposits repeated");
            }
        }
    }

    /// A generator with `left` draws in it, then none.
    struct Failing {
        rng: ChaCha20Rng,
        left: usize,
        drawn: usize,
    }
    impl rand_core::RngCore for Failing {
        fn next_u32(&mut self) -> u32 {
            unreachable!("a draw that cannot fail")
        }
        fn next_u64(&mut self) -> u64 {
            unreachable!("a draw that cannot fail")
        }
        fn fill_bytes(&mut self, _: &mut [u8]) {
            unreachable!("a draw that cannot fail")
        }
        fn try_fill_bytes(&mut self, b: &mut [u8]) -> Result<(), rand_core::Error> {
            if self.drawn == self.left {
                return Err(core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START)
                    .unwrap()
                    .into());
            }
            self.drawn += 1;
            self.rng.try_fill_bytes(b)
        }
    }
    impl rand_core::CryptoRng for Failing {}

    /// A generator that fails is `Rng` at each prover of the call: the transfer's (the first draw), the deposit's (the operating
    /// system's) and the signature (the last draw).
    #[test]
    fn failed_generator_is_no_argument() {
        let _ = wallet();
        let fix = read("../smartcontracts/vectors/zether-pool/entries-fixture.json");
        let keys = PoolKeys::vectors_test_string();
        let r = &fix["rows"][0];
        let zk = ZetherKey::vectors_from_secret(&h(&r["x"]).try_into().unwrap()).unwrap();
        let failing = |left| Failing {
            rng: ChaCha20Rng::seed_from_u64(1),
            left,
            drawn: 0,
        };
        let run = |left| {
            let mut rng = failing(left);
            let got = vectors_deposit_hidden_row(&zk, &keys, r, &delivery(r), &mut rng, None);
            (got.err(), rng.drawn)
        };
        let (got, draws) = run(usize::MAX);
        assert_eq!(got, None);
        assert_eq!(run(0).0, Some(Error::Rng), "the transfer");
        assert_eq!(run(draws - 1).0, Some(Error::Rng), "the signature");
        zether_pool::sigma::fail_os_seed(true);
        let got = run(usize::MAX).0;
        zether_pool::sigma::fail_os_seed(false);
        assert_eq!(got, Some(Error::Rng), "the deposit");
        // the handle's own call: its first draw is this test path's deposit seed, the second the transfer's
        let (w, p) = (wallet(), pool());
        let k = alice(&w);
        let (hd, acct) = (spend(&w, &p, k.ua()), account(&p, &k));
        let (a, mut rng) = (args(&p, &acct, None), failing(1));
        let got = hd.vectors_deposit_hidden(&k, &keys, &a, &shown(None), &mut rng);
        assert_eq!(got.err(), Some(Error::Rng), "the call's transfer");
    }

    /// The product call over alice's words: the label of the hidden source at her `sendCounter`, the transfer accepted
    /// by zether-prover's verifier, the deposit by the pool crate's, both bound to `D`; the Zether UA's Schnorr over
    /// the signed struct, which nests the three proofs' hashes (not over `D` alone); a self-deposit has no outgoing
    /// entry.
    #[test]
    fn signed_after_proving() {
        let (w, p) = (wallet(), pool());
        let k = alice(&w);
        let hd = spend(&w, &p, k.ua());
        let acct = account(&p, &k);
        let ks = keys();
        let out = hd
            .deposit_hidden(&k, &ks, &args(&p, &acct, None), &shown(None))
            .unwrap();
        let ua = k.ua();
        assert_eq!(
            out.label,
            zether_prover::pool::label(
                &p.domain.chain_uid,
                &p.domain.contract,
                &ua,
                zether_prover::pool::DepositSource::Hidden,
                3
            ),
            "the hidden source's label at the account's sendCounter"
        );
        assert!(transfer_verifies(&out), "zether-prover's verifier");
        assert_eq!(
            verify_deposit_bytes(vk18(), &stmt(&p.domain, &out, &p.h_pool), &out.deposit),
            Ok(())
        );
        // review F-5: an evaluation word + r (the same scalar mod r) is refused at the decoding
        let mut bad = out.deposit.clone();
        let at = 13 * 128;
        let w = plus_r(&bad.proof[at..at + 32]);
        bad.proof[at..at + 32].copy_from_slice(&w);
        assert_eq!(
            verify_deposit_bytes(vk18(), &stmt(&p.domain, &out, &p.h_pool), &bad),
            Err(zether_pool::sigma::SigmaError::Input("proof: a scalar"))
        );
        let signed =
            scaas_ua::facade::zether_pool::typed::deposit_hidden(&p.domain, &out.fields).unwrap();
        assert_eq!(
            signed.statement.unwrap().digest().unwrap(),
            out.statement_digest
        );
        let digest = out.typed.digest().unwrap();
        assert_eq!(signed.signed.unwrap().digest().unwrap(), digest);
        let y = decode_point::<Bls12381>(&k.y()).unwrap();
        assert!(out.signature.key_data.is_empty() && out.signature.members.is_empty());
        assert!(
            zether_prover::schnorr::verify(&y, &ua_msg(&digest), &out.signature.signature).is_ok()
        );
        assert!(
            zether_prover::schnorr::verify(
                &y,
                &ua_msg(&out.statement_digest),
                &out.signature.signature
            )
            .is_err(),
            "not over D alone"
        );
        assert!(
            out.outgoing.is_none(),
            "a self-deposit keeps no outgoing entry"
        );
    }

    /// Review cx-F-1 (ZAP-0053): two seeds, one Zether UA. Another wallet's spend handle naming alice's UA, with alice's
    /// own Zether key, would let the other seed own the note alice pays for: refused before the key is used.
    #[test]
    fn zether_key_of_another_wallet_refused() {
        let (w, p) = (wallet(), pool());
        let k = alice(&w);
        let other = Wallet::from_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
        )
        .unwrap();
        let hd = spend(&other, &p, k.ua());
        let acct = account(&p, &k);
        let ks = keys();
        let before = key_uses();
        refused(
            "another wallet's handle",
            hd.deposit_hidden(&k, &ks, &args(&p, &acct, None), &shown(None)),
            before,
        );
    }

    /// Review cx-F-3 (ZAP-0033, ZAP-0059): under `CREATOR` the hidden deposit for another owner carries `passed = 1`
    /// (the payee's delivery opens it passed, its creator memo names the payee's `a_k` passed); under `LINEAGE` the
    /// same payee's is unpassed (the control).
    #[test]
    fn creator_deposit_for_another_owner_is_passed() {
        let (w, p) = (wallet(), pool());
        let k = alice(&w);
        let hd = spend(&w, &p, k.ua());
        let acct = account(&p, &k);
        let ks = keys();
        let req = checked(&p, &payee_json(&w, &p, 1));
        let payee_ua =
            scaas_ua::derive_ua(0x0108, &w.ua_key(0x0108, 1, 0).unwrap().key_data(), false)
                .unwrap();
        let payee = spend(&w, &p, payee_ua);
        for creator in [false, true] {
            let mut a = args(&p, &acct, Some(&req));
            a.creator = creator;
            let out = hd
                .deposit_hidden(&k, &ks, &a, &shown(Some(terms(&req))))
                .unwrap();
            let dl = &out.fields["delivery"];
            let o = payee
                .open_delivery(1, 0, &out.leaf, &h(&dl["kemCt"]), &h(&dl["sealedNote"]))
                .unwrap();
            assert_eq!(o.passed, creator, "creator {creator}");
        }
    }

    /// Codex L3L4 A-12, CTR-ZTH-0005's Change: the fee beneficiary is built as given, a native id, a SIGNING UA of
    /// another kind and a Zether UA alike (the zero case is `signed_after_proving`'s).
    #[test]
    fn beneficiary_any_ua() {
        let (w, p) = (wallet(), pool());
        let k = alice(&w);
        let hd = spend(&w, &p, k.ua());
        let acct = account(&p, &k);
        let ks = keys();
        let mut native = [0u8; 32];
        native[12..].copy_from_slice(&[0x5a; 20]);
        let signing =
            scaas_ua::derive_ua(0x0108, &w.ua_key(0x0108, 1, 0).unwrap().key_data(), false)
                .unwrap();
        let zether = w.zether_key(60, 1, 7).unwrap().ua();
        for (name, ben) in [
            ("native id", native),
            ("SIGNING UA", signing),
            ("Zether UA", zether),
        ] {
            let mut a = args(&p, &acct, None);
            a.beneficiary = ben;
            a.fee = 2;
            let mut s = shown(None);
            s.fee = 2;
            let out = hd
                .deposit_hidden(&k, &ks, &a, &s)
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(out.fields["transfer"]["beneficiaryUA"], hw(&ben), "{name}");
            assert!(transfer_verifies(&out), "{name}");
        }
    }
}

/// Re-review FR1-1 (CLI-UAL-0009, T21 L82): `lock()` while the hidden deposit holds its copy of `ρ` (paused by the
/// `vectors` hook where it holds it, before the proofs, the seal and the keep) waits for the deposit, which is whole.
#[cfg(feature = "vectors")]
#[test]
fn lock_waits_deposit_hidden() {
    use std::sync::mpsc;
    let (w, p) = (wallet(), pool());
    let k = alice(&w);
    let hd = spend(&w, &p, k.ua());
    let acct = account(&p, &k);
    let ks = keys();
    let (in_tx, in_rx) = mpsc::channel();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let (locked_tx, locked_rx) = mpsc::channel();
    let (early, d) = std::thread::scope(|s| {
        let a = s.spawn(|| {
            scaas_ua::wallet::vectors_pause_after_copy(move || {
                in_tx.send(()).unwrap();
                go_rx.recv().unwrap();
            });
            hd.deposit_hidden(&k, &ks, &args(&p, &acct, None), &shown(None))
        });
        in_rx.recv().expect("the deposit reached no leased copy");
        let locker = s.spawn(|| {
            w.lock();
            locked_tx.send(()).unwrap();
        });
        // read, not asserted here: a failed assert inside the scope would leave the deposit waiting for `go`
        let early = locked_rx
            .recv_timeout(std::time::Duration::from_millis(500))
            .is_ok();
        go_tx.send(()).unwrap();
        let d = a.join().unwrap();
        locker.join().unwrap();
        (early, d)
    });
    assert!(
        !early,
        "lock() returned while the operation used its copy: deposit_hidden"
    );
    assert!(d.is_ok(), "the deposit whole: {:?}", d.err());
}
