// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 18: the ragequit and the cooperative exit's owner proof (ZAP-0022, ZAP-0074's ragequit row,
//! ZAP-0075's ragequit row and cooperative paragraph; plan review U-6, U-9). Under `vectors`: each row of
//! `ragequit-entries.json` (6) and `exclude-ragequit-entries.json` (1) reproduced byte for byte from its fixture through
//! the facade's one statement and proving path, the counts asserted; a native id's ragequit of its own public deposit
//! proved, signed under the registry domain and accepted, the same signature under another registry's domain not, a
//! registry domain of another chain word refused (nothing signed); the owner proof of the cooperative exit refused for
//! a shown depositor and for a shown value other than the record's, made for the equal terms, and signed by the
//! depositor, never by the owner; a `CREATOR` ragequit proof from an opening an incoming key recovered computed by the
//! pool crate's prover (the authorization is the contract's, ZAP-0028's G6); a change note's ragequit from the live
//! note's index. The generic route's negative for `ZetherPoolRagequit` is `zether_pool_routes`'s (Task 16). UNAUDITED.

use scaas_ua::facade::zether_pool::cmd::{pool_call, vectors_pool_keys_test_string, PoolHandles};
use scaas_ua::facade::zether_pool::keys::PoolKeys;
use scaas_ua::facade::zether_pool::ragequit::pool_verify_ragequit;
use scaas_ua::facade::zether_pool::tree::TreeState;
use scaas_ua::facade::zether_pool::typed::{self, PayeeTerms, PoolDomain};
use scaas_ua::facade::zether_pool::wire::{request_check, PaymentRequest};
use scaas_ua::ua_portable::{check_authorization, MsigMember, MsigStructure};
use scaas_ua::wallet::{msig_combine, CustodyAttestation, PoolPages, ResendFrom, Slot};
use scaas_ua::wallet::{
    sign_ragequit, vectors_ragequit_row, zether_pool_view_import, DepositShown, DepositSignature,
    DepositSigner, Error, KemRecordPair, KeyRef, LabelRecord, NativeKey, Network, NoteOpening,
    PublicDepositArgs, Ragequit, RagequitArgs, RagequitShown, SignRequest, Signer, ViewKeyNamed,
    Wallet, WithdrawArgs, WithdrawPayout, ZetherPoolSpend, ZetherPoolViewHandle, POOL_MARK_HEAD,
};
use scaas_ua::{derive_ua, purpose_tag, ua_message, Domain};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;
use zether_pool::poseidon::tag;
use zether_pool::tree::words::hash2_word;

type Word = [u8; 32];

const WORDS: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
const CHAIN_UID: Word = [0x22; 32];
const TOKEN: [u8; 20] = [0x33; 20];
const V: u64 = 1_000;

fn read(name: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/zether-pool/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("{p}"))).unwrap()
}
fn hw(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn keys() -> &'static PoolKeys {
    static K: OnceLock<PoolKeys> = OnceLock::new();
    K.get_or_init(PoolKeys::vectors_test_string)
}
fn wallet() -> Wallet {
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    Wallet::from_mnemonic(WORDS, "").unwrap()
}
fn domain() -> PoolDomain {
    PoolDomain {
        contract: TOKEN,
        chain_id: 22779,
        chain_uid: CHAIN_UID,
    }
}
/// [`domain`] as a command's `domain`.
fn domain_json() -> Value {
    json!({"contract": hw(&TOKEN), "chainId": 22779, "chainUid": hw(&CHAIN_UID)})
}
fn registry(chain_uid: Word, registry: [u8; 20]) -> Domain {
    Domain {
        generation: 1,
        chain_id: 22779,
        registry,
        chain_uid,
    }
}
fn ua(w: &Wallet, account: u32) -> Word {
    let k = w.ua_key(0x0108, account, 0).unwrap();
    derive_ua(k.kind(), &k.key_data(), false).unwrap()
}
fn native_id(n: &NativeKey) -> Word {
    let a = hex::decode(n.address().unwrap().trim_start_matches("0x")).unwrap();
    let mut id = [0u8; 32];
    id[12..].copy_from_slice(&a);
    id
}
fn spend(w: &Wallet, ua: Word) -> ZetherPoolSpend {
    w.zether_pool_spend(ua, CHAIN_UID, TOKEN).unwrap()
}
fn h2(t: u64, x: &Word, y: &Word) -> Word {
    hash2_word(t, x, y).unwrap()
}
fn small(x: u64) -> Word {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&x.to_be_bytes());
    w
}
fn proof(r: &Ragequit) -> Vec<u8> {
    bytes(&r.fields["proof"])
}
fn accepted(r: &Ragequit) {
    assert_eq!(
        pool_verify_ragequit(keys(), r.circuit_id, &r.public, &proof(r)),
        Ok(())
    );
}

/// A key whose signatures are counted: "nothing signed" is a count of zero.
struct Counted<'a> {
    key: &'a dyn Signer,
    n: AtomicU32,
}
impl<'a> Counted<'a> {
    fn new(key: &'a dyn Signer) -> Self {
        Counted {
            key,
            n: AtomicU32::new(0),
        }
    }
    fn count(&self) -> u32 {
        self.n.load(Ordering::SeqCst)
    }
}
impl Signer for Counted<'_> {
    fn wallet_store(&self) -> Option<scaas_ua::wallet::StoreId> {
        self.key.wallet_store()
    }
    fn key_ref(&self) -> KeyRef {
        self.key.key_ref()
    }
    fn sign_request(&self, req: &SignRequest) -> scaas_ua::wallet::Result<Vec<u8>> {
        self.n.fetch_add(1, Ordering::SeqCst);
        self.key.sign_request(req)
    }
}

/// The payee (account 1)'s checked request of version 1 at `k = 1`.
fn request(w: &Wallet) -> PaymentRequest {
    let registered = w.payment_kem_key(ua(w, 1), 1, 1).unwrap().kem_pk_hash();
    let f = spend(w, ua(w, 1)).issue_request(1, 1, &registered).unwrap();
    request_check(&f, &CHAIN_UID, &TOKEN).unwrap()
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

/// A public deposit of `V` by `h` (unsigned: the ragequit needs only what lands), to `payee` or "self".
struct Landed {
    leaf: Word,
    label: Word,
    salt: [u8; 16],
    nonce: u64,
    fields: Value,
}
fn deposit(
    h: &ZetherPoolSpend,
    payee: Option<&PaymentRequest>,
    nonce: u64,
    creator: bool,
) -> Landed {
    let d = domain();
    let shown = DepositShown {
        amount: V,
        fee: 0,
        auditor: false,
        payee: payee.map(terms),
        group_terms: false,
        attesting: None,
    };
    let args = PublicDepositArgs {
        domain: &d,
        denomination: V,
        payee,
        nonce,
        valid_until_block: 1,
        creator,
        dummy: false,
    };
    let p = h.deposit_public(&args, &shown, None).unwrap();
    Landed {
        leaf: p.leaf,
        label: p.label,
        salt: bytes(&p.fields["salt"]).try_into().unwrap(),
        nonce,
        fields: p.fields,
    }
}
fn own(l: &Landed) -> NoteOpening<'static> {
    NoteOpening::Deposit {
        v: V,
        label: l.label,
        source: 2,
        nonce: l.nonce,
        salt: l.salt,
    }
}
fn record(depositor: Word, l: &Landed) -> LabelRecord {
    LabelRecord {
        depositor,
        source: 2,
        nonce: l.nonce,
    }
}
fn args<'a>(
    d: &'a PoolDomain,
    from: &'a TreeState,
    pages: &'a [&'a [u8]],
    index: u32,
    opening: NoteOpening<'a>,
    record: LabelRecord,
    creator: bool,
) -> RagequitArgs<'a> {
    RagequitArgs {
        domain: d,
        creator,
        index,
        from,
        pages,
        opening,
        record,
        valid_until_block: 1_000_000,
    }
}

/// The generator that fails under the ragequit's prover is `Rng`: the exit itself is a valid one.
#[test]
fn failed_generator_is_no_argument() {
    let w = wallet();
    let dep = ua(&w, 0);
    let h = spend(&w, dep);
    let l = deposit(&h, None, 7, false);
    let (d, from) = (domain(), TreeState::empty());
    let page = l.leaf.to_vec();
    let pages = [&page[..]];
    let run = || {
        h.ragequit(
            keys(),
            &args(&d, &from, &pages, 0, own(&l), record(dep, &l), false),
            &RagequitShown {
                depositor: dep,
                value: V,
            },
        )
    };
    zether_pool::sigma::fail_os_seed(true);
    let got = run().err();
    zether_pool::sigma::fail_os_seed(false);
    assert_eq!(got, Some(Error::Rng));
    accepted(&run().unwrap());
}

/// Each row of the two ragequit files reproduced byte for byte (its statement digest, `ctx`, leaf, nullifier and
/// proof) through the facade's one path at the generator's seed, and accepted by `poolVerifyRagequit`; each file's count
/// the one on `dev` (a loop over an empty list is a failure).
#[test]
fn rows_reproduced() {
    for (fixture, out, n) in [
        ("ragequit-fixture.json", "ragequit-entries.json", 6),
        (
            "exclude-ragequit-fixture.json",
            "exclude-ragequit-entries.json",
            1,
        ),
    ] {
        let (f, e) = (read(fixture), read(out));
        let (fr, er) = (f["rows"].as_array().unwrap(), e["rows"].as_array().unwrap());
        assert_eq!((fr.len(), er.len()), (n, n), "{out}: the count on dev");
        for (r, want) in fr.iter().zip(er) {
            let name = r["name"].as_str().unwrap();
            assert_eq!(want["name"], r["name"]);
            let x = vectors_ragequit_row(keys(), r).unwrap();
            let d = PoolDomain {
                contract: bytes(&r["token"]).try_into().unwrap(),
                chain_id: r["chainId"].as_u64().unwrap(),
                chain_uid: bytes(&r["chainUid"]).try_into().unwrap(),
            };
            let word = |i: usize| hw(&x.public[i * 32..(i + 1) * 32]);
            assert_eq!(u64::from(x.circuit_id), want["circuitId"].as_u64().unwrap());
            assert_eq!(word(0), want["leaf"].as_str().unwrap(), "{name}: leaf");
            assert_eq!(word(4), want["nullifier"].as_str().unwrap(), "{name}: nf");
            assert_eq!(x.fields["nullifier"], want["nullifier"], "{name}");
            assert_eq!(word(6), want["ctx"].as_str().unwrap(), "{name}: ctx");
            let st = typed::ragequit(&d, &x.fields).unwrap().statement.unwrap();
            assert_eq!(
                hw(&st.digest().unwrap()),
                want["digest"].as_str().unwrap(),
                "{name}: digest"
            );
            assert_eq!(x.fields["proof"], want["proof"], "{name}: proof");
            accepted(&x);
        }
    }
}

/// U-9 (Codex L3L4 A-1): a native id's ragequit of its own public deposit, proved on its handle and signed by `UAAuth`
/// under the registry domain, accepted by that domain's check and by `poolVerifyRagequit`; the same signature under
/// another registry's domain does not verify; a registry domain of another chain word is refused, nothing signed.
#[test]
fn native_id_ragequit_under_the_registry_domain() {
    let w = wallet();
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    let id = native_id(&nat);
    let h = spend(&w, id);
    let (d, from) = (domain(), TreeState::empty());
    let l = deposit(&h, None, 3, false);
    let page = l.leaf.to_vec();
    let pages = [&page[..]];
    let shown = RagequitShown {
        depositor: id,
        value: V,
    };
    let rec = record(id, &l);
    let rq = h
        .ragequit(
            keys(),
            &args(&d, &from, &pages, 0, own(&l), rec, false),
            &shown,
        )
        .unwrap();
    assert_eq!(rq.circuit_id, 16);
    accepted(&rq);
    let reg = registry(CHAIN_UID, [0x11; 20]);
    let c = Counted::new(&nat);
    let by = DepositSigner::Native {
        key: &c,
        registry: &reg,
    };
    let Ok(DepositSignature::Ua(s)) = sign_ragequit(&d, &rq.fields, &rec, &shown, &by) else {
        panic!("not signed");
    };
    let digest = typed::ragequit(&d, &rq.fields)
        .unwrap()
        .signed
        .unwrap()
        .digest()
        .unwrap();
    let pool = purpose_tag("zether-pool").unwrap();
    let addr: [u8; 20] = id[12..].try_into().unwrap();
    let under = |r: &Domain| scaas_ua::ua_auth_digest(r, &id, &pool, &digest);
    assert!(scaas_ua::verify::native_ecdsa(
        &addr,
        &under(&reg),
        &s.signature
    ));
    let elsewhere = registry(CHAIN_UID, [0x12; 20]);
    assert!(!scaas_ua::verify::native_ecdsa(
        &addr,
        &under(&elsewhere),
        &s.signature
    ));
    assert_eq!(c.count(), 1);
    let foreign = registry([0x23; 32], [0x11; 20]);
    let by = DepositSigner::Native {
        key: &c,
        registry: &foreign,
    };
    let r = sign_ragequit(&d, &rq.fields, &rec, &shown, &by);
    assert_eq!(
        (r.err(), c.count()),
        (Some(Error::Argument), 1),
        "a registry domain of another chain word"
    );
}

/// ZAP-0022, ZAP-0075's cooperative paragraph (U-6): under `LINEAGE` a deposit for another owner; the owner's proof takes
/// the two shown terms and is refused (`Argument`, no proof) for another depositor shown and for another value shown, and
/// for a label's record that does not rebuild the note's label; made for the equal terms. The struct is then signed by
/// the label's depositor (its signature verifies), the owner's own key refused (nothing signed), and refused for a
/// shown value other than the struct's amount, a shown depositor other than the record's, a record of another label.
#[test]
fn cooperative_owner_proof_takes_the_shown_terms() {
    let w = wallet();
    let (dep, own_ua) = (ua(&w, 0), ua(&w, 1));
    let (payer, payee) = (spend(&w, dep), spend(&w, own_ua));
    let req = request(&w);
    let l = deposit(&payer, Some(&req), 8, false);
    let dl = &l.fields["delivery"];
    let (kem_ct, sealed) = (bytes(&dl["kemCt"]), bytes(&dl["sealedNote"]));
    let opening = NoteOpening::Delivery {
        version: 1,
        kem_ct: &kem_ct,
        sealed_note: &sealed,
    };
    let (d, from) = (domain(), TreeState::empty());
    let page = l.leaf.to_vec();
    let pages = [&page[..]];
    let rec = record(dep, &l);
    let prove = |rec: LabelRecord, depositor: Word, value: u64| {
        payee.ragequit(
            keys(),
            &args(&d, &from, &pages, 0, opening, rec, false),
            &RagequitShown { depositor, value },
        )
    };
    assert_eq!(
        prove(rec, own_ua, V).err(),
        Some(Error::Argument),
        "depositor"
    );
    assert_eq!(prove(rec, dep, V - 1).err(), Some(Error::Argument), "value");
    let other = LabelRecord { nonce: 9, ..rec };
    assert_eq!(prove(other, dep, V).err(), Some(Error::Argument), "label");
    let rq = prove(rec, dep, V).unwrap();
    accepted(&rq);
    let shown = RagequitShown {
        depositor: dep,
        value: V,
    };
    let owner_key = w.ua_key(0x0108, 1, 0).unwrap();
    let c = Counted::new(&owner_key);
    let r = sign_ragequit(&d, &rq.fields, &rec, &shown, &DepositSigner::Ua(&c));
    assert_eq!(
        (r.err(), c.count()),
        (Some(Error::Argument), 0),
        "the owner"
    );
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let c = Counted::new(&key);
    let low = RagequitShown {
        value: V - 1,
        ..shown
    };
    let r = sign_ragequit(&d, &rq.fields, &rec, &low, &DepositSigner::Ua(&c));
    assert_eq!(
        (r.err(), c.count()),
        (Some(Error::Argument), 0),
        "sign: value"
    );
    let them = RagequitShown {
        depositor: own_ua,
        ..shown
    };
    let r = sign_ragequit(&d, &rq.fields, &rec, &them, &DepositSigner::Ua(&c));
    assert_eq!(
        (r.err(), c.count()),
        (Some(Error::Argument), 0),
        "sign: depositor"
    );
    let r = sign_ragequit(&d, &rq.fields, &other, &shown, &DepositSigner::Ua(&c));
    assert_eq!(
        (r.err(), c.count()),
        (Some(Error::Argument), 0),
        "sign: label"
    );
    let Ok(DepositSignature::Ua(s)) =
        sign_ragequit(&d, &rq.fields, &rec, &shown, &DepositSigner::Ua(&c))
    else {
        panic!("not signed");
    };
    let digest = typed::ragequit(&d, &rq.fields)
        .unwrap()
        .signed
        .unwrap()
        .digest()
        .unwrap();
    let msg = ua_message(0x0108, &purpose_tag("zether-pool").unwrap(), &digest).unwrap();
    assert!(scaas_ua::verify::verify(
        0x0108,
        &key.key_data(),
        &msg,
        &s.signature,
        false,
        true
    ));
}

/// ZAP-0028's G6: under `CREATOR` the ragequit's witness holds no key (`a`, `ρ`, `passed`), so the holder of an incoming
/// key who recovered the opening computes the proof with the pool crate's prover, and `poolVerifyRagequit` accepts it;
/// the authorization is the contract's (the depositor's signature); the spend handle's own `CREATOR` ragequit proves
/// over the same public words. The view handle itself has no ragequit call (its compile_fail doc tests).
#[test]
fn creator_proof_from_an_incoming_key_opening() {
    use zether_pool::sigma::{prove_ragequit_bytes, RagequitWitBytes};
    let w = wallet();
    let (dep, own_ua) = (ua(&w, 0), ua(&w, 1));
    let (payer, payee) = (spend(&w, dep), spend(&w, own_ua));
    let req = request(&w);
    let l = deposit(&payer, Some(&req), 11, true);
    let dl = &l.fields["delivery"];
    let (kem_ct, sealed) = (bytes(&dl["kemCt"]), bytes(&dl["sealedNote"]));
    // the incoming key of version 1, exported and imported
    let shown = payee.view_key_export(1, Some(1), &[], None, None).unwrap();
    let b = payee
        .view_key_export(1, Some(1), &[], None, Some(&shown.terms.check))
        .unwrap()
        .bytes
        .unwrap();
    let named = ViewKeyNamed {
        ua: own_ua,
        chain_uid: CHAIN_UID,
        token: TOKEN,
        tier: 1,
        scope: 1,
        version: Some(1),
    };
    let rec = KemRecordPair {
        version: 1,
        kem_pk_hash: w.payment_kem_key(own_ua, 1, 1).unwrap().kem_pk_hash(),
    };
    let ZetherPoolViewHandle::Incoming(view) =
        zether_pool_view_import(&b, &named, &[rec]).unwrap().handle
    else {
        panic!("not an incoming handle");
    };
    let opened = view.open_delivery(1, 0, &l.leaf, &kem_ct, &sealed).unwrap();
    // a CREATOR deposit for another owner is passed (ZAP-0033, ZAP-0059; review cx-F-3)
    assert_eq!((opened.v, opened.label, opened.passed), (V, l.label, true));
    // the opening's `ρ` as the key's holder recovers it (the payer's draw: the same value the delivery carries)
    let a = req.a_k();
    let rho = payer.vectors_rho(2, l.nonce, &l.salt, &a).unwrap();
    let pool_id = zether_prover::pool::pool_id(&CHAIN_UID, &TOKEN);
    let mut pos = [0u8; 32];
    pos[..28].copy_from_slice(&pool_id[4..]);
    let nf = h2(tag::NF, &rho, &pos);
    let d = domain();
    let fields = json!({"label": hw(&l.label), "leafIndex": 0, "amount": V, "nullifier": hw(&nf),
        "validUntilBlock": 1_000_000, "proof": "0x"});
    let ctx = typed::ragequit(&d, &fields).unwrap().ctx.unwrap();
    let public = [l.leaf, small(0), l.label, small(V), nf, pool_id, ctx].concat();
    let srs = zether_pool::setup::Powers::test_insecure(16_384 + 3, 2, zether_pool::kat::SRS_SEED)
        .srs()
        .unwrap();
    let (pk, _, _) = zether_pool::keys::preprocess_id(&srs, 17).unwrap();
    let wit = RagequitWitBytes {
        a,
        rho,
        passed: true,
        ..Default::default()
    };
    let p = prove_ragequit_bytes(&pk, 17, &public, &wit).unwrap();
    assert_eq!(pool_verify_ragequit(keys(), 17, &public, &p), Ok(()));
    // the spend handle's own CREATOR ragequit of the same note: the same public words
    let (from, page) = (TreeState::empty(), l.leaf.to_vec());
    let pages = [&page[..]];
    let opening = NoteOpening::Delivery {
        version: 1,
        kem_ct: &kem_ct,
        sealed_note: &sealed,
    };
    let rq = payee
        .ragequit(
            keys(),
            &args(&d, &from, &pages, 0, opening, record(dep, &l), true),
            &RagequitShown {
                depositor: dep,
                value: V,
            },
        )
        .expect("the spend handle's CREATOR ragequit");
    assert_eq!(
        (rq.circuit_id, &rq.public),
        (17, &public),
        "the spend handle's CREATOR ragequit"
    );
    accepted(&rq);
}

/// A change note's ragequit from the live note's index: an own deposit withdrawn (its change at index 1, `ρ′` the
/// handle's change row), the change's head entry kept; the ragequit at index 1 proves the change's value with the
/// nullifier of index 1 (not the spent note's); the same entry named at index 0 refused.
#[test]
fn change_note_ragequit_from_the_live_index() {
    let w = wallet();
    let u = ua(&w, 0);
    let h = spend(&w, u);
    let l = deposit(&h, None, 12, false);
    let (d, from) = (domain(), TreeState::empty());
    let page = l.leaf.to_vec();
    let pages = [&page[..]];
    let (amount, fee) = (600, 5);
    let x = h
        .withdraw(
            keys(),
            &WithdrawArgs {
                domain: &d,
                creator: false,
                auditor_link: false,
                auditor: None,
                index: 0,
                from: &from,
                pages: &pages,
                path: None,
                opening: own(&l),
                association: None,
                payout: WithdrawPayout::Public { leg: 0 },
                recipient: small(0x4e1b),
                amount,
                relayer: small(0x4e1a),
                fee,
                valid_until_block: 1_000_000,
                payee: None,
            },
            None,
        )
        .unwrap();
    let change = V - amount - fee;
    let rho2 = h.vectors_rho_change(&x.out.nf, None).unwrap();
    let a0 = h.address(0, 0).unwrap();
    let (entry, leaf) = h
        .vectors_keep(POOL_MARK_HEAD, 1, change, &l.label, &rho2, false, 0, &a0)
        .unwrap();
    assert_eq!(leaf, x.out.change_leaf);
    let page2 = [l.leaf, leaf].concat();
    let pages2 = [&page2[..]];
    let kept = NoteOpening::Kept {
        version: 0,
        entry: &entry,
    };
    let shown = RagequitShown {
        depositor: u,
        value: change,
    };
    let rec = record(u, &l);
    let rq = h
        .ragequit(
            keys(),
            &args(&d, &from, &pages2, 1, kept, rec, false),
            &shown,
        )
        .unwrap();
    accepted(&rq);
    assert_eq!(&rq.public[..32], &leaf[..]);
    assert_eq!(rq.fields["leafIndex"], 1);
    assert_eq!(rq.fields["amount"], change);
    assert_ne!(
        &rq.public[4 * 32..5 * 32],
        &x.out.nf[..],
        "the live note's nullifier"
    );
    assert_eq!(
        h.ragequit(
            keys(),
            &args(&d, &from, &pages2, 0, kept, rec, false),
            &shown
        )
        .err(),
        Some(Error::Argument)
    );
}

/// Review cx-F-3, cx-F-4 (ZAP-0033, ZAP-0059, ARCH-POS-0031 ruling 11: "every note stays ragequittable by its
/// depositor"): under `CREATOR` the depositor's public deposit for another owner carries `passed = 1` (its `rightPair`
/// under `PASSED`, the payee's delivery opens it passed; a `LINEAGE` deposit for the same payee stays `PAIR`), the
/// payee's partial withdraw keeps the line on `ρ′ = hash2(RHO, ρ, 0)`, and the depositor alone proves the ragequit of the
/// root (its creator opening: the deposit's public fields and its creator memo) and of the payee's change (a head of the
/// line, owned by the payee); both proofs accepted, nothing of the payee's used. The same openings prove no withdraw
/// (withdraw's ownership checks unchanged).
#[test]
fn creator_line_passed_and_the_depositors_ragequit() {
    let w = wallet();
    let (dep, own_ua) = (ua(&w, 0), ua(&w, 1));
    let (payer, payee) = (spend(&w, dep), spend(&w, own_ua));
    let req = request(&w);
    let a_k = req.a_k();
    let lin = deposit(&payer, Some(&req), 13, false);
    let rho_l = payer.vectors_rho(2, 13, &lin.salt, &a_k).unwrap();
    assert_eq!(
        bytes(&lin.fields["rightPair"]),
        h2(tag::PAIR, &a_k, &rho_l).to_vec(),
        "LINEAGE: PAIR"
    );
    let l = deposit(&payer, Some(&req), 14, true);
    let rho = payer.vectors_rho(2, 14, &l.salt, &a_k).unwrap();
    assert_eq!(
        bytes(&l.fields["rightPair"]),
        h2(tag::PASSED, &a_k, &rho).to_vec(),
        "CREATOR for another owner: PASSED"
    );
    let dl = &l.fields["delivery"];
    let (kem_ct, sealed, memo) = (
        bytes(&dl["kemCt"]),
        bytes(&dl["sealedNote"]),
        bytes(&dl["creatorMemo"]),
    );
    let opened = payee
        .open_delivery(1, 0, &l.leaf, &kem_ct, &sealed)
        .unwrap();
    assert!(opened.passed, "the payee's delivery opens passed");
    // the payer's resend rebuilds the same passed note from the seed (ZAP-0076)
    let registered = w.payment_kem_key(own_ua, 1, 1).unwrap().kem_pk_hash();
    let rq_json = spend(&w, own_ua).issue_request(1, 1, &registered).unwrap();
    let leaves = [l.leaf];
    let pp = PoolPages {
        start: 0,
        leaves: &leaves,
        next_index: 1,
        deliveries: &[],
    };
    let from = ResendFrom::Deposit {
        v: V,
        source: 2,
        nonce: 14,
        salt: l.salt,
    };
    let resent = payer.pool_resend(
        &rq_json,
        &hex::decode(
            rq_json["kemPkHash"]
                .as_str()
                .unwrap()
                .trim_start_matches("0x"),
        )
        .unwrap()
        .try_into()
        .unwrap(),
        &from,
        0,
        &pp,
        true,
    );
    assert!(resent.is_ok(), "the resend rebuilds the passed deposit");
    let (d, from) = (domain(), TreeState::empty());
    let page = l.leaf.to_vec();
    let pages = [&page[..]];
    let rec = record(dep, &l);
    let created = NoteOpening::Created {
        v: V,
        label: l.label,
        source: 2,
        nonce: 14,
        salt: l.salt,
        creator_memo: &memo,
    };
    // the depositor's ragequit of the root, from its own seed and the creator memo
    let rq = payer
        .ragequit(
            keys(),
            &args(&d, &from, &pages, 0, created, rec, true),
            &RagequitShown {
                depositor: dep,
                value: V,
            },
        )
        .expect("the depositor's ragequit of the root");
    assert_eq!(rq.circuit_id, 17);
    accepted(&rq);
    // re-review FR1-3: the same ragequit through the door's `created` opening
    vectors_pool_keys_test_string();
    let body = json!({"args": {"domain": domain_json(), "creator": true, "index": 0, "pages": [[hw(&l.leaf)]],
        "opening": {"created": {"v": V, "label": hw(&l.label), "source": 2, "nonce": 14, "salt": hw(&l.salt),
            "creatorMemo": hw(&memo)}},
        "record": {"depositor": hw(&dep), "source": 2, "nonce": 14}, "validUntilBlock": 1_000_000},
        "shown": {"depositor": hw(&dep), "value": V}});
    let o: Value = serde_json::from_str(
        &payer
            .pool_call(
                "poolRagequit",
                body.to_string().as_bytes(),
                &PoolHandles::default(),
            )
            .expect("the door's created opening"),
    )
    .unwrap();
    assert_eq!(
        (&o["circuitId"], &o["public"]),
        (&json!(17), &json!(hw(&rq.public))),
        "the door's created ragequit"
    );
    assert_eq!(
        pool_verify_ragequit(keys(), 17, &rq.public, &bytes(&o["fields"]["proof"])),
        Ok(())
    );
    // the payee's partial withdraw of the passed note
    let (amount, fee) = (400, 0);
    let wd = |h: &ZetherPoolSpend, opening, pages: &[&[u8]], index| {
        h.withdraw(
            keys(),
            &WithdrawArgs {
                domain: &d,
                creator: true,
                auditor_link: false,
                auditor: None,
                index,
                from: &from,
                pages,
                path: None,
                opening,
                association: None,
                payout: WithdrawPayout::Public { leg: 0 },
                recipient: small(0x4e1b),
                amount,
                relayer: small(0x4e1a),
                fee,
                valid_until_block: 1_000_000,
                payee: None,
            },
            None,
        )
    };
    assert_eq!(
        wd(&payer, created, &pages, 0).err(),
        Some(Error::Argument),
        "the creator opening proves no withdraw"
    );
    let delivered = NoteOpening::Delivery {
        version: 1,
        kem_ct: &kem_ct,
        sealed_note: &sealed,
    };
    let x = wd(&payee, delivered, &pages, 0).unwrap();
    let change = V - amount - fee;
    let rho2 = h2(tag::RHO, &rho, &[0; 32]);
    let (head, leaf) = payer
        .vectors_keep(POOL_MARK_HEAD, 1, change, &l.label, &rho2, true, 0, &a_k)
        .unwrap();
    assert_eq!(
        leaf, x.out.change_leaf,
        "the change stays on the passed line"
    );
    let page2 = [l.leaf, leaf].concat();
    let pages2 = [&page2[..]];
    let kept = NoteOpening::Kept {
        version: 0,
        entry: &head,
    };
    assert_eq!(
        wd(&payer, kept, &pages2, 1).err(),
        Some(Error::Argument),
        "a head owned by the payee proves no withdraw of the depositor"
    );
    // the depositor's ragequit of the payee's change, from its head of the line
    let rq = payer
        .ragequit(
            keys(),
            &args(&d, &from, &pages2, 1, kept, rec, true),
            &RagequitShown {
                depositor: dep,
                value: change,
            },
        )
        .expect("the depositor's ragequit of the payee's change");
    accepted(&rq);
    assert_eq!(&rq.public[..32], &leaf[..]);
}

/// Review E-6 (owner ruling 2026-12-16; ZAP-0053 "the `msig` authorizes a ragequit by its threshold", ZAP-0074): an
/// `msig` depositor's ragequit of its own public deposit. Each slot (a native member under the registry domain, a UA
/// member) signs the checked struct once the shown depositor and value equal the record's and the struct's; a shown
/// depositor or value other than those is refused before any signature (the slot's count stays 0); the slots combined
/// pass the registry's authorization check under the pool's purpose, as the single key's signature does, and not under
/// another purpose.
#[test]
fn msig_depositor_ragequit_by_threshold() {
    let w = wallet();
    let a = w.ua_key(0x0108, 0, 0).unwrap();
    let nat = w.native_key(Network::Evm, 0, None).unwrap();
    let mut members = vec![
        MsigMember {
            kind: 0x0001,
            id: native_id(&nat),
            weight: 1,
        },
        MsigMember {
            kind: 0x0108,
            id: ua(&w, 0),
            weight: 1,
        },
    ];
    members.sort_by_key(|m| m.id);
    let kd = MsigStructure {
        threshold: 2,
        members: members.clone(),
    }
    .key_data();
    let msig = derive_ua(0x0120, &kd, false).unwrap();
    let h = spend(&w, msig);
    let (d, from) = (domain(), TreeState::empty());
    let l = deposit(&h, None, 4, false);
    let page = l.leaf.to_vec();
    let pages = [&page[..]];
    let shown = RagequitShown {
        depositor: msig,
        value: V,
    };
    let rec = record(msig, &l);
    let rq = h
        .ragequit(
            keys(),
            &args(&d, &from, &pages, 0, own(&l), rec, false),
            &shown,
        )
        .unwrap();
    accepted(&rq);
    let reg = registry(CHAIN_UID, [0x11; 20]);
    // a ragequit has no custody record: the slot's attestation and members are not read
    let att = CustodyAttestation {
        msig,
        member: [0; 32],
        role: 0,
        record_digest: [0; 32],
        signature: vec![],
    };
    let index = |id: &Word| members.iter().position(|m| m.id == *id).unwrap() as u16;
    let mut sigs = Vec::new();
    for (who, key, id) in [
        ("native member", &nat as &dyn Signer, native_id(&nat)),
        ("UA member", &a as &dyn Signer, ua(&w, 0)),
    ] {
        let c = Counted::new(key);
        let slot = Slot::Member {
            index: index(&id),
            key: &c,
        };
        let by = DepositSigner::Msig {
            first: &kd,
            current: &|_, _| None,
            inner: &|_| None,
            slot: &slot,
            registry: Some(&reg),
            attestation: &att,
            members: &[],
        };
        for (name, s) in [
            (
                "another depositor shown",
                RagequitShown {
                    depositor: ua(&w, 0),
                    ..shown
                },
            ),
            (
                "another value shown",
                RagequitShown {
                    value: V - 1,
                    ..shown
                },
            ),
        ] {
            let r = sign_ragequit(&d, &rq.fields, &rec, &s, &by);
            assert_eq!(
                (r.err(), c.count()),
                (Some(Error::Argument), 0),
                "{who}: {name}"
            );
        }
        let r = sign_ragequit(&d, &rq.fields, &rec, &shown, &by);
        let Ok(DepositSignature::Member(m)) = r else {
            panic!("{who}: the msig slot not signed: {r:?}");
        };
        assert_eq!(c.count(), 1, "{who}");
        // re-review FR1-3: the door's `poolSignRagequit` by the slot, no attestation and no members (a ragequit has
        // no custody record); the shown terms still bite there
        let door = |value: u64| {
            let body = json!({"domain": domain_json(), "ragequit": rq.fields,
                "record": {"depositor": hw(&msig), "source": 2, "nonce": l.nonce},
                "shown": {"depositor": hw(&msig), "value": value},
                "by": {"msig": {"first": hw(&kd), "structures": [], "inner": [],
                    "slot": {"index": index(&id), "signer": 0},
                    "registry": {"generation": 1, "chainId": 22779, "registry": hw(&[0x11; 20]),
                        "chainUid": hw(&CHAIN_UID)}}}});
            let signers: [&dyn Signer; 1] = [&c];
            pool_call(
                "poolSignRagequit",
                body.to_string().as_bytes(),
                &PoolHandles {
                    signers: &signers,
                    ..PoolHandles::default()
                },
            )
        };
        assert_eq!(
            (door(V - 1).err(), c.count()),
            (Some(Error::Argument), 1),
            "{who}: the door, another value shown"
        );
        let o: Value =
            serde_json::from_str(&door(V).expect("the door's msig ragequit signature")).unwrap();
        assert!(
            o["member"].is_object(),
            "{who}: the door's member signature: {o}"
        );
        assert_eq!(c.count(), 2, "{who}: the door signed once");
        sigs.push(m);
    }
    let sig = msig_combine(&kd, &|_, _| None, &sigs).unwrap();
    let digest = typed::ragequit(&d, &rq.fields)
        .unwrap()
        .signed
        .unwrap()
        .digest()
        .unwrap();
    let a_ua = ua(&w, 0);
    let lookup = |id: Word| (id == a_ua).then(|| (0x0108u16, a.key_data()));
    let all = |_: Word, _: u16| true;
    let check = |p: &Word| {
        check_authorization(
            &kd,
            &msig,
            p,
            &digest,
            &sig.signature,
            &sig.members,
            &reg,
            &lookup,
            Some(&all),
        )
    };
    let pool = purpose_tag("zether-pool").unwrap();
    assert!(check(&pool).is_ok(), "{:?}", check(&pool));
    assert!(check(&purpose_tag("metatx").unwrap()).is_err());
}

/// T21 L82 (as `wallet_custody`'s): runs `op` on its own thread, paused (the `vectors` hook) where it holds its copy of a
/// store secret, before it uses the copy; `lock()` from a second thread meanwhile must not return (a bounded wait, no loop)
/// until `op` ended. `op`'s result.
fn lock_during<R: Send>(what: &str, w: &Wallet, op: impl FnOnce() -> R + Send) -> R {
    use std::sync::mpsc;
    let (in_tx, in_rx) = mpsc::channel();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let (locked_tx, locked_rx) = mpsc::channel();
    std::thread::scope(|s| {
        let a = s.spawn(move || {
            scaas_ua::wallet::vectors_pause_after_copy(move || {
                in_tx.send(()).unwrap();
                go_rx.recv().unwrap();
            });
            op()
        });
        in_rx.recv().expect("the operation reached no leased copy");
        let locker = s.spawn(move || {
            w.lock();
            locked_tx.send(()).unwrap();
        });
        // read, not asserted here: a failed assert inside the scope would leave `op` waiting for `go` forever
        let early = locked_rx
            .recv_timeout(std::time::Duration::from_millis(500))
            .is_ok();
        go_tx.send(()).unwrap();
        let r = a.join().unwrap();
        locker.join().unwrap();
        assert!(
            !early,
            "lock() returned while the operation used its copy: {what}"
        );
        r
    })
}

/// Review cx-F-6 (CLI-UAL-0009; T21 L82, owner 2026-11-16): `lock()` while the pool's ragequit, withdraw and delivery
/// open hold their copies of the seed's secrets (`ask`, `nk`, `ρ`, the opened note) waits for each; each result is whole
/// (the ragequit's proof verifies, the withdrawal is built, the note opens to its value); after `lock()` the next call is
/// `KeyRevoked`. One wallet per call: `lock()` is the wallet's.
#[test]
fn lock_waits_for_the_pools_leased_secrets() {
    let (d, from) = (domain(), TreeState::empty());
    // the ragequit
    let w = wallet();
    let u = ua(&w, 0);
    let h = spend(&w, u);
    let l = deposit(&h, None, 13, false);
    let page = l.leaf.to_vec();
    let pages = [&page[..]];
    let shown = RagequitShown {
        depositor: u,
        value: V,
    };
    let a = args(&d, &from, &pages, 0, own(&l), record(u, &l), false);
    let rq = lock_during("ragequit", &w, || h.ragequit(keys(), &a, &shown)).unwrap();
    accepted(&rq);
    assert_eq!(
        h.ragequit(keys(), &a, &shown).err(),
        Some(Error::KeyRevoked),
        "ragequit after lock()"
    );
    // the withdraw
    let w = wallet();
    let u = ua(&w, 0);
    let h = spend(&w, u);
    let l = deposit(&h, None, 14, false);
    let page = l.leaf.to_vec();
    let pages = [&page[..]];
    let wa = WithdrawArgs {
        domain: &d,
        creator: false,
        auditor_link: false,
        auditor: None,
        index: 0,
        from: &from,
        pages: &pages,
        path: None,
        opening: own(&l),
        association: None,
        payout: WithdrawPayout::Public { leg: 0 },
        recipient: small(0x4e1b),
        amount: 600,
        relayer: small(0x4e1a),
        fee: 5,
        valid_until_block: 1_000_000,
        payee: None,
    };
    let x = lock_during("withdraw", &w, || h.withdraw(keys(), &wa, None));
    assert!(x.is_ok(), "the withdrawal whole: {:?}", x.err());
    assert_eq!(
        h.withdraw(keys(), &wa, None).err(),
        Some(Error::KeyRevoked),
        "withdraw after lock()"
    );
    // the delivery open
    let w = wallet();
    let req = request(&w);
    let (payer, payee) = (spend(&w, ua(&w, 0)), spend(&w, ua(&w, 1)));
    let l = deposit(&payer, Some(&req), 15, false);
    let dl = &l.fields["delivery"];
    let (kem_ct, sealed) = (bytes(&dl["kemCt"]), bytes(&dl["sealedNote"]));
    let o = lock_during("delivery open", &w, || {
        payee.open_delivery(1, 0, &l.leaf, &kem_ct, &sealed)
    })
    .unwrap();
    assert_eq!(o.v, V);
    assert_eq!(
        payee.open_delivery(1, 0, &l.leaf, &kem_ct, &sealed).err(),
        Some(Error::KeyRevoked),
        "delivery open after lock()"
    );
}

// Re-review FR1-1 (= RR1-3; CLI-UAL-0009, T21 L82): every other spend-handle call that copies a store secret out of its
// guard holds the lease to the copy's last use; `lock()` waits for each and each result is whole. One test per call, one
// wallet each; the hidden deposit's is `zether_pool_deposit_hidden`'s.

/// The public deposit's `ρ`.
#[test]
fn lock_waits_deposit_public() {
    let w = wallet();
    let h = spend(&w, ua(&w, 0));
    let d = lock_during("deposit_public", &w, || {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            deposit(&h, None, 21, false)
        }))
    });
    assert!(d.is_ok(), "the deposit whole");
}

/// `seal_delivery`'s `ρ`.
#[test]
fn lock_waits_seal_delivery() {
    let w = wallet();
    let req = request(&w);
    let h = spend(&w, ua(&w, 0));
    let s = lock_during("seal_delivery", &w, || {
        h.seal_delivery(&req, V, &small(7), false, 2, 22, false)
    });
    // re-review RR2-3 (ZAP-0074, T21 L82): the returned seal holds its public outputs only, no `ρ` past the lease (a
    // field this pattern does not name fails to compile)
    let scaas_ua::wallet::SealedDelivery {
        delivery: _,
        leaf: _,
        salt: _,
    } = s.expect("the sealed delivery whole");
}

/// A creator memo's key (the dummy's, under `CREATOR`).
#[test]
fn lock_waits_creator_memo() {
    let w = wallet();
    let h = spend(&w, ua(&w, 0));
    let m = lock_during("creator memo", &w, || h.dummy_delivery(&small(9), true));
    assert!(m.is_ok(), "the dummy whole: {:?}", m.err());
}

/// A payee's request, a public deposit to it (nonce 23), the pages of its leaf and the payee's delivery record.
struct Paid {
    rq: Value,
    registered: Word,
    l: Landed,
    code: Vec<u8>,
}
fn paid(w: &Wallet) -> Paid {
    let req = request(w);
    let l = deposit(&spend(w, ua(w, 0)), Some(&req), 23, false);
    let registered = w.payment_kem_key(ua(w, 1), 1, 1).unwrap().kem_pk_hash();
    let rq = spend(w, ua(w, 1)).issue_request(1, 1, &registered).unwrap();
    let dl = &l.fields["delivery"];
    let code = [
        &[0x00, 0x01][..],
        &bytes(&dl["kemCt"]),
        &bytes(&dl["sealedNote"]),
    ]
    .concat();
    Paid {
        rq,
        registered,
        l,
        code,
    }
}
fn resend_of(w: &Wallet, p: &Paid) -> scaas_ua::wallet::Result<scaas_ua::wallet::Resent> {
    let leaves = [p.l.leaf];
    let pp = PoolPages {
        start: 0,
        leaves: &leaves,
        next_index: 1,
        deliveries: &[],
    };
    let from = ResendFrom::Deposit {
        v: V,
        source: 2,
        nonce: 23,
        salt: p.l.salt,
    };
    spend(w, ua(w, 0)).pool_resend(&p.rq, &p.registered, &from, 0, &pp, false)
}

/// The resend's `ρ`.
#[test]
fn lock_waits_resend() {
    let w = wallet();
    let p = paid(&w);
    let r = lock_during("resend", &w, || resend_of(&w, &p));
    assert!(r.is_ok(), "the resend whole: {:?}", r.err());
}

/// `poolImport`'s `nk` (the nullifier).
#[test]
fn lock_waits_pool_import() {
    let w = wallet();
    let p = paid(&w);
    let resent = resend_of(&w, &p).unwrap();
    let leaves = [p.l.leaf];
    let pp = PoolPages {
        start: 0,
        leaves: &leaves,
        next_index: 1,
        deliveries: &[],
    };
    let payee = spend(&w, ua(&w, 1));
    let im = lock_during("poolImport", &w, || {
        payee.pool_import(&resent.resend, false, &pp, &[])
    });
    assert!(im.is_ok(), "the import whole: {:?}", im.err());
}

/// `poolScan`'s `nk` (the nullifier).
#[test]
fn lock_waits_pool_scan() {
    let w = wallet();
    let p = paid(&w);
    let leaves = [p.l.leaf];
    let recs = [scaas_ua::wallet::DeliveryRecord {
        leaf_index: 0,
        code: &p.code,
    }];
    let pp = PoolPages {
        start: 0,
        leaves: &leaves,
        next_index: 1,
        deliveries: &recs,
    };
    let payee = spend(&w, ua(&w, 1));
    let sc = lock_during("poolScan", &w, || payee.pool_scan(&[1], false, &pp, &[]));
    assert_eq!(sc.map(|o| o.notes.len()), Ok(1), "the scan whole");
}

/// `poolRecover`'s `fvkSeed`, held for the run.
#[test]
fn lock_waits_pool_recover() {
    let w = wallet();
    let p = paid(&w);
    let leaves = [p.l.leaf];
    let recs = [scaas_ua::wallet::DeliveryRecord {
        leaf_index: 0,
        code: &p.code,
    }];
    let input = scaas_ua::wallet::RecoverInput {
        creator: false,
        group: false,
        pages: PoolPages {
            start: 0,
            leaves: &leaves,
            next_index: 1,
            deliveries: &recs,
        },
        words: &[],
        delivery_first: None,
        delivery_count: None,
        deposits: &[],
        spends: &[],
        public_nonce_first: 0,
        public_nonces: 0,
        transfers: &[],
        credits: &[],
        zether_y: None,
        versions: &[1],
        entries: &[],
    };
    let payee = spend(&w, ua(&w, 1));
    let rc = lock_during("poolRecover", &w, || payee.pool_recover(&input, None));
    assert_eq!(rc.map(|o| o.lines.len()), Ok(1), "the recovery whole");
}

/// The view-key export's secret.
#[test]
fn lock_waits_view_key_export() {
    let w = wallet();
    let h = spend(&w, ua(&w, 0));
    let e = lock_during("view-key export", &w, || {
        h.view_key_export(1, Some(1), &[], None, None)
    });
    assert!(e.is_ok(), "the export whole: {:?}", e.err());
}

// Re-review RR2-2 (CLI-UAL-0009, T21 L82): the kept entries opened under the box key's guard (their `ρ`) are used after
// it, by the leaf's recheck and the outgoing name's leaf: leased like the calls above.

/// `poolKeptRead`'s opened entries.
#[test]
fn lock_waits_kept_read() {
    let w = wallet();
    let p = paid(&w);
    let payee = spend(&w, ua(&w, 1));
    let dl = &p.l.fields["delivery"];
    let o = payee
        .open_delivery(
            1,
            0,
            &p.l.leaf,
            &bytes(&dl["kemCt"]),
            &bytes(&dl["sealedNote"]),
        )
        .unwrap();
    let (entries, leaves) = ([o.entry], [p.l.leaf]);
    let r = lock_during("poolKeptRead", &w, || {
        payee.kept_read(&[0], &entries, 0, &leaves, Some(1))
    });
    assert_eq!(r.map(|k| k.notes.len()), Ok(1), "the read whole");
}

/// `poolOutgoingName`'s opened entry.
#[test]
fn lock_waits_outgoing_name() {
    let w = wallet();
    let req = request(&w);
    let h = spend(&w, ua(&w, 0));
    let d = domain();
    let args = PublicDepositArgs {
        domain: &d,
        denomination: V,
        payee: Some(&req),
        nonce: 32,
        valid_until_block: 1,
        creator: false,
        dummy: false,
    };
    let shown = DepositShown {
        amount: V,
        fee: 0,
        auditor: false,
        payee: Some(terms(&req)),
        group_terms: false,
        attesting: None,
    };
    let out = h
        .deposit_public(&args, &shown, None)
        .unwrap()
        .outgoing
        .unwrap();
    let n = lock_during("poolOutgoingName", &w, || h.outgoing_name(&out.entry));
    assert_eq!(n, Ok((out.label, out.leaf)), "the name whole");
}

/// Re-review RR2-1 (CLI-UAL-0009, T21 L82): a signer is caller code, so the public deposit calls it with no lease of the
/// wallet's store held. A signer that calls `lock()` on that wallet never waits on the deposit that called it; each call
/// returns within a bounded wait: `lock()` mid-sign, the deposit built and signed whole; `lock()` in `key_ref` (the
/// identity check), `KeyRevoked`, nothing built.
#[test]
fn a_signer_that_locks_the_wallet_does_not_deadlock() {
    struct Locking {
        w: std::sync::Arc<Wallet>,
        key: Box<dyn Signer>,
        in_key_ref: bool,
    }
    impl Signer for Locking {
        fn wallet_store(&self) -> Option<scaas_ua::wallet::StoreId> {
            self.key.wallet_store()
        }
        fn key_ref(&self) -> KeyRef {
            if self.in_key_ref {
                self.w.lock();
            }
            self.key.key_ref()
        }
        fn sign_request(&self, req: &SignRequest) -> scaas_ua::wallet::Result<Vec<u8>> {
            let s = self.key.sign_request(req);
            self.w.lock();
            s
        }
    }
    for in_key_ref in [false, true] {
        let w = std::sync::Arc::new(wallet());
        let key: Box<dyn Signer> = Box::new(w.ua_key(0x0108, 0, 0).unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        // not scoped: a deadlocked deposit must not hold the test at a join
        std::thread::spawn(move || {
            let h = spend(&w, ua(&w, 0));
            let by = Locking {
                w: w.clone(),
                key,
                in_key_ref,
            };
            let d = domain();
            let args = PublicDepositArgs {
                domain: &d,
                denomination: V,
                payee: None,
                nonce: 31,
                valid_until_block: 1,
                creator: false,
                dummy: false,
            };
            let shown = DepositShown {
                amount: V,
                fee: 0,
                auditor: false,
                payee: None,
                group_terms: false,
                attesting: None,
            };
            let r = h.deposit_public(&args, &shown, Some(&DepositSigner::Ua(&by)));
            let _ = tx.send(r.map(|p| p.signature.is_some()));
        });
        let r = rx
            .recv_timeout(std::time::Duration::from_secs(20))
            .unwrap_or_else(|_| {
                panic!("RR2-1: a signer's lock() waited on the deposit's lease (lock in key_ref: {in_key_ref})")
            });
        let want = if in_key_ref {
            Err(Error::KeyRevoked)
        } else {
            Ok(true)
        };
        assert_eq!(r, want, "lock in key_ref: {in_key_ref}");
    }
}

/// The label of a hidden deposit records a Zether UA (ZAP-0015): that UA's key signs its ragequit under
/// `PURPOSE_ZETHER_POOL`; another Zether key, a changed term and a public deposit by it are refused.
#[test]
fn zether_depositor_ragequit() {
    let w = wallet();
    let (key, other) = (
        w.zether_key(60, 0, 7).unwrap(),
        w.zether_key(60, 1, 7).unwrap(),
    );
    let label = zether_prover::pool::label(
        &CHAIN_UID,
        &TOKEN,
        &key.ua(),
        zether_prover::pool::DepositSource::Hidden,
        3,
    );
    let ragequit = json!({"label": hw(&label), "leafIndex": 5, "amount": V, "nullifier": hw(&small(9)),
        "validUntilBlock": 1_000_000, "proof": hw(&[1; 64])});
    let ask = |key, depositor: Word, value: u64| {
        let v = json!({"domain": domain_json(), "ragequit": ragequit,
            "record": {"depositor": hw(&depositor), "source": 1, "nonce": 3},
            "shown": {"depositor": hw(&depositor), "value": value}, "by": {"zether": {}}});
        let h = PoolHandles {
            zether: key,
            ..PoolHandles::default()
        };
        pool_call("poolSignRagequit", v.to_string().as_bytes(), &h)
    };
    let out: Value = serde_json::from_str(&ask(Some(&key), key.ua(), V).unwrap()).unwrap();
    let digest = typed::ragequit(&domain(), &ragequit)
        .unwrap()
        .signed
        .unwrap()
        .digest()
        .unwrap();
    let message = zether_prover::schnorr::ua_message::<zether_prover::curve::Bls12381>(
        &purpose_tag("zether-pool").unwrap(),
        &digest,
    );
    let y = zether_prover::curve::decode_point::<zether_prover::curve::Bls12381>(&key.y()).unwrap();
    let sig = bytes(&out["ua"]["signature"]);
    zether_prover::schnorr::verify::<zether_prover::curve::Bls12381>(&y, &message, &sig).unwrap();
    for (what, r) in [
        ("another key", ask(Some(&other), key.ua(), V)),
        ("another depositor", ask(Some(&key), other.ua(), V)),
        ("another value", ask(Some(&key), key.ua(), V + 1)),
        ("no key", ask(None, key.ua(), V)),
    ] {
        assert_eq!(r.err(), Some(Error::Argument), "{what}");
    }
    let shown = DepositShown {
        amount: V,
        fee: 0,
        auditor: false,
        payee: None,
        group_terms: false,
        attesting: None,
    };
    let args = PublicDepositArgs {
        domain: &domain(),
        denomination: V,
        payee: None,
        nonce: 0,
        valid_until_block: 1_000_000,
        creator: false,
        dummy: false,
    };
    let r = spend(&w, key.ua()).deposit_public(&args, &shown, Some(&DepositSigner::Zether(&key)));
    assert_eq!(r.err(), Some(Error::Argument), "a public deposit");
}
