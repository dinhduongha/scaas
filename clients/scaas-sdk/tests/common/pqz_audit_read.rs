// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ABS-0017: an auditor's read of one PQZ balance entry, over the token of `confidential_tax_sent.rs`: its taxed payments, and
//! transfers laid as `PqzCore` stores them. UNAUDITED.
use super::*;
use scaas_rpc::{Class as Node, Policy};
use scaas_sdk::confidential::{
    PqzAuditEntry, PqzAuditLeg, PqzAuditPaid, PqzAuditRead, PqzAuditReadRequest, PqzAuditTax,
};
use scaas_ua::facade::pqz_ffi::opening::{self as op, Party, Role};
use scaas_ua::facade::pqz_ffi::pqzl::{enc_win, keygen};
use scaas_ua::facade::pqz_ffi::stmt::{DELTA, PK_BYTES, Q, S_AUD};
use scaas_ua::facade::pqz_pack::{pack, unpack, PKP, VP};
use std::sync::Arc;

type Pk = Box<[u8; PK_BYTES]>;

fn pk_of(class: Class, i: u32) -> Pk {
    let k = class.key(&wallet(), i, 1).0;
    k.into_boxed_slice().try_into().unwrap()
}

fn digits(n: u64) -> [u8; 16] {
    core::array::from_fn(|i| ((n >> (4 * i)) & 15) as u8)
}

/// The op blob's code of a transfer to `legs`, op 1 for one and op 7 for more, its auditor copies under `auditor`'s key.
fn transfer(class: Class, legs: &[(u32, u64)], auditor: Option<u32>) -> Vec<u8> {
    if class.opening() {
        return transfer_with_openings(class, legs[0], auditor);
    }
    let per = if auditor.is_some() { S_AUD } else { 4 };
    let (mut us, mut vs, mut last) = (vec![], vec![], vec![]);
    for (g, group) in legs.chunks(per).enumerate() {
        let mut to: Vec<(Pk, u8, u64)> = vec![];
        for (j, (i, n)) in group.iter().enumerate() {
            to.push((pk_of(class, *i), 0, *n));
            to.extend(auditor.map(|a| (pk_of(class, a), j as u8, *n)));
        }
        let pks: Vec<&[u8; PK_BYTES]> = to.iter().map(|t| &*t.0).collect();
        let win: Vec<u8> = to.iter().map(|t| t.1).collect();
        let msgs: Vec<[u8; 16]> = to.iter().map(|t| digits(t.2)).collect();
        let e = enc_win(&pks, Some(&win), &msgs, &[0x31 + g as u8; 32]).unwrap();
        us.extend(op::pack(&e.u[..]));
        for (k, (i, _)) in group.iter().enumerate() {
            let n = 1 + usize::from(auditor.is_some());
            for v in &e.vs[k * n..(k + 1) * n] {
                last = op::pack(&v[..]);
                vs.extend(&last);
            }
            vs.extend(ua(*i));
        }
    }
    let n = legs.len() + usize::from(auditor.is_some());
    let kv = [1u64.to_be_bytes().repeat(n), vec![n as u8]].concat();
    [&[0u8][..], &[0x5a; 16], &us, &vs, &last, &[0x0e; 32], &kv].concat()
}

fn transfer_with_openings(class: Class, (to, n): (u32, u64), auditor: Option<u32>) -> Vec<u8> {
    let (uid, tok) = (uid32(), a20(TOKEN));
    let (own, to_ua, w) = (keygen(&[0x46; 32]).unwrap(), ua(to), wallet());
    let (pk_t, kem_t) = (pk_of(class, to), class.key(&w, to, 1).1.unwrap());
    let a = auditor.map(|a| (pk_of(class, a), class.key(&w, a, 1).1.unwrap(), ua(a)));
    let pk_a = a.as_ref().map(|a| &*a.0);
    let s = op::enc_split(&own.pk, [2; 16], &to_ua, &pk_t, digits(n), pk_a, &[7; 32]);
    let s = s.unwrap().unwrap();
    let party = |ua, pk, kem_pk, v| Party {
        ua,
        key_version: 1,
        pk,
        kem_pk,
        v,
        opening: &[],
    };
    let c = op::Credit {
        chain_uid: &uid,
        token: &tok,
        u: &s.leg.u,
        to: party(&to_ua, &pk_t, &kem_t, &s.leg.vs[0]),
        auditor: a.as_ref().map(|a| party(&a.2, &a.0, &a.1, &s.leg.vs[1])),
    };
    let u = op::pack(&s.leg.u[..]);
    let mut b = [&[0u8][..], &[0x5a; 16], &u].concat();
    s.leg.vs.iter().for_each(|v| b.extend(op::pack(&v[..])));
    b.extend(to_ua);
    // the sender's own leg is no one's to read here
    b.extend(&u);
    b.extend(op::pack(&s.leg.vs[0][..]));
    b.extend(op::seal(Role::Recipient, &c, &c.to, &s.seed_leg).unwrap());
    if let Some(a) = &c.auditor {
        b.extend(op::seal(Role::Auditor, &c, a, &s.seed_leg).unwrap());
    }
    b.extend([0x0e; 32]);
    let n = 1 + usize::from(auditor.is_some());
    b.extend([1u64.to_be_bytes().repeat(n), vec![n as u8]].concat());
    b
}

/// `code` as the op blob of the buyer's entry at `n`, recorded in the auditor's `epoch`.
fn land_transfer(c: &Fake, n: u64, code: &[u8], epoch: u32) {
    let ptr = blobs(n)[0];
    // PFS-0003: `… ‖ kv ‖ fromUA ‖ be8(sendCounter) ‖ 1 ‖ n`, where there is a reader
    let (count, body) = code[1..].split_last().unwrap();
    let origin = [&ua(BUYER)[..], &n.to_be_bytes(), &[1]].concat();
    code_at(c, &ptr, &[body, &origin, &[*count]].concat());
    put(c, TOKEN, &at(9, &[entry_ref(n)]), &pad(&ptr));
    put(c, TOKEN, &at(26, &[entry_ref(n)]), &be(epoch.into()));
}

/// The registry's storage holds key `of`'s keys of version 1 in the class as `i`'s of `version`, proven.
fn stored(c: &Fake, class: Class, i: u32, of: u32, version: u64) {
    let scope = match class {
        SharedOpening => [0; 32],
        _ => pad(&a20(TOKEN)),
    };
    let base = match class {
        Registry => map(&ua(i), &be(2)),
        _ => map(&scope, &map(&ua(i), &be(20))),
    };
    let (pk, kem) = class.key(&wallet(), of, 1);
    let ptr = [0xe0 + i as u8 + 0x08 * (version as u8 - 1); 20];
    let mut record = pad(&ptr);
    (record[11], record[10]) = (1, 1);
    put(c, REGISTRY, &map(&be(version), &base), &record);
    code_at(c, &ptr, &pk);
    if let Some(kem) = kem {
        let ptr = [0xf0 + i as u8; 20];
        let base = map(&scope, &map(&ua(i), &be(23)));
        put(c, REGISTRY, &map(&be(version), &base), &pad(&ptr));
        code_at(c, &ptr, &kem);
    }
}

/// Slot 0 of an audited token of `class`: `auditorMode` REQUIRED.
fn audited(class: Class) -> W {
    let mut w = modes(class);
    w[31 - 21] = 2;
    w
}

/// Every party's key of version 1, and another one of version 2 of the auditor's: what the entries name is not its latest.
fn ready(c: &Fake, class: Class) {
    put(c, TOKEN, &root(), &audited(class));
    for i in [PAYEE, TAX, FEE, AUDITOR, OLD_AUDITOR] {
        stored(c, class, i, i, 1);
    }
    if !class.opening() {
        stored(c, class, AUDITOR, BUYER, 2);
    }
}

async fn audited_token(class: Class) -> World {
    let w = token(class, 9).await;
    ready(&w.nodes[0], class);
    w
}

fn q(w: &World, class: Class, auditor: u32, n: u64) -> PqzAuditReadRequest {
    PqzAuditReadRequest {
        auditor: signer(&w.seed, auditor),
        chain: "local".into(),
        token: TOKEN.into(),
        from_ua: hx(&ua(BUYER)),
        send_counter: n,
        accept_token_key_exposure: class == Own,
    }
}

async fn read(w: &World, r: &PqzAuditReadRequest) -> Result<PqzAuditRead, SdkError> {
    w.s.confidential().pqz_audit_read(r.clone()).await
}

fn legs(all: &[(u32, Option<u64>)]) -> Vec<PqzAuditLeg> {
    let leg = |(i, n): &(u32, Option<u64>)| PqzAuditLeg {
        to: PqzAuditPaid::Account { ua: hx(&ua(*i)) },
        amount: n.map(|n| n.to_string()),
        recipient_reads: None,
    };
    all.iter().map(leg).collect()
}

fn amounts(r: &PqzAuditRead) -> Vec<Option<&str>> {
    r.legs.iter().map(|l| l.amount.as_deref()).collect()
}

/// The payment with every part of one: a hidden fee, a reference, the auditor's copies.
const TAXED: Form = Form {
    n: 4,
    fee: 7,
    auditor: Auditor::Shared(2),
    seal: Some(SealTo::PayeeAndTaxAccount),
    ..PLAIN
};
/// An op 7: two amounts and two decoys.
const MANY: [(u32, u64); 4] = [(PAYEE, 300), (TAX, 0), (FEE, 17), (OLD_AUDITOR, 0)];

/// The entries of a token of `class`: op 1 of each auditor's epoch at 1 and 2, op 7 at 3 where the class has one, taxed at 4.
fn entries(c: &Fake, class: Class) -> PqzTaxSentPayment {
    let one = |i| transfer(class, &[(PAYEE, 0x1234_5678_9abc)], Some(i));
    land_transfer(c, 1, &one(AUDITOR), 2);
    land_transfer(c, 2, &one(OLD_AUDITOR), 1);
    if !class.opening() {
        land_transfer(c, 3, &transfer(class, &MANY, Some(AUDITOR)), 2);
    }
    land(c, class, &TAXED, &built(class, &TAXED))
}

/// How often the auditor's key was derived and used, and what was asked of the node before each.
#[cfg(feature = "test-hooks")]
#[derive(Clone, Default)]
struct Uses(Arc<std::sync::Mutex<Vec<(&'static str, usize)>>>);
#[cfg(feature = "test-hooks")]
impl Uses {
    fn of(w: &World) -> Uses {
        let u = Uses::default();
        let (all, c) = (u.0.clone(), w.nodes[0].clone());
        let hook = move |at: &'static str| {
            if at.starts_with("pqz_audit.") {
                let asked = c.lock().unwrap().requests.len();
                all.lock().unwrap().push((at, asked));
            }
        };
        scaas_sdk::user_profile::set_sdk_hook(&w.s, Arc::new(hook));
        u
    }
    fn take(&self) -> Vec<(&'static str, usize)> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

/// Each cell: the caller names a place, and the answer says what stands there, whose it is and what each leg moved.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_audit_read_opens_the_named_entry() {
    for class in [Registry, Own, Opening, SharedOpening] {
        let w = audited_token(class).await;
        let taxed = entries(&w.nodes[0], class);
        let got = read(&w, &q(&w, class, AUDITOR, 1)).await.unwrap();
        let one = PqzAuditRead {
            entry_ref: hx(&entry_ref(1)),
            from_ua: hx(&ua(BUYER)),
            send_counter: 1,
            entry: PqzAuditEntry::Single,
            auditor: hx(&ua(AUDITOR)),
            auditor_epoch: 2,
            key_version: 1,
            legs: legs(&[(PAYEE, Some(0x1234_5678_9abc))]),
            tax: None,
            key_exposure: got.key_exposure.clone(),
            block: got.block,
            block_hash: got.block_hash.clone(),
        };
        assert!(got == one, "{class:?}: op 1");
        let old = read(&w, &q(&w, class, OLD_AUDITOR, 2)).await.unwrap();
        assert_eq!(
            (&old.auditor, old.auditor_epoch),
            (&hx(&ua(OLD_AUDITOR)), 1)
        );
        assert!(old.legs == one.legs, "{class:?}: an earlier epoch's");
        if !class.opening() {
            let got = read(&w, &q(&w, class, AUDITOR, 3)).await.unwrap();
            assert_eq!(got.entry, PqzAuditEntry::Multi);
            let all = MANY.map(|(i, n)| (i, Some(n)));
            assert!(got.legs == legs(&all), "{class:?}: op 7, a decoy's 0");
        }
        let got = read(&w, &q(&w, class, AUDITOR, 4)).await.unwrap();
        assert_eq!(got.entry, PqzAuditEntry::Taxed);
        let all = [(PAYEE, Some(100)), (TAX, Some(10)), (FEE, Some(7))];
        let mut want = legs(&all);
        for l in &mut want {
            l.recipient_reads = class.opening().then_some(true);
        }
        assert!(got.legs == want, "{class:?}: a taxed payment");
        let tax = PqzAuditTax {
            tax_class: 1,
            payee: taxed.payee,
            tax_account: taxed.tax_account,
            fee_payee: taxed.fee_payee,
            pay_id: taxed.pay_id,
            reference: class.opening().then(|| InvoiceReference {
                salt: hx(&SALT),
                pay_no: hx(&pay_no(4)),
            }),
        };
        assert!(got.tax == Some(tax), "{class:?}: its public parts");
        assert_eq!(format!("{got:?}"), "PqzAuditRead");
    }
}

/// Every entry that is not this key's to read is refused with the key not used; the control reads.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_audit_read_refuses_before_the_key() {
    for class in [Registry, Opening] {
        let w = audited_token(class).await;
        let c = &w.nodes[0];
        entries(c, class);
        #[cfg(feature = "test-hooks")]
        let uses = Uses::of(&w);
        let refused = |why: &'static str, auditor: u32, n: u64, want: &'static str| {
            let r = q(&w, class, auditor, n);
            let w = &w;
            async move { assert_eq!(code(read(w, &r).await), want, "{class:?}: {why}") }
        };
        refused("the control", AUDITOR, 1, "Ok").await;
        refused("the control", AUDITOR, 4, "Ok").await;
        #[cfg(feature = "test-hooks")]
        assert_eq!(uses.take().len(), 4, "each read derives and uses once");

        refused("another auditor's", OLD_AUDITOR, 1, "Argument").await;
        refused("the token's present auditor", AUDITOR, 2, "Argument").await;
        refused("no auditor", PAYEE, 1, "Argument").await;
        refused("a taxed payment, another", OLD_AUDITOR, 4, "Argument").await;
        refused("no entry", AUDITOR, 7, "Argument").await;
        for n in [1, 4] {
            put(c, TOKEN, &root(), &modes(class));
            refused("mode NONE", AUDITOR, n, "Argument").await;
            put(c, TOKEN, &root(), &audited(class));
        }
        // the auditor off
        land_transfer(c, 5, &transfer(class, &[(PAYEE, 5)], None), 2);
        refused("no copy", AUDITOR, 5, "Argument").await;
        let off = Form { n: 6, ..PLAIN };
        land(c, class, &off, &built(class, &off));
        refused("a taxed payment without one", AUDITOR, 6, "Argument").await;
        // an epoch the token has not reached, a word above the layout's, one of the list's line
        for meta in [be(3), be(1 << 48), be(2 | 1 << 40)] {
            put(c, TOKEN, &at(26, &[entry_ref(1)]), &meta);
            refused("the entry's word", AUDITOR, 1, "Argument").await;
        }
        put(c, TOKEN, &at(26, &[entry_ref(1)]), &be(2));
        let listed = Form {
            n: 6,
            auditor: Auditor::Listed,
            ..PLAIN
        };
        land(c, class, &listed, &built(class, &listed));
        refused("the token's list", AUDITOR, 6, "Argument").await;
        // the factory's record of the token
        let was = {
            let mut c = c.lock().unwrap();
            let key = |(who, _): &&(String, String)| who == FACTORY;
            let all: Vec<_> = c.storage.keys().filter(key).cloned().collect();
            all.into_iter()
                .map(|k| (k.clone(), c.storage.remove(&k).unwrap()))
                .collect::<Vec<_>>()
        };
        assert!(!was.is_empty());
        refused("not catalogued", AUDITOR, 1, "TokenUncatalogued").await;
        c.lock().unwrap().storage.extend(was);
        #[cfg(feature = "test-hooks")]
        assert_eq!(uses.take(), [], "{class:?}: no key of the auditor's");

        // the record at the blob's version is another key's, or withheld
        stored(c, class, AUDITOR, FEE, 1);
        refused("another key registered", AUDITOR, 1, "LegKeyMismatch").await;
        refused("another key registered", AUDITOR, 4, "LegKeyMismatch").await;
        code_at(c, &[0xe0 + AUDITOR as u8; 20], &[]);
        refused("a key withheld", AUDITOR, 1, "LegKeyMismatch").await;
        #[cfg(feature = "test-hooks")]
        {
            let all = uses.take();
            assert!(all.iter().all(|u| u.0 == "pqz_audit.key"), "never used");
            assert_eq!(all.len(), 3);
        }
        stored(c, class, AUDITOR, AUDITOR, 1);
        refused("the control", AUDITOR, 1, "Ok").await;
    }
}

/// Moves the copy at byte `at` of entry `n`'s first blob off every amount: `16 * DELTA` on its last lane adds 16 to the top digit,
/// so an amount becomes a number over 64 bits. A copy of another key's in its place would not do: it decrypts to random digits, which
/// now and then are an amount.
fn unreadable(c: &Fake, n: u64, at: usize) {
    let mut c = c.lock().unwrap();
    let code = c.code.get_mut(&hx(&blobs(n)[0])).unwrap();
    let of = 2 + 2 * at..2 + 2 * (at + VP);
    let mut v = unpack(&unhex(&code[of.clone()])).unwrap();
    let last = v.last_chunk_mut::<8>().unwrap();
    let moved = (u64::from_be_bytes(*last) + 16 * DELTA.unsigned_abs()) % Q;
    *last = moved.to_be_bytes();
    code.replace_range(of, &hx(&pack(&v).unwrap())[2..]);
}

/// A copy that does not open is reported at its place, never a 0, and the others are returned.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_audit_read_unreadable_is_reported() {
    for class in [Registry, Own, Opening] {
        let w = audited_token(class).await;
        let c = &w.nodes[0];
        entries(c, class);
        // a taxed payment's copy of the tax: `salt ‖ P(u) ‖ (P(v) ‖ P(v_a) ‖ UA) ‖ P(v) ‖ P(v_a)`
        let head = 1 + 16 + PKP;
        unreadable(c, 4, head + 2 * VP + 32 + VP);
        let got = read(&w, &q(&w, class, AUDITOR, 4)).await.unwrap();
        // one check for an opening token's group: unreadable as a whole; the fee blob is another
        let want = match class.opening() {
            true => [None, None, Some("7")],
            false => [Some("100"), None, Some("7")],
        };
        assert_eq!(amounts(&got), want, "{class:?}");
        assert!(got.tax.unwrap().reference.is_none());
        // a transfer's, after the recipient's leg
        if class.opening() {
            unreadable(c, 1, head + VP);
            let got = read(&w, &q(&w, class, AUDITOR, 1)).await.unwrap();
            assert_eq!(amounts(&got), [None]);
        } else {
            let groups = MANY.len().div_ceil(S_AUD);
            let first = 1 + 16 + groups * PKP;
            unreadable(c, 3, first + VP);
            let got = read(&w, &q(&w, class, AUDITOR, 3)).await.unwrap();
            let want = [None, Some("0"), Some("17"), Some("0")];
            assert_eq!(amounts(&got), want, "{class:?}");
        }
    }
}

/// What was asked says nothing of what opened or of who asks, and nothing is asked once a reader runs.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_audit_read_same_requests() {
    for (class, n) in [(Registry, 3), (Registry, 4), (Opening, 1), (Opening, 4)] {
        let w = audited_token(class).await;
        let c = &w.nodes[0];
        entries(c, class);
        #[cfg(feature = "test-hooks")]
        let uses = Uses::of(&w);
        read(&w, &q(&w, class, AUDITOR, n)).await.unwrap();
        asked(c);
        read(&w, &q(&w, class, AUDITOR, n)).await.unwrap();
        #[cfg(feature = "test-hooks")]
        {
            let (all, total) = (uses.take(), c.lock().unwrap().requests.len());
            assert_eq!(all[2..], ["key", "open"].map(|k| (at_point(k), total)));
        }
        let whole = asked(c);
        assert!(whole.len() > 12);
        // not this key's entry
        assert_eq!(code(read(&w, &q(&w, class, PAYEE, n)).await), "Argument");
        assert!(asked(c) == whole, "{class:?}: refused");
        // the registered key is another's
        stored(c, class, AUDITOR, FEE, 1);
        let r = q(&w, class, AUDITOR, n);
        assert_eq!(code(read(&w, &r).await), "LegKeyMismatch");
        assert!(asked(c) == whole, "{class:?}: refused at the key");
        stored(c, class, AUDITOR, AUDITOR, 1);
        // the auditor's copy of the first leg does not open
        let groups = match n {
            3 => MANY.len().div_ceil(S_AUD),
            _ => 1,
        };
        unreadable(c, n, 1 + 16 + groups * PKP + VP);
        let got = read(&w, &r).await.unwrap();
        assert_eq!(
            got.legs[0].amount, None,
            "{class:?} {n}: an unreadable copy"
        );
        assert!(asked(c) == whole, "{class:?}: an unreadable copy");
    }
}

#[cfg(feature = "test-hooks")]
fn at_point(k: &str) -> &'static str {
    match k {
        "key" => "pqz_audit.key",
        _ => "pqz_audit.open",
    }
}

/// Every word is the final block's and a storage word or code, never a view's: an entry that landed after it is not there yet. A
/// discovered node serves it under the majority option alone.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_audit_read_final_block_only() {
    let w = audited_token(Registry).await;
    let c = &w.nodes[0];
    entries(c, Registry);
    let last = c.lock().unwrap().finalized;
    let slot = hx(&at(9, &[entry_ref(1)]));
    let early: Vec<String> = (last..last + 2).map(fake_chain::hash_of).collect();
    {
        let mut c = c.lock().unwrap();
        c.head = last + 3;
        // the entry's pointer is on chain from `last + 2` on
        c.on_rpc = Some(Arc::new(move |_, r| {
            let p = &r["params"];
            let hidden = r["method"] == "eth_getStorageAt"
                && p[1] == slot.as_str()
                && early.iter().any(|h| p[2]["blockHash"] == h.as_str());
            hidden.then(|| json!({"result": hx(&[0; 32])}))
        }));
    }
    asked(c);
    let r = q(&w, Registry, AUDITOR, 1);
    assert_eq!(code(read(&w, &r).await), "Argument", "not final");
    c.lock().unwrap().finalized = last + 2;
    assert_eq!(read(&w, &r).await.unwrap().block, last + 2);
    let mut pinned = 0;
    for (method, params) in asked(c) {
        let at = match method.as_str() {
            "eth_getStorageAt" => &params[2],
            "eth_getCode" => &params[1],
            "eth_call" => {
                // `holderOf`, an address, is the one view asked
                assert_eq!(params[0]["to"], REGISTRY);
                &params[1]
            }
            _ => continue,
        };
        let of = [last, last + 2].map(fake_chain::hash_of);
        assert!(of.iter().any(|h| at["blockHash"] == h.as_str()));
        pinned += 1;
    }
    assert!(pinned > 15);
    for (n, policy) in [
        (1, Policy::Failover),
        (3, Policy::Failover),
        (3, Policy::StrictMajority),
    ] {
        let w = world(n, Node::Discovered, policy).await;
        let r = q(&w, Registry, AUDITOR, 1);
        assert_eq!(code(read(&w, &r).await), "NoTrustedEndpoint");
    }
}

/// The caller hands a place and its own key's name: no blob, ciphertext or storage word, and nothing of what stands there.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_audit_read_takes_no_words() {
    let w = one_node().await;
    let v = serde_json::to_value(q(&w, Registry, AUDITOR, 1)).unwrap();
    let mut names: Vec<&String> = v.as_object().unwrap().keys().collect();
    names.sort();
    let want = [
        "accept_token_key_exposure",
        "auditor",
        "chain",
        "from_ua",
        "send_counter",
        "token",
    ];
    assert_eq!(names, want);
    for more in ["leg", "kind", "blob", "entry_ptr"] {
        let mut v = v.clone();
        v[more] = json!(0);
        assert!(serde_json::from_value::<PqzAuditReadRequest>(v).is_err());
    }
}

/// A token with its own key and no opening: refused by name without the caller's acceptance, the key not derived; with it the entry
/// reads and the answer says the exposure. On a token of another class it changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_audit_read_own_key_needs_the_acceptance() {
    for class in [Own, Registry, Opening] {
        let w = audited_token(class).await;
        entries(&w.nodes[0], class);
        #[cfg(feature = "test-hooks")]
        let uses = Uses::of(&w);
        for n in [1, 4] {
            let ask = |accept| PqzAuditReadRequest {
                accept_token_key_exposure: accept,
                ..q(&w, class, AUDITOR, n)
            };
            let without = read(&w, &ask(false)).await;
            if class == Own {
                assert_eq!(code(without), "TokenKeyExposureNotAccepted");
                #[cfg(feature = "test-hooks")]
                assert_eq!(uses.take(), [], "not derived");
                let got = read(&w, &ask(true)).await.unwrap();
                assert!(got.legs.iter().all(|l| l.amount.is_some()));
                let said = got.key_exposure.unwrap();
                assert!(said.contains("verifier can recover"), "{said}");
                #[cfg(feature = "test-hooks")]
                uses.take();
            } else {
                let without = without.unwrap();
                assert!(without.key_exposure.is_none());
                assert!(read(&w, &ask(true)).await.unwrap() == without);
            }
        }
    }
}
