// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 19 (PQP-0112, PQP-0036, PQP-0009; P-6, P-7): the auditor's link record is taken by the nullifier key the
//! pages name, its packed words read back; a pool payout is read from the pages alone (no `nf`, no log), and one of another
//! auditor epoch is refused before the key; the process's first pool verification runs the self-test itself. The proof before
//! the key: tests/no_oracle.rs. UNAUDITED.
// a build without a pool has no link and no payout (`PqzSetMismatch`)
#![cfg(not(feature = "pqz-set-n2816-kmax65536"))]
#[path = "support/pool_link.rs"]
mod pool_link;
#[cfg(feature = "vectors")]
#[path = "support/pool_sink.rs"]
mod pool_sink;
#[cfg(feature = "vectors")]
#[path = "support/pool_sink_credit.rs"]
mod pool_sink_credit;
mod pqz_chain;
use pool_link::{auditor, mode_word, nf_key, Page, Spender, AUD, DOMAIN, NO, VERSION};
use pqz_chain::{hx, merge, pool_record_slot, slot, Chain, REG, TOKEN, UID};
use scaas_ua::facade::pqz::{enc, PqzKey};
use scaas_ua::facade::pqz_path::pool_entry_ref;
#[cfg(feature = "vectors")]
use scaas_ua::pqz3k::Refused;
use scaas_ua::wallet::{Error, Wallet};
use serde_json::{json, Value};

/// Every word of the record is read as the contract packs it, under the key of the pages; one changed word refuses, the key
/// unused.
#[test]
fn link_located_by_nullifier_key() {
    let s = Spender::new();
    let k = auditor(&s.w, AUD, VERSION);
    let rec = s.withdraw();
    let b = s.link(&rec, &k.pk(), 0xAB);
    let page = Page::of(&rec, &b, true);
    assert_eq!(page.key, nf_key(&rec.nullifier));
    let no = |what: &str, f: &dyn Fn(&mut Page)| {
        let mut p = page.clone();
        f(&mut p);
        assert_eq!(
            k.pool_link_read(&AUD, &p.view(&s.t), &DOMAIN, &b.op, &b.proof),
            Err(Error::Argument),
            "{what}"
        );
    };
    no("reads not agreed", &|p| p.agreed = false);
    no("another nullifier key", &|p| p.key[0] ^= 1);
    no("another mapping's slot", &|p| {
        p.slot = pool_record_slot(&p.key, 129)
    });
    no("another linkCommit", &|p| p.words[0][31] ^= 1);
    no("another pointer in the record", &|p| p.words[2][31] ^= 1);
    no("a code of another pointer", &|p| p.pointer[0] ^= 1);
    no("a code without its STOP", &|p| p.code[0] = 1);
    no("a longer code", &|p| p.code.push(0));
    no("not landed", &|p| p.words[3][31] = 0);
    no("another key version", &|p| p.words[3][30] ^= 1);
    no("a byte above the record's fields", &|p| p.words[3][18] = 1);
    no("a PRECOMPILE token's mode", &|p| {
        p.auditor.mode = mode_word(1, false)
    });
    no("an epoch the token has not reached", &|p| p.words[2][3] = 2);
    // the current auditor is this one, the record's epoch another's
    no("a past epoch's record at the current slot", &|p| {
        p.auditor.mode = mode_word(2, true)
    });
    no("the past epoch's own auditor", &|p| {
        p.auditor.mode = mode_word(2, true);
        p.auditor.ua_slot = pool_link::past_auditor_slot(1);
        p.auditor.ua = [0xAE; 32];
    });
    assert_eq!(k.secret_loads(), 0, "the key unused");
    // feeL is packed between the two and read past
    let mut p = page.clone();
    p.words[2][11] ^= 0xff;
    assert_eq!(
        k.pool_link_read(&AUD, &p.view(&s.t), &DOMAIN, &b.op, &b.proof),
        Ok(NO),
        "control: feeL alone changed"
    );
    // PFS-0031: the verdict's epoch stands above the key version, whatever it is
    let mut p = page.clone();
    p.words[3][19..23].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        k.pool_link_read(&AUD, &p.view(&s.t), &DOMAIN, &b.op, &b.proof),
        Ok(NO),
        "control: another verifier epoch"
    );
    // a replaced auditor still reads the link of its own epoch
    let mut p = page.clone();
    p.auditor.mode = mode_word(2, true);
    p.auditor.ua_slot = pool_link::past_auditor_slot(1);
    assert_eq!(
        k.pool_link_read(&AUD, &p.view(&s.t), &DOMAIN, &b.op, &b.proof),
        Ok(NO),
        "control: a past epoch's auditor"
    );
    let other = auditor(&s.w, [0xAE; 32], VERSION);
    assert_eq!(
        other.pool_link_read(&AUD, &page.view(&s.t), &DOMAIN, &b.op, &b.proof),
        Err(Error::Argument),
        "another holder's handle"
    );
    assert_eq!(other.secret_loads(), 0);
}

/// PFS-0031: a link's record holds the hash of its proof, and none on an `OFFCHAIN` token is no landed link; the statement's hash
/// is told without the key, over the body of the read; and two proofs of one statement by the shipped prover have two hashes.
#[test]
fn a_links_proof_hash_and_its_statement() {
    use scaas_ua::facade::pqz_pool::pqz_pool_link_statement;
    let s = Spender::new();
    let k = auditor(&s.w, AUD, VERSION);
    let rec = s.withdraw();
    let (b, again) = (s.link(&rec, &k.pk(), 0xAB), s.link(&rec, &k.pk(), 0xAB));
    assert_eq!((&b.stmt, &b.u, &b.v), (&again.stmt, &again.u, &again.v));
    let hash = scaas_ua::keccak256;
    assert_ne!(hash(&b.proof), hash(&again.proof));
    let mut page = Page::of(&rec, &b, true);
    let body = |p: &Page, op: &Value| {
        json!({"ua": hx(&AUD), "op": op, "proof": "0x00",
            "domain": {"contract": hx(&DOMAIN.contract), "chainId": DOMAIN.chain_id, "chainUid": hx(&DOMAIN.chain_uid)},
            "words": {"token": {"chainUid": hx(&s.t.chain_uid), "token": hx(&s.t.token), "set": s.t.set.name(),
                "hashMatrix": 0, "poolPsid": hx(&s.t.pool_psid)}, "nullifierKey": hx(&p.key), "slot": hx(&p.slot),
                "words": p.words.map(|w| hx(&w)), "pointer": hx(&p.pointer), "code": hx(&p.code), "readsAgreed": true,
                "auditor": {"mode": hx(&p.auditor.mode), "uaSlot": hx(&p.auditor.ua_slot), "ua": hx(&p.auditor.ua)}}})
        .to_string()
    };
    let told = |p: &Page, op: &Value| pqz_pool_link_statement(body(p, op).as_bytes(), &k);
    assert_eq!(told(&page, &b.op), Ok(hash(&b.stmt)));
    let mut op = b.op.clone();
    op["validUntilBlock"] = 901.into();
    assert!(told(&page, &op).is_ok_and(|h| h != hash(&b.stmt)));
    page.words[4] = [0; 32];
    assert_eq!(told(&page, &b.op), Err(Error::Argument));
    assert_eq!(
        k.pool_link_read(&AUD, &page.view(&s.t), &DOMAIN, &b.op, &b.proof),
        Err(Error::Argument)
    );
    assert_eq!(k.secret_loads(), 0, "the key unused");
}

/// The holders of a pool payout: the recipient, the auditor of epoch 0 and the one that replaced it, their key versions equal.
struct Payees {
    _w: Wallet,
    c: Chain,
    to: PqzKey,
    aud: [PqzKey; 2],
}
const TO: [u8; 32] = [0xB0; 32];
const AUDS: [[u8; 32]; 2] = [AUD, [0xAE; 32]];
const NF: [[u64; 8]; 2] = [[0x4E, 1, 2, 3, 4, 5, 6, 7], [0x4F, 1, 2, 3, 4, 5, 6, 7]];
const PAID: [u64; 2] = [4_300_000_000_000, 77];

/// Two payouts to `TO`, one per auditor epoch: their pointers.
fn payees() -> (Payees, [[u8; 20]; 2]) {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let w = Wallet::from_mnemonic(
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
        "",
    )
    .unwrap();
    let key = |i| w.pqz_key(i, 0).unwrap();
    let (to, aud) = (key(0), [key(1), key(2)]);
    let mut c = Chain::new();
    c.register(TO, &to.pk());
    c.register(AUDS[0], &aud[0].pk());
    c.register(AUDS[1], &aud[1].pk());
    c.auditor = Some(AUDS[0]);
    let mut at = [[0; 20]; 2];
    for i in 0..2 {
        let (u, vs) = enc(&[to.pk(), aud[i].pk()], &[PAID[i], PAID[i]]).unwrap();
        at[i] = c.put_payout(&NF[i], &TO, &[i as u8; 16], &u, &[&vs[0], &vs[1]], &[0, 0]);
    }
    c.replace_auditor(AUDS[1]);
    (Payees { _w: w, c, to, aud }, at)
}
fn call(k: &PqzKey, cmd: &str, v: &Value) -> Result<Value, Error> {
    k.call(cmd, v.to_string().as_bytes())
        .map(|s| serde_json::from_str(&s).unwrap())
}
fn key_uses() -> usize {
    #[cfg(feature = "vectors")]
    return scaas_ua::facade::pqz::vectors_key_uses();
    #[cfg(not(feature = "vectors"))]
    0
}
impl Payees {
    /// Payout `i`'s words for auditor `a`, the auditor words of epoch `at`.
    fn audit(&self, ptr: [u8; 20], i: usize, a: usize, at: u32) -> Value {
        merge(
            merge(
                self.c
                    .payout_entry(ptr, &nf_key(&NF[i]), i as u32, &AUDS[a]),
                self.c.payout_auditor(at, 0),
            ),
            json!({"ua": hx(&AUDS[a]), "leg": 0}),
        )
    }
}

/// An auditor that kept nothing reads a payout from the pages: the spend's nullifier key and record, the blob, the registry.
#[test]
fn fresh_auditor_reads_a_payout_from_the_pages() {
    let (w, at) = payees();
    for i in 0..2 {
        let v = w.audit(at[i], i, i, i as u32);
        for k in ["nullifier", "entryRef", "fromUA", "sendCounter"] {
            assert!(v.get(k).is_none(), "{k}");
        }
        assert_eq!(
            call(&w.aud[i], "auditRead", &v).unwrap()["amount"],
            PAID[i],
            "epoch {i}"
        );
    }
    let good = w.audit(at[1], 1, 1, 1);
    let before = key_uses();
    let no = |what: &str, x: Value| {
        assert_eq!(
            call(&w.aud[1], "auditRead", &merge(good.clone(), x)).err(),
            Some(Error::Argument),
            "{what}"
        );
    };
    no(
        "another nullifier key",
        json!({"nullifierKey": hx(&nf_key(&NF[0]))}),
    );
    no("another slot", json!({"spendSlot": hx(&slot(9))}));
    no(
        "a record without a blob",
        json!({"spendWord": hx(&[0; 32])}),
    );
    let mut public = [0; 32];
    public[7] = 1; // `w`, of a public withdraw
    no(
        "a public amount beside it",
        json!({"spendWord": hx(&public)}),
    );
    no("a sender's counter beside it", json!({"sendCounter": 0}));
    no("a sender beside it", json!({"fromUA": hx(&TO)}));
    no(
        "an entry epoch beside it",
        json!({"entryAuditorEpoch": hx(&[0; 32])}),
    );
    no(
        "an entryRef nothing checks",
        json!({"entryRef": hx(&[7; 32])}),
    );
    let mut half = good.clone();
    half.as_object_mut().unwrap().remove("spendSlot");
    assert_eq!(
        call(&w.aud[1], "auditRead", &half).err(),
        Some(Error::Argument),
        "no slot"
    );
    assert_eq!(key_uses(), before, "the key unused");
    // the recipient's handle finds its payout the same way (its disclosure, op 5), under the reference of the blob's nullifier
    let rx = merge(
        w.c.payout_entry(at[0], &nf_key(&NF[0]), 0, &TO),
        json!({"ua": hx(&TO), "leg": 0, "kind": "RECEIVER_X", "registry": hx(&REG),
            "entryRef": hx(&pool_entry_ref(&UID, &TOKEN, &NF[0]))}),
    );
    let other = merge(rx.clone(), json!({"entryRef": hx(&[7; 32])}));
    let e = call(&w.to, "proveDisclose", &other).err();
    assert_eq!(e, Some(Error::Argument), "another payment's reference");
    assert_eq!(
        call(&w.to, "proveDisclose", &rx).unwrap()["amount"],
        PAID[0]
    );
}

/// LS-1 (ARCH-POS-0013): the registry's key reads no payout of an `OFFCHAIN` token, whose ciphertexts no precompile admitted: by
/// the caller's word for the mode or by the token's own slot 0, for the auditor and for the recipient.
#[test]
fn offchain_payout_never_reaches_the_registry_key() {
    let (w, at) = payees();
    let read = w.audit(at[1], 1, 1, 1);
    let to = merge(
        w.c.payout_entry(at[0], &nf_key(&NF[0]), 0, &TO),
        json!({"ua": hx(&TO), "leg": 0, "kind": "RECEIVER_X", "registry": hx(&REG), "entryRef": hx(&[7; 32])}),
    );
    let disclose = merge(
        read.clone(),
        json!({"kind": "AUDITOR", "registry": hx(&REG), "entryRef": hx(&[7; 32])}),
    );
    let before = key_uses();
    let offchain = json!({"pqzVerifyMode": 1});
    let mut slot0 = history_word(&read["auditorMode"]);
    slot0[9] = 1;
    let slot0 = json!({"auditorMode": hx(&slot0)});
    for (what, k, cmd, v, x) in [
        (
            "auditRead, the mode",
            &w.aud[1],
            "auditRead",
            &read,
            &offchain,
        ),
        ("auditRead, slot 0", &w.aud[1], "auditRead", &read, &slot0),
        (
            "AUDITOR, the mode",
            &w.aud[1],
            "proveDisclose",
            &disclose,
            &offchain,
        ),
        (
            "AUDITOR, slot 0",
            &w.aud[1],
            "proveDisclose",
            &disclose,
            &slot0,
        ),
        (
            "RECEIVER_X, the mode",
            &w.to,
            "proveDisclose",
            &to,
            &offchain,
        ),
    ] {
        let got = call(k, cmd, &merge(v.clone(), x.clone())).err();
        assert_eq!(got, Some(Error::Argument), "{what}");
    }
    assert_eq!(key_uses(), before, "the key unused");
    let precompile = json!({"pqzVerifyMode": 0});
    let got = call(&w.aud[1], "auditRead", &merge(read, precompile)).unwrap();
    assert_eq!(got["amount"], PAID[1], "control: PRECOMPILE");
}
fn history_word(v: &Value) -> [u8; 32] {
    let b = hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap();
    b.try_into().unwrap()
}

/// Two auditors, one replacing the other, at equal key versions: a payout of the other's epoch is refused before the key.
#[test]
fn payout_of_another_epoch_skipped_before_the_key() {
    let (w, at) = payees();
    let before = key_uses();
    for (what, v, a) in [
        (
            "the new auditor, the old epoch's words",
            w.audit(at[0], 0, 1, 0),
            1,
        ),
        (
            "the new auditor, its own epoch's words",
            w.audit(at[0], 0, 1, 1),
            1,
        ),
        (
            "the replaced auditor, its own epoch's words",
            w.audit(at[1], 1, 0, 0),
            0,
        ),
    ] {
        assert_eq!(
            call(&w.aud[a], "auditRead", &v).err(),
            Some(Error::Argument),
            "{what}"
        );
    }
    assert_eq!(key_uses(), before, "the key unused");
    assert_eq!(
        call(&w.aud[1], "auditRead", &w.audit(at[1], 1, 1, 1)).unwrap()["amount"],
        PAID[1],
        "control: the own epoch's payout"
    );
}

/// The product's build of `pqz-ffi` never prepares its verifier on a first call: the facade does. A process of this test binary
/// whose first pool verification is the read itself.
#[test]
fn first_verification_in_a_fresh_process_succeeds() {
    const NAME: &str = "first_verification_in_a_fresh_process_succeeds";
    if std::env::var_os("POOL_LINK_FRESH_CHILD").is_none() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--test-threads", "1"])
            .env("POOL_LINK_FRESH_CHILD", "1")
            .output()
            .unwrap();
        let so = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && so.contains("1 passed"),
            "the fresh process: {so}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    let s = Spender::new();
    let k = auditor(&s.w, AUD, VERSION);
    let rec = s.withdraw();
    let b = s.link(&rec, &k.pk(), 0xAB);
    let page = Page::of(&rec, &b, true);
    assert_eq!(
        k.pool_link_read(&AUD, &page.view(&s.t), &DOMAIN, &b.op, &b.proof),
        Ok(NO)
    );
}

/// P-6 (PQP-0020): the auditor's read of a hidden deposit's sink credit on an opening token, from its own opening `O_a`.
#[cfg(feature = "vectors")]
mod sink {
    use super::pool_sink::{pk_pool, sink};
    use super::pool_sink_credit::{array, word, Sink, AMOUNT};
    use super::*;
    use pqz_ffi::opening::{self as op, Role};
    use pqz_ffi::stmt::{DELTA, Q};
    use scaas_ua::pqz3k::{PqzKeyHandle, LAYOUT, NOT_CHECKED};

    fn key() -> (Wallet, PqzKeyHandle) {
        scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
        let words = "legal winner thank year wave sausage worth useful legal winner thank yellow";
        let w = Wallet::from_mnemonic(words, "").unwrap();
        let k = auditor(&w, AUD, VERSION);
        (w, k)
    }
    /// One more unit in the first digit of `v` (the fixture's is 4).
    fn moved(v: &[u8; 128]) -> [u8; 128] {
        let mut v = *v;
        let x = u64::from_be_bytes(v[..8].try_into().unwrap());
        v[..8].copy_from_slice(&((x + DELTA as u64) % Q).to_be_bytes());
        v
    }

    #[test]
    fn genuine_sink_credit_read() {
        let (w, k) = key();
        let c = Sink::new(&k);
        assert_eq!(c.read(&k), Ok(Some(AMOUNT)));
        let (at, code) = (word(16, 16 + LAYOUT.pkp, true), c.code());
        assert_eq!(
            k.read_sink_credit(&pqz_chain::TOKEN, &at, &code),
            Ok(Some(AMOUNT)),
            "after step 2 consumed it"
        );
        // what is not this reader's, or not a sink credit's words, is no verdict on the credit
        let ask =
            |k: &PqzKeyHandle, at, code: &[u8]| k.read_sink_credit(&pqz_chain::TOKEN, &at, code);
        assert_eq!(
            ask(&auditor(&w, AUD, VERSION + 1), at, &code),
            Err(Refused::NotThisHandle),
            "the key at another version"
        );
        let input = |r| matches!(r, Err(Refused::Input(why)) if why != NOT_CHECKED);
        assert!(
            input(ask(&k, word(16, 17 + LAYOUT.pkp, false), &code)),
            "offsets"
        );
        assert!(
            input(ask(&k, word(17, 16 + LAYOUT.pkp, false), &code)),
            "offsets"
        );
        assert!(input(ask(&k, at, &code[1..])), "no STOP");
        assert!(input(ask(&k, at, &code[..code.len() - 1])), "a short blob");
        let mut alone = c;
        alone.v_a = None;
        assert!(
            input(alone.read(&k)),
            "no auditor copy: nothing to read, not unreadable"
        );
        assert_eq!(k.secret_loads(), 0, "the PQZ key unused");
    }

    #[test]
    fn sink_credit_with_altered_oa_unreadable() {
        let (_w, k) = key();
        let good = Sink::new(&k);
        for at in [0, 1568, op::OPENING - 1] {
            let mut c = good.clone();
            c.o_a[at] ^= 1;
            assert_eq!(c.read(&k), Ok(None), "byte {at}");
        }
        assert_eq!(good.read(&k), Ok(Some(AMOUNT)), "control");
        assert_eq!(k.secret_loads(), 0, "the PQZ key unused");
    }

    /// The opening is the authentic one in both rows; the re-encryption tells.
    #[test]
    fn sink_credit_with_valid_oa_and_altered_ciphertext_unreadable() {
        let (_w, k) = key();
        let good = Sink::new(&k);
        // `v_t` is in no byte `O_a` binds: the landed opening stays valid
        let mut c = good.clone();
        c.v_t = moved(&good.v_t);
        assert_eq!(
            c.sealed(Role::Auditor, &c.kem_a, &AUD),
            good.o_a,
            "the same opening"
        );
        assert_eq!(c.read(&k), Ok(None), "v_t");
        // `v_a` is: the opening made again over it from the leg's seed. Moved alike in both, the credit reads: `O_a` opens
        let mut c = good.clone();
        c.v_a = Some(moved(&good.v_a.unwrap()));
        c.o_a = c.sealed(Role::Auditor, &c.kem_a, &AUD);
        assert_ne!(c.o_a, good.o_a);
        assert_eq!(c.read(&k), Ok(None), "v_a");
        c.v_t = moved(&good.v_t);
        assert_eq!(
            c.read(&k),
            Ok(Some(AMOUNT + 1)),
            "control: that opening opens"
        );
        // the leg of another key than the sink's, its opening valid
        let own = array(pqz_ffi::pqzl::keygen(&[9; 32]).unwrap().pk.to_vec());
        let c = Sink::of(&k, sink(), own);
        assert_eq!(c.read(&k), Ok(None), "v_t under another key than pk_pool");
        assert_eq!(k.secret_loads(), 0, "the PQZ key unused");
    }

    #[test]
    fn sink_credit_with_nonzero_recipient_slot_unreadable() {
        let (_w, k) = key();
        let good = Sink::new(&k);
        for at in [0, op::OPENING - 1] {
            let mut c = good.clone();
            c.o_t[at] = 1;
            assert_eq!(c.read(&k), Ok(None), "byte {at}");
        }
        // even an opening of the very leg
        let mut c = good.clone();
        c.o_t = c.sealed(Role::Recipient, &c.kem_a, &c.to);
        assert_eq!(c.read(&k), Ok(None), "a valid opening there");
        assert_eq!(good.read(&k), Ok(Some(AMOUNT)), "control");
    }

    /// The caller holds the auditor's epoch: two epochs' auditors with keys at one version. The read has no word that tells them
    /// apart, so an honest credit of the one is "unreadable" to the other, never refused as another handle's, and never read.
    #[test]
    fn credit_of_another_epochs_auditor_at_an_equal_version_unreadable() {
        let (_w, first) = key();
        let words =
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
        let next = Wallet::from_mnemonic(words, "").unwrap();
        let next = auditor(&next, [0xAE; 32], VERSION);
        assert_eq!(first.version(), next.version());
        let c = Sink::new(&first);
        assert_eq!(
            c.read(&next),
            Ok(None),
            "the credit is good: not of this epoch"
        );
        assert_eq!(c.read(&first), Ok(Some(AMOUNT)), "control: its own epoch's");
    }

    /// The sink's exception is the sink's alone: a credit to a holder whose own opening is missing stays unreadable, though its
    /// ciphertexts and `O_a` are honest, under the holder's key or the sink's.
    #[test]
    fn ordinary_credit_with_zeroed_recipient_opening_unreadable() {
        let (_w, k) = key();
        let holder = array(pqz_ffi::pqzl::keygen(&[8; 32]).unwrap().pk.to_vec());
        assert_eq!(
            Sink::of(&k, TO, holder).read(&k),
            Ok(None),
            "a holder's credit"
        );
        let pk = array(pk_pool(pool_link::token().set, &pqz_chain::UID));
        assert_eq!(
            Sink::of(&k, TO, pk).read(&k),
            Ok(None),
            "the sink's key, another recipient"
        );
    }
}
