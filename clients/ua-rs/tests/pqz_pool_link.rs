// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 19 (PQP-0112, PQP-0036, PQP-0009; P-6, P-7): the auditor's link record is taken by the nullifier key the
//! pages name, its packed words read back; a pool payout is read from the pages alone (no `nf`, no log), and one of another
//! auditor epoch is refused before the key; the process's first pool verification runs the self-test itself. The proof before
//! the key: tests/no_oracle.rs. UNAUDITED.
// a build without a pool has no link and no payout (`PqzSetMismatch`)
#![cfg(not(feature = "pqz-set-n2816-kmax65536"))]
#[path = "support/pool_link.rs"]
mod pool_link;
mod pqz_chain;
use pool_link::{auditor, mode_word, nf_key, Page, Spender, AUD, DOMAIN, NO, VERSION};
use pqz_chain::{hx, merge, pool_record_slot, slot, Chain, REG};
use scaas_ua::facade::pqz::{enc, PqzKey};
use scaas_ua::pqz3k::{self, Refused};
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
    no("a byte above the record's fields", &|p| p.words[3][0] = 1);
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

/// The holders of a pool payout: the recipient, the auditor of epoch 0 and the one that replaced it, their key versions equal.
struct Payees {
    _w: Wallet,
    c: Chain,
    to: PqzKey,
    aud: [PqzKey; 2],
}
const TO: [u8; 32] = [0xB0; 32];
const AUDS: [[u8; 32]; 2] = [AUD, [0xAE; 32]];
const NF_KEY: [[u8; 32]; 2] = [[0x4E; 32], [0x4F; 32]];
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
        at[i] = c.put_payout(&TO, &[i as u8; 16], &u, &[&vs[0], &vs[1]], &[0, 0]);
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
                self.c.payout_entry(ptr, &NF_KEY[i], i as u32, &AUDS[a]),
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
        json!({"nullifierKey": hx(&NF_KEY[0])}),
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
    // the recipient's handle finds its payout the same way (its disclosure, op 5)
    let rx = merge(
        w.c.payout_entry(at[0], &NF_KEY[0], 0, &TO),
        json!({"ua": hx(&TO), "leg": 0, "kind": "RECEIVER_X", "registry": hx(&REG), "entryRef": hx(&[7; 32])}),
    );
    assert_eq!(
        call(&w.to, "proveDisclose", &rx).unwrap()["amount"],
        PAID[0]
    );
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

/// P-6: the auditor's read of a sink credit waits for `pqz_ffi::opening::check_auditor_sink`; it refuses by name, the key unused.
#[test]
fn sink_credit_read_refused_by_name() {
    let s = Spender::new();
    let k = auditor(&s.w, AUD, VERSION);
    let c = pqz3k::Credit {
        token: pqz_chain::TOKEN,
        index: 0,
        slot: [0; 32],
        code: &[0],
        auditor: None,
        reads: pqz3k::Reads {
            block: 1,
            finalized: true,
            strict_majority: true,
        },
    };
    let Err(Refused::Input(why)) = k.read_sink_credit(&c) else {
        panic!("not built")
    };
    assert!(why.contains("check_auditor_sink"), "{why}");
    assert_eq!(k.secret_loads(), 0);
}
