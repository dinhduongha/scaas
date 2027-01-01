// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! One holder key for the three key classes (PQP-0142) at the pool's hidden deposit: one list of cells, each a class with a single
//! holder or an `msig`, runs step 1, the auditor's read of it, a cosigner's check and step 2; a key of another class, token or chain is
//! refused by name before any use; the acceptance of a token's own key without the opening; the holder check of an opening token's
//! credits. The account and the entry are assembled here from the contracts' layouts. UNAUDITED.
use super::debit::{who, Who, AUDITOR, BOB};
use super::held::{record, GROUP};
use super::*;
use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
use pqz_ffi::stmt::{self as st, Stmt, Word};
use scaas_ua::facade::pqz::{
    AcceptTokenKeyExposure, Mode, PqzHolderKey, PqzKey, PqzTokenKey, Verification,
};
use scaas_ua::facade::pqz_pool::{
    deposit_lines, hidden_deposit_amount, pqz_key_hash, PqzPoolCompleteArgs,
    PqzPoolDepositComplete, PqzPoolDomain, PqzPoolHiddenDeposit, PqzPoolKeyRecord, PqzPoolModes,
    PqzPoolReaderKey, PqzPoolSpend, PqzPoolStep1Args, PqzPoolStep1Shown, PqzPoolStep1Terms,
    PqzPoolToken,
};
use scaas_ua::wallet::PqzHeldOpening;
use serde_json::json;

const CU: Word = [0xC5; 32];
const T1: [u8; 20] = [0xa1; 20];
const T2: [u8; 20] = [0xa2; 20];
const CHAIN: u64 = 22779;
const AMOUNT: u64 = 30;
const FEE: u64 = 7;
const KEY_PTR: [u8; 20] = [0x9e; 20];
const BLOB_PTR: [u8; 20] = [0x9f; 20];
const MODES: PqzPoolModes = PqzPoolModes {
    creator: false,
    named_asp: false,
    reads_agreed: true,
};
const DOMAIN: PqzPoolDomain = PqzPoolDomain {
    contract: T1,
    chain_id: CHAIN,
    chain_uid: CU,
};
const ACCEPT: AcceptTokenKeyExposure = AcceptTokenKeyExposure {
    chain_uid: CU,
    token: T1,
};
/// `pqzVerifyMode`, `pqzOwnKey`, `pqzOpening`.
type Modes = [u64; 3];
const REGISTRY: Modes = [0, 0, 0];
const OWN: Modes = [1, 1, 0];
const OWN_OPENING: Modes = [1, 1, 1];
const SHARED: Modes = [1, 0, 1];

enum Held {
    Registry(PqzKey),
    Own(PqzTokenKey),
    Opening(PqzKeyHandle),
}
impl Held {
    fn get(&self) -> PqzHolderKey<'_> {
        match self {
            Held::Registry(k) => k.into(),
            Held::Own(k) => k.into(),
            Held::Opening(k) => k.into(),
        }
    }
}

/// A holder on a token of `modes`: a class with a single holder, or with an `msig`.
struct Cell {
    name: &'static str,
    modes: Modes,
    key: Held,
    ua: Word,
    msig: bool,
}

/// The one list. An `msig` has no key of a token's own scope without the opening, and none of the shared scope
/// ([`an_msig_on_the_shared_scope_is_refused_by_name`]).
fn cells(w: &Who) -> Vec<Cell> {
    let own = w.w.pqz_token_key_without_opening(0, 0, &CU, &T1, 0);
    let cell = |name, modes, key| Cell {
        name,
        modes,
        key,
        ua: w.ua,
        msig: false,
    };
    let group = |c: Cell| Cell {
        ua: GROUP,
        msig: true,
        ..c
    };
    vec![
        cell(
            "registry",
            REGISTRY,
            Held::Registry(w.w.pqz_key(0, 0).unwrap()),
        ),
        cell("own key", OWN, Held::Own(own.unwrap())),
        cell(
            "own key with the opening",
            OWN_OPENING,
            Held::Opening(w.at(Some(T1), 0)),
        ),
        cell("shared key", SHARED, Held::Opening(w.at(None, 0))),
        group(cell(
            "msig: registry",
            REGISTRY,
            Held::Registry(w.w.pqz_key(1, 0).unwrap()),
        )),
        group(cell(
            "msig: own key with the opening",
            OWN_OPENING,
            Held::Opening(group_key(w, Some(T1))),
        )),
    ]
}
fn group_key(w: &Who, token: Option<[u8; 20]>) -> PqzKeyHandle {
    let scope = PqzHeldOpening {
        chain_uid: CU,
        token,
    };
    let k = w.w.draw_pqz_opening_key(&GROUP, 0, &scope).unwrap();
    let r = record(&k);
    k.admit(&r).unwrap()
}

fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
/// `v` at the byte `at` from the word's low end.
fn word(at: usize, v: &[u8]) -> String {
    let mut w = [0u8; 32];
    w[32 - at - v.len()..32 - at].copy_from_slice(v);
    hx(&w)
}
fn zero() -> String {
    hx(&[0; 32])
}
/// This thread's `(PQZ key uses, op 1 proofs, pool proofs)`.
fn uses() -> [usize; 3] {
    #[cfg(feature = "vectors")]
    return [
        scaas_ua::facade::pqz::vectors_key_uses(),
        scaas_ua::facade::pqz::vectors_prover_calls(),
        scaas_ua::facade::pqz_pool::vectors_pqz_pool_proves(),
    ];
    #[cfg(not(feature = "vectors"))]
    [0; 3]
}
/// [`uses`] with a scoped handle's own count.
fn counted(k: &Held) -> ([usize; 3], u32) {
    let of = match k {
        Held::Opening(k) => k.secret_loads(),
        _ => 0,
    };
    (uses(), of)
}

/// A token's auditor: its keys in the token's scope and their record.
struct Auditor {
    key: Held,
    kem: Vec<u8>,
    record: PqzPoolKeyRecord,
}
fn auditor(w: &Who, modes: Modes) -> Auditor {
    let (key, scope) = match modes {
        REGISTRY => (Held::Registry(w.w.pqz_key(0, 0).unwrap()), 1),
        OWN => {
            let k = w.w.pqz_token_key_without_opening(0, 0, &CU, &T1, 0);
            (Held::Own(k.unwrap()), 3)
        }
        OWN_OPENING => (Held::Opening(w.at(Some(T1), 0)), 3),
        _ => (Held::Opening(w.at(None, 0)), 2),
    };
    let kem = match &key {
        Held::Opening(k) => k.open_kem_pk(),
        _ => vec![],
    };
    let record = PqzPoolKeyRecord {
        scope,
        version: 0,
        pqz_key_hash: pqz_key_hash(&key.get().pk()).unwrap(),
        open_kem_hash: if kem.is_empty() {
            [0; 32]
        } else {
            keccak256(&kem)
        },
    };
    Auditor { key, kem, record }
}

/// A depositor, its pool handle, and the token's auditor.
struct World {
    w: Who,
    aud: Who,
    t: PqzPoolToken,
}
/// How a step 1 is asked.
struct Ask<'a> {
    accept: Option<&'a AcceptTokenKeyExposure>,
    auditor: Option<&'a Auditor>,
    account: Value,
    amount: u64,
}

impl World {
    fn new() -> World {
        let set = PoolSet::from_name(st::SET).unwrap();
        World {
            w: who(BOB),
            aud: who(AUDITOR),
            t: PqzPoolToken {
                chain_uid: CU,
                token: T1,
                set,
                matrix: PoolMatrix::Mds,
                pool_psid: st::pool::PQZH_POOL_ID_MDS,
            },
        }
    }
    fn spend(&self, ua: Word) -> PqzPoolSpend {
        self.w.w.pqz_pool_spend(ua).unwrap()
    }
    fn ask<'a>(&self, c: &Cell, auditor: Option<&'a Auditor>) -> Ask<'a> {
        Ask {
            accept: (c.modes == OWN).then_some(&ACCEPT),
            auditor,
            account: account(c, c.modes, &[]),
            amount: AMOUNT,
        }
    }
    /// Step 1 of `c`'s account on its token by the key `k`, unsigned.
    fn step1(&self, c: &Cell, k: &Held, a: &Ask<'_>) -> Result<PqzPoolHiddenDeposit, Error> {
        let opening = c.modes[2] == 1;
        let verification = match c.modes[0] {
            0 => Verification::Precompile,
            _ => Verification::Offchain { verifier_fee: 3 },
        };
        let terms = PqzPoolStep1Terms {
            pool: DOMAIN,
            registry: [0x4e; 20],
            depositor: c.ua,
            amount: a.amount,
            fee: FEE,
            beneficiary: [0xbe; 32],
            shield_in: 0,
            auditor: a.auditor.is_some(),
            mode: Mode::Hash,
            verification,
            envelope: [0; 32],
            valid_until_block: 900,
        };
        let vault = Some((0, pqz_key_hash(&k.get().pk()).unwrap()));
        let shown = PqzPoolStep1Shown {
            terms,
            payee: None,
            lines: deposit_lines(MODES, false, true, false, vault, None, None),
        };
        let pk = a.auditor.map(|x| x.key.get().pk());
        let args = PqzPoolStep1Args {
            token: &self.t,
            modes: MODES,
            key: k.get(),
            accept: a.accept,
            account: &a.account,
            terms,
            auditor_key: pk.as_deref().filter(|_| !opening),
            auditor: match (a.auditor, &pk) {
                (Some(x), Some(key)) if opening => Some(PqzPoolReaderKey {
                    ua: self.aud.ua,
                    key,
                    open_kem: Some(&x.kem),
                    record: &x.record,
                }),
                _ => None,
            },
            payee: None,
        };
        self.spend(c.ua)
            .prove_and_sign_hidden_deposit(&args, &shown, None)
    }
    fn step2(
        &self,
        c: &Cell,
        k: &Held,
        commitment: &[u64; 8],
        credit: &Value,
    ) -> Result<PqzPoolDepositComplete, Error> {
        self.spend(c.ua)
            .prove_deposit_complete(&PqzPoolCompleteArgs {
                token: &self.t,
                domain: &DOMAIN,
                creator: false,
                key: k.get(),
                deposit_no: 0,
                commitment,
                creator_memo: None,
                credit,
                valid_until_block: 950,
            })
    }
}

/// The words of `c`'s key and token that an account and an entry share.
fn token_words(c: &Cell, modes: Modes) -> Value {
    let split = modes[2] == 1;
    json!({"chainUid": hx(&CU), "token": hx(&T1), "block": 7,
        "psid": hx(if split { &st::PQZL_SPLIT_ID } else { &st::PQZL_ID }),
        "pqzVerifyMode": modes[0], "pqzOwnKey": modes[1], "pqzOpening": modes[2],
        "keyRecord": word(0, &[&[1][..], &KEY_PTR].concat()),
        "blobs": [{"address": hx(&KEY_PTR), "code": hx(&[&[0][..], &c.key.get().pk()].concat())}]})
}
fn merged(mut a: Value, b: Value) -> Value {
    let more = b.as_object().unwrap().clone();
    a.as_object_mut().unwrap().extend(more);
    a
}
/// `c`'s account on a token of `modes` with one TRIVIAL credit of 100, and on an opening token the entries `more` after it.
fn account(c: &Cell, modes: Modes, more: &[(Word, &[u8])]) -> Value {
    let t = token_words(c, modes);
    if modes[2] == 0 {
        let first = json!([word(0, &1u64.to_be_bytes()), zero(), zero(), zero()]);
        return merged(
            t,
            json!({"ua": hx(&c.ua), "account": first, "pending": [{"index": 0, "word": hx(&TRIVIAL)}],
                "accWords": [], "sendCounterWord": zero(), "keyVersion": 0, "keyVersions": zero()}),
        );
    }
    let mut window = vec![json!({"index": 0, "slot": hx(&TRIVIAL)})];
    for (i, (slot, code)) in more.iter().enumerate() {
        window.push(json!({"index": i + 1, "slot": hx(slot), "code": hx(code)}));
    }
    let mut a = merged(
        t,
        json!({"ua": hx(&c.ua), "keyVersion": 0, "keyVersions": zero(), "sendCounter": 0, "lastDebit": 0,
            "pLast": 0, "window": window, "finalized": true, "strictMajority": true}),
    );
    let o = a.as_object_mut().unwrap();
    o.remove("keyRecord");
    o.remove("blobs");
    a
}

/// The op blob the token stores of the step 1 `d` (`PqzCore`): the sink's opening its zero bytes, the auditor's as answered.
fn blob_of(c: &Cell, d: &PqzPoolHiddenDeposit) -> Vec<u8> {
    let Stmt::Debit(x) = st::parse(1, &d.stmt).unwrap() else {
        panic!("a debit")
    };
    let mut v = vec![0u8];
    v.extend(d.salt);
    v.extend(op::pack(x.u));
    v.extend(op::pack(x.v_t.unwrap()));
    x.v_a.into_iter().for_each(|a| v.extend(op::pack(a)));
    v.extend(scaas_ua::pqz_pool_sink());
    x.u_f.into_iter().for_each(|u| v.extend(op::pack(u)));
    v.extend(op::pack(x.v_f));
    if c.modes[2] == 1 {
        v.extend([0; op::OPENING]);
        v.extend(d.opening_auditor.iter().flatten());
    }
    v.extend(d.own_tag);
    let n = 1 + u8::from(x.v_a.is_some());
    v.extend(vec![0; 8 * usize::from(n)]); // the key versions, all 0
    v.extend([&c.ua[..], &[0; 8], &[1, n]].concat());
    v
}
/// The entry's words of the landed step 1 whose blob is `code`.
fn credit_of(c: &Cell, code: &[u8]) -> Value {
    let at = scaas_ua::facade::pqz_path::entry_ref(CHAIN, &CU, &T1, &c.ua, 0);
    let mut t = token_words(c, c.modes);
    let blobs = t["blobs"].as_array_mut().unwrap();
    blobs.push(json!({"address": hx(&BLOB_PTR), "code": hx(code)}));
    merged(
        t,
        json!({"chainId": CHAIN, "entryRef": hx(&at), "fromUA": hx(&c.ua), "sendCounter": 0,
            "entryPtr": word(0, &BLOB_PTR)}),
    )
}
/// `sinkCredit[n]` of the blob at [`BLOB_PTR`], lowest first: `blob(160) ‖ uOff(16) ‖ vOff(16)`.
fn sink_word() -> Word {
    let mut w = [0; 32];
    w[12..].copy_from_slice(&BLOB_PTR);
    w[10..12].copy_from_slice(&16u16.to_be_bytes());
    w[8..10].copy_from_slice(&((16 + LAYOUT.pkp) as u16).to_be_bytes());
    w
}

/// Every cell makes both steps: op 1 verifies under its relation, its `memoHash` folds the word the token rebuilds, the sink's opening
/// is empty and the auditor's reads the amount; a cosigner's check gives it; step 2 verifies over the landed entry, with nothing
/// decrypted. A step 2 for another commitment is refused, nothing proved.
#[test]
fn every_class_makes_both_steps() {
    let w = World::new();
    for c in cells(&w.w) {
        for audited in [false, true] {
            let what = format!("{}, auditor {audited}", c.name);
            let aud = auditor(&w.aud, c.modes);
            let d = w
                .step1(&c, &c.key, &w.ask(&c, audited.then_some(&aud)))
                .unwrap_or_else(|e| panic!("{what}: {e:?}"));
            assert_eq!(pqzl::verify_fast(1, &d.stmt, &d.proof), Ok(true), "{what}");
            let Stmt::Debit(x) = st::parse(1, &d.stmt).unwrap() else {
                panic!("a debit")
            };
            let opening = c.modes[2] == 1;
            let id = if opening {
                st::PQZL_SPLIT_ID
            } else {
                st::PQZL_ID
            };
            assert_eq!(x.header[st::H_ID], id, "{what}");
            assert_eq!(x.pk_f, c.key.get().pk(), "{what}: the held key's");
            assert_eq!(x.header[st::H_FEE], st::u64_word(FEE), "{what}: the fee");
            assert_eq!(d.opening_auditor.is_some(), opening && audited, "{what}");
            let zeros = [0u8; op::OPENING];
            let m1 = if opening {
                let mut o = vec![&zeros[..]];
                o.extend(d.opening_auditor.as_deref());
                pqz3k::opening_memo_hash(&d.memo, &d.own_tag, &o)
            } else {
                keccak256(&[&d.memo[..], &d.own_tag].concat())
            };
            assert_eq!(d.op_memo_hash, m1, "{what}: op 1's own word");

            let code = blob_of(&c, &d);
            if let (Held::Opening(k), true) = (&aud.key, audited) {
                let read = k.read_sink_credit(&T1, &sink_word(), &code);
                assert_eq!(read, Ok(Some(AMOUNT)), "{what}: the auditor's read");
            }
            let got = hidden_deposit_amount(&d.stmt, c.key.get()).unwrap();
            assert_eq!(got.amount(), AMOUNT, "{what}: a cosigner's check");

            let credit = credit_of(&c, &code);
            #[cfg(feature = "vectors")]
            let decrypts = scaas_ua::facade::pqz::vectors_decrypts();
            let before = uses();
            let mut other = d.commitment;
            other[7] ^= 1;
            let e = w.step2(&c, &c.key, &other, &credit).err();
            assert_eq!(e, Some(Error::Argument), "{what}: another commitment");
            assert_eq!(uses()[2], before[2], "{what}: nothing proved");
            let done = w
                .step2(&c, &c.key, &d.commitment, &credit)
                .unwrap_or_else(|e| panic!("{what}: step 2: {e:?}"));
            pqz_ffi::pool::init().unwrap();
            let ok = pqz_ffi::pool::verify(8, &done.stmt, &done.proof);
            assert_eq!(ok, Ok(true), "{what}: step 2");
            #[cfg(feature = "vectors")]
            assert_eq!(
                scaas_ua::facade::pqz::vectors_decrypts(),
                decrypts,
                "{what}: step 2 decrypts nothing"
            );
        }
    }
}

/// No key under another class, token or chain: both steps are refused by one name with nothing used or proved, and the token's own key
/// makes them.
#[test]
fn another_keys_token_is_refused_before_a_use() {
    let w = World::new();
    let all = cells(&w.w);
    let own = |uid: &Word, t: &[u8; 20]| {
        let k = w.w.w.pqz_token_key_without_opening(0, 0, uid, t, 0);
        Held::Own(k.unwrap())
    };
    let opening = |uid, t| {
        let s = scope(w.w.ua, uid, t, 0);
        Held::Opening(w.w.w.pqz_scoped_key(&s).unwrap())
    };
    let far = [0xC6; 32];
    let others = [
        ("another token's own key", OWN, own(&CU, &T2)),
        ("another chain's own key", OWN, own(&far, &T1)),
        (
            "another token's key with the opening",
            OWN_OPENING,
            opening(CU, Some(T2)),
        ),
        (
            "another chain's key with the opening",
            OWN_OPENING,
            opening(far, Some(T1)),
        ),
        ("another chain's shared key", SHARED, opening(far, None)),
        ("another version's own key", OWN, {
            let k = w.w.w.pqz_token_key_without_opening(0, 0, &CU, &T1, 1);
            Held::Own(k.unwrap())
        }),
    ];
    for c in all.iter().filter(|c| !c.msig) {
        let d = w.step1(c, &c.key, &w.ask(c, None)).unwrap();
        let credit = credit_of(c, &blob_of(c, &d));
        let of_class = all.iter().filter(|k| k.modes != c.modes);
        let of_class = of_class.map(|k| (k.name, k.msig, &k.key));
        let same = others.iter().filter(|(_, m, _)| *m == c.modes);
        for (name, msig, k) in of_class.chain(same.map(|(n, _, k)| (*n, false, k))) {
            let what = format!("{name} on {}", c.name);
            let want = match k {
                // the registry takes no group on the shared scope
                Held::Opening(_) if msig && c.modes == SHARED => {
                    Error::Ua(scaas_ua::UAError::PqzHolder(0x0120))
                }
                _ => Error::PqzKeyMismatch,
            };
            let before = counted(k);
            let mut a = w.ask(c, None);
            a.accept = Some(&ACCEPT);
            assert_eq!(w.step1(c, k, &a).err(), Some(want), "{what}: step 1");
            let e = w.step2(c, k, &d.commitment, &credit).err();
            assert_eq!(e, Some(want), "{what}: step 2");
            let e = hidden_deposit_amount(&d.stmt, k.get()).err();
            assert!(
                matches!(e, Some(Error::PqzKeyMismatch | Error::Argument)),
                "{what}: a cosigner's check: {e:?}"
            );
            assert_eq!(counted(k), before, "{what}: nothing used");
        }
        w.step2(c, &c.key, &d.commitment, &credit).unwrap();
    }
}

/// The classes' keys are pairwise different, those of the two scoped classes between two tokens and two chains too, and a version stored
/// again gives its own key.
#[test]
fn the_keys_of_the_classes_differ() {
    let w = who(BOB);
    let far = [0xC6; 32];
    let own = |uid: &Word, t: &[u8; 20], v| {
        let k = w.w.pqz_token_key_without_opening(0, 0, uid, t, v);
        k.unwrap().pk()
    };
    let shared = |uid| w.w.pqz_scoped_key(&scope(w.ua, uid, None, 0)).unwrap().pk();
    let all = [
        w.w.pqz_key(0, 0).unwrap().pk(),
        own(&CU, &T1, 0),
        own(&CU, &T2, 0),
        own(&far, &T1, 0),
        own(&CU, &T1, 1),
        shared(CU),
        shared(far),
    ];
    let set: std::collections::BTreeSet<_> = all.iter().collect();
    assert_eq!(set.len(), all.len());
    assert_eq!(own(&CU, &T1, 1), all[4], "the version's own");
}

/// PQP-0142's gate of a token's own key without the opening: step 1 decrypts the balance, so it asks the holder's acceptance for this chain
/// and token; none, another token's and another chain's are one refusal with the key unused. Step 2 decrypts nothing and asks none.
#[test]
fn step_1_under_an_own_key_asks_the_acceptance() {
    let w = World::new();
    let c = cells(&w.w).swap_remove(1);
    assert_eq!(c.modes, OWN);
    let before = uses();
    let token = AcceptTokenKeyExposure {
        token: T2,
        ..ACCEPT
    };
    let chain = AcceptTokenKeyExposure {
        chain_uid: [0xC6; 32],
        ..ACCEPT
    };
    for (what, accept) in [
        ("none", None),
        ("another token's", Some(&token)),
        ("another chain's", Some(&chain)),
    ] {
        let a = Ask {
            accept,
            ..w.ask(&c, None)
        };
        let e = w.step1(&c, &c.key, &a).err();
        assert_eq!(e, Some(Error::TokenKeyExposureNotAccepted), "{what}");
    }
    assert_eq!(uses(), before, "the key unused");
    let d = w.step1(&c, &c.key, &w.ask(&c, None)).unwrap();
    #[cfg(feature = "vectors")]
    assert_eq!(uses()[1], before[1] + 1, "control: proved once");
    let credit = credit_of(&c, &blob_of(&c, &d));
    w.step2(&c, &c.key, &d.commitment, &credit).unwrap();
}

/// The same gate at the two reads of a taxed payment (its sender's, its auditor's), before the words are read: with the acceptance they
/// are, and these are no payment's. That a refusal leaves the key unused is `tax_payment_by_a_token_key`'s, over a real one. The debits', the taxed payment's, the link's and the payout's gates:
/// `handle::debit`, `tax_build.rs`, `pqz_pool_link.rs`.
#[test]
fn the_reads_of_a_taxed_payment_ask_the_acceptance() {
    use scaas_ua::facade::pqz::{ReferenceKeys, SentAt, TaxAuditAt, TaxedBlob};
    let w = who(BOB);
    let k = w.w.pqz_token_key_without_opening(0, 0, &CU, &T1, 0);
    let k = k.unwrap();
    let record = TaxedBlob {
        part: 1,
        pool: false,
        fee_shared: false,
        opening: false,
        auditor_on: true,
        fee_leg: false,
        envelope0: false,
        envelope1: false,
        sealed_ref: false,
        tax_class: 1,
        auditor_epoch: 0,
        auditor_ua: [0; 32],
        other: [0; 20],
    };
    let pk = k.pk();
    let sent = SentAt {
        chain_uid: CU,
        token: T1,
        from_ua: w.ua,
        send_counter: 0,
        code: &[0],
        record: &record,
        fee_payee: None,
        sealed_memo: None,
        reference: ReferenceKeys::Group {
            pk_payee: &pk,
            pk_tax: &pk,
        },
    };
    let audit = TaxAuditAt {
        slot0: [0; 32],
        slot2: [0; 32],
        ua: w.ua,
        version: 0,
        registered: &pk,
        code: &[0],
        record: &record,
    };
    let other = AcceptTokenKeyExposure {
        token: T2,
        ..ACCEPT
    };
    let far = AcceptTokenKeyExposure {
        chain_uid: [0xC6; 32],
        ..ACCEPT
    };
    let not = Some(Error::TokenKeyExposureNotAccepted);
    for (what, accept) in [
        ("none", None),
        ("a token", Some(&other)),
        ("a chain", Some(&far)),
    ] {
        assert_eq!(k.read_sent_tax(&sent, accept).err(), not, "sent: {what}");
        let e = k.audit_tax(&CU, &T1, &audit, accept).err();
        assert_eq!(e, not, "audited: {what}");
    }
    let read = k.read_sent_tax(&sent, Some(&ACCEPT)).err();
    assert_eq!(read, Some(Error::Argument));
    let read = k.audit_tax(&CU, &T1, &audit, Some(&ACCEPT)).err();
    assert_eq!(read, Some(Error::PqzSetMismatch));
}

/// CLI-SGN-0051 at step 1, as at every debit: a credit that does not pass the holder check, whatever is wrong with it, stops no deposit:
/// marked or not, the deposit spends what passed and no more. Control: an honest one is spent.
#[test]
fn step_1_spends_only_what_the_holder_check_passed() {
    let w = World::new();
    let c = cells(&w.w).swap_remove(3);
    let Held::Opening(h) = &c.key else {
        panic!("the shared key")
    };
    let step = |entry: (Word, &[u8]), amount| {
        let a = Ask {
            account: account(&c, c.modes, &[entry]),
            amount,
            ..w.ask(&c, None)
        };
        w.step1(&c, &c.key, &a)
    };
    let whole = 100 - FEE;
    for (i, plant) in [Plant::Junk, Plant::WrongSeed, Plant::CraftedV]
        .into_iter()
        .enumerate()
    {
        let bad = credit_to(h, &c.ua, &CU, &T1, 50, plant, 0x31 + i as u8);
        for (what, slot) in [("not marked", SLOT), ("marked", marked(SLOT))] {
            let d = step((slot, &bad), whole);
            let d = d.unwrap_or_else(|e| panic!("{i}, {what}: {e:?}"));
            let got = hidden_deposit_amount(&d.stmt, c.key.get()).unwrap();
            assert_eq!(got.amount(), whole, "{i}, {what}: what passed");
            let before = uses();
            let e = step((slot, &bad), whole + 1).err();
            assert_eq!(e, Some(Error::Argument), "{i}, {what}: no more");
            assert_eq!(uses()[1], before[1], "{i}, {what}: nothing proved");
        }
    }
    let good = credit_to(h, &c.ua, &CU, &T1, 50, Plant::Honest, 0x41);
    step((SLOT, &good), whole + 50).unwrap();
}

/// The verification that the terms name is the token's own, in both directions and for every class: a `PRECOMPILE` token under `OFFCHAIN`
/// terms and an `OFFCHAIN` one under `PRECOMPILE` terms make no step 1, the key unused. No later check compares the two.
#[test]
fn step_1_holds_the_terms_verification_to_the_token() {
    let w = World::new();
    for mut c in cells(&w.w) {
        // the account's words are the token's own; the terms' verification follows the cell's modes
        let a = w.ask(&c, None);
        c.modes[0] ^= 1;
        let before = counted(&c.key);
        let e = w.step1(&c, &c.key, &a).err();
        let class = format!("{:?}, {}", c.key.get(), c.name);
        assert_eq!(e, Some(Error::Argument), "{class}");
        assert_eq!(counted(&c.key), before, "{class}: the key unused");
    }
}

/// The registry takes no `msig` on the shared scope (`UAPqzHolder`): a group's key drawn for it makes no step.
#[test]
fn an_msig_on_the_shared_scope_is_refused_by_name() {
    let w = World::new();
    let c = Cell {
        name: "msig: shared key",
        modes: SHARED,
        key: Held::Opening(group_key(&w.w, None)),
        ua: GROUP,
        msig: true,
    };
    let before = counted(&c.key);
    let want = Error::Ua(scaas_ua::UAError::PqzHolder(0x0120));
    let e = w.step1(&c, &c.key, &w.ask(&c, None)).err();
    assert_eq!(e, Some(want));
    assert_eq!(counted(&c.key), before);
}

/// PQP-0142, CTR-PQZ-0037, K3-0007: the holder's calls on an opening token, both classes: the balance and every debit stop before the first
/// credit that fails the holder check, whatever is wrong with it, with the cut alone to show it; op 1 and op 2 verify under the split relation over
/// that cut; the signed roll-over marks that credit where a strict majority was asked, and none otherwise. A command of another class, another
/// token's account and a stale version are refused, nothing proved.
#[test]
fn an_opening_tokens_holder_calls() {
    let w = World::new();
    let (to, aud) = (&w.aud, SHARED);
    for c in cells(&w.w)
        .into_iter()
        .filter(|c| c.modes[2] == 1 && !c.msig)
    {
        let Held::Opening(h) = &c.key else {
            panic!("a key with the opening")
        };
        let call = |cmd: &str, v: &Value| -> Result<Value, Error> {
            h.call(cmd, v.to_string().as_bytes())
                .map(|s| serde_json::from_str(&s).unwrap())
        };
        let slot = |i: u8| {
            let mut s = SLOT;
            s[0] ^= i;
            s
        };
        let good = |v, i| credit_to(h, &c.ua, &CU, &T1, v, Plant::Honest, i);
        let (one, last) = (good(50, 0x51), good(7, 0x52));
        let debit = |account: &Value, more: Value| {
            merged(
                json!({"account": account, "chainId": CHAIN, "registry": hx(&[0x4e; 20]), "validUntilBlock": 900,
                    "shieldIn": 0, "verifierFee": 3, "envelopeBinding": zero()}),
                more,
            )
        };
        let r = auditor(to, if c.modes == SHARED { aud } else { OWN_OPENING });
        let party = json!({"ua": hx(&to.ua), "version": 0, "pqzKey": hx(&r.key.get().pk()), "openKem": hx(&r.kem)});
        let pay = |a: &Value, amount: u64| {
            let more = json!({"to": party, "amount": amount, "mode": "HASH"});
            call("proveTransfer", &debit(a, more))
        };
        let burn = json!({"amount": 5, "recipient": hx(&[3; 32])});
        for (i, plant) in [Plant::Junk, Plant::WrongSeed, Plant::CraftedV]
            .into_iter()
            .enumerate()
        {
            let bad = credit_to(h, &c.ua, &CU, &T1, 40, plant, 0x61 + i as u8);
            let window = [
                (slot(0), &one[..]),
                (slot(1), &bad[..]),
                (slot(2), &last[..]),
            ];
            let a = account(&c, c.modes, &window);
            let got = call("balance", &json!({"account": a})).unwrap();
            let want = json!({"value": 150, "p": 2, "sendCounter": 0});
            assert_eq!(got, want, "{} {i}: what stands before it", c.name);
            assert_eq!(pay(&a, 151), Err(Error::Argument), "{} {i}", c.name);
            let marked = [
                (slot(0), &one[..]),
                (marked(slot(1)), &bad[..]),
                (slot(2), &last[..]),
            ];
            let m = account(&c, c.modes, &marked);
            let got = call("balance", &json!({"account": m})).unwrap();
            assert_eq!(got["value"], 157, "{} {i}: once marked", c.name);

            let roll = |a: &Value| {
                let v = json!({"account": a, "chainId": CHAIN, "tokenSlot0": token_slot0(c.modes), "rollSeq": 4, "rolled": 0,
                    "n": 2, "validUntilBlock": 900});
                call("rollOver", &v)
            };
            let got = roll(&a).unwrap();
            assert_eq!(got["message"]["skip"], json!([2]), "{} {i}", c.name);
            let mut alone = a.clone();
            alone["strictMajority"] = json!(false);
            assert_eq!(roll(&alone), Err(Error::PolicyRefused), "{} {i}", c.name);
            if i > 0 {
                continue;
            }
            for (op, d) in [
                (1, pay(&a, 150 - 3)),
                (2, call("proveBurn", &debit(&a, burn.clone()))),
                (2, call("proveRefresh", &debit(&a, json!({})))),
            ] {
                let d = d.unwrap();
                let of = |k: &str| hex::decode(&d[k].as_str().unwrap()[2..]).unwrap();
                assert!(pqzl::verify_fast(op, &of("stmt"), &of("proof")).unwrap());
                assert_eq!(d["p"], 2, "{} op {op}", c.name);
            }
        }
        let a = account(&c, c.modes, &[]);
        // a command of the class without the opening, over a request that this one's own transfer takes
        let one = debit(&a, json!({"to": party, "amount": 1, "mode": "HASH"}));
        call("proveTransfer", &one).unwrap();
        let before = uses()[1];
        let got = call("proveTransferMulti", &one);
        assert_eq!(got, Err(Error::Argument), "{}", c.name);
        let mut far = a.clone();
        far["token"] = json!(hx(&T2));
        // the registry's key is one for every token of its chain, a token's own key for that token alone
        let got = call("balance", &json!({"account": far}));
        assert_eq!(got.is_ok(), c.modes == SHARED, "{}: {got:?}", c.name);
        let mut old = a.clone();
        // `latest` and `current` both 1
        old["keyVersions"] = json!(word(0, &[1u64.to_be_bytes(), 1u64.to_be_bytes()].concat()));
        let got = pay(&old, 1);
        assert_eq!(got, Err(Error::Argument), "{}: a stale version", c.name);
        assert_eq!(uses()[1], before, "nothing proved");
    }
}

/// `scaas.pqz`'s slot 0 of a token of `modes`.
fn token_slot0(modes: Modes) -> String {
    let mut w = [0u8; 32];
    for (byte, m) in [22, 24, 25].into_iter().zip(modes) {
        w[32 - byte - 1] = m as u8;
    }
    hx(&w)
}
