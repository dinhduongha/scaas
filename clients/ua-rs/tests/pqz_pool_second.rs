// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The payouts of the pool with a second auditor C (SAU-0026, SAU-0028, SAU-0033, SAU-0039): the merged withdraw (op 21), step A with C and
//! its step B (op 20), the taxed step B (op 22), built, proved, stored as the token stores them and read back by C, the state's auditor,
//! the payee and the payer. Every refusal stands beside its control, with nothing encrypted, sealed or proved. UNAUDITED.
// a build without a pool makes no payment from it
#![cfg(not(feature = "pqz-set-n2816-kmax65536"))]
#[path = "support/pool_second.rs"]
mod pool_second;
#[path = "support/pool_tax.rs"]
mod pool_tax;
use pool_second::{Landed, Parts};
use pool_tax::*;
use pqz_ffi::pool::hash::PoolMatrix;
use pqz_ffi::stmt::pool::{
    aud2_tax_shape, decode_pool, op_tag, Flags, PoolName, PQZH_POOL_AUD2_ID_MDS,
    PQZH_POOL_AUD2_ID_P2, PQZH_POOL_ID_MDS, PQZH_POOL_TAX_AUD2_ID_MDS, PQZH_POOL_TAX_AUD2_ID_P2,
};
use pqz_ffi::stmt::{PQZL_ID, PQZL_SPLIT_ID};
use scaas_ua::facade::pqz::{
    vectors_key_uses, AcceptTokenKeyExposure, BuildRead, KemLatest, KeyAt, KeyCache, PayReference,
    PaymentKemRead, PaymentKemRecord, PqzKey, SealTo, SecondAt, SecondKey, SecondOutcome, TaxError,
    TaxPayment,
};
use scaas_ua::facade::pqz_pool::{
    pqz_key_hash, Elem, PqzPoolDepositWords, PqzPoolIssueRead, PqzPoolKeyRecord, PqzPoolLineEnd,
    PqzPoolOwnDeposit, PqzPoolPaidWords, PqzPoolPayTo, PqzPoolPayoutKeys, PqzPoolReaderKey,
    PqzPoolRecoverRead, PqzPoolRecovered, PqzPoolRequest, PqzPoolRequestOrigin, PqzPoolRules,
    PqzPoolSecondAuditor, PqzPoolSpendWords, PqzPoolStepASecond, PqzPoolStepBArgs, PqzPoolStepBTo,
    PqzPoolTaxBuilt, PqzPoolTaxKey, PqzPoolTaxLanded, PqzPoolTaxPaid, PqzPoolTaxPrepared,
    PqzPoolTaxSecondAt, PqzPoolWaits, PqzPoolWithdrawBuilt, SecondPayout, SecondPoolProof,
    SecondPoolProven,
};
use scaas_ua::facade::pqz_pool::{
    sign_verify_request, PqzPoolRecordWords, PqzPoolSecondPayoutWords, PqzPoolSigner,
    PqzPoolTaxReaders, PqzPoolVerifier, PqzPoolVerifyClass, PqzPoolVerifyOf, PqzPoolVerifyShown,
};
use scaas_ua::pqz3k::{
    AuditorKeys, Checked, LandingAuditor, LegKeys, PqzKeyHandle, Reads, Scope, SecondCredit,
    SecondGroup, SecondKeys, VersionedKeys,
};
use scaas_ua::tax::TaxRefusal;
use scaas_ua::ua_portable::{payment_kem_record_digest, purpose_payment_kem};
use scaas_ua::wallet::entries::unsigned_entry;
use scaas_ua::wallet::{pqz_pool_typed_data, ua_sig, Error, Wallet};
use scaas_ua::{derive_ua, keccak256};
use serde_json::{json, Value};

const C: [u8; 32] = [0x7D; 32];
const PAY_ID: [u8; 32] = [0x1D; 32];
const W: u64 = 1000;
const SELLER: &str =
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
/// The one excepted class: a token with its own key and no openings.
const EXPOSED: PqzPoolRules = PqzPoolRules {
    key_scope: 3,
    ..PLAIN
};
/// The parties' versions and the byte of their keys, as [`read`] has them.
const PARTIES: [([u8; 32], u8, u64); 5] = [
    (PAYEE, 0x60, 1),
    (TAX, 0x61, 2),
    (FEE, 0x62, 3),
    (AUD, 0x63, 4),
    (C, 0x64, 5),
];

fn merged(rules: PqzPoolRules) -> PqzPoolRules {
    PqzPoolRules {
        withdraw_form: 1,
        ..rules
    }
}
/// [`read`] with C among the parties, its key `pk_c` where the wallet under test holds it.
fn read_c<'a>(rules: &PqzPoolRules, pk_c: Option<Vec<u8>>) -> BuildRead<'a> {
    let mut r = read(rules);
    let mut c = party(C, 0x64, 5);
    if let Some(pk) = pk_c {
        c.key = Some(pk);
    }
    r.parties.push(c);
    r
}

/// The node's job of the entry `ty` over `args`: its contract entry, its token and every argument by its name, the proof as given.
fn job(ty: &str, args: &Value) {
    let op = unsigned_entry(ty, &TOKEN, args).unwrap().op.expect("a job");
    assert_eq!(op["entry"], ty.replacen("Pqz", "mtx", 1));
    assert_eq!(op["token"], hx(&TOKEN));
    let names = |v: &Value| -> Vec<String> { v.as_object().unwrap().keys().cloned().collect() };
    assert_eq!(names(&op["args"]), names(args));
    assert_eq!(op["args"]["proof"], args["proof"]);
}

struct Keys(BuildRead<'static>, Vec<PqzPoolKeyRecord>);
impl Keys {
    fn of(rules: &PqzPoolRules, r: BuildRead<'static>) -> Self {
        let records = r.parties.iter().map(|p| PqzPoolKeyRecord {
            scope: rules.key_scope,
            version: p.record.as_ref().unwrap().version,
            pqz_key_hash: pqz_key_hash(p.key.as_ref().unwrap()).unwrap(),
            open_kem_hash: match rules.opening {
                true => keccak256(p.open_kem.as_ref().unwrap()),
                false => [0; 32],
            },
        });
        let records = records.collect();
        Self(r, records)
    }
    fn of_ua(&self, ua: [u8; 32], rules: &PqzPoolRules) -> PqzPoolReaderKey<'_> {
        let i = PARTIES.iter().position(|p| p.0 == ua).unwrap();
        let p = &self.0.parties[i];
        PqzPoolReaderKey {
            ua,
            key: p.key.as_ref().unwrap(),
            open_kem: rules.opening.then(|| &p.open_kem.as_ref().unwrap()[..]),
            record: &self.1[i],
        }
    }
    fn auditor(&self, rules: &PqzPoolRules) -> Option<PqzPoolReaderKey<'_>> {
        rules.auditor.then(|| self.of_ua(AUD, rules))
    }
    /// The payee's request with its payout bundle for a token of `rules`.
    fn request(&self, w: &World, rules: &PqzPoolRules) -> PqzPoolRequest {
        self.request_of(w, rules, PAYEE)
    }
    fn request_of(&self, w: &World, rules: &PqzPoolRules, payee: [u8; 32]) -> PqzPoolRequest {
        let seller = Wallet::from_mnemonic(SELLER, "").unwrap();
        let payee = seller.pqz_pool_spend(payee).unwrap();
        let (p, record) = (&self.0.parties[0], self.1[0]);
        let read = PqzPoolIssueRead {
            kem_pk_hash: payee.payment_kem_key(1).unwrap().kem_pk_hash(),
            record: Some(record),
            reads_agreed: true,
        };
        let mut b = json!({"scope": hx(&[rules.key_scope]), "version": hx(&record.version.to_be_bytes()),
            "pqzKey": hx(p.key.as_ref().unwrap()), "pqzKeyHash": hx(&record.pqz_key_hash)});
        if rules.key_scope != 1 {
            b["openKemHash"] = hx(&record.open_kem_hash).into();
        }
        if rules.opening {
            b["openKem"] = hx(p.open_kem.as_ref().unwrap()).into();
        }
        let f = payee.issue_request(&w.t, 1, 1, &read, Some(&b)).unwrap();
        PqzPoolRequest::read(&f, PqzPoolRequestOrigin::OffChain).unwrap()
    }
}
fn to(r: &PqzPoolRequest) -> PqzPoolPayTo<'_> {
    PqzPoolPayTo {
        request: r,
        held: None,
    }
}
fn step_b<'a>(
    w: &'a World,
    rules: PqzPoolRules,
    a: &'a PqzPoolTaxLanded,
    r: &'a PqzPoolRequest,
    k: &'a Keys,
) -> PqzPoolStepBArgs<'a> {
    PqzPoolStepBArgs {
        token: &w.t,
        domain: &DOMAIN,
        rules,
        record: &a.record,
        amount: None,
        to: PqzPoolStepBTo::Request(to(r)),
        auditor: k.auditor(&rules),
        sender: SENDER_B,
    }
}
const NAMED: PqzPoolStepASecond = PqzPoolStepASecond {
    ua: C,
    pay_id: PAY_ID,
};
/// The payment of `p` with C, prepared from step A on.
fn prepare(
    w: &World,
    rules: PqzPoolRules,
    r: &BuildRead,
    p: &TaxPayment,
    c: Option<[u8; 32]>,
) -> Result<PqzPoolTaxPrepared, TaxError> {
    let (a, d) = (w.args(rules), deposits(0));
    let mut q = pay(r, p, Some(&d));
    q.second_auditor = c;
    w.h.prepare_tax_payment(&a, 0, None, &q, &mut KeyCache::default())
}
fn again(
    w: &World,
    rules: PqzPoolRules,
    after: &PqzPoolTaxLanded,
    r: &BuildRead,
    p: &TaxPayment,
    c: Option<[u8; 32]>,
) -> Result<PqzPoolTaxPrepared, TaxError> {
    let d = deposits(0);
    let mut q = pay(r, p, Some(&d));
    q.second_auditor = c;
    let cache = &mut KeyCache::default();
    w.h.prepare_tax_step_b(&w.t, &DOMAIN, &rules, after, FEE_A, None, &q, cache)
}
/// A landed step A with C as the page gives it.
fn landed_c(op: &Value, rules: &PqzPoolRules, second: &PqzPoolStepASecond) -> PqzPoolTaxLanded {
    PqzPoolTaxLanded {
        second_auditor: Some(*second),
        ..landed(op, rules)
    }
}
fn parts<'a>(rules: &'a PqzPoolRules, salt: [u8; 16]) -> Parts<'a> {
    Parts {
        at: (DOMAIN.chain_id, UID, TOKEN),
        rules,
        slot2: if rules.opening {
            PQZL_SPLIT_ID
        } else {
            PQZL_ID
        },
        payee: PAYEE,
        second_auditor: C,
        pay_id: PAY_ID,
        auditor: (AUD, 4),
        salt,
    }
}

/// `b` verifies under `op` with the variant's tag and id, over the hash of the entry's own struct `bound`; the entry takes its arguments.
fn holds(op: u8, name: PoolName, f: Flags, b: (&[u8], &[u8]), ty: &str, bound: &Value) {
    pqz_ffi::pool::init().unwrap();
    let what = format!("{name:?} {f:?}");
    assert_eq!(pqz_ffi::pool::verify(op, b.0, b.1), Ok(true), "{what}");
    let s = decode_pool(op, b.0).unwrap();
    assert_eq!(s.header.op_tag, op_tag(name, f), "{what}");
    let ids = match op {
        9 => [PQZH_POOL_ID_MDS; 2],
        22 => [PQZH_POOL_TAX_AUD2_ID_MDS, PQZH_POOL_TAX_AUD2_ID_P2],
        _ => [PQZH_POOL_AUD2_ID_MDS, PQZH_POOL_AUD2_ID_P2],
    };
    assert!(op == 9 || ids.contains(&s.header.psid), "{what}");
    let td = pqz_pool_typed_data(ty, &TOKEN, DOMAIN.chain_id, &UID, bound).unwrap();
    assert_eq!(s.header.ctx, td.struct_hash().unwrap(), "{what}");
    let mut bad = b.1.to_vec();
    bad[4000] ^= 1;
    assert_ne!(pqz_ffi::pool::verify(op, b.0, &bad), Ok(true), "{what}");
}
/// The struct the proof is over: the twin's with C's words, which stand in `a` too.
fn bound(b: &PqzPoolWithdrawBuilt, words: &[&str]) -> Value {
    let mut op = b.op.clone();
    for w in words {
        op[*w] = b.second.as_ref().unwrap()[*w].clone();
    }
    op
}
fn no_verdict() -> Value {
    let z = hx(&[0; 32]);
    json!({"pqzVerdict": {"token": hx(&TOKEN), "chainId": "0", "proofSystemId": z, "statementHash": z, "proofHash": z,
        "pqzVerifierEpoch": "0", "validUntil": "0"}, "sig": {"keyData": "0x", "signature": "0x", "members": []}})
}
fn out_of(b: &PqzPoolWithdrawBuilt) -> Value {
    let o = b.out.as_ref().unwrap();
    json!({"u": hx(&o.u), "vRecipient": hx(&o.v_recipient), "vAuditor": hx(&o.v_auditor),
        "openingTo": o.opening_to, "openingAuditor": o.opening_auditor})
}
fn openings_hash(all: &[&Value]) -> [u8; 32] {
    let word = |n: usize| [&[0; 24][..], &(n as u64).to_be_bytes()].concat();
    let bytes = |b: Vec<u8>| {
        let pad = vec![0; b.len().wrapping_neg() % 32];
        [word(b.len()), b, pad].concat()
    };
    let part = |o: &&Value| {
        let (ct, eph, seed) = (h(&o["mlkemCt"]), h(&o["x25519Eph"]), h(&o["sealedSeed"]));
        let ct = bytes(ct);
        [word(96), eph, word(96 + ct.len()), ct, bytes(seed)].concat()
    };
    let parts: Vec<_> = all.iter().map(part).collect();
    let mut at = 32 * parts.len();
    let mut head = vec![];
    for p in &parts {
        head.extend(word(at));
        at += p.len();
    }
    keccak256(&[head, parts.concat()].concat())
}

/// C's key of a registry-key token, held by the wallet under test, with its record.
struct Reader(PqzKey, Vec<u8>);
impl Reader {
    fn new(w: &World) -> Self {
        let k = w.w.pqz_key(0, 7).unwrap();
        let pk = k.pk().to_vec();
        Self(k, pk)
    }
    fn key(&self) -> SecondKey<'_> {
        SecondKey {
            ua: C,
            version: 5,
            registered: &self.1,
        }
    }
}
fn handle(ua: [u8; 32]) -> PqzKeyHandle {
    let (_, b, version) = *PARTIES.iter().find(|p| p.0 == ua).unwrap();
    let scope = Scope {
        account: 0,
        index: 0,
        ua,
        kind: 0x0131,
        chain_uid: UID,
        token: Some(TOKEN),
        version,
    };
    PqzKeyHandle::vectors_from_secrets(&[b; 32], &[b; 96], &scope).unwrap()
}
const FINAL: Reads = Reads {
    block: 90,
    finalized: true,
    strict_majority: true,
};

/// The keys of the party `i` of the read and their version.
fn keys_at<'a>(r: &'a BuildRead, i: usize) -> VersionedKeys<'a> {
    let p = &r.parties[i];
    VersionedKeys {
        version: p.record.as_ref().unwrap().version,
        keys: LegKeys {
            pk: p.key.as_ref().unwrap(),
            kem_pk: p.open_kem.as_ref().unwrap(),
        },
    }
}

/// Every reader of an opening token's payout, over its own part alone: C, the state's auditor of each group, every payee of its slot.
fn opened(l: &Landed, r: &BuildRead, amounts: &[u64], aud: bool, what: &str) {
    let key = |i: usize| Some(keys_at(r, i));
    let taxed = amounts.len() > 1;
    let keys = SecondKeys {
        payee: key(0),
        tax_account: taxed.then(|| key(1)).flatten(),
        fee_payee: (amounts.len() > 2).then(|| key(2)).flatten(),
        auditor: aud.then(|| LandingAuditor {
            version: 4,
            keys: AuditorKeys {
                ua: AUD,
                pk: r.parties[3].key.as_ref().unwrap(),
                kem_pk: r.parties[3].open_kem.as_ref().unwrap(),
            },
        }),
        second_auditor: key(4),
    };
    let at = l.at();
    let got = handle(C).read_second_auditor(&at, &keys).unwrap();
    let got = got.expect(what);
    assert_eq!(got.read.legs, [(PAYEE, Some(amounts[0]))], "{what}");
    assert_eq!(got.read.payer, None, "{what}: a payout names no payer");
    assert_eq!(
        (got.tax, got.read.pay_id),
        (amounts.get(1).copied(), PAY_ID)
    );
    if aud {
        let of = |g| handle(AUD).audit_second_auditor_entry(&at, &keys, g);
        let sums = |g| -> Vec<_> {
            of(g)
                .unwrap()
                .expect(what)
                .legs
                .iter()
                .map(|l| l.0)
                .collect()
        };
        let want: Vec<_> = amounts.iter().map(|a| Some(*a)).collect();
        assert_eq!(
            sums(SecondGroup::Payment),
            want[..want.len().min(2)],
            "{what}"
        );
        if amounts.len() > 2 {
            assert_eq!(sums(SecondGroup::Fee), want[2..], "{what}");
        }
    }
    // the payee, from its pending slot, whose blob's origin alone led to the entry
    let blobs = [[0xB1; 20], [0xB2; 20]];
    let mut slot = [0; 32];
    slot[..20].copy_from_slice(&blobs[0]);
    slot[20..22].copy_from_slice(&16u16.to_be_bytes());
    slot[22..24].copy_from_slice(&(16 + scaas_ua::facade::pqz_pack::PKP as u16).to_be_bytes());
    slot[31] = 77;
    let c = SecondCredit {
        index: 0,
        slot,
        at: SecondAt {
            list_word: None,
            ..at
        },
        blobs,
        reads: FINAL,
    };
    let got = handle(PAYEE)
        .check_second_auditor_credit(&c, &keys)
        .unwrap();
    assert!(
        matches!(got.outcome, Checked::Accepted(_, n) if n == amounts[0]),
        "{what}"
    );
    assert_eq!(got.named.second_auditor, C, "{what}");
}

/// The merged withdraw and the two steps with C, on each class of token and with the state's auditor or none: every proof verifies over the
/// entry's own struct, the entry takes the arguments, and each reader finds its amount in what the token stores.
#[test]
fn hidden_payouts_with_c_prove_and_are_read() {
    let forms = [
        (PoolMatrix::Mds, PLAIN),
        (PoolMatrix::P2, NO_AUDITOR),
        (PoolMatrix::Mds, OPENING),
        (
            PoolMatrix::P2,
            PqzPoolRules {
                auditor: false,
                ..OPENING
            },
        ),
    ];
    for (matrix, rules) in forms {
        let what = format!("openings {}, auditor {}", rules.opening, rules.auditor);
        let w = world(matrix);
        let c = Reader::new(&w);
        let k = Keys::of(
            &rules,
            read_c(&rules, (!rules.opening).then(|| c.1.clone())),
        );
        let r = k.request(&w, &rules);
        let aud = k.auditor(&rules);
        let second = PqzPoolSecondAuditor {
            key: k.of_ua(C, &rules),
            pay_id: PAY_ID,
        };
        let one = merged(rules);
        let m = w
            .h
            .prove_withdraw_hidden_second_auditor(&w.args(one), &to(&r), aud.as_ref(), &second, W)
            .unwrap();
        let flags = |u| Flags {
            a: false,
            c: false,
            l: false,
            u,
        };
        let words = ["secondAuditorUA", "secondAuditorKeyVersion", "payId"];
        let ty = "PqzPoolWithdrawHiddenSecondAuditor";
        let (over, f) = (bound(&m, &words), flags(rules.auditor));
        holds(
            21,
            PoolName::WithdrawHiddenAud2,
            f,
            (&m.stmt, &m.proof),
            ty,
            &over,
        );
        let args = json!({"w": m.op, "out": out_of(&m), "a": m.second, "proof": hx(&m.proof), "pqzVerdict": no_verdict()});
        job(ty, &args);

        let auditor = rules.auditor.then_some(AUD);
        let a = w
            .h
            .prove_withdraw_step_a_second_auditor(&w.args(rules), &to(&r), auditor, &NAMED, W, 3)
            .unwrap();
        let ty = "PqzPoolWithdrawStepASecondAuditor";
        let over = bound(&a, &["secondAuditorUA", "payId"]);
        holds(
            9,
            PoolName::WithdrawCommit,
            flags(false),
            (&a.stmt, &a.proof),
            ty,
            &over,
        );
        let args =
            json!({"w": a.op, "a": a.second, "proof": hx(&a.proof), "pqzVerdict": no_verdict()});
        assert!(unsigned_entry(ty, &TOKEN, &args).is_ok());
        assert!(a.out.is_none());
        let after = landed_c(&a.op, &rules, &NAMED);
        let args_b = step_b(&w, rules, &after, &r, &k);
        let b =
            w.h.prove_withdraw_step_b_second_auditor(&args_b, &NAMED, &second.key)
                .unwrap();
        let ty = "PqzPoolWithdrawStepBSecondAuditor";
        let (over, f) = (
            bound(&b, &["secondAuditorKeyVersion"]),
            flags(rules.auditor),
        );
        holds(20, PoolName::NoteOutAud2, f, (&b.stmt, &b.proof), ty, &over);
        let args = json!({"b": b.op, "out": out_of(&b), "a": b.second, "proof": hx(&b.proof), "pqzVerdict": no_verdict()});
        assert!(unsigned_entry(ty, &TOKEN, &args).is_ok());

        for (b, salt) in [(&m, [0; 16]), (&b, after.record.salt)] {
            let (o, a) = (out_of(b), b.second.as_ref().unwrap());
            let mut all = vec![&o["openingTo"], &o["openingAuditor"]];
            all.push(&a["openingSecondAuditor"]);
            let want = if rules.opening {
                openings_hash(&all)
            } else {
                [0; 32]
            };
            assert_eq!(h(&b.op["openingsHash"]), want, "{what}");
            let l = Landed::paid(b, &parts(&rules, salt));
            assert!(l.at().named().unwrap().pay_id == PAY_ID);
            if rules.opening {
                opened(&l, &k.0, &[W], rules.auditor, &what);
                continue;
            }
            let got = c.0.read_second_auditor(&l.at(), &c.key()).unwrap();
            assert_eq!(got.legs, [(PAYEE, Some(W))], "{what}");
            assert_eq!((got.payer, got.pay_id), (None, PAY_ID), "{what}");
        }
    }
}

/// The state's auditor of a pool payout on a registry-key token: its copy of every leg, reached from the blob alone.
#[test]
fn the_state_s_auditor_reads_a_payout_with_c() {
    let w = world(PoolMatrix::Mds);
    let a = w.w.pqz_key(1, 21).unwrap();
    let pk = a.pk().to_vec();
    let mut r = read_c(&PLAIN, None);
    r.parties[3].key = Some(pk.clone());
    let made = prepare(&w, PLAIN, &r, &payment(true), Some(C)).unwrap();
    let (_, b) = prove(&w, PLAIN, &made);
    let l = Landed::taxed(&b, &parts(&PLAIN, [0; 16]));
    let auditor = SecondKey {
        ua: AUD,
        version: 4,
        registered: &pk,
    };
    let at = SecondAt {
        list_word: None,
        ..l.at()
    };
    let got = a.audit_second_auditor_entry(&at, &auditor).unwrap();
    assert_eq!(got, [Some(1000), Some(100), Some(13)]);
    // an entry the words say has no copy for it
    let mut meta = l.meta;
    meta[23] ^= 1;
    let none = SecondAt {
        second_auditor_meta: meta,
        ..at
    };
    let used = vectors_key_uses();
    assert_eq!(
        a.audit_second_auditor_entry(&none, &auditor).err(),
        Some(Error::Argument)
    );
    assert_eq!(vectors_key_uses(), used);
}

/// Step A and step B of a prepared payment with C, each proved.
fn prove(
    w: &World,
    rules: PqzPoolRules,
    p: &PqzPoolTaxPrepared,
) -> (PqzPoolTaxLanded, PqzPoolTaxBuilt) {
    let c = yes(p);
    let a = w.h.prove_tax_step_a(&w.args(rules), p, &c).unwrap();
    assert_eq!(Some(&a.op), p.shown().step_a.as_ref());
    let (_, _, pay_id) = p.shown().second_auditor.unwrap();
    let named = PqzPoolStepASecond { ua: C, pay_id };
    let over = bound(&a, &["secondAuditorUA", "payId"]);
    assert_eq!(h(&over["payId"]), pay_id);
    let none = Flags {
        a: false,
        c: false,
        l: false,
        u: false,
    };
    let ty = "PqzPoolWithdrawStepASecondAuditor";
    holds(
        9,
        PoolName::WithdrawCommit,
        none,
        (&a.stmt, &a.proof),
        ty,
        &over,
    );
    let after = landed_c(&a.op, &rules, &named);
    let b = w.h.prove_tax_step_b(p, &after, &c).unwrap();
    (after, b)
}
fn tax_keys<'a>(r: &'a BuildRead) -> Vec<PqzPoolTaxKey<'a>> {
    let one = |p: &'a scaas_ua::facade::pqz::PartyRead| PqzPoolTaxKey {
        ua: p.ua,
        version: p.record.as_ref().unwrap().version,
        pk: p.key.as_ref().unwrap(),
    };
    r.parties.iter().map(one).collect()
}
fn amounts(p: &PqzPoolTaxPaid) -> [u64; 3] {
    [p.net, p.tax, p.hidden_fee]
}

/// The taxed payout with C in every shape the set gives its token: both steps prove, step B's struct names no reference and step A's does,
/// and what the token stores is read back by C, and by the payer from its words and state alone.
#[test]
fn taxed_payouts_with_c_prove_and_are_read_back() {
    let no_auditor = PqzPoolRules {
        auditor: false,
        ..OPENING
    };
    let group = PayReference::Sealed {
        meta: meta(),
        to: SealTo::PaymentGroup,
    };
    let forms = [
        (PoolMatrix::Mds, NO_AUDITOR, false),
        (PoolMatrix::P2, NO_AUDITOR, true),
        (PoolMatrix::Mds, PLAIN, false),
        (PoolMatrix::P2, PLAIN, true),
        (PoolMatrix::P2, no_auditor, false),
        (PoolMatrix::Mds, OPENING, true),
    ];
    for (matrix, rules, fee) in forms {
        let name = aud2_tax_shape(rules.opening, fee, rules.auditor).unwrap();
        let what = format!(
            "{name:?}, openings {}, auditor {}",
            rules.opening, rules.auditor
        );
        let w = world(matrix);
        let c = Reader::new(&w);
        let r = read_c(&rules, (!rules.opening).then(|| c.1.clone()));
        let mut p = payment(fee);
        if rules.opening {
            p.reference = group.clone();
        }
        let made = prepare(&w, rules, &r, &p, Some(C)).unwrap();
        let shown = made.shown();
        let (ua, version, pay_id) = shown.second_auditor.unwrap();
        assert_eq!((ua, version), (C, 5), "{what}");
        assert!(!shown.proof_needed_by_second_auditor, "{what}");
        assert_eq!(shown.second_auditor_reads_tax, rules.opening, "{what}");
        assert!(shown.step_b.get("payId").is_none(), "{what}: step A's");
        assert_eq!(shown.pay_no_readers.contains(&C), rules.opening, "{what}");
        let (after, b) = prove(&w, rules, &made);
        let f = Flags {
            a: false,
            c: false,
            l: false,
            u: rules.auditor,
        };
        let ty = "PqzPoolPayWithTaxSecondAuditor";
        holds(22, name, f, (&b.stmt, &b.proof), ty, &b.op);
        let args =
            json!({"b": b.op, "out": b.out, "proof": hx(&b.proof), "pqzVerdict": no_verdict()});
        job(ty, &args);
        let six = [
            "Payee",
            "Tax",
            "Auditor",
            "SecondAuditor",
            "Fee",
            "FeeAuditor",
        ];
        let six = six.map(|k| &b.out[format!("opening{k}")]);
        let want = if rules.opening {
            openings_hash(&six)
        } else {
            [0; 32]
        };
        assert_eq!(h(&b.op["openingsHash"]), want, "{what}");
        // the second group is the fee's alone, or a split shape's with the tax leg
        let two = name.leg_groups().len() == 2;
        let split = name.leg_groups()[0] == 1;
        assert_eq!(!h(&b.out["uTax"]).is_empty(), split, "{what}");
        assert_eq!(!h(&b.out["uFee"]).is_empty(), two && !split, "{what}");

        let l = Landed::taxed(
            &b,
            &Parts {
                pay_id,
                ..parts(&rules, [0; 16])
            },
        );
        let all: &[u64] = if fee { &[1000, 100, 13] } else { &[1000, 100] };
        if rules.opening {
            let l = Landed::taxed(
                &b,
                &Parts {
                    pay_id,
                    ..parts(&rules, [0; 16])
                },
            );
            assert_ne!(pay_id, PAY_ID);
            let keys = &r;
            let got = opened_tax(&l, keys, rules.auditor);
            assert_eq!(got, (Some(1000), Some(100), true), "{what}");
        } else {
            let got = c.0.read_second_auditor(&l.at(), &c.key()).unwrap();
            assert_eq!(got.legs, [(PAYEE, Some(1000))], "{what}");
        }

        // the payer again, restored from its words
        let restored = wallet();
        let spend = restored.pqz_pool_spend(UA).unwrap();
        let k = tax_keys(&r);
        let at = PqzPoolTaxSecondAt {
            nullifier: after.record.nullifier,
            at: SecondAt {
                list_word: None,
                ..l.at()
            },
            keys: &k,
            second_open_kem: rules
                .opening
                .then(|| &r.parties[4].open_kem.as_ref().unwrap()[..]),
            kem_keys: [None; 2],
        };
        let before = counters();
        let (got, named) = spend
            .read_tax_payment_second_auditor(&w.t, &at)
            .unwrap()
            .expect("its own");
        let full = spend.full_view().unwrap();
        assert_eq!(
            full.read_tax_payment_second_auditor(&w.t, &at),
            Ok(Some((got, named))),
            "{what}"
        );
        assert_eq!(counters(), before);
        let mut want = [0; 3];
        want[..all.len()].copy_from_slice(all);
        assert_eq!(amounts(&got), want, "{what}");
        assert_eq!((got.payee, got.tax_account), (PAYEE, TAX));
        assert_eq!(got.fee_payee, fee.then_some(FEE));
        assert_eq!((got.class, got.terms.min_amt, got.pay_id), (1, 500, pay_id));
        let no = got.reference.map(|r| (r.salt, r.pay_no));
        assert_eq!(
            no,
            rules.opening.then_some(([0x5A; 32], [0x9A; 32])),
            "{what}"
        );
        assert_eq!((named.second_auditor, named.state_copy), (C, rules.auditor));
        assert_eq!(format!("{at:?}"), "PqzPoolTaxSecondAt { .. }");
        foreign(&w, &at, &l, &r, &what);
    }
}

fn opened_tax(l: &Landed, r: &BuildRead, aud: bool) -> (Option<u64>, Option<u64>, bool) {
    let key = |i: usize| Some(keys_at(r, i));
    let keys = SecondKeys {
        payee: key(0),
        tax_account: key(1),
        fee_payee: key(2),
        auditor: aud.then(|| LandingAuditor {
            version: 4,
            keys: AuditorKeys {
                ua: AUD,
                pk: r.parties[3].key.as_ref().unwrap(),
                kem_pk: r.parties[3].open_kem.as_ref().unwrap(),
            },
        }),
        second_auditor: key(4),
    };
    let got = handle(C).read_second_auditor(&l.at(), &keys).unwrap();
    let got = got.expect("the payment is C's");
    (got.read.legs[0].1, got.tax, got.reference.is_some())
}

/// Whose payment it is, is the encryption's to say: another wallet's answer is `None`, and so is this one's with any stored ciphertext of
/// the payee's group changed, C's copy among them; a second blob, a key or a word that is not the entry's is read again.
fn foreign(w: &World, at: &PqzPoolTaxSecondAt, l: &Landed, r: &BuildRead, what: &str) {
    use scaas_ua::facade::pqz_pack::{PKP, VP};
    let read = |p: &PqzPoolTaxSecondAt| w.h.read_tax_payment_second_auditor(&w.t, p);
    assert!(read(at).unwrap().is_some(), "{what}: the control");
    let other = w.w.pqz_pool_spend([0x52; 32]).unwrap();
    let got = other.read_tax_payment_second_auditor(&w.t, at);
    assert_eq!(got, Ok(None), "{what}: another payer's");
    let aud = l.record.unwrap().auditor_on;
    // the last byte of each part, from the blob's start: salt, u, v, the state's copy, C's
    let v = 1 + 16 + PKP + VP;
    let mut places = vec![("the salt", 16), ("u", v - VP - 1), ("the net", v - 1)];
    places.push(("C's copy", v + if aud { VP } else { 0 } + VP - 1));
    if aud {
        places.push(("the state's copy", v + VP - 1));
    }
    let with = |code: &[u8]| {
        read(&PqzPoolTaxSecondAt {
            at: SecondAt { code, ..at.at },
            ..*at
        })
    };
    for (part, i) in places {
        let mut code = l.main.clone();
        code[i] ^= 1;
        assert_eq!(with(&code), Ok(None), "{what}: {part}");
    }
    let no = Err(Error::Argument);
    if let Some(code) = &l.other {
        let mut code = code.clone();
        code[PKP] ^= 1;
        let a = SecondAt {
            other: Some(&code),
            ..at.at
        };
        assert_eq!(read(&PqzPoolTaxSecondAt { at: a, ..*at }), no, "{what}");
        let a = SecondAt {
            other: None,
            ..at.at
        };
        assert_eq!(read(&PqzPoolTaxSecondAt { at: a, ..*at }), no, "{what}");
    }
    let mut nullifier: Elem = at.nullifier;
    nullifier[0] ^= 1;
    assert_eq!(read(&PqzPoolTaxSecondAt { nullifier, ..*at }), no, "{what}");
    let k = tax_keys(r);
    let used: Vec<usize> = (0..5)
        .filter(|i| match i {
            2 => l.record.unwrap().fee_leg,
            3 => aud,
            _ => true,
        })
        .collect();
    for i in used {
        let mut less = k.clone();
        less.remove(i);
        let p = PqzPoolTaxSecondAt { keys: &less, ..*at };
        assert_eq!(read(&p), no, "{what}: without key {i}");
    }
    let kem = [1; 1568 + 32];
    let p = PqzPoolTaxSecondAt {
        second_open_kem: at.second_open_kem.is_none().then_some(&kem[..]),
        ..*at
    };
    assert_eq!(
        read(&p),
        no,
        "{what}: C's opening key, by the token's class"
    );
}

/// Reads an envelope's recipient keeps: the reference out of the payer's own seed, on a token without the opening.
#[test]
fn an_envelope_of_a_payout_with_c_reopens_for_the_payer() {
    let w = world(PoolMatrix::Mds);
    let seller = Wallet::from_mnemonic(SELLER, "").unwrap();
    let key = seller.ua_key(0x0131, 0, 0).unwrap();
    let ua = derive_ua(0x0131, &key.key_data(), false).unwrap();
    let kd = key.key_data();
    let kem = seller.payment_kem_key(ua, 2, 1).unwrap().kem_pk();
    let d = payment_kem_record_digest(&ua, 2, 1, &kem).unwrap();
    let sig = ua_sig(&key, None, &purpose_payment_kem(), &d).unwrap();
    let mut r = read_c(&NO_AUDITOR, None);
    r.parties[0].ua = ua;
    r.payment_kem = vec![PaymentKemRead {
        ua,
        latest: Some(KemLatest::Version(1)),
        record: Some(PaymentKemRecord {
            version: 1,
            kem_pk: &kem,
            kem_pk_hash: keccak256(&kem),
            sig: &sig,
            kind: 0x0131,
            key_data: &kd,
            members: &|_| None,
            at: &|_, _| None,
            accepted: None,
        }),
    }];
    let p = TaxPayment {
        payee: ua,
        reference: PayReference::Sealed {
            meta: meta(),
            to: SealTo::Payee,
        },
        ..payment(false)
    };
    let made = prepare(&w, NO_AUDITOR, &r, &p, Some(C)).unwrap();
    let (after, b) = prove(&w, NO_AUDITOR, &made);
    let l = Landed::taxed(
        &b,
        &Parts {
            payee: ua,
            pay_id: made.shown().second_auditor.unwrap().2,
            ..parts(&NO_AUDITOR, [0; 16])
        },
    );
    let k = tax_keys(&r);
    let at = PqzPoolTaxSecondAt {
        nullifier: after.record.nullifier,
        at: l.at(),
        keys: &k,
        second_open_kem: None,
        kem_keys: [Some(&kem), None],
    };
    let (got, _) =
        w.h.read_tax_payment_second_auditor(&w.t, &at)
            .unwrap()
            .unwrap();
    let no = got.reference.map(|r| (r.salt, r.pay_no));
    assert_eq!(no, Some(([0x5A; 32], [0x9A; 32])));
}

/// C is nobody of the payment, its key its record's, and a step B names what its step A did: each refused alone, nothing built.
#[test]
fn a_payout_with_c_is_refused_before_anything_is_built() {
    let w = world(PoolMatrix::Mds);
    let k = Keys::of(&PLAIN, read_c(&PLAIN, None));
    let r = k.request(&w, &PLAIN);
    let one = merged(PLAIN);
    let aud = k.auditor(&PLAIN);
    let good = PqzPoolSecondAuditor {
        key: k.of_ua(C, &PLAIN),
        pay_id: PAY_ID,
    };
    let before = counters();
    let hidden = |c: &PqzPoolSecondAuditor| {
        let e =
            w.h.prove_withdraw_hidden_second_auditor(&w.args(one), &to(&r), aud.as_ref(), c, W);
        e.err()
    };
    let step_a = |ua, auditor| {
        let c = PqzPoolStepASecond { ua, pay_id: PAY_ID };
        let a = w.args(PLAIN);
        let e =
            w.h.prove_withdraw_step_a_second_auditor(&a, &to(&r), auditor, &c, W, 0);
        e.err()
    };
    for (what, ua) in [
        ("no UA", [0; 32]),
        ("the payee", PAYEE),
        ("the auditor", AUD),
    ] {
        let mut c = good;
        c.key.ua = ua;
        assert_eq!(hidden(&c), Some(Error::Argument), "{what}");
        assert_eq!(step_a(ua, Some(AUD)), Some(Error::Argument), "{what}");
    }
    assert_eq!(
        step_a(C, None),
        Some(Error::Argument),
        "the token's auditor not given"
    );
    let mut c = good;
    c.key.key = k.0.parties[0].key.as_ref().unwrap();
    assert_eq!(
        hidden(&c),
        Some(Error::Argument),
        "a key that is not its record's"
    );

    let made = prepare(&w, PLAIN, &k.0, &payment(true), Some(C)).unwrap();
    let after = landed_c(made.shown().step_a.as_ref().unwrap(), &PLAIN, &NAMED);
    let args = PqzPoolStepBArgs {
        ..step_b(&w, PLAIN, &after, &r, &k)
    };
    let other = PqzPoolStepASecond { ua: FEE, ..NAMED };
    let e =
        w.h.prove_withdraw_step_b_second_auditor(&args, &other, &good.key);
    assert_eq!(e.err(), Some(Error::Argument), "another than step A's");

    let arg = Some(TaxError::from(Error::Argument));
    let p = payment(true);
    assert!(
        again(&w, PLAIN, &after, &k.0, &p, Some(C)).is_ok(),
        "control"
    );
    let e = again(&w, PLAIN, &after, &k.0, &p, None).err();
    assert_eq!(e, arg, "a record with C, a payment without");
    let bare = landed(made.shown().step_a.as_ref().unwrap(), &PLAIN);
    let e = again(&w, PLAIN, &bare, &k.0, &p, Some(C)).err();
    assert_eq!(e, arg, "a record without C, a payment with it");
    let mut q = p.clone();
    q.reference = PayReference::HandedOver { pay_id: [2; 32] };
    let e = again(&w, PLAIN, &after, &k.0, &q, Some(C)).err();
    assert_eq!(e, arg, "another reference than step A's");
    let e = w.h.prove_tax_step_b(&made, &bare, &yes(&made)).err();
    assert_eq!(e, arg, "another record than the prepared one");
    for (what, ua) in [
        ("payee", PAYEE),
        ("tax account", TAX),
        ("fee payee", FEE),
        ("auditor", AUD),
    ] {
        assert!(
            prepare(&w, PLAIN, &k.0, &p, Some(ua)).is_err(),
            "C as the {what}"
        );
    }
    let mut equal = k.0.clone();
    equal.parties[4].key = equal.parties[1].key.clone();
    let e = prepare(&w, PLAIN, &equal, &p, Some(C)).err();
    assert_eq!(
        e,
        Some(TaxError::Tax(TaxRefusal::EqualKeys)),
        "one key of two"
    );
    // C is one of the values shown
    let mut c = yes(&made);
    c.shown.second_auditor = None;
    let e = w.h.prove_tax_step_b(&made, &after, &c).err();
    assert_eq!(e, Some(TaxError::from(Error::PolicyRefused)));
    assert_eq!(counters(), before);
}

/// The holder's word on the exposure of its key of this token, and what is none: absent, of another token, of another chain.
const ACCEPT: AcceptTokenKeyExposure = AcceptTokenKeyExposure {
    chain_uid: UID,
    token: TOKEN,
};
fn unaccepted() -> [Option<AcceptTokenKeyExposure>; 3] {
    let (mut chain_uid, mut token) = (UID, TOKEN);
    (chain_uid[0], token[0]) = (!chain_uid[0], !token[0]);
    [
        None,
        Some(AcceptTokenKeyExposure { token, ..ACCEPT }),
        Some(AcceptTokenKeyExposure {
            chain_uid,
            ..ACCEPT
        }),
    ]
}

/// The same under the key of a token of its own without the opening: on the holder's word alone, which is asked before the key is used.
#[test]
fn the_state_s_auditor_s_token_key_reads_a_payout_with_c_on_its_word() {
    let w = world(PoolMatrix::Mds);
    let a = w.w.pqz_token_key_without_opening(0, 21, &UID, &TOKEN, 0);
    let a = a.unwrap();
    let pk = a.pk();
    let mut r = read_c(&EXPOSED, None);
    r.parties[3].key = Some(pk.clone());
    let made = prepare(&w, EXPOSED, &r, &payment(true), Some(C)).unwrap();
    let (_, b) = prove(&w, EXPOSED, &made);
    let l = Landed::taxed(&b, &parts(&EXPOSED, [0; 16]));
    let auditor = SecondKey {
        ua: AUD,
        version: 4,
        registered: &pk,
    };
    let used = vectors_key_uses();
    for no in unaccepted() {
        let e = a.audit_second_auditor_entry(&l.at(), &auditor, no.as_ref());
        assert_eq!(e.err(), Some(Error::TokenKeyExposureNotAccepted), "{no:?}");
    }
    assert_eq!(vectors_key_uses(), used);
    let got = a.audit_second_auditor_entry(&l.at(), &auditor, Some(&ACCEPT));
    assert_eq!(got, Ok(vec![Some(1000), Some(100), Some(13)]));
}

/// The one excepted class (SAU-0040): the payer is told before it proves, and C reads only by a proof this reader verified over the statement
/// state gives. The struct's hash and a merged payout's root are the source's; each changed alone, no proof and a crafted copy are
/// `ProofUnavailable` with C's key unused; a word of the state changed alone never reads.
#[test]
fn c_reads_a_payout_of_a_token_whose_verifier_signs_only_by_the_proof() {
    let w = world(PoolMatrix::Mds);
    let kc =
        w.w.pqz_token_key_without_opening(0, 1, &UID, &TOKEN, 0)
            .unwrap();
    let pk_c = kc.pk().to_vec();
    let r = read_c(&EXPOSED, Some(pk_c.clone()));
    let k = Keys::of(&EXPOSED, r.clone());
    assert!(EXPOSED.second_auditor_needs_proof());
    assert!(!OPENING.second_auditor_needs_proof() && !PLAIN.second_auditor_needs_proof());
    let q = k.request(&w, &EXPOSED);
    let second = PqzPoolSecondAuditor {
        key: k.of_ua(C, &EXPOSED),
        pay_id: PAY_ID,
    };
    let c = SecondKey {
        ua: C,
        version: 5,
        registered: &pk_c,
    };
    let keys: Vec<KeyAt> = tax_keys(&r)
        .iter()
        .map(|k| KeyAt {
            ua: k.ua,
            version: k.version,
            pk: k.pk,
        })
        .collect();

    let one = merged(EXPOSED);
    let aud = k.auditor(&EXPOSED);
    let m =
        w.h.prove_withdraw_hidden_second_auditor(&w.args(one), &to(&q), aud.as_ref(), &second, W)
            .unwrap();
    let a = w
        .h
        .prove_withdraw_step_a_second_auditor(&w.args(EXPOSED), &to(&q), Some(AUD), &NAMED, W, 0)
        .unwrap();
    let after = landed_c(&a.op, &EXPOSED, &NAMED);
    let args = step_b(&w, EXPOSED, &after, &q, &k);
    let b =
        w.h.prove_withdraw_step_b_second_auditor(&args, &NAMED, &second.key)
            .unwrap();
    let made = prepare(&w, EXPOSED, &r, &payment(true), Some(C)).unwrap();
    assert!(made.shown().proof_needed_by_second_auditor);
    let (taxed_after, t) = prove(&w, EXPOSED, &made);

    let p = parts(&EXPOSED, after.record.salt);
    let step = |a: &PqzPoolTaxLanded| SecondPayout::StepB { cw: a.record.cw };
    let hidden = SecondPayout::Merged {
        change_leaf: digest(&m.op["changeLeaf"]),
        v_memo: [0; 2],
        fee: FEE_A,
    };
    let root = digest(&m.op["root"]);
    let cases = [
        (
            21,
            Landed::paid(&m, &p),
            hidden,
            &m.stmt,
            &m.proof,
            Some(root),
        ),
        (
            20,
            Landed::paid(&b, &p),
            step(&after),
            &b.stmt,
            &b.proof,
            None,
        ),
        (
            22,
            Landed::taxed(&t, &p),
            step(&taxed_after),
            &t.stmt,
            &t.proof,
            None,
        ),
    ];
    for (op, l, payout, stmt, proof, root) in &cases {
        let source = SecondPoolProof {
            proof,
            ctx: decode_pool(*op, stmt).unwrap().header.ctx,
            root: *root,
        };
        let good = SecondPoolProven {
            at: l.at(),
            registry: [0x22; 20],
            token: &w.t,
            creator: false,
            payout: *payout,
            keys: &keys,
            source: Some(source),
        };
        let used = vectors_key_uses();
        let not = Some(Error::TokenKeyExposureNotAccepted);
        for a in unaccepted() {
            let got = kc.read_second_auditor_pool(&good, &c, a.as_ref());
            assert_eq!(got.err(), not, "op {op}: {a:?}");
            let got = kc.disclose_second_auditor_pool(&good, &c, a.as_ref());
            assert_eq!(got.err(), not, "op {op}: {a:?}");
        }
        let unavailable = |what: &str, p: SecondPoolProven| {
            let got = kc.read_second_auditor_pool(&p, &c, Some(&ACCEPT));
            assert_eq!(got, Ok(SecondOutcome::ProofUnavailable), "op {op}: {what}");
            assert_eq!(
                kc.disclose_second_auditor_pool(&p, &c, Some(&ACCEPT)),
                Ok(None),
                "op {op}: {what}"
            );
        };
        let with = |source| SecondPoolProven {
            source: Some(source),
            ..good
        };
        unavailable(
            "no source",
            SecondPoolProven {
                source: None,
                ..good
            },
        );
        let mut bad = proof.to_vec();
        bad[proof.len() / 2] ^= 1;
        unavailable(
            "another proof",
            with(SecondPoolProof {
                proof: &bad,
                ..source
            }),
        );
        unavailable(
            "an empty proof",
            with(SecondPoolProof {
                proof: &[],
                ..source
            }),
        );
        unavailable(
            "the struct's hash",
            with(SecondPoolProof {
                ctx: [1; 32],
                ..source
            }),
        );
        if root.is_some() {
            unavailable(
                "no root",
                with(SecondPoolProof {
                    root: None,
                    ..source
                }),
            );
            let other = with(SecondPoolProof {
                root: Some([7; 8]),
                ..source
            });
            unavailable("another root", other);
        }
        // a crafted copy the token's verifier let in: the proof is not of it
        let copy = 1 + 16 + scaas_ua::facade::pqz_pack::PKP + 2 * scaas_ua::facade::pqz_pack::VP;
        let mut code = l.main.clone();
        code[copy + 9] ^= 1;
        let at = SecondAt {
            code: &code,
            ..l.at()
        };
        unavailable("a crafted copy", SecondPoolProven { at, ..good });
        // the state's words, each changed alone
        let payout = match *payout {
            SecondPayout::StepB { mut cw } => {
                cw[0] ^= 1;
                SecondPayout::StepB { cw }
            }
            SecondPayout::Merged {
                change_leaf,
                v_memo,
                ..
            } => SecondPayout::Merged {
                change_leaf,
                v_memo,
                fee: FEE_A + 1,
            },
        };
        unavailable("the pool's record", SecondPoolProven { payout, ..good });
        let mut swapped = keys.clone();
        swapped[0].pk = keys[1].pk;
        let other = SecondPoolProven {
            keys: &swapped,
            ..good
        };
        unavailable("another key of the payee", other);

        let argument = |what: &str, p: SecondPoolProven| {
            let got = kc.read_second_auditor_pool(&p, &c, Some(&ACCEPT));
            assert_eq!(got.err(), Some(Error::Argument), "op {op}: {what}");
        };
        argument("no keys", SecondPoolProven { keys: &[], ..good });
        let list = SecondAt {
            list_word: None,
            ..l.at()
        };
        argument("the list", SecondPoolProven { at: list, ..good });
        for (what, rules) in [("an opening token", OPENING), ("the chain verifies", PLAIN)] {
            let at = SecondAt {
                slot0: pool_second::slot0(&rules),
                ..l.at()
            };
            argument(what, SecondPoolProven { at, ..good });
        }
        assert_eq!(vectors_key_uses(), used, "op {op}: C's key is not used");
        // the built reader of this class takes no payout for a payment from a balance
        let SecondOutcome::Read(got) = kc
            .read_second_auditor_pool(&good, &c, Some(&ACCEPT))
            .unwrap()
        else {
            panic!("op {op}: the proof is refused");
        };
        assert_eq!(got.legs, [(PAYEE, Some(1000))], "op {op}");
        let shown = kc
            .disclose_second_auditor_pool(&good, &c, Some(&ACCEPT))
            .unwrap()
            .unwrap();
        assert_eq!((shown.amount, shown.kind), (1000, 3), "op {op}");
    }
    // the form is the record's: a merged payout's words are no step B's
    let (_, l, _, stmt, proof, _) = &cases[2];
    let source = SecondPoolProof {
        proof,
        ctx: decode_pool(22, stmt).unwrap().header.ctx,
        root: Some(root),
    };
    let p = SecondPoolProven {
        at: l.at(),
        registry: [0x22; 20],
        token: &w.t,
        creator: false,
        payout: hidden,
        keys: &keys,
        source: Some(source),
    };
    let got = kc.read_second_auditor_pool(&p, &c, Some(&ACCEPT));
    assert_eq!(got.err(), Some(Error::Argument));
}

/// The wallet of the words alone over the page that has its spend `s`, whose change stands at leaf 5.
fn recovered(w: &World, op: &Value, s: PqzPoolSpendWords) -> Result<PqzPoolRecovered, Error> {
    let own = w.args(PLAIN).note.path.leaf;
    let leaves = [
        [1; 8],
        [2; 8],
        [3; 8],
        own,
        [5; 8],
        digest(&op["changeLeaf"]),
    ];
    let record = PqzPoolDepositWords {
        commitment: w.pre,
        leaf_index: 3,
        source: 2,
        status: 2,
    };
    let read = PqzPoolRecoverRead {
        token: &w.t,
        creator: false,
        opening: false,
        reads_agreed: true,
        next_index: Some(6),
        deposit_count: Some(u64::from(NO) + 1),
        leaf_page: (0, &leaves),
        leaves: &[],
        deposits: &[(NO.into(), record)],
        sinks: &[],
        own: &[PqzPoolOwnDeposit {
            deposit_no: NO.into(),
            salt: SALT,
            denomination: V,
            credit: None,
            creator_memo: None,
        }],
        spends: &[s],
        deliveries: &[],
        first_delivery: Some(0),
        delivery_count: Some(0),
        carries: &[],
        entries: &[],
    };
    let restored = wallet();
    let spend = restored.pqz_pool_spend(UA).unwrap();
    let got = spend.pool_recover(&read);
    let full = spend.full_view().unwrap().pool_recover(&read);
    let lines = |r: &Result<PqzPoolRecovered, Error>| {
        let r = r.as_ref().map_err(|e| *e);
        r.map(|r| (r.lines[0].end, r.lines[0].notes.clone()))
    };
    assert_eq!(lines(&got), lines(&full), "the full handle's");
    got
}

/// A payout with C in the wallet's own line (SAU-0036): step A by its memo, the merged one by encrypting again to every reader, C among
/// them; a kind this build does not know, or words of the other kind, refuse the page.
#[test]
fn a_restored_wallet_follows_its_spends_with_c() {
    let w = world(PoolMatrix::Mds);
    let k = Keys::of(&PLAIN, read_c(&PLAIN, None));
    let r = k.request(&w, &PLAIN);
    let second = PqzPoolSecondAuditor {
        key: k.of_ua(C, &PLAIN),
        pay_id: PAY_ID,
    };
    let aud = k.auditor(&PLAIN);
    let m =
        w.h.prove_withdraw_hidden_second_auditor(
            &w.args(merged(PLAIN)),
            &to(&r),
            aud.as_ref(),
            &second,
            W,
        )
        .unwrap();
    let words = |op: &Value, kind| {
        let n = &op["nullifier"];
        let memo = digest(&op["vMemo"]);
        PqzPoolSpendWords {
            key: keccak256(&[h(&n["w0"]), h(&n["w1"])].concat()),
            kind,
            change_index: 5,
            w: 0,
            fee: FEE_A,
            fee_b: 0,
            fee_l: 0,
            salt: h(&op["salt"]).try_into().unwrap(),
            v_memo: [memo[0], memo[1]],
            cw: [0; 8],
            w_memo: [0; 8],
            hidden: true,
            paid: None,
        }
    };
    let keys = |names: &[(&str, [u8; 32])]| {
        let mut f = json!({});
        for (name, ua) in names {
            let key = k.of_ua(*ua, &PLAIN);
            let at = |s: &str| match *name {
                "recipient" => s.to_string(),
                n => format!("{n}{}{}", s[..1].to_uppercase(), &s[1..]),
            };
            f[*name] = hx(ua).into();
            f[at("keyVersion")] = hx(&key.record.version.to_be_bytes()).into();
            f[match *name {
                "recipient" => "pqzKey".into(),
                n => format!("{n}Key"),
            }] = hx(key.key).into();
        }
        PqzPoolPayoutKeys::read(&f).unwrap()
    };
    let two = [("recipient", PAYEE), ("auditor", AUD)];
    let all = keys(&[two[0], two[1], ("secondAuditor", C)]);
    // C's place taken by the hidden fee's payee, who is nobody here
    let another = keys(&[two[0], two[1], ("secondAuditor", FEE)]);
    let less = keys(&two);
    let o = m.out.as_ref().unwrap();
    let paid = |keys| {
        Some(PqzPoolPaidWords {
            keys,
            u: &o.u,
            v_recipient: &o.v_recipient,
        })
    };
    let good = PqzPoolSpendWords {
        paid: paid(&all),
        ..words(&m.op, 5)
    };
    let l = recovered(&w, &m.op, good).unwrap().lines.remove(0);
    let s = l.notes[0].spent.unwrap();
    assert_eq!((s.w, s.w_verified), (Some(W), true));
    assert_eq!(
        (l.end, l.notes[1].v),
        (PqzPoolLineEnd::Live, Some(V - W - FEE_A))
    );
    let end = |s| recovered(&w, &m.op, s).map(|r| r.lines[0].end);
    let waits = PqzPoolLineEnd::Waiting {
        position: 5,
        on: PqzPoolWaits::Payout,
    };
    assert_eq!(end(words(&m.op, 5)), Ok(waits), "without its words");
    let bad = PqzPoolSpendWords {
        paid: paid(&another),
        ..good
    };
    assert_eq!(end(bad), Ok(PqzPoolLineEnd::Dropped), "to another C");
    for (what, s) in [
        (
            "words without C",
            PqzPoolSpendWords {
                paid: paid(&less),
                ..good
            },
        ),
        (
            "C's words of a payout without one",
            PqzPoolSpendWords { kind: 1, ..good },
        ),
        (
            "no payout",
            PqzPoolSpendWords {
                hidden: false,
                paid: None,
                ..good
            },
        ),
        (
            "a kind of a later release",
            PqzPoolSpendWords { kind: 6, ..good },
        ),
        ("no kind", PqzPoolSpendWords { kind: 0, ..good }),
    ] {
        assert_eq!(end(s), Err(Error::Argument), "{what}");
    }

    let a =
        w.h.prove_withdraw_step_a_second_auditor(&w.args(PLAIN), &to(&r), Some(AUD), &NAMED, W, 3)
            .unwrap();
    let owed = PqzPoolSpendWords {
        fee_b: 3,
        cw: digest(&a.op["cw"]),
        w_memo: h(&a.op["wMemo"]).try_into().unwrap(),
        hidden: false,
        ..words(&a.op, 4)
    };
    let l = recovered(&w, &a.op, owed).unwrap().lines.remove(0);
    let s = l.notes[0].spent.unwrap();
    assert_eq!((s.w, s.w_verified), (Some(W), true));
    assert_eq!(
        (l.end, l.notes[1].v),
        (PqzPoolLineEnd::Live, Some(V - W - FEE_A - 3))
    );
}

// ------------------------------------------------------------------------------------ the verifier's requests (SAU-0073)

const VERIFIER: PqzPoolVerifier = PqzPoolVerifier {
    ua: [0x5E; 32],
    epoch: 2,
    now: 1_800_000_000,
    request_max_secs: 600,
    valid_max_secs: 3600,
    reads_agreed: true,
};
fn asked(entry: &str, args: Value, b: (&[u8], &[u8]), subject: [u8; 32]) -> Value {
    json!({"v": 1, "chainId": DOMAIN.chain_id, "token": hx(&TOKEN), "verifier": hx(&VERIFIER.ua), "pqzVerifierEpoch": 2,
        "op": {"entry": entry, "args": args}, "statement": hx(b.0), "proof": hx(b.1),
        "verdictValidUntil": "1800000420", "expiresAt": "1800000240", "subject": hx(&subject)})
}
/// The signature of `q` by `key`, the terms shown those of `q` as it stands.
fn signed(
    w: &World,
    q: &Value,
    of: &PqzPoolVerifyOf<'_>,
    key: &scaas_ua::wallet::UaKey,
) -> Option<Error> {
    let entry = q["op"]["entry"].as_str().unwrap();
    let disclose = entry.starts_with("verify");
    let shown = PqzPoolVerifyShown {
        class: if disclose {
            PqzPoolVerifyClass::Disclose
        } else {
            PqzPoolVerifyClass::NoteOut
        },
        entry,
        token: TOKEN,
        verifier: VERIFIER.ua,
        epoch: VERIFIER.epoch,
        expires_at: 1_800_000_240,
        verdict_valid_until: 1_800_000_420,
        statement_hash: keccak256(&h(&q["statement"])),
        proof_hash: keccak256(&h(&q["proof"])),
        deposit: None,
        links_recipient: !disclose,
        amount_in_clear: disclose,
    };
    let by = PqzPoolSigner::Ua(key);
    sign_verify_request(&DOMAIN, &w.t, q, of, &VERIFIER, &shown, &by, None, None).err()
}
/// The first six words of the step-A record made with C, at its place in the pool's namespace (`stepASecondAuditor`, slot 333).
fn step_a_words(nf: &Elem, cw: &Elem, payee: [u8; 32], c: [u8; 32]) -> PqzPoolRecordWords<6> {
    let bytes = |e: &Elem| -> Vec<u8> { e.iter().flat_map(|l| l.to_be_bytes()).collect() };
    let root = "997b267b1521885216829dbe1f28e2ddf10c1e4e8d7d3605ae7d1a677a88524d";
    let key = keccak256(&bytes(nf));
    let slot = keccak256(&[&key[..], &hex::decode(root).unwrap()].concat());
    let cw = bytes(cw);
    let (w0, w1) = (cw[..32].try_into().unwrap(), cw[32..].try_into().unwrap());
    PqzPoolRecordWords {
        slot,
        words: [w0, w1, payee, [0; 32], [0; 32], c],
    }
}
/// The paths of every value below `v`.
fn leaves(v: &Value, at: &str, out: &mut Vec<String>) {
    match v {
        Value::Object(o) => o
            .iter()
            .for_each(|(k, v)| leaves(v, &format!("{at}/{k}"), out)),
        Value::Array(a) => {
            (a.iter().enumerate()).for_each(|(i, v)| leaves(v, &format!("{at}/{i}"), out))
        }
        _ => out.push(at.into()),
    }
}
/// Each value of the entry's arguments changed by itself: nothing is signed, for the statement is rebuilt from them.
fn every_value_is_rebuilt(
    w: &World,
    q: &Value,
    of: &PqzPoolVerifyOf<'_>,
    key: &scaas_ua::wallet::UaKey,
    what: &str,
) {
    let mut paths = vec![];
    leaves(&q["op"]["args"], "/op/args", &mut paths);
    assert!(paths.len() > 12, "{what}");
    for p in paths {
        let mut x = q.clone();
        let v = x.pointer_mut(&p).unwrap();
        *v = match &*v {
            Value::String(s) if s.starts_with("0x") => {
                let mut b = h(v);
                match b.last_mut() {
                    Some(l) => *l ^= 1,
                    None => b = vec![1],
                }
                hx(&b).into()
            }
            n => {
                let n = n.as_str().map_or_else(|| n.as_u64(), |s| s.parse().ok());
                (n.unwrap() + 1).to_string().into()
            }
        };
        let e = signed(w, &x, of, key);
        let no = matches!(e, Some(Error::Argument | Error::HandoffMismatch));
        assert!(no, "{what}: {p}: {e:?}");
    }
}
/// Party `i` of `w`, which lives as long as its keys sign.
fn holder(w: &Wallet, i: u32) -> (scaas_ua::wallet::UaKey, [u8; 32]) {
    let key = w.ua_key(0x0131, i, 0).unwrap();
    let ua = derive_ua(0x0131, &key.key_data(), false).unwrap();
    (key, ua)
}

/// The payee asks for the verdict of each payout with C: the merged one, step A, step B, rebuilt from the entry's named fields, the
/// readers' records and the record of the step A made with C. Another word of any of them, and nothing is signed.
#[test]
fn a_verifier_request_of_a_payout_with_c_is_rebuilt_and_signed() {
    let held = wallet();
    let (key, payee) = holder(&held, 0);
    for (matrix, rules) in [(PoolMatrix::Mds, PLAIN), (PoolMatrix::P2, OPENING)] {
        let what = format!("openings {}", rules.opening);
        let w = world(matrix);
        let k = Keys::of(&rules, read_c(&rules, None));
        let r = k.request_of(&w, &rules, payee);
        let (aud, c) = (k.auditor(&rules), k.of_ua(C, &rules));
        let to_key = PqzPoolReaderKey {
            ua: payee,
            ..k.of_ua(PAYEE, &rules)
        };
        let second = PqzPoolSecondAuditor {
            key: c,
            pay_id: PAY_ID,
        };
        let one = merged(rules);
        let m = w
            .h
            .prove_withdraw_hidden_second_auditor(&w.args(one), &to(&r), aud.as_ref(), &second, W)
            .unwrap();
        let of_aud = rules.auditor.then_some(AUD);
        let a =
            w.h.prove_withdraw_step_a_second_auditor(&w.args(rules), &to(&r), of_aud, &NAMED, W, 3)
                .unwrap();
        let after = landed_c(&a.op, &rules, &NAMED);
        let b = w
            .h
            .prove_withdraw_step_b_second_auditor(&step_b(&w, rules, &after, &r, &k), &NAMED, &c)
            .unwrap();
        let record = step_a_words(&after.record.nullifier, &after.record.cw, payee, C);

        let entry = "mtxPoolWithdrawStepASecondAuditor";
        let args = json!({"w": a.op, "a": a.second});
        let q = asked(entry, args, (&a.stmt, &a.proof), payee);
        let of = PqzPoolVerifyOf::Withdraw { rules };
        assert_eq!(signed(&w, &q, &of, &key), None, "{what}: step A");
        every_value_is_rebuilt(&w, &q, &of, &key, "step A");
        // the built entry's request of the same struct is another statement
        let mut x = q.clone();
        x["op"] = json!({"entry": "mtxPoolWithdrawStepA", "args": {"w": a.op}});
        assert_eq!(signed(&w, &x, &of, &key), Some(Error::HandoffMismatch));

        let entry = "mtxPoolWithdrawHiddenSecondAuditor";
        let args = json!({"w": m.op, "out": out_of(&m), "a": m.second});
        let q = asked(entry, args, (&m.stmt, &m.proof), payee);
        let hidden = |second| PqzPoolVerifyOf::Hidden {
            rules: one,
            to: to_key,
            auditor: aud,
            second,
        };
        let of = hidden(Some(c));
        assert_eq!(signed(&w, &q, &of, &key), None, "{what}: merged");
        every_value_is_rebuilt(&w, &q, &of, &key, "merged");
        let no = Some(Error::Argument);
        assert_eq!(signed(&w, &q, &hidden(None), &key), no, "no C");
        let other = PqzPoolReaderKey { ua: AUD, ..c };
        assert_eq!(signed(&w, &q, &hidden(Some(other)), &key), no, "another C");
        let other = PqzPoolReaderKey {
            ua: C,
            ..k.of_ua(FEE, &rules)
        };
        let e = signed(&w, &q, &hidden(Some(other)), &key);
        assert_eq!(e, no, "C's key at another version");

        let entry = "mtxPoolWithdrawStepBSecondAuditor";
        let args = json!({"b": b.op, "out": out_of(&b), "a": b.second});
        let q = asked(entry, args, (&b.stmt, &b.proof), payee);
        let later = |second, step_a| PqzPoolVerifyOf::StepBSecondAuditor {
            rules,
            to: to_key,
            auditor: aud,
            second,
            step_a,
        };
        let of = later(c, record);
        assert_eq!(signed(&w, &q, &of, &key), None, "{what}: step B");
        every_value_is_rebuilt(&w, &q, &of, &key, "step B");
        for i in [2, 5] {
            let mut x = record;
            x.words[i][0] ^= 1;
            assert_eq!(signed(&w, &q, &later(c, x), &key), no, "the record's {i}");
        }
        let mut x = record;
        x.words[0][31] ^= 1;
        assert!(signed(&w, &q, &later(c, x), &key).is_some(), "cw");
        let mut x = record;
        x.slot[31] ^= 1;
        assert_eq!(signed(&w, &q, &later(c, x), &key), no, "another record");
        // C is nobody of the payout's: not its subject
        let (theirs, ua) = holder(&held, 1);
        let mut x = q.clone();
        x["subject"] = hx(&ua).into();
        assert_eq!(signed(&w, &x, &of, &theirs), no, "another subject");
    }
}

/// The same of the taxed step B (op 22): the reference is the one kept with step A's record, in no field of the entry.
#[test]
fn a_verifier_request_of_a_taxed_payout_with_c_is_rebuilt_and_signed() {
    let held = wallet();
    let (key, payee) = holder(&held, 0);
    let forms = [
        (PoolMatrix::Mds, NO_AUDITOR, false),
        (PoolMatrix::P2, PLAIN, true),
        (PoolMatrix::Mds, OPENING, true),
    ];
    for (matrix, rules, fee) in forms {
        let what = format!("openings {}, fee {fee}", rules.opening);
        let w = world(matrix);
        let (mut r, mut p) = (read_c(&rules, None), payment(fee));
        r.parties[0].ua = payee;
        p.payee = payee;
        let made = prepare(&w, rules, &r, &p, Some(C)).unwrap();
        let (_, _, pay_id) = made.shown().second_auditor.unwrap();
        let (after, b) = prove(&w, rules, &made);
        let k = Keys::of(&rules, read_c(&rules, None));
        let to = PqzPoolTaxReaders {
            payee: PqzPoolReaderKey {
                ua: payee,
                ..k.of_ua(PAYEE, &rules)
            },
            tax_account: k.of_ua(TAX, &rules),
            fee_payee: fee.then(|| k.of_ua(FEE, &rules)),
            auditor: k.auditor(&rules),
        };
        let record = step_a_words(&after.record.nullifier, &after.record.cw, payee, C);
        let of = |ua, pay_id, step_a| PqzPoolVerifyOf::PayWithTaxSecondAuditor {
            rules,
            to,
            second: PqzPoolSecondAuditor {
                key: PqzPoolReaderKey {
                    ua,
                    ..k.of_ua(C, &rules)
                },
                pay_id,
            },
            step_a,
        };
        let entry = "mtxPoolPayWithTaxSecondAuditor";
        let args = json!({"b": b.op, "out": b.out});
        let q = asked(entry, args, (&b.stmt, &b.proof), payee);
        let good = of(C, pay_id, record);
        assert_eq!(signed(&w, &q, &good, &key), None, "{what}");
        every_value_is_rebuilt(&w, &q, &good, &key, &what);
        let other = pay_id.map(|b| b ^ 1);
        let e = signed(&w, &q, &of(C, other, record), &key);
        assert_eq!(e, Some(Error::HandoffMismatch), "{what}: the reference");
        let no = Some(Error::Argument);
        assert_eq!(signed(&w, &q, &of(AUD, pay_id, record), &key), no);
        let mut x = record;
        x.words[5][0] ^= 1;
        assert_eq!(signed(&w, &q, &of(C, pay_id, x), &key), no, "another C");
    }
}

/// The disclosure of a payout with C: each party of it in its own role over a real proof, the kinds 1 and 2 under the token's identifier and
/// C's under its own; no other pair of role and kind, and on an opening token the one kind in each of the three roles.
#[test]
fn a_verifier_request_of_a_disclosure_with_c_is_its_partys() {
    use pqz_ffi::stmt::{aud2::PQZL_AUD2_ID, Disclose, Form, Stmt};
    use scaas_ua::facade::pqz_pack::unpack;
    let registry = [0x22; 20];
    let held = wallet();
    let holders = [0, 1, 2].map(|i| holder(&held, i));
    let [payee, auditor, c] = [0, 1, 2].map(|i: usize| holders[i].1);
    for rules in [PLAIN, OPENING] {
        let w = world(PoolMatrix::Mds);
        // the three readers' PQZ keys are the wallet's own
        let keys = [5, 6, 7].map(|i| w.w.pqz_key(0, i).unwrap());
        let mut read = read_c(&rules, None);
        for (i, k) in [0, 3, 4].into_iter().zip(&keys) {
            read.parties[i].key = Some(k.pk().to_vec());
        }
        let k = Keys::of(&rules, read);
        let r = k.request_of(&w, &rules, payee);
        let second = PqzPoolSecondAuditor {
            key: k.of_ua(C, &rules),
            pay_id: PAY_ID,
        };
        let (one, aud) = (merged(rules), k.auditor(&rules));
        let m = w
            .h
            .prove_withdraw_hidden_second_auditor(&w.args(one), &to(&r), aud.as_ref(), &second, W)
            .unwrap();
        let parts = Parts {
            payee,
            second_auditor: c,
            auditor: (auditor, 4),
            ..parts(&rules, [0; 16])
        };
        let l = Landed::paid(&m, &parts);
        let at = l.at();
        // whose key a kind opens under, by its place among the three; and the parts of the ciphertext
        let out = m.out.as_ref().unwrap();
        let v_c = h(&m.second.as_ref().unwrap()["vSecondAuditor"]);
        let vs = [&out.v_recipient, &out.v_recipient, &out.v_auditor, &v_c];
        let (who, versions) = ([0, 0, 1, 2], [1, 1, 4, 5]);
        let part = |i: usize| [PAYEE, AUD, C][i];
        let made = |kind: usize| -> (Vec<u8>, Vec<u8>) {
            let registered = keys[who[kind]].pk();
            let key = |ua, version| SecondKey {
                ua,
                version,
                registered: &registered,
            };
            let d = match kind {
                1 if !rules.opening => {
                    keys[0].disclose_received_second_auditor(&at, &key(payee, 1), &registry, 0)
                }
                2 if !rules.opening => {
                    keys[1].disclose_audited_second_auditor(&at, &key(auditor, 4), &registry, 0)
                }
                3 if !rules.opening => {
                    keys[2].disclose_second_auditor(&at, &key(c, 5), &registry, 0)
                }
                _ => {
                    // no proof of this kind here: the statement alone, by hand
                    let form = [
                        Form::DiscloseSender,
                        Form::DiscloseReceiver,
                        Form::DiscloseAuditor,
                        Form::DiscloseAuditor2,
                    ][kind];
                    let id = if kind == 3 { PQZL_AUD2_ID } else { at.slot2 };
                    let mut words = Disclose::words(form, &id);
                    let word = |a: &[u8]| {
                        let mut w = [0; 32];
                        w[32 - a.len()..].copy_from_slice(a);
                        w
                    };
                    words[2] = word(&DOMAIN.chain_id.to_be_bytes());
                    (words[3], words[4], words[5]) = (UID, word(&TOKEN), word(&registry));
                    (words[6], words[7]) = (at.entry_ref, word(&W.to_be_bytes()));
                    let (u, v) = (unpack(&out.u).unwrap(), unpack(vs[kind]).unwrap());
                    let pk = keys[who[kind]].pk();
                    let s = Stmt::Disclose(Disclose {
                        form,
                        words,
                        pk: pk[..].try_into().unwrap(),
                        u: &u,
                        v: &v,
                    });
                    // the split identifier serves no other kind
                    return (s.encode().unwrap_or_default(), vec![1]);
                }
            };
            let d = d.unwrap();
            assert_eq!((d.amount, usize::from(d.kind)), (W, kind));
            (d.statement, d.proof)
        };
        for kind in 0..=3usize {
            let (stmt, proof) = made(kind);
            if stmt.is_empty() {
                assert!(rules.opening && kind != 0);
                continue;
            }
            for role in 0..=5usize {
                let who_asks = [0, 0, 0, 1, 2, 2][role];
                let args = json!({"entryRef": hx(&at.entry_ref), "leg": "0", "amount": W.to_string(), "kind": kind,
                    "keyVersion": versions[kind].to_string(), "subjectRole": role, "senderCounter": "0"});
                let (key, ua) = &holders[who_asks];
                let entry = "verifyTransferAmountSecondAuditor";
                let q = asked(entry, args, (&stmt, &proof), *ua);
                let reader = PqzPoolReaderKey {
                    ua: [payee, auditor, c][who[kind]],
                    ..k.of_ua(part(who[kind]), &rules)
                };
                let of = |at, key| {
                    PqzPoolVerifyOf::DiscloseSecondAuditor(PqzPoolSecondPayoutWords {
                        at,
                        registry,
                        key,
                    })
                };
                let got = signed(&w, &q, &of(at, reader), key);
                let what = format!("openings {}, {kind} in {role}", rules.opening);
                let its = if rules.opening {
                    kind == 0 && (2..=4).contains(&role)
                } else {
                    kind > 0 && role == kind + 1
                };
                if !its {
                    assert_eq!(got, Some(Error::Argument), "{what}");
                    continue;
                }
                // the opening token's proof is none here: what comes after every other check
                assert_eq!(got, rules.opening.then_some(Error::ProofNotValid), "{what}");
                // another party signs for it; another amount, leg, version, sender's counter
                for (other, theirs) in &holders {
                    if theirs != ua {
                        let mut x = q.clone();
                        x["subject"] = hx(theirs).into();
                        let e = signed(&w, &x, &of(at, reader), other);
                        assert_eq!(e, Some(Error::Argument), "{what}: another's");
                    }
                }
                for (f, v) in [
                    ("amount", "1001"),
                    ("leg", "1"),
                    ("keyVersion", "9"),
                    ("senderCounter", "1"),
                ] {
                    let mut x = q.clone();
                    x["op"]["args"][f] = v.into();
                    let e = signed(&w, &x, &of(at, reader), key);
                    let no = matches!(e, Some(Error::Argument | Error::HandoffMismatch));
                    assert!(no, "{what}: {f}: {e:?}");
                }
                // the words that name C skipped, as a built entry's are 0: no reader of this layout takes it (SAU-0038)
                let bare = SecondAt {
                    second_auditor: [0; 32],
                    second_auditor_meta: [0; 32],
                    ..at
                };
                let e = signed(&w, &q, &of(bare, reader), key);
                assert_eq!(e, Some(Error::Argument), "{what}: no C");
                let mut x = q.clone();
                x["op"]["entry"] = "verifyTransferAmount".into();
                let e = signed(&w, &x, &of(at, reader), key);
                assert_eq!(e, Some(Error::Argument), "{what}: the built entry");
            }
        }
    }
}
