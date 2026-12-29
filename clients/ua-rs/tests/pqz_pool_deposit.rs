// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 13 (PQP-0020, PQP-0021, PQP-0024, PQP-0091, PQP-0114): the hidden deposit's step 1 as op 1 to the sink,
//! its `PqzAuth` signed after the proof once every shown term is the build's; step 2 from the landed entry's own words and the
//! seed; the public deposit, its delivery sealed inside the call; and an `msig` cosigner's signature over the verified
//! attestation. The rows of `pqz-pool/<set>/{step1,stmts,seeds,typed,typed-signer,entries}.json` under feature `vectors`. The
//! token's storage is `pqz_chain`'s model, as the PQZ facade's own state tests. UNAUDITED.
// a build without a pool makes no deposit: every command refuses there (controller call 8, Task 22's test)
#![cfg(not(feature = "pqz-set-n2816-kmax65536"))]
#![allow(clippy::too_many_arguments)]
#[cfg(feature = "vectors")]
mod lock_during;
#[path = "support/pool_body.rs"]
mod pool_body;
#[path = "support/pool_sink.rs"]
mod pool_sink;
mod pqz_chain;
use pool_body::decoded;
use pool_sink::{pk_pool, sink};
use pqz_chain::*;
#[cfg(feature = "vectors")]
use pqz_ffi::pool::hash as ph;
use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
use pqz_ffi::stmt::pool::{decode_pool, Body, PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2};
#[cfg(feature = "vectors")]
use pqz_ffi::stmt::PK_BYTES;
use pqz_ffi::stmt::{self as st, Word};
use scaas_ua::facade::pqz::{bind_mode, envelope_binding, Mode, PqzEnvelope, PqzKey, Verification};
use scaas_ua::facade::pqz_pool::{
    cosign_hidden_deposit, cosign_public_deposit, custody_check, deposit_lines,
    hidden_deposit_amount, pqz_key_hash, pqz_pool_call, sign_envelope, Elem, PqzPoolAmount,
    PqzPoolCompleteArgs, PqzPoolCustodyAsked, PqzPoolCustodyRecord, PqzPoolCustodyShown,
    PqzPoolCustodyVerdict, PqzPoolCustodyVerified, PqzPoolDepositComplete, PqzPoolDepositRecord,
    PqzPoolDomain, PqzPoolHandles, PqzPoolHiddenDeposit, PqzPoolIssueRead, PqzPoolLine,
    PqzPoolModes, PqzPoolPublicArgs, PqzPoolPublicDepositBuilt, PqzPoolRequest,
    PqzPoolRequestOrigin, PqzPoolSignature, PqzPoolSigner, PqzPoolSpend, PqzPoolStep1Args,
    PqzPoolStep1Ref, PqzPoolStep1Shown, PqzPoolStep1Terms, PqzPoolToken,
};
#[cfg(feature = "vectors")]
use scaas_ua::facade::pqz_pool::{PqzPoolDeliveryAt, POOL_NO_DEPOSIT};
use scaas_ua::ua_portable::{MemberSig, MsigAt, MsigMember, MsigStructure};
use scaas_ua::wallet::{
    pqz_pool_typed_data, scaas_typed_data, CustodyAttestation, CustodyMember, Error, Expect,
    KeyRef, PqzPoolPayee, Result, SignRequest, Signer, Slot, StoreId, UaKey, Wallet,
};
use scaas_ua::{derive_ua, keccak256, purpose_tag, ua_message};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;

const WORDS: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const PAYEE: &str =
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
const KIND: u16 = 0x0131;
const FUNDS: u64 = 5_000_000_000_000;
const AMOUNT: u64 = 1_234_567_890_123;
const AUD: Word = [0xAD; 32];
const LINEAGE: PqzPoolModes = PqzPoolModes {
    creator: false,
    named_asp: false,
    reads_agreed: true,
};
const CREATOR: PqzPoolModes = PqzPoolModes {
    creator: true,
    named_asp: false,
    reads_agreed: true,
};

fn wallet(words: &str) -> Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    Wallet::from_mnemonic(words, "").unwrap()
}
fn ua_of(k: &UaKey) -> Word {
    derive_ua(k.kind(), &k.key_data(), false).unwrap()
}
/// Whether op 1's statement and proof verify.
fn op1_ok(stmt: &[u8], proof: &[u8]) -> bool {
    pqz_ffi::precompile(&st::input(1, stmt, proof)) == Ok(pqz_ffi::VALID)
}

/// A key whose signatures are counted, with the prover calls it saw when it signed.
struct Counted<'a> {
    key: &'a dyn Signer,
    n: AtomicU32,
    proofs: AtomicUsize,
}
impl<'a> Counted<'a> {
    fn new(key: &'a dyn Signer) -> Self {
        Counted {
            key,
            n: AtomicU32::new(0),
            proofs: AtomicUsize::new(0),
        }
    }
    fn count(&self) -> u32 {
        self.n.load(Ordering::SeqCst)
    }
}
impl Signer for Counted<'_> {
    fn key_ref(&self) -> KeyRef {
        self.key.key_ref()
    }
    fn wallet_store(&self) -> Option<StoreId> {
        self.key.wallet_store()
    }
    fn sign_request(&self, req: &SignRequest) -> Result<Vec<u8>> {
        self.n.fetch_add(1, Ordering::SeqCst);
        self.proofs.store(uses().1, Ordering::SeqCst);
        self.key.sign_request(req)
    }
}
/// This thread's `(derivations, op-1 proofs, pool proofs, PQZ key uses)`; zeros in a build that does not count them.
fn uses() -> (usize, usize, usize, usize) {
    #[cfg(feature = "vectors")]
    {
        use scaas_ua::facade::{pqz, pqz_pool as p};
        (
            p::vectors_pqz_pool_derivations(),
            pqz::vectors_prover_calls(),
            p::vectors_pqz_pool_proves(),
            pqz::vectors_key_uses(),
        )
    }
    #[cfg(not(feature = "vectors"))]
    (0, 0, 0, 0)
}

/// A depositor with a funded PQZ account, on a token with a pool of the matrix given; a payee with a payment KEM key.
struct World {
    set: PoolSet,
    t: PqzPoolToken,
    _w: Arc<Wallet>,
    k: UaKey,
    ua: Word,
    h: PqzPoolSpend,
    key: PqzKey,
    c: Chain,
    aud: Vec<u8>,
    _p: Wallet,
    payee: PqzPoolSpend,
}

fn token(set: PoolSet, matrix: PoolMatrix) -> PqzPoolToken {
    PqzPoolToken {
        chain_uid: UID,
        token: TOKEN,
        set,
        matrix,
        pool_psid: match matrix {
            PoolMatrix::Mds => PQZH_POOL_ID_MDS,
            PoolMatrix::P2 => PQZH_POOL_ID_P2,
        },
    }
}
const DOMAIN: PqzPoolDomain = PqzPoolDomain {
    contract: TOKEN,
    chain_id: CHAIN_ID,
    chain_uid: UID,
};

/// `None` at a set without a pool. `ua`: the depositor's, its own key's when none is given.
fn world_of(matrix: PoolMatrix, ua: Option<Word>) -> Option<World> {
    let set = PoolSet::from_name(st::SET)?;
    let w = wallet(WORDS);
    let k = w.ua_key(KIND, 0, 0).unwrap();
    let ua = ua.unwrap_or(ua_of(&k));
    let (key, aud) = (w.pqz_key(0, 0).unwrap(), w.pqz_key(1, 0).unwrap().pk());
    let mut c = Chain::new();
    c.register(ua, &key.pk());
    c.register(AUD, &aud);
    c.register(sink(), &pk_pool(set, &UID));
    c.auditor = Some(AUD);
    c.shield(&ua, FUNDS);
    let p = wallet(PAYEE);
    let pk = p.ua_key(KIND, 0, 0).unwrap();
    Some(World {
        set,
        t: token(set, matrix),
        h: w.pqz_pool_spend(ua).unwrap(),
        _w: Arc::new(w),
        k,
        ua,
        key,
        c,
        aud,
        payee: p.pqz_pool_spend(ua_of(&pk)).unwrap(),
        _p: p,
    })
}
fn world() -> Option<World> {
    world_of(PoolMatrix::Mds, None)
}

/// A note-only request of `h`'s at `k`, as a payer reads it.
fn request_of(h: &PqzPoolSpend, t: &PqzPoolToken, k: u32) -> Req {
    let read = PqzPoolIssueRead {
        kem_pk_hash: h.payment_kem_key(1).unwrap().kem_pk_hash(),
        record: None,
        reads_agreed: true,
    };
    Req::read(h.issue_request(t, 1, k, &read, None).unwrap())
}
/// A payment request: its named fields, and as the facade read them.
struct Req {
    f: Value,
    r: PqzPoolRequest,
}
impl Req {
    fn read(f: Value) -> Req {
        let r = PqzPoolRequest::read(&f, PqzPoolRequestOrigin::OffChain).unwrap();
        Req { f, r }
    }
    /// The five terms a wallet shows of it.
    fn terms(&self) -> PqzPoolPayee {
        let b = |k: &str| h(&self.f[k]);
        PqzPoolPayee {
            recipient: b("recipient").try_into().unwrap(),
            kem_version: u64::from_be_bytes(b("kemVersion").try_into().unwrap()),
            kem_pk_hash: b("kemPkHash").try_into().unwrap(),
            k: u32::from_be_bytes(b("k").try_into().unwrap()),
            a_k: elem(&b("aK")),
        }
    }
}
fn elem(b: &[u8]) -> Elem {
    core::array::from_fn(|i| u64::from_be_bytes(b[8 * i..8 * i + 8].try_into().unwrap()))
}

impl World {
    fn request(&self, k: u32) -> Req {
        request_of(&self.payee, &self.t, k)
    }
    fn terms(&self) -> PqzPoolStep1Terms {
        PqzPoolStep1Terms {
            pool: DOMAIN,
            registry: REG,
            depositor: self.ua,
            amount: AMOUNT,
            fee: 7,
            beneficiary: [0xBE; 32],
            shield_in: 0,
            auditor: false,
            mode: Mode::Bundle,
            verification: Verification::Precompile,
            envelope: [0; 32],
            valid_until_block: 900,
        }
    }
    fn vault(&self) -> (u64, Word) {
        (0, pqz_key_hash(&self.key.pk()).unwrap())
    }
    fn shown(
        &self,
        t: PqzPoolStep1Terms,
        r: Option<&Req>,
        modes: PqzPoolModes,
        msig: bool,
    ) -> PqzPoolStep1Shown {
        PqzPoolStep1Shown {
            terms: t,
            payee: r.map(Req::terms),
            lines: deposit_lines(
                modes,
                r.is_some(),
                true,
                t.envelope != [0; 32],
                msig.then(|| self.vault()),
                None,
                None,
            ),
        }
    }
    fn args<'a>(
        &'a self,
        account: &'a Value,
        terms: PqzPoolStep1Terms,
        payee: Option<&'a Req>,
        modes: PqzPoolModes,
    ) -> PqzPoolStep1Args<'a> {
        PqzPoolStep1Args {
            token: &self.t,
            modes,
            key: (&self.key).into(),
            accept: None,
            account,
            terms,
            auditor_key: terms.auditor.then_some(&self.aud[..]),
            auditor: None,
            payee: payee.map(|r| &r.r),
        }
    }
    /// Step 1 as shown, signed by the depositor's own key.
    fn step1(
        &self,
        terms: PqzPoolStep1Terms,
        r: Option<&Req>,
        modes: PqzPoolModes,
    ) -> PqzPoolHiddenDeposit {
        let account = self.c.own(&self.ua, 16);
        let shown = self.shown(terms, r, modes, false);
        let by = PqzPoolSigner::Ua(&self.k);
        self.h
            .prove_and_sign_hidden_deposit(&self.args(&account, terms, r, modes), &shown, Some(&by))
            .unwrap()
    }
    /// The step 1 landed; its entry's words.
    fn land(&mut self, d: &PqzPoolHiddenDeposit) -> Value {
        self.c.own_tag = d.own_tag;
        let memo = (!d.memo.is_empty()).then_some(&d.memo[..]);
        let er = self.c.settle1(&d.stmt, memo);
        self.c.entry(&er, &self.ua)
    }
    fn complete<'a>(
        &'a self,
        d: &'a PqzPoolHiddenDeposit,
        credit: &'a Value,
        memo: Option<&'a [u8]>,
        creator: bool,
        no: u32,
    ) -> PqzPoolCompleteArgs<'a> {
        PqzPoolCompleteArgs {
            token: &self.t,
            domain: &DOMAIN,
            creator,
            key: (&self.key).into(),
            deposit_no: no,
            commitment: &d.commitment,
            creator_memo: memo,
            credit,
            valid_until_block: 950,
        }
    }
    fn public<'a>(&'a self, payee: Option<&'a Req>, modes: PqzPoolModes) -> PqzPoolPublicArgs<'a> {
        PqzPoolPublicArgs {
            token: &self.t,
            domain: &DOMAIN,
            modes,
            denomination: 1_000_000,
            payee: payee.map(|r| &r.r),
            batch: "2",
            nonce: "9",
            valid_until_block: 900,
        }
    }
    fn public_shown(&self, payee: Option<&Req>, creator: bool) -> Expect {
        Expect::PqzPoolPublicDeposit {
            token: TOKEN,
            chain_id: CHAIN_ID,
            chain_uid: UID,
            depositor: self.ua,
            denomination: 1_000_000,
            creator,
            payee: payee.map(Req::terms),
            batch: "2".into(),
            nonce: "9".into(),
            valid_until_block: 900,
        }
    }
    fn sign_public(&self, r: Option<&Req>, modes: PqzPoolModes) -> PqzPoolPublicDepositBuilt {
        let lines = deposit_lines(modes, r.is_some(), false, false, None, None, None);
        let by = PqzPoolSigner::Ua(&self.k);
        let shown = self.public_shown(r, modes.creator);
        self.h
            .seal_and_sign_public_deposit(&self.public(r, modes), &shown, &lines, Some(&by))
            .unwrap()
    }
}

fn digest_words(d: &Value) -> Elem {
    elem(&[h(&d["w0"]), h(&d["w1"])].concat())
}
#[cfg(feature = "vectors")]
fn delivery_at(d: &Value, commitment: Elem, no: u64) -> PqzPoolDeliveryAt {
    PqzPoolDeliveryAt {
        chain_uid: UID,
        token: TOKEN,
        deposit_no: no,
        kem_version: 1,
        kem_ct: h(&d["kemCt"]),
        sealed_note: h(&d["sealedNote"]),
        commitment: Some(commitment),
        leaf: None,
    }
}
fn auth_digest(v: &Value) -> Word {
    scaas_typed_data("PqzAuth", Some("SCaaS PqzToken"), &TOKEN, CHAIN_ID, &UID, v)
        .unwrap()
        .digest()
        .unwrap()
}
fn public_digest(v: &Value) -> Word {
    pqz_pool_typed_data("PqzPoolPublicDeposit", &TOKEN, CHAIN_ID, &UID, v)
        .unwrap()
        .digest()
        .unwrap()
}
/// A `UASig` of the ML-DSA key `k` over `digest` under `purpose`.
fn over(k: &UaKey, s: &Option<PqzPoolSignature>, purpose: &Word, digest: &Word) -> bool {
    let Some(PqzPoolSignature::Ua(s)) = s else {
        panic!("a single key's UASig")
    };
    let m = ua_message(KIND, purpose, digest).unwrap();
    scaas_ua::verify::verify(KIND, &k.key_data(), &m, &s.signature, false, false)
}
fn pool_tag() -> Word {
    keccak256(b"scaas.ua.purpose.pqz-pool.v1")
}
fn word(stmt: &[u8], i: usize) -> Word {
    stmt[32 * i..32 * i + 32].try_into().unwrap()
}

// ------------------------------------------------------------------ step 1

/// Step 1 is op 1 to the sink: a proof the precompile takes, `to` and `pk_t` the sink's, `memoHash` the fold over the
/// commitment and the delivery (computed here), signed under op 1's own purpose; on both modes, with and without the auditor.
#[test]
fn step1_is_op1_to_the_sink_signed_as_confirmed() {
    let Some(w) = world() else { return };
    let r = w.request(3);
    for (auditor, mode, payee, modes) in [
        (false, Mode::Bundle, None, LINEAGE),
        (true, Mode::Hash, Some(&r), CREATOR),
    ] {
        let t = PqzPoolStep1Terms {
            auditor,
            mode,
            ..w.terms()
        };
        let d = w.step1(t, payee, modes);
        assert!(op1_ok(&d.stmt, &d.proof), "the proof verifies");
        let st::Stmt::Debit(s) = st::parse(1, &d.stmt).unwrap() else {
            panic!("op 1")
        };
        assert_eq!(s.header[st::H_TO], sink());
        assert_eq!(
            s.pk_t.unwrap(),
            &pk_pool(w.set, &UID)[..],
            "pk_t is pk_pool"
        );
        assert_eq!(s.pk_a, auditor.then_some(&w.aud[..]));
        assert_eq!(s.amount(), 0, "the amount is in no public word");
        assert_eq!(s.header[st::H_SALT][16..], d.salt);
        let bind = bind_mode(&[0; 32], mode, Verification::Precompile);
        assert_eq!(s.header[st::H_ENVELOPE], bind);
        assert_eq!(d.memo.is_empty(), mode == Mode::Bundle);
        let m1 = keccak256(&[&d.memo[..], &d.own_tag].concat());
        assert_eq!(d.op_memo_hash, m1);
        assert_eq!(
            s.header[st::H_MEMO_HASH],
            fold(&m1, &d.commitment, &d.delivery)
        );
        assert_eq!(d.digest, auth_digest(&d.auth));
        assert_eq!(h(&d.auth["proofHash"]), keccak256(&d.proof));
        assert_eq!((d.key_version, d.pqz_key_hash), w.vault());
        let op1 = purpose_tag("zether-auth").unwrap();
        assert!(over(&w.k, &d.signature, &op1, &d.digest), "op 1's purpose");
        assert!(!over(&w.k, &d.signature, &pool_tag(), &d.digest));
    }
}
/// PQP-0020's fold, its ABI encoding written out here.
fn fold(m1: &Word, c: &Elem, d: &Value) -> Word {
    let w = |n: usize| -> [u8; 32] {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&(n as u64).to_be_bytes());
        w
    };
    let parts: Vec<Vec<u8>> = ["kemCt", "sealedNote", "creatorMemo"]
        .iter()
        .map(|k| h(&d[*k]))
        .collect();
    let (mut heads, mut tails) = (vec![w(d["kemScheme"].as_u64().unwrap() as usize)], vec![]);
    for p in &parts {
        heads.push(w(128 + tails.len()));
        tails.extend(w(p.len()));
        tails.extend(p);
        tails.resize(tails.len().next_multiple_of(32), 0);
    }
    let enc = [&w(32)[..], &heads.concat(), &tails].concat();
    let c: Vec<u8> = c.iter().flat_map(|x| x.to_be_bytes()).collect();
    let tag = keccak256(b"SCAAS-PQZ-POOL-DEPOSIT-V1");
    keccak256(&[&m1[..], &tag, &c, &keccak256(&enc)].concat())
}

/// The fold's rows (`typed.json`), and each of the commitment and the delivery changed alone: another word. The built
/// statement carries the word of its own commitment and delivery and of no other.
#[test]
fn step1_memohash_folds_commitment_and_delivery() {
    let Some(w) = world() else { return };
    let t = load(&format!("pqz-pool/{}/typed.json", st::SET));
    let rows = t["fold"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for r in rows {
        let (m1, c) = (
            h(&r["m1"]).try_into().unwrap(),
            digest_words(&r["commitment"]),
        );
        let want: Word = h(&r["memoHash"]).try_into().unwrap();
        assert_eq!(fold(&m1, &c, &r["delivery"]), want, "this file's fold");
        #[cfg(feature = "vectors")]
        {
            use scaas_ua::facade::pqz_pool::vectors_pqz_pool_fold_memo_hash as facade;
            let at = |c: &Elem, d: &Value| facade(&m1, c, d).unwrap();
            assert_eq!(at(&c, &r["delivery"]), want, "the row's memoHash");
            let mut c2 = c;
            c2[7] ^= 1;
            assert_ne!(at(&c2, &r["delivery"]), want, "another commitment");
            for k in ["kemCt", "sealedNote", "creatorMemo"] {
                let mut d = r["delivery"].clone();
                d[k] = "0x07".into();
                assert_ne!(at(&c, &d), want, "another {k}");
            }
        }
    }
    let r = w.request(1);
    let d = w.step1(w.terms(), Some(&r), LINEAGE);
    let got = word(&d.stmt, st::H_MEMO_HASH);
    assert_eq!(
        got,
        fold(&d.op_memo_hash, &d.commitment, &d.delivery),
        "built"
    );
    let empty = json!({"kemScheme": 0, "kemCt": "0x", "sealedNote": "0x", "creatorMemo": "0x"});
    assert_ne!(got, fold(&d.op_memo_hash, &d.commitment, &empty));
    assert_ne!(got, d.op_memo_hash, "not op 1's own word");
}

/// The sink reads nothing: the answer has no opening (its fields are listed whole in [`step1_answer_holds_no_secret`]) and
/// the statement is op 1's of an ordinary token, no word longer; the registry key on an opening token is refused unused (that class's own
/// step 1: `pqz3k.rs`'s `every_class_makes_both_steps`).
#[test]
fn step1_carries_no_opening_to() {
    let Some(w) = world() else { return };
    let d = w.step1(w.terms(), None, LINEAGE);
    assert_eq!(d.stmt.len(), st::Form::Transfer0.stmt_len());
    let names: Vec<&String> = d.auth.as_object().unwrap().keys().collect();
    assert!(!names.iter().any(|n| n.to_lowercase().contains("opening")));
    let mut account = w.c.own(&w.ua, 16);
    account["psid"] = hx(&st::PQZL_SPLIT_ID).into();
    for k in ["pqzVerifyMode", "pqzOwnKey", "pqzOpening"] {
        account[k] = 1.into();
    }
    let (a, s) = (w.terms(), w.shown(w.terms(), None, LINEAGE, false));
    let before = uses();
    let by = PqzPoolSigner::Ua(&w.k);
    let e =
        w.h.prove_and_sign_hidden_deposit(&w.args(&account, a, None, LINEAGE), &s, Some(&by));
    assert_eq!(e.err(), Some(Error::PqzKeyMismatch), "an opening token");
    assert_eq!(uses(), before);
}

/// The key signs once, after the one proof, and the struct it signs carries that proof's hash; a proof that cannot be made (a
/// balance below the amount) leaves nothing signed.
#[test]
fn step1_auth_signed_after_proof() {
    let Some(w) = world() else { return };
    let account = w.c.own(&w.ua, 16);
    let c = Counted::new(&w.k);
    let by = PqzPoolSigner::Ua(&c);
    let run = |t: PqzPoolStep1Terms| {
        let (a, s) = (
            w.args(&account, t, None, LINEAGE),
            w.shown(t, None, LINEAGE, false),
        );
        w.h.prove_and_sign_hidden_deposit(&a, &s, Some(&by))
    };
    let before = uses().1;
    let d = run(w.terms()).unwrap();
    assert_eq!(c.count(), 1);
    if cfg!(feature = "vectors") {
        assert_eq!(
            c.proofs.load(Ordering::SeqCst),
            before + 1,
            "signed after the proof"
        );
    }
    assert_eq!(h(&d.auth["proofHash"]), keccak256(&d.proof));
    let op1 = purpose_tag("zether-auth").unwrap();
    assert!(over(&w.k, &d.signature, &op1, &auth_digest(&d.auth)));
    let over_balance = PqzPoolStep1Terms {
        amount: FUNDS,
        ..w.terms()
    };
    assert_eq!(run(over_balance).err(), Some(Error::Argument), "no proof");
    assert_eq!(c.count(), 1, "nothing signed without a proof");
}

/// `$e` with each named field changed alone, beside its name.
macro_rules! each_changed {
    ($e:expr, $($f:ident = $x:expr),+ $(,)?) => {
        vec![$({
            let mut e = $e;
            let to = $x;
            assert!(e.$f != to, stringify!($f));
            e.$f = to;
            (stringify!($f), e)
        }),+]
    };
}
/// Every step-1 term changed alone.
fn changed_terms(t: PqzPoolStep1Terms) -> Vec<(&'static str, PqzPoolStep1Terms)> {
    let pool = |f: &dyn Fn(&mut PqzPoolDomain)| {
        let mut p = t.pool;
        f(&mut p);
        p
    };
    let offchain = Verification::Offchain { verifier_fee: 7 };
    each_changed!(
        t,
        pool = pool(&|p| p.contract = [0x12; 20]),
        pool = pool(&|p| p.chain_id += 1),
        pool = pool(&|p| p.chain_uid = [8; 32]),
        registry = [0x23; 20],
        depositor = [1; 32],
        amount = t.amount - 1,
        fee = t.fee + 1,
        // another non-zero UA: with none the fee must be the verifier fee, a refusal of its own (review MB-2)
        beneficiary = [0xBF; 32],
        shield_in = t.shield_in + 1,
        auditor = !t.auditor,
        mode = Mode::Hash,
        verification = offchain,
        envelope = [0xE1; 32],
        valid_until_block = t.valid_until_block + 1,
    )
}
/// Every payee other than `p`, each of the five terms changed alone, then "self".
fn changed_payees(p: PqzPoolPayee) -> Vec<Option<PqzPoolPayee>> {
    let with = |g: &dyn Fn(&mut PqzPoolPayee)| {
        let mut q = p;
        g(&mut q);
        assert_ne!(q, p);
        Some(q)
    };
    vec![
        with(&|p| p.recipient = [1; 32]),
        with(&|p| p.kem_version += 1),
        with(&|p| p.kem_pk_hash = [1; 32]),
        with(&|p| p.k += 1),
        with(&|p| p.a_k[7] ^= 1),
        None,
    ]
}

/// PQP-0114's step-1 row: each term, each of the payee's five, and each line changed alone in what was shown; then the
/// request changed after the confirmation (its `kemPk` with the matching hash, its `k`). `PolicyRefused` before any key:
/// nothing derived, sealed, proved or signed.
#[test]
fn step1_refused_on_changed_term() {
    let Some(w) = world() else { return };
    let account = w.c.own(&w.ua, 16);
    let c = Counted::new(&w.k);
    let by = PqzPoolSigner::Ua(&c);
    let asp = PqzPoolModes {
        creator: false,
        named_asp: true,
        reads_agreed: true,
    };
    let (t, r) = (w.terms(), w.request(3));
    let ok = w.shown(t, Some(&r), asp, false);
    assert_eq!(
        ok.lines,
        [
            PqzPoolLine::Step2Unsigned,
            PqzPoolLine::NoLoneRagequit,
            PqzPoolLine::AssociationLock
        ],
        "the lines of NAMED_ASP under LINEAGE"
    );
    let before = uses();
    let refused = |what: &str, s: &PqzPoolStep1Shown, r: &Req, modes| {
        let a = w.args(&account, t, Some(r), modes);
        let e = w.h.prove_and_sign_hidden_deposit(&a, s, Some(&by)).err();
        assert_eq!(e, Some(Error::PolicyRefused), "changed: {what}");
        assert_eq!((uses(), c.count()), (before, 0), "{what}: no key used");
    };
    for (what, terms) in changed_terms(t) {
        refused(
            what,
            &PqzPoolStep1Shown {
                terms,
                ..ok.clone()
            },
            &r,
            asp,
        );
    }
    for (i, payee) in changed_payees(r.terms()).into_iter().enumerate() {
        let s = PqzPoolStep1Shown {
            payee,
            ..ok.clone()
        };
        refused(&format!("payee {i}"), &s, &r, asp);
    }
    // the lines: one left out, one more, another mode's; and the token's mode another than the one shown
    for i in 0..ok.lines.len() {
        let mut s = ok.clone();
        s.lines.remove(i);
        refused(&format!("line {i} not shown"), &s, &r, asp);
    }
    let mut s = ok.clone();
    s.lines.push(PqzPoolLine::Revocable);
    refused("a line more", &s, &r, asp);
    refused("CREATOR, LINEAGE shown", &ok, &r, CREATOR);
    refused("no ASP, the lock shown", &ok, &r, LINEAGE);
    // the request replaced after the confirmation (Codex re-read of 2026-12-14, A-1)
    let other = w.h.payment_kem_key(1).unwrap();
    let mut f = r.f.clone();
    f["kemPk"] = hx(&other.kem_pk()).into();
    f["kemPkHash"] = hx(&other.kem_pk_hash()).into();
    refused("the request's kemPk and its hash", &ok, &Req::read(f), asp);
    let mut f = r.f.clone();
    f["k"] = hx(&4u32.to_be_bytes()).into();
    refused("the request's k", &ok, &Req::read(f), asp);
    // the control
    let a = w.args(&account, t, Some(&r), asp);
    assert!(w
        .h
        .prove_and_sign_hidden_deposit(&a, &ok, Some(&by))
        .is_ok());
    assert_eq!(c.count(), 1);
}

/// Inputs refused as they stand: `Argument`, no key used, nothing proved or signed; each beside the genuine call.
#[test]
fn step1_refusal_before_key() {
    let Some(w) = world() else { return };
    let account = w.c.own(&w.ua, 16);
    let c = Counted::new(&w.k);
    let by = PqzPoolSigner::Ua(&c);
    let t = w.terms();
    let before = uses();
    let run = |account: &Value, t: PqzPoolStep1Terms, by: Option<&PqzPoolSigner>| {
        let s = w.shown(t, None, LINEAGE, by.is_none());
        let r =
            w.h.prove_and_sign_hidden_deposit(&w.args(account, t, None, LINEAGE), &s, by);
        r.err()
    };
    let bad = |what: &str, e: Option<Error>| {
        assert_eq!(e, Some(Error::Argument), "{what}");
        assert_eq!((uses(), c.count()), (before, 0), "{what}: no key used");
    };
    let with = |k: &str, v: Value| {
        let mut a = account.clone();
        a[k] = v;
        a
    };
    // a term or a receiver smuggled among the words, words of another place, of another shape
    for (k, v) in [
        ("toUA", json!(hx(&[1; 32]))),
        ("pkT", json!(hx(&w.aud))),
        ("amount", json!(1)),
        ("fee", json!(0)),
        ("envelopeBinding", json!(hx(&[0; 32]))),
        ("salt", json!(hx(&[7; 16]))),
        ("ua", json!(hx(&AUD))),
        ("token", json!(hx(&[0x12; 20]))),
        ("chainUid", json!(hx(&[8; 32]))),
        ("pqzVerifyMode", json!(1)),
        ("pending", json!([])),
        ("keyVersion", json!(null)),
        ("keyRecord", json!(hx(&w.c.key_record(&AUD)))),
    ] {
        bad(k, run(&with(k, v), t, Some(&by)));
    }
    let theirs = PqzPoolStep1Terms {
        depositor: AUD,
        ..t
    };
    bad("another depositor", run(&account, theirs, Some(&by)));
    // another UA's key; an msig's slot, which signs over an attestation only
    let k2 = w._w.ua_key(KIND, 1, 0).unwrap();
    bad(
        "another UA's key",
        run(&account, t, Some(&PqzPoolSigner::Ua(&k2))),
    );
    let slot = Slot::Member { index: 0, key: &c };
    let slot = PqzPoolSigner::Msig {
        first: &[],
        current: &|_, _| None,
        inner: &|_| None,
        slot: &slot,
        registry: None,
    };
    bad("an msig slot", run(&account, t, Some(&slot)));
    // Codex part A B-3: the sink as the fee's beneficiary, which the token reserves (`PoolSinkReserved`)
    let sink = PqzPoolStep1Terms {
        beneficiary: scaas_ua::pqz_pool_sink(),
        ..t
    };
    bad(
        "the sink as the beneficiary",
        run(&account, sink, Some(&by)),
    );
    // review MB-2: a fee no token word can be, with no beneficiary (the token's word is then the verifier fee, here 0)
    let unpaid = PqzPoolStep1Terms {
        beneficiary: [0; 32],
        ..t
    };
    bad(
        "a fee with no beneficiary",
        run(&account, unpaid, Some(&by)),
    );
    // B-05: a native-space beneficiary, which `kindOf` reads 0 (`AccountNotRegistered`)
    let mut native = [0; 32];
    native[31] = 0xBE;
    let native = PqzPoolStep1Terms {
        beneficiary: native,
        ..t
    };
    bad(
        "a native-space beneficiary",
        run(&account, native, Some(&by)),
    );
    assert_eq!(run(&account, t, Some(&by)), None, "control");
}

/// The answer's fields, all of them, and none holds the opening, a seed or the delivery's note.
#[test]
fn step1_answer_holds_no_secret() {
    let Some(w) = world() else { return };
    let r = w.request(1);
    let PqzPoolHiddenDeposit {
        stmt,
        proof,
        p,
        own_tag,
        memo,
        salt,
        commitment,
        delivery,
        op_memo_hash,
        auth,
        digest,
        key_version,
        pqz_key_hash,
        signature,
        opening_auditor,
    } = w.step1(w.terms(), Some(&r), CREATOR);
    assert!(opening_auditor.is_none(), "a token without the opening");
    assert_eq!((p, key_version), (1, 0));
    let c: Vec<u8> = commitment.iter().flat_map(|x| x.to_be_bytes()).collect();
    let all = [
        &stmt[..],
        &proof,
        &own_tag,
        &memo,
        &salt,
        &c,
        delivery.to_string().as_bytes(),
        &op_memo_hash,
        auth.to_string().as_bytes(),
        &digest,
        &pqz_key_hash,
        format!("{signature:?}").as_bytes(),
    ]
    .concat();
    no_secret(&w.h, w.set, &w.t, salt, Some(&r), &all);
}
/// `bytes` holds neither a word of `ρ`, of the precommitment, of `ask` or `nk`, nor a seed, raw or in hex.
#[cfg_attr(not(feature = "vectors"), allow(unused_variables))]
fn no_secret(
    h: &PqzPoolSpend,
    set: PoolSet,
    t: &PqzPoolToken,
    salt: [u8; 16],
    payee: Option<&Req>,
    bytes: &[u8],
) {
    #[cfg(feature = "vectors")]
    {
        use v::*;
        let owner = match payee {
            Some(r) => r.terms().a_k,
            None => h.address(set, t.matrix, 0, 0).unwrap(),
        };
        let rho = rho(h, set, t, salt);
        let mut secret: Vec<Vec<u8>> = [
            rho,
            commitments(set, t, &owner, &rho, false).0,
            elem_line(h, set, &Line::Ask),
            elem_line(h, set, &Line::Nk),
        ]
        .iter()
        .flat_map(|e| e.map(|x| x.to_be_bytes().to_vec()))
        .collect();
        let slot = h.vectors_slot().unwrap();
        secret.extend(slot.chunks(32).map(<[u8]>::to_vec));
        let hex_of = |s: &[u8]| hex::encode(s).into_bytes();
        let has = |x: &[u8]| bytes.windows(x.len()).any(|b| b == x);
        assert!(
            has(&salt) || has(&hex_of(&salt)),
            "control: the salt is found"
        );
        for s in secret {
            assert!(!has(&s) && !has(&hex_of(&s)), "a secret word in the answer");
        }
    }
}

/// A pool id that is not this build's instance, for each command: `PqzSetMismatch`, no key used.
#[test]
fn step1_other_set_psid() {
    let Some(mut w) = world() else { return };
    let account = w.c.own(&w.ua, 16);
    w.t.pool_psid = [9; 32];
    let (a, s) = (w.terms(), w.shown(w.terms(), None, LINEAGE, true));
    let before = uses();
    let e =
        w.h.prove_and_sign_hidden_deposit(&w.args(&account, a, None, LINEAGE), &s, None);
    assert_eq!(e.err(), Some(Error::PqzSetMismatch));
    w.t = token(w.set, PoolMatrix::Mds);
    let mut foreign = account.clone();
    foreign["psid"] = hx(&[9; 32]).into();
    let e =
        w.h.prove_and_sign_hidden_deposit(&w.args(&foreign, a, None, LINEAGE), &s, None);
    assert_eq!(e.err(), Some(Error::PqzSetMismatch), "the value relation's");
    assert_eq!(uses(), before);
}

/// Two builds of one deposit have two salts, so two commitments and two creator memos: the memo key seals once.
#[test]
fn every_deposit_draws_its_salt() {
    let Some(w) = world() else { return };
    let r = w.request(1);
    let build = || {
        let d = w.step1(w.terms(), Some(&r), CREATOR);
        (d.salt, d.commitment, d.delivery["creatorMemo"].clone())
    };
    let (a, b) = (build(), build());
    assert_ne!(a.0, b.0, "step 1: a fresh salt a build");
    assert!(a.1 != b.1 && a.2 != b.2);
    let build = || w.sign_public(Some(&r), CREATOR).deposit;
    let (a, b) = (build(), build());
    assert_ne!(a["salt"], b["salt"], "public: a fresh salt a build");
    assert!(a["precommitment"] != b["precommitment"]);
    assert!(a["delivery"]["creatorMemo"] != b["delivery"]["creatorMemo"]);
}

// ------------------------------------------------------------------ step 2

/// Step 1 landed, step 2 proved from the entry's words and the seed: the proof verifies, the statement holds the step-1
/// credit under `pk_pool` and the record's commitment, and the leaf is the one the payee rebuilds from what it opened. A
/// self-deposit and a deposit for another owner, both ragequit modes, both matrices, with and without the auditor copy.
#[test]
fn step2_proof_verifies() {
    for (matrix, to, creator, auditor) in [
        (PoolMatrix::Mds, false, false, false),
        (PoolMatrix::Mds, true, true, true),
        (PoolMatrix::P2, true, false, false),
        (PoolMatrix::P2, false, true, true),
    ] {
        let Some(mut w) = world_of(matrix, None) else {
            return;
        };
        let modes = PqzPoolModes {
            creator,
            named_asp: false,
            reads_agreed: true,
        };
        let r = w.request(2);
        let t = PqzPoolStep1Terms {
            auditor,
            ..w.terms()
        };
        let d = w.step1(t, to.then_some(&r), modes);
        let credit = w.land(&d);
        let memo = to.then(|| h(&d.delivery["creatorMemo"]));
        let a = w.complete(&d, &credit, memo.as_deref(), creator, 41);
        let c = w.h.prove_deposit_complete(&a);
        let c = c.expect("step 2 proved from the landed step 1");
        #[cfg(feature = "vectors")]
        {
            pqz_ffi::pool::init().unwrap();
            assert_eq!(pqz_ffi::pool::verify(8, &c.stmt, &c.proof), Ok(true));
        }
        let s = decode_pool(8, &c.stmt).unwrap();
        let ctx = pqz_pool_typed_data("PqzPoolNoteIn", &TOKEN, CHAIN_ID, &UID, &c.note_in);
        assert_eq!(s.header.ctx, ctx.unwrap().struct_hash().unwrap());
        assert_eq!(s.header.chain_id, st::u64_word(CHAIN_ID));
        assert_eq!(c.note_in["depositNo"], 41);
        assert_eq!(digest_words(&c.note_in["leaf"]), c.leaf);
        let Body::NoteIn(n) = s.body else {
            panic!("a note in")
        };
        let lanes = |x: &[u64]| x.iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<u8>>();
        let st::Stmt::Debit(op1) = st::parse(1, &d.stmt).unwrap() else {
            panic!("op 1")
        };
        assert_eq!((n.c, n.cm), (d.commitment, c.leaf));
        assert_eq!(lanes(&n.u), op1.u, "step 1's u");
        assert_eq!(lanes(&n.v_t), op1.v_t.unwrap(), "step 1's v_t");
        assert_eq!(lanes(&n.pk_pool), pk_pool(w.set, &UID));
        #[cfg(feature = "vectors")]
        if to {
            let o = w
                .payee
                .vectors_open_delivery(&delivery_at(&d.delivery, d.commitment, 41));
            let o = o.expect("the payee opens it");
            assert_eq!(
                (o.v, o.beta, o.k),
                (AMOUNT, creator, 2),
                "the payee opens it"
            );
            assert_eq!(o.deposit_no, POOL_NO_DEPOSIT);
            v::payee_rebuilds(&w, &d, &r, creator, 41, &c.leaf);
        }
    }
}

/// Words that do not parse, another place's or another depositor's, a memo of another length: `Argument`, no key used; then
/// a memo, a commitment, an owner or an amount that is not this deposit's: `Argument`, no proof.
#[test]
fn complete_refusal_before_key() {
    let Some(mut w) = world() else { return };
    let r = w.request(2);
    let d = w.step1(w.terms(), Some(&r), CREATOR);
    let credit = w.land(&d);
    let memo = h(&d.delivery["creatorMemo"]);
    let of = |credit: &Value, memo: Option<&[u8]>, creator, c: &Elem, domain: &PqzPoolDomain| {
        let mut a = w.complete(&d, credit, memo, creator, 41);
        (a.commitment, a.domain) = (c, domain);
        w.h.prove_deposit_complete(&a).err()
    };
    let run = |credit: &Value, memo: Option<&[u8]>| of(credit, memo, true, &d.commitment, &DOMAIN);
    let before = uses();
    let bad = |what: &str, e: Option<Error>| {
        assert_eq!(e, Some(Error::Argument), "{what}");
        assert_eq!(uses(), before, "{what}: no key used");
    };
    for (k, v) in [
        ("entryRef", json!(hx(&[1; 32]))),
        ("sendCounter", json!(1)),
        ("fromUA", json!(hx(&AUD))),
        ("chainId", json!(1)),
        ("token", json!(hx(&[0x12; 20]))),
        ("keyRecord", json!(hx(&w.c.key_record(&AUD)))),
        ("blobs", json!([])),
        ("leg", json!(0)),
        ("amount", json!(AMOUNT)),
    ] {
        let mut c = credit.clone();
        c[k] = v;
        bad(k, run(&c, Some(&memo)));
    }
    bad("a short memo", run(&credit, Some(&memo[1..])));
    let other = PqzPoolDomain {
        contract: [0x12; 20],
        ..DOMAIN
    };
    let e = of(&credit, Some(&memo), true, &d.commitment, &other);
    bad("another token", e);
    // an ordinary transfer of this key is no sink credit
    let (mut c2, aud) = (Chain::new(), w.aud.clone());
    c2.register(w.ua, &w.key.pk());
    c2.register(AUD, &aud);
    c2.shield(&w.ua, FUNDS);
    let pay = merge(
        merge(c2.own(&w.ua, 16), c2.debit_fields()),
        json!({"toUA": hx(&AUD), "pkT": hx(&aud), "amount": 5, "mode": "BUNDLE"}),
    );
    let o = w.key.call("proveTransfer", pay.to_string().as_bytes());
    let o: Value = serde_json::from_str(&o.unwrap()).unwrap();
    let er = c2.settle1(&h(&o["stmt"]), None);
    let paid = c2.entry(&er, &w.ua);
    let before = uses();
    assert_eq!(run(&paid, None), Some(Error::Argument), "no sink credit");
    assert_eq!(uses(), before, "no sink credit: no key used");
    // the credit of another token than the pool named
    let t = PqzPoolToken {
        token: other.contract,
        ..w.t
    };
    let mut a = w.complete(&d, &credit, Some(&memo), true, 41);
    (a.token, a.domain) = (&t, &other);
    let e = w.h.prove_deposit_complete(&a).err();
    assert_eq!(e, Some(Error::Argument));
    assert_eq!(uses(), before, "another pool's credit: no key used");

    // past the parse: the note does not rebuild; each row's own count of proofs (B0 item 9: a count taken once for all rows
    // blamed the first row for a proof another row made)
    let mut flipped = memo.clone();
    flipped[3] ^= 1;
    let mut c = d.commitment;
    c[0] ^= 1;
    let rows: [(&str, &dyn Fn() -> Option<Error>); 4] = [
        ("another memo", &|| run(&credit, Some(&flipped))),
        ("no memo, another owner's", &|| run(&credit, None)),
        ("beta under LINEAGE", &|| {
            of(&credit, Some(&memo), false, &d.commitment, &DOMAIN)
        }),
        ("another commitment", &|| {
            of(&credit, Some(&memo), true, &c, &DOMAIN)
        }),
    ];
    for (what, row) in rows {
        let proofs = uses().2;
        assert_eq!(row(), Some(Error::Argument), "{what}");
        assert_eq!(uses().2, proofs, "{what}: no proof");
    }
    assert_eq!(run(&credit, Some(&memo)), None, "control");
}

/// The answer's fields, all of them, and none holds the opening or a seed.
#[test]
fn complete_answer_holds_no_secret() {
    let Some(mut w) = world() else { return };
    let r = w.request(1);
    let d = w.step1(w.terms(), Some(&r), CREATOR);
    let credit = w.land(&d);
    let memo = h(&d.delivery["creatorMemo"]);
    let a = w.complete(&d, &credit, Some(&memo), true, 0);
    let PqzPoolDepositComplete {
        stmt,
        proof,
        note_in,
        leaf,
    } = w.h.prove_deposit_complete(&a).unwrap();
    let leaf: Vec<u8> = leaf.iter().flat_map(|x| x.to_be_bytes()).collect();
    // the salt is not among them: the control is the leaf's own bytes, found in the statement
    assert!(stmt.windows(64).any(|x| x == leaf), "control");
    let all = [
        &stmt[..],
        &proof,
        note_in.to_string().as_bytes(),
        &leaf,
        &d.salt,
    ]
    .concat();
    no_secret(&w.h, w.set, &w.t, d.salt, Some(&r), &all);
}

/// An `OFFCHAIN` token's holder has a scoped key: the account's key record is not the registry-class handle's. Named in both
/// steps, no key used; the same record on a `PRECOMPILE` token is another key, `Argument`.
#[test]
fn a_scoped_key_is_refused_by_name() {
    let Some(mut w) = world() else { return };
    let d = w.step1(w.terms(), None, LINEAGE);
    let credit = w.land(&d);
    let account = w.c.own(&w.ua, 16);
    let next = w._w.pqz_key(0, 1).unwrap();
    let before = uses();
    for (offchain, want) in [(true, Error::PqzKeyMismatch), (false, Error::Argument)] {
        let mut t = w.terms();
        let (mut account, mut credit) = (account.clone(), credit.clone());
        if offchain {
            t.verification = Verification::Offchain { verifier_fee: 7 };
            // a token of its own key without the opening: the shared key always has it
            for k in ["pqzVerifyMode", "pqzOwnKey"] {
                account[k] = 1.into();
                credit[k] = 1.into();
            }
        }
        let mut shown = w.shown(t, None, LINEAGE, true);
        let vault = Some((w.vault().0, pqz_key_hash(&next.pk()).unwrap()));
        shown.lines = deposit_lines(LINEAGE, false, true, false, vault, None, None);
        let mut a = w.args(&account, t, None, LINEAGE);
        a.key = (&next).into();
        let e = w.h.prove_and_sign_hidden_deposit(&a, &shown, None);
        assert_eq!(e.err(), Some(want), "step 1, OFFCHAIN: {offchain}");
        let mut a = w.complete(&d, &credit, None, false, 0);
        a.key = (&next).into();
        let e = w.h.prove_deposit_complete(&a);
        assert_eq!(e.err(), Some(want), "step 2, OFFCHAIN: {offchain}");
    }
    assert_eq!(uses(), before, "no key used");
}

#[test]
fn complete_other_set_psid() {
    let Some(mut w) = world() else { return };
    let d = w.step1(w.terms(), None, LINEAGE);
    let credit = w.land(&d);
    let before = uses();
    for (id, want) in [
        // the split relation is an opening token's alone, which this one is not
        (st::PQZL_SPLIT_ID, Error::PqzSetMismatch),
        ([9; 32], Error::PqzSetMismatch),
    ] {
        let mut c = credit.clone();
        c["psid"] = hx(&id).into();
        let e =
            w.h.prove_deposit_complete(&w.complete(&d, &c, None, false, 0));
        assert_eq!(e.err(), Some(want));
    }
    w.t.pool_psid = PQZH_POOL_ID_P2;
    let e =
        w.h.prove_deposit_complete(&w.complete(&d, &credit, None, false, 0));
    assert_eq!(
        e.err(),
        Some(Error::PqzSetMismatch),
        "the other instance's id"
    );
    assert_eq!(uses(), before);
}

// ------------------------------------------------------------------ the public deposit

/// Self and another owner under both ragequit modes: the struct as shown, signed under the pool's purpose; `passed` 1
/// exactly for another owner's note under `CREATOR`; the delivery empty for self, else opened by the payee under the
/// precommitment, its record's anchor.
#[test]
fn public_deposit_signed_as_confirmed() {
    let Some(w) = world() else { return };
    let r = w.request(5);
    for (to, modes) in [
        (None, LINEAGE),
        (None, CREATOR),
        (Some(&r), LINEAGE),
        (Some(&r), CREATOR),
    ] {
        let d = w.sign_public(to, modes);
        let passed = to.is_some() && modes.creator;
        assert_eq!(d.deposit["passed"], u8::from(passed));
        assert_eq!(d.deposit["depositor"], hx(&w.ua));
        assert_eq!(d.digest, public_digest(&d.deposit));
        assert!(over(&w.k, &d.signature, &pool_tag(), &d.digest));
        let scheme = &d.deposit["delivery"]["kemScheme"];
        assert_eq!(*scheme, u8::from(to.is_some()));
        #[cfg(feature = "vectors")]
        if to.is_some() {
            let p = digest_words(&d.deposit["precommitment"]);
            let at = delivery_at(&d.deposit["delivery"], p, 6);
            let o = w.payee.vectors_open_delivery(&at).unwrap();
            assert_eq!((o.v, o.beta, o.k), (1_000_000, passed, 5));
        }
    }
}

/// PQP-0114's public-deposit row: each term, each of the payee's five and each line changed alone, and the request replaced
/// after the confirmation: `PolicyRefused`, nothing derived, sealed or signed.
#[test]
fn public_deposit_refused_on_changed_term() {
    let Some(w) = world() else { return };
    let (r, c) = (w.request(5), Counted::new(&w.k));
    let by = PqzPoolSigner::Ua(&c);
    let lines = deposit_lines(LINEAGE, true, false, false, None, None, None);
    assert_eq!(lines, [PqzPoolLine::NoLoneRagequit]);
    let ok = w.public_shown(Some(&r), false);
    let before = uses();
    let run = |e: &Expect, l: &[PqzPoolLine], r: &Req, m| {
        w.h.seal_and_sign_public_deposit(&w.public(Some(r), m), e, l, Some(&by))
    };
    let refused = |what: &str, e: &Expect, l: &[PqzPoolLine], r: &Req, m| {
        let got = run(e, l, r, m).err();
        assert_eq!(got, Some(Error::PolicyRefused), "changed: {what}");
        assert_eq!((uses(), c.count()), (before, 0), "{what}: no key used");
    };
    macro_rules! wrong {
        ($($f:ident = $x:expr),+ $(,)?) => {$({
            let mut e = ok.clone();
            let Expect::PqzPoolPublicDeposit { $f, .. } = &mut e else { unreachable!() };
            let to = $x;
            assert!(*$f != to, stringify!($f));
            *$f = to;
            refused(stringify!($f), &e, &lines, &r, LINEAGE);
        })+};
    }
    wrong!(
        token = [0x12; 20],
        chain_id = 1,
        chain_uid = [8; 32],
        depositor = [1; 32],
        denomination = 999_999,
        creator = true,
        batch = "1".to_string(),
        nonce = "10".to_string(),
        valid_until_block = 901,
    );
    for p in changed_payees(r.terms()) {
        wrong!(payee = p);
    }
    refused("no line", &ok, &[], &r, LINEAGE);
    refused(
        "another mode's",
        &ok,
        &[PqzPoolLine::Revocable],
        &r,
        LINEAGE,
    );
    let asp = PqzPoolModes {
        named_asp: true,
        ..LINEAGE
    };
    refused("the lock not shown", &ok, &lines, &r, asp);
    refused("CREATOR", &ok, &lines, &r, CREATOR);
    let mut f = r.f.clone();
    let other = w.h.payment_kem_key(1).unwrap();
    f["kemPk"] = hx(&other.kem_pk()).into();
    f["kemPkHash"] = hx(&other.kem_pk_hash()).into();
    refused("the request's key", &ok, &lines, &Req::read(f), LINEAGE);
    // review MB-1: a denomination of 0, built and shown, which no token lists: by name, no key used
    let mut zero = ok.clone();
    let Expect::PqzPoolPublicDeposit { denomination, .. } = &mut zero else {
        unreachable!()
    };
    *denomination = 0;
    let mut a = w.public(Some(&r), LINEAGE);
    a.denomination = 0;
    let got =
        w.h.seal_and_sign_public_deposit(&a, &zero, &lines, Some(&by));
    assert_eq!(got.err(), Some(Error::Argument), "a denomination of 0");
    assert_eq!(
        (uses(), c.count()),
        (before, 0),
        "a denomination of 0: no key used"
    );
    assert!(run(&ok, &lines, &r, LINEAGE).is_ok(), "control");
    assert_eq!(c.count(), 1);
}

/// A delivery sealed to another key cannot be handed in: the call takes none (its arguments, all of them, are listed here), a
/// request whose key does not hash to the word shown is refused, and the payee's handle alone opens what was sealed.
#[test]
fn public_deposit_seals_to_the_shown_request() {
    let Some(w) = world() else { return };
    let r = w.request(5);
    let PqzPoolPublicArgs {
        token: _,
        domain: _,
        modes: _,
        denomination: _,
        payee: _,
        batch: _,
        nonce: _,
        valid_until_block: _,
    } = w.public(Some(&r), LINEAGE);
    let d = w.sign_public(Some(&r), LINEAGE).deposit;
    assert_eq!(d["delivery"]["kemScheme"], 1);
    #[cfg(feature = "vectors")]
    {
        let at = delivery_at(&d["delivery"], digest_words(&d["precommitment"]), 6);
        assert!(w.payee.vectors_open_delivery(&at).is_ok(), "the payee");
        let e = w.h.vectors_open_delivery(&at).err();
        assert_eq!(e, Some(Error::Argument), "not the depositor");
    }
    let mut f = r.f.clone();
    f["kemPk"] = hx(&w.h.payment_kem_key(1).unwrap().kem_pk()).into();
    let bad = Req::read(f);
    let (e, before) = (w.public_shown(Some(&bad), false), uses());
    let l = deposit_lines(LINEAGE, true, false, false, None, None, None);
    let by = PqzPoolSigner::Ua(&w.k);
    let a = w.public(Some(&bad), LINEAGE);
    let got = w.h.seal_and_sign_public_deposit(&a, &e, &l, Some(&by));
    assert_eq!(got.err(), Some(Error::KemHashMismatch));
    assert_eq!(uses(), before);
}

#[test]
fn public_refusal_before_key() {
    let Some(w) = world() else { return };
    let c = Counted::new(&w.k);
    let by = PqzPoolSigner::Ua(&c);
    let (e, before) = (w.public_shown(None, false), uses());
    let bad = |what: &str, a: &PqzPoolPublicArgs, by: &PqzPoolSigner| {
        let got = w.h.seal_and_sign_public_deposit(a, &e, &[], Some(by));
        assert_eq!(got.err(), Some(Error::Argument), "{what}");
        assert_eq!((uses(), c.count()), (before, 0), "{what}: no key used");
    };
    let other = PqzPoolDomain {
        contract: [0x12; 20],
        ..DOMAIN
    };
    let mut a = w.public(None, LINEAGE);
    a.domain = &other;
    bad("another token", &a, &by);
    let mut a = w.public(None, LINEAGE);
    a.nonce = "nine";
    bad("a nonce that is none", &a, &by);
    let k2 = w._w.ua_key(KIND, 1, 0).unwrap();
    let a = w.public(None, LINEAGE);
    bad("another UA's key", &a, &PqzPoolSigner::Ua(&k2));
    let ok = w.h.seal_and_sign_public_deposit(&a, &e, &[], Some(&by));
    assert!(ok.is_ok(), "control");
}

#[test]
fn public_answer_holds_no_secret() {
    let Some(w) = world() else { return };
    let r = w.request(1);
    let PqzPoolPublicDepositBuilt {
        deposit,
        digest,
        signature,
    } = w.sign_public(Some(&r), CREATOR);
    let salt = h(&deposit["salt"]).try_into().unwrap();
    // the precommitment is a public deposit's own public word: left out before the search
    let mut rest = deposit.clone();
    rest.as_object_mut().unwrap().remove("precommitment");
    let all = [
        rest.to_string().as_bytes(),
        &digest,
        format!("{signature:?}").as_bytes(),
    ]
    .concat();
    no_secret(&w.h, w.set, &w.t, salt, Some(&r), &all);
}

#[test]
fn public_other_set_psid() {
    let Some(mut w) = world() else { return };
    w.t.pool_psid = [9; 32];
    let (e, before) = (w.public_shown(None, false), uses());
    let got =
        w.h.seal_and_sign_public_deposit(&w.public(None, LINEAGE), &e, &[], None);
    assert_eq!(got.err(), Some(Error::PqzSetMismatch));
    assert_eq!(uses(), before);
}

// ------------------------------------------------------------------ an msig's deposit

/// An `msig` of two ML-DSA members, both needed: `a` builds and attests, `b` cosigns.
struct Group {
    w: World,
    _b: Wallet,
    first: Vec<u8>,
    b: UaKey,
    members: Vec<CustodyMember>,
}
fn now(_: Word, _: Option<u64>) -> Option<(Vec<u8>, [u8; 32], u64)> {
    None
}
impl Group {
    fn new() -> Option<Group> {
        let (wa, wb) = (wallet(WORDS), wallet(PAYEE));
        let a = wa.ua_key(KIND, 0, 0).unwrap();
        let b = wb.ua_key(KIND, 1, 0).unwrap();
        let mut m: Vec<MsigMember> = [ua_of(&a), ua_of(&b)]
            .map(|id| MsigMember {
                kind: KIND,
                id,
                weight: 1,
            })
            .to_vec();
        m.sort_by_key(|m| m.id);
        let first = MsigStructure {
            threshold: 2,
            members: m,
        }
        .key_data();
        let members = [&a, &b]
            .map(|k| CustodyMember {
                kind: KIND,
                id: ua_of(k),
                key_data: k.key_data(),
            })
            .to_vec();
        let w = world_of(
            PoolMatrix::Mds,
            Some(derive_ua(0x0120, &first, false).unwrap()),
        )?;
        Some(Group {
            w,
            _b: wb,
            first,
            b,
            members,
        })
    }
    fn index(&self, k: &UaKey) -> u16 {
        let s = MsigStructure::from_key_data(&self.first).unwrap();
        s.members.iter().position(|m| m.id == ua_of(k)).unwrap() as u16
    }
    /// `a`'s attestation of `deposit`.
    fn attested(
        &self,
        deposit: impl Fn() -> PqzPoolDepositRecord<'static>,
        r: Option<&Req>,
        creator: bool,
    ) -> CustodyAttestation {
        let payee = r.map(Req::terms);
        let record = PqzPoolCustodyRecord::Deposit {
            token: &self.w.t,
            domain: &DOMAIN,
            deposit: deposit(),
            payee: r.map(|r| &r.r),
            creator,
        };
        let shown = PqzPoolCustodyShown {
            msig: self.w.ua,
            member: ua_of(&self.w.k),
            role: 1,
            payee,
        };
        let confirmed = self.w.h.custody_decode(&record).unwrap();
        let a = self
            .w
            .h
            .custody_attest(&self.w.k, &record, &shown, &confirmed);
        a.unwrap().attestation
    }
    /// The attestation checked by a cosigner for the payee given.
    fn verified(
        &self,
        deposit: impl Fn() -> PqzPoolDepositRecord<'static>,
        r: Option<&Req>,
        creator: bool,
    ) -> PqzPoolCustodyVerified {
        let payee = r.map(Req::terms);
        let a = self.attested(&deposit, r, creator);
        let asked = PqzPoolCustodyAsked::Deposit {
            domain: &DOMAIN,
            deposit: deposit(),
            payee: payee.as_ref(),
        };
        let current: &MsigAt = &now;
        let (id, first) = (&self.w.ua, &self.first);
        match custody_check(id, first, current, &self.members, &asked, &a) {
            Ok(PqzPoolCustodyVerdict::Verified(v)) => v,
            e => panic!("not verified: {e:?}"),
        }
    }
    /// `f` with the slot of `key` as the signer.
    fn slot<R>(&self, key: &dyn Signer, index: u16, f: impl FnOnce(&PqzPoolSigner) -> R) -> R {
        let slot = Slot::Member { index, key };
        f(&PqzPoolSigner::Msig {
            first: &self.first,
            current: &now,
            inner: &|_| None,
            slot: &slot,
            registry: None,
        })
    }
    /// The slot's signature is `k`'s, over the group's message for `digest` under `purpose`.
    fn signed(&self, k: &UaKey, s: PqzPoolSignature, purpose: &Word, digest: &Word) -> bool {
        let PqzPoolSignature::Member(m) = s else {
            panic!("a slot's MemberSig")
        };
        assert_eq!(m.index, self.index(k));
        let group = ua_message(0x0120, purpose, digest).unwrap();
        let md = scaas_ua::member_digest(&self.w.ua, &group);
        let msg = ua_message(KIND, &purpose_tag("member").unwrap(), &md).unwrap();
        scaas_ua::verify::verify(KIND, &k.key_data(), &msg, &m.sig, false, false)
    }
}
/// A test's own copy, alive for its process: the attesting and the cosigning side borrow one record.
fn keep<T>(x: T) -> &'static T {
    Box::leak(Box::new(x))
}

/// The building member builds step 1 unsigned with the vault line shown; each member signs its slot over the verified
/// attestation under op 1's purpose. Another deposit's attestation, a payee or a line that is not the attested one, a shown
/// term changed, a single key: nothing signed.
#[test]
fn cosign_hidden_deposit_over_the_attestation() {
    let Some(g) = Group::new() else { return };
    let w = &g.w;
    let (r, t) = (w.request(3), w.terms());
    let account = w.c.own(&w.ua, 16);
    let a = w.args(&account, t, Some(&r), LINEAGE);
    let e =
        w.h.prove_and_sign_hidden_deposit(&a, &w.shown(t, Some(&r), LINEAGE, false), None);
    assert_eq!(
        e.err(),
        Some(Error::PolicyRefused),
        "the vault line not shown"
    );
    let shown = w.shown(t, Some(&r), LINEAGE, true);
    let build = || keep(w.h.prove_and_sign_hidden_deposit(&a, &shown, None).unwrap());
    let d = build();
    assert!(d.signature.is_none());
    let record = |d: &'static PqzPoolHiddenDeposit| {
        move || PqzPoolDepositRecord::Hidden {
            auth: &d.auth,
            op_memo_hash: &d.op_memo_hash,
            commitment: &d.commitment,
            delivery: &d.delivery,
        }
    };
    let v = g.verified(record(d), Some(&r), false);
    let vault = w.vault();
    let ok = PqzPoolStep1Shown {
        lines: deposit_lines(
            LINEAGE,
            true,
            true,
            false,
            Some(vault),
            Some(ua_of(&w.k)),
            Some(PqzPoolAmount::stated(AMOUNT)),
        ),
        ..shown.clone()
    };
    let c = Counted::new(&g.b);
    let sign = |d: &PqzPoolHiddenDeposit, s: &PqzPoolStep1Shown, v: &PqzPoolCustodyVerified, kv| {
        g.slot(&c, g.index(&g.b), |by| {
            cosign_hidden_deposit(&d.stmt, &d.proof, kv, None, LINEAGE, s, v, by)
        })
    };
    let refused = |what: &str, s: &PqzPoolStep1Shown| {
        let e = sign(d, s, &v, 0).err();
        assert_eq!(e, Some(Error::PolicyRefused), "changed: {what}");
        assert_eq!(c.count(), 0, "{what}: nothing signed");
    };
    for (what, terms) in changed_terms(t) {
        // the struct names no amount: its line does (changed in both: `a_cosigner_with_the_key_checks_the_amount`)
        refused(
            what,
            &PqzPoolStep1Shown {
                terms,
                ..ok.clone()
            },
        );
    }
    for (i, payee) in changed_payees(r.terms()).into_iter().enumerate() {
        refused(
            &format!("payee {i}"),
            &PqzPoolStep1Shown {
                payee,
                ..ok.clone()
            },
        );
    }
    for i in 0..ok.lines.len() {
        let mut s = ok.clone();
        s.lines.remove(i);
        refused(&format!("line {i}"), &s);
    }
    let with = |vault, member| PqzPoolStep1Shown {
        lines: deposit_lines(
            LINEAGE,
            true,
            true,
            false,
            Some(vault),
            Some(member),
            Some(PqzPoolAmount::stated(AMOUNT)),
        ),
        ..ok.clone()
    };
    assert!(ok
        .lines
        .contains(&PqzPoolLine::Amount(PqzPoolAmount::stated(AMOUNT))));
    refused("another member", &with(vault, ua_of(&g.b)));
    refused("another key", &with((0, [1; 32]), ua_of(&w.k)));
    refused("another version", &with((1, vault.1), ua_of(&w.k)));
    // another deposit of the same terms: not the attested one
    let d2 = build();
    assert_eq!(sign(d2, &ok, &v, 0).err(), Some(Error::PolicyRefused));
    // the attested words under the opening tokens' relation are another deposit; another build's relation is refused by its name
    for (id, want) in [
        (st::PQZL_SPLIT_ID, Error::PolicyRefused),
        ([9; 32], Error::PqzSetMismatch),
    ] {
        let mut split = d.stmt.clone();
        split[32..64].copy_from_slice(&id);
        let e = g.slot(&c, g.index(&g.b), |by| {
            cosign_hidden_deposit(&split, &d.proof, 0, None, LINEAGE, &ok, &v, by)
        });
        let what = "another relation's";
        assert_eq!((e.err(), c.count()), (Some(want), 0), "{what}");
    }
    // an attestation of another role 1 (the public deposit's), a single key
    let public = keep(
        w.h.seal_and_sign_public_deposit(
            &w.public(None, LINEAGE),
            &w.public_shown(None, false),
            &[],
            None,
        )
        .unwrap(),
    );
    let pv = g.verified(
        || PqzPoolDepositRecord::Public {
            deposit: &public.deposit,
        },
        None,
        false,
    );
    assert_eq!(sign(d, &ok, &pv, 0).err(), Some(Error::PolicyRefused));
    let one = PqzPoolSigner::Ua(&c);
    let e = cosign_hidden_deposit(&d.stmt, &d.proof, 0, None, LINEAGE, &ok, &v, &one);
    assert_eq!(
        (e.err(), c.count()),
        (Some(Error::Argument), 0),
        "a single key"
    );
    // a slot of another group, the cosigner's own place in it (B0 item 9: at another index the slot's own check refused it,
    // and the group's check went untested)
    let mut s = MsigStructure::from_key_data(&g.first).unwrap();
    s.threshold = 1;
    let index = g.index(&g.b);
    let (first, slot) = (s.key_data(), Slot::Member { index, key: &c });
    let theirs = PqzPoolSigner::Msig {
        first: &first,
        current: &now,
        inner: &|_| None,
        slot: &slot,
        registry: None,
    };
    let e = cosign_hidden_deposit(&d.stmt, &d.proof, 0, None, LINEAGE, &ok, &v, &theirs);
    assert_eq!(e.err(), Some(Error::Argument), "another group's slot");
    assert_eq!(c.count(), 0);
    // Codex part A B-1 (review F5): a header word the shown terms replace, changed in the statement alone
    // (a chain word not the domain's is a value the typed data refuses: `Argument`)
    let (refused, argument) = (Some(Error::PolicyRefused), Some(Error::Argument));
    for (what, at, want) in [
        ("fee", st::H_FEE, refused),
        ("from", st::H_FROM, refused),
        ("chainUid", st::H_CHAIN_UID, argument),
    ] {
        let mut x = d.stmt.clone();
        x[32 * at + 31] ^= 1;
        let e = g.slot(&c, g.index(&g.b), |by| {
            cosign_hidden_deposit(&x, &d.proof, 0, None, LINEAGE, &ok, &v, by)
        });
        let e = e.err();
        assert_eq!((e, c.count()), (want, 0), "a header word changed: {what}");
    }
    // B-3: the sink as the fee's beneficiary, which the token reserves (`PoolSinkReserved`): by name, nothing signed
    let sink = PqzPoolStep1Shown {
        terms: PqzPoolStep1Terms {
            beneficiary: scaas_ua::pqz_pool_sink(),
            ..ok.terms
        },
        ..ok.clone()
    };
    let e = sign(d, &sink, &v, 0).err();
    assert_eq!(
        (e, c.count()),
        (Some(Error::Argument), 0),
        "the sink as the beneficiary"
    );
    // review MB-2: a fee no token word can be: none named and a fee, or below the verifier fee; nothing signed
    for (what, terms) in [
        (
            "a fee with no beneficiary",
            PqzPoolStep1Terms {
                beneficiary: [0; 32],
                ..ok.terms
            },
        ),
        (
            "a native-space beneficiary",
            PqzPoolStep1Terms {
                beneficiary: {
                    let mut b = [0; 32];
                    b[31] = 0xBE;
                    b
                },
                ..ok.terms
            },
        ),
        (
            "a fee below the verifier fee",
            PqzPoolStep1Terms {
                verification: Verification::Offchain { verifier_fee: 8 },
                ..ok.terms
            },
        ),
    ] {
        let x = PqzPoolStep1Shown {
            terms,
            ..ok.clone()
        };
        let e = sign(d, &x, &v, 0).err();
        assert_eq!((e, c.count()), (Some(Error::Argument), 0), "{what}");
    }
    // B-2: an attested empty proof, which can never land: nothing signed
    let mut auth = d.auth.clone();
    auth["proofHash"] = json!(hx(&keccak256(&[])));
    let empty = keep(PqzPoolHiddenDeposit {
        proof: vec![],
        auth,
        ..d.clone()
    });
    let ve = g.verified(record(empty), Some(&r), false);
    let e = sign(empty, &ok, &ve, 0).err();
    assert_eq!(
        (e, c.count()),
        (Some(Error::Argument), 0),
        "an attested empty proof"
    );
    // both members sign
    let op1 = purpose_tag("zether-auth").unwrap();
    let s = sign(d, &ok, &v, 0).unwrap();
    assert!(g.signed(&g.b, s, &op1, &d.digest), "the cosigner");
    let s = g.slot(&w.k, g.index(&w.k), |by| {
        cosign_hidden_deposit(&d.stmt, &d.proof, 0, None, LINEAGE, &ok, &v, by)
    });
    assert!(g.signed(&w.k, s.unwrap(), &op1, &d.digest), "the builder");
}

/// The amount of step 1 is in no signed word. A cosigner that holds the group's PQZ key has it recovered from the statement: a
/// false one is refused, nothing signed, and the line says it was checked. Without the key the same false amount is signed, under a line
/// that says it is the building member's word. A key that cannot check it (another key, another version's, another store's) and a
/// line of the other sort are refused.
#[test]
fn a_cosigner_with_the_key_checks_the_amount() {
    let Some(g) = Group::new() else { return };
    let (w, t) = (&g.w, g.w.terms());
    let account = w.c.own(&w.ua, 16);
    let shown = w.shown(t, None, LINEAGE, true);
    let a = w.args(&account, t, None, LINEAGE);
    let d = keep(w.h.prove_and_sign_hidden_deposit(&a, &shown, None).unwrap());
    let record = || PqzPoolDepositRecord::Hidden {
        auth: &d.auth,
        op_memo_hash: &d.op_memo_hash,
        commitment: &d.commitment,
        delivery: &d.delivery,
    };
    let v = g.verified(record, None, false);
    let who = Some(ua_of(&w.k));
    let c = Counted::new(&w.k);
    let sign = |amount: u64, line: PqzPoolAmount, key: Option<&PqzKey>| {
        let terms = PqzPoolStep1Terms { amount, ..t };
        let line = Some(line);
        let s = PqzPoolStep1Shown {
            terms,
            payee: None,
            lines: deposit_lines(LINEAGE, false, true, false, Some(w.vault()), who, line),
        };
        g.slot(&c, g.index(&w.k), |by| {
            cosign_hidden_deposit(
                &d.stmt,
                &d.proof,
                0,
                key.map(Into::into),
                LINEAGE,
                &s,
                &v,
                by,
            )
        })
        .err()
    };
    let again = wallet(WORDS);
    let (theirs, next, twin) = (
        g._b.pqz_key(0, 0).unwrap(),
        w._w.pqz_key(0, 1).unwrap(),
        again.pqz_key(0, 0).unwrap(),
    );
    assert_eq!(twin.pk(), w.key.pk(), "the same key of another store");
    // what the holder of the key is shown is what the statement holds, whatever a proposal says
    let checked = hidden_deposit_amount(&d.stmt, &w.key).unwrap();
    assert_eq!((checked.amount(), checked.checked()), (AMOUNT, true));
    // the counter word whole (CTR-PQZ-0019; Codex part A A-1): + 2^64 is another location, where the leg is not this key's
    let mut high = d.stmt.clone();
    high[32 * st::H_SEND_COUNTER + 23] ^= 1;
    let e = hidden_deposit_amount(&high, &w.key).err();
    assert_eq!(e, Some(Error::PolicyRefused), "the counter + 2^64");
    let more = PqzPoolStep1Terms {
        amount: AMOUNT + 1,
        ..t
    };
    let a = w.args(&account, more, None, LINEAGE);
    let s = w.shown(more, None, LINEAGE, true);
    let other = w.h.prove_and_sign_hidden_deposit(&a, &s, None).unwrap();
    let other = hidden_deposit_amount(&other.stmt, &w.key).unwrap();
    assert_eq!((other.amount(), other.checked()), (AMOUNT + 1, true));
    let stated = PqzPoolAmount::stated(AMOUNT);
    assert_eq!((stated.amount(), stated.checked()), (AMOUNT, false));
    let foreign = hidden_deposit_amount(&d.stmt, &theirs).err();
    assert_eq!(foreign, Some(Error::Argument), "another wallet's key");
    let (refused, argument) = (Some(Error::PolicyRefused), Some(Error::Argument));
    let key = Some(&w.key);
    for (what, amount, line, key, want) in [
        (
            "a false amount, checked on another deposit",
            AMOUNT + 1,
            other,
            key,
            refused,
        ),
        (
            "a false amount beside the line",
            AMOUNT + 1,
            checked,
            key,
            refused,
        ),
        ("no key, shown as checked", AMOUNT, checked, None, refused),
        ("a key, shown as stated", AMOUNT, stated, key, refused),
        (
            "another wallet's key",
            AMOUNT,
            checked,
            Some(&theirs),
            argument,
        ),
        (
            "the key of another version",
            AMOUNT,
            checked,
            Some(&next),
            argument,
        ),
        (
            "the key of another store",
            AMOUNT,
            checked,
            Some(&twin),
            argument,
        ),
    ] {
        assert_eq!(sign(amount, line, key), want, "{what}");
        assert_eq!(c.count(), 0, "{what}: nothing signed");
    }
    assert_eq!(
        sign(AMOUNT, checked, key),
        None,
        "control: the amount checked"
    );
    assert_eq!(sign(AMOUNT, stated, None), None, "control: no key");
    let lie = sign(AMOUNT + 1, PqzPoolAmount::stated(AMOUNT + 1), None);
    assert_eq!(lie, None, "no key: the member's word, which the line says");
    assert_eq!(c.count(), 3);
}

/// The same for a public deposit, under the pool's purpose.
#[test]
fn cosign_public_deposit_over_the_attestation() {
    let Some(g) = Group::new() else { return };
    let (w, r) = (&g.w, g.w.request(3));
    let build = |r: Option<&Req>| {
        let l = deposit_lines(CREATOR, r.is_some(), false, false, None, None, None);
        let shown = w.public_shown(r, true);
        keep(
            w.h.seal_and_sign_public_deposit(&w.public(r, CREATOR), &shown, &l, None)
                .unwrap(),
        )
    };
    let d = build(Some(&r));
    assert!(d.signature.is_none());
    let v = g.verified(
        || PqzPoolDepositRecord::Public {
            deposit: &d.deposit,
        },
        Some(&r),
        true,
    );
    let member = ua_of(&w.k);
    let lines = deposit_lines(CREATOR, true, false, false, None, Some(member), None);
    let attested = PqzPoolLine::Attested {
        member,
        payee_spends: true,
    };
    assert_eq!(lines, [PqzPoolLine::Revocable, attested]);
    let ok = w.public_shown(Some(&r), true);
    let c = Counted::new(&g.b);
    let sign = |f: &Value, e: &Expect, l: &[PqzPoolLine]| {
        g.slot(&c, g.index(&g.b), |by| {
            cosign_public_deposit(&DOMAIN, f, CREATOR, e, l, &v, by)
        })
    };
    let refused = |what: &str, f: &Value, e: &Expect, l: &[PqzPoolLine]| {
        let got = sign(f, e, l).err();
        assert_eq!(got, Some(Error::PolicyRefused), "changed: {what}");
        assert_eq!(c.count(), 0, "{what}: nothing signed");
    };
    for p in changed_payees(r.terms()) {
        let mut e = ok.clone();
        let Expect::PqzPoolPublicDeposit { payee, .. } = &mut e else {
            unreachable!()
        };
        *payee = p;
        refused("the payee", &d.deposit, &e, &lines);
    }
    let mut e = ok.clone();
    let Expect::PqzPoolPublicDeposit { denomination, .. } = &mut e else {
        unreachable!()
    };
    *denomination += 1;
    refused("the denomination", &d.deposit, &e, &lines);
    refused("the member not shown", &d.deposit, &ok, &lines[..1]);
    let theirs = deposit_lines(CREATOR, true, false, false, None, Some(ua_of(&g.b)), None);
    refused("another member", &d.deposit, &ok, &theirs);
    refused("another deposit", &build(Some(&r)).deposit, &ok, &lines);
    // review MB-1, X-1: an attested record of denomination 0, a number or the string "0", shown as such: by name, nothing signed
    for zero_word in [json!(0), json!("0")] {
        let mut zero_deposit = d.deposit.clone();
        zero_deposit["denomination"] = zero_word.clone();
        let zero_deposit: &'static Value = Box::leak(Box::new(zero_deposit));
        let zero_v = g.verified(
            || PqzPoolDepositRecord::Public {
                deposit: zero_deposit,
            },
            Some(&r),
            true,
        );
        let mut zero = ok.clone();
        let Expect::PqzPoolPublicDeposit { denomination, .. } = &mut zero else {
            unreachable!()
        };
        *denomination = 0;
        let got = g.slot(&c, g.index(&g.b), |by| {
            cosign_public_deposit(&DOMAIN, zero_deposit, CREATOR, &zero, &lines, &zero_v, by)
        });
        assert_eq!(
            (got.err(), c.count()),
            (Some(Error::Argument), 0),
            "a denomination of {zero_word}"
        );
    }
    let s = sign(&d.deposit, &ok, &lines).unwrap();
    assert!(g.signed(&g.b, s, &pool_tag(), &d.digest));
    assert_eq!(c.count(), 1);
}

// ------------------------------------------------------------------ the cosigner's commands (L6; PQP-0115)

fn domain_json() -> Value {
    json!({"contract": hx(&TOKEN), "chainId": CHAIN_ID, "chainUid": hx(&UID)})
}
fn payee_json(p: &PqzPoolPayee) -> Value {
    let a_k: Vec<u8> = p.a_k.iter().flat_map(|w| w.to_be_bytes()).collect();
    json!({"recipient": hx(&p.recipient), "kemVersion": p.kem_version, "kemPkHash": hx(&p.kem_pk_hash), "k": p.k,
        "aK": hx(&a_k)})
}
fn lines_json(l: &[PqzPoolLine]) -> Value {
    l.iter()
        .map(|l| match l {
            PqzPoolLine::Step2Unsigned => json!("step2Unsigned"),
            PqzPoolLine::NoLoneRagequit => json!("noLoneRagequit"),
            PqzPoolLine::AssociationLock => json!("associationLock"),
            PqzPoolLine::Revocable => json!("revocable"),
            PqzPoolLine::VerificationStated => json!("verificationStated"),
            PqzPoolLine::VaultEntry {
                key_version,
                pqz_key_hash,
            } => json!({"vaultEntry": {"keyVersion": key_version, "pqzKeyHash": hx(pqz_key_hash)}}),
            PqzPoolLine::Amount(a) => {
                json!({"amount": {"amount": a.amount(), "checked": a.checked()}})
            }
            PqzPoolLine::Attested {
                member,
                payee_spends,
            } => json!({"attested": {"member": hx(member), "payeeSpends": payee_spends}}),
        })
        .collect()
}
impl Group {
    /// `custody`: `a`'s attestation of the deposit `record` paid to `r`, with everything it is checked from.
    fn custody_json(&self, a: &CustodyAttestation, record: Value, r: &Req) -> Value {
        json!({"msig": hx(&self.w.ua), "first": hx(&self.first), "structures": [],
            "members": self.members.iter().map(|m|
                json!({"kind": m.kind, "id": hx(&m.id), "keyData": hx(&m.key_data)})).collect::<Vec<_>>(),
            "asked": {"deposit": {"domain": domain_json(), "record": record, "payee": payee_json(&r.terms())}},
            "attestation": {"msig": hx(&a.msig), "member": hx(&a.member), "role": a.role,
                "recordDigest": hx(&a.record_digest), "signature": hx(&a.signature)}})
    }
    fn by_json(&self, k: &UaKey) -> Value {
        json!({"msig": {"first": hx(&self.first), "structures": [], "inner": [],
            "slot": {"index": self.index(k), "signer": 0}}})
    }
    /// The answer is one slot's signature, `k`'s over the group's message for `digest` under `purpose`.
    fn answered(&self, k: &UaKey, got: &Value, purpose: &Word, digest: &Word) -> bool {
        let m = &got["member"];
        assert_eq!(m["members"], json!([]));
        let s = PqzPoolSignature::Member(MemberSig {
            index: m["index"].as_u64().unwrap() as u16,
            members: vec![],
            sig: h(&m["sig"]),
        });
        self.signed(k, s, purpose, digest)
    }
}
/// Where a cosigner says what it is asked: a payee left out is a deposit to itself, which this attestation is not of, and a custody
/// that does not verify is `Argument`.
const ASKED: &str = "/custody/asked/deposit";
/// The objects of a cosigner's body but for [`ASKED`]; `record` its deposit's form.
fn cosign_objects<'a>(record: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    let shared = [
        "",
        "/modes",
        "/shown",
        "/shown/payee",
        "/custody",
        "/custody/members/0",
        "/custody/asked/deposit/domain",
        "/custody/asked/deposit/payee",
        "/custody/attestation",
        "/by/msig",
        "/by/msig/slot",
        record,
    ];
    [&shared[..], more].concat()
}

/// `poolHiddenDepositAmount` and `poolCosignHiddenDeposit` by name, each field of their bodies read. A line that says `checked`
/// is taken from the cosigner's own key alone.
#[test]
fn hidden_deposit_commands_by_name() {
    let Some(g) = Group::new() else { return };
    let w = &g.w;
    let (r, t) = (w.request(3), w.terms());
    let account = w.c.own(&w.ua, 16);
    let a = w.args(&account, t, Some(&r), LINEAGE);
    let shown = w.shown(t, Some(&r), LINEAGE, true);
    let d = keep(w.h.prove_and_sign_hidden_deposit(&a, &shown, None).unwrap());
    let att = g.attested(
        || PqzPoolDepositRecord::Hidden {
            auth: &d.auth,
            op_memo_hash: &d.op_memo_hash,
            commitment: &d.commitment,
            delivery: &d.delivery,
        },
        Some(&r),
        false,
    );
    let with_key = PqzPoolHandles {
        pqz: Some((&w.key).into()),
        ..PqzPoolHandles::default()
    };
    let cmd = "poolHiddenDepositAmount";
    let got = decoded(cmd, &json!({"stmt": hx(&d.stmt)}), &[""], &[], |b| {
        pqz_pool_call(cmd, b, &with_key)
    });
    assert_eq!(got, json!({"amount": AMOUNT.to_string(), "checked": true}));

    let lines = |amount| {
        let who = Some(ua_of(&w.k));
        lines_json(&deposit_lines(
            LINEAGE,
            true,
            true,
            false,
            Some(w.vault()),
            who,
            Some(amount),
        ))
    };
    let commitment: Vec<u8> = d.commitment.iter().flat_map(|w| w.to_be_bytes()).collect();
    let record = json!({"hidden": {"auth": d.auth, "opMemoHash": hx(&d.op_memo_hash), "commitment": hx(&commitment),
        "delivery": d.delivery}});
    let mut body = json!({
        "stmt": hx(&d.stmt), "proof": hx(&d.proof), "keyVersion": 0,
        "modes": {"creator": false, "namedAsp": false, "readsAgreed": true},
        "shown": {
            "terms": {"pool": domain_json(), "registry": hx(&t.registry), "depositor": hx(&t.depositor),
                "amount": t.amount, "fee": t.fee, "beneficiary": hx(&t.beneficiary), "shieldIn": 0, "auditor": false,
                "mode": "bundle", "verification": "precompile", "envelope": hx(&t.envelope),
                "validUntilBlock": t.valid_until_block},
            "payee": payee_json(&r.terms()),
            "lines": lines(PqzPoolAmount::stated(AMOUNT)),
        },
        "custody": g.custody_json(&att, record, &r),
        "by": g.by_json(&g.b),
    });
    // the lines after `step2Unsigned` and `noLoneRagequit`: the vault entry, the amount, the attesting member
    let at = |k: &str| {
        let l = body["shown"]["lines"].as_array().unwrap();
        let i = l.iter().position(|x| x.get(k).is_some()).unwrap();
        format!("/shown/lines/{i}/{k}")
    };
    let of_lines = ["vaultEntry", "amount", "attested"].map(at);
    let mut objects = cosign_objects(
        "/custody/asked/deposit/record/hidden",
        &["/shown/terms", "/shown/terms/pool"],
    );
    objects.extend(of_lines.iter().map(String::as_str));
    let cmd = "poolCosignHiddenDeposit";
    let signers: [&dyn Signer; 1] = [&g.b];
    let h_b = PqzPoolHandles {
        signers: &signers,
        ..PqzPoolHandles::default()
    };
    let call = |b: &[u8]| pqz_pool_call(cmd, b, &h_b);
    let got = decoded(cmd, &body, &objects, &["payee"], call);
    decoded(cmd, &body, &[ASKED], &[], call);
    let (op1, digest) = (purpose_tag("zether-auth").unwrap(), auth_digest(&d.auth));
    assert!(g.answered(&g.b, &got, &op1, &digest));

    // the member that holds the group's PQZ key: its line is checked with the key, and refused without it
    let checked = hidden_deposit_amount(&d.stmt, &w.key).unwrap();
    body["shown"]["lines"] = lines(checked);
    body["by"] = g.by_json(&w.k);
    let signers: [&dyn Signer; 1] = [&w.k];
    let call = |pqz| {
        let h = PqzPoolHandles {
            signers: &signers,
            pqz,
            ..PqzPoolHandles::default()
        };
        pqz_pool_call(cmd, body.to_string().as_bytes(), &h)
    };
    let got: Value = serde_json::from_str(&call(Some((&w.key).into())).unwrap()).unwrap();
    assert!(g.answered(&w.k, &got, &op1, &digest));
    assert_eq!(call(None).err(), Some(Error::Argument), "no key");
}

/// `poolCosignPublicDeposit` by name, each field of its body read.
#[test]
fn cosign_public_deposit_by_name() {
    let Some(g) = Group::new() else { return };
    let (w, r) = (&g.w, g.w.request(3));
    let l = deposit_lines(CREATOR, true, false, false, None, None, None);
    let built = w.h.seal_and_sign_public_deposit(
        &w.public(Some(&r), CREATOR),
        &w.public_shown(Some(&r), true),
        &l,
        None,
    );
    let d = keep(built.unwrap());
    let att = g.attested(
        || PqzPoolDepositRecord::Public {
            deposit: &d.deposit,
        },
        Some(&r),
        true,
    );
    let member = Some(ua_of(&w.k));
    let record = json!({"public": {"deposit": d.deposit}});
    let body = json!({
        "domain": domain_json(), "deposit": d.deposit,
        "modes": {"creator": true, "namedAsp": false, "readsAgreed": true},
        "shown": {"token": hx(&TOKEN), "chainId": CHAIN_ID, "chainUid": hx(&UID), "depositor": hx(&w.ua),
            "denomination": 1_000_000, "creator": true, "payee": payee_json(&r.terms()), "batch": "2", "nonce": "9",
            "validUntilBlock": 900},
        "lines": lines_json(&deposit_lines(CREATOR, true, false, false, None, member, None)),
        "custody": g.custody_json(&att, record, &r),
        "by": g.by_json(&g.b),
    });
    let signers: [&dyn Signer; 1] = [&g.b];
    let h = PqzPoolHandles {
        signers: &signers,
        ..PqzPoolHandles::default()
    };
    let cmd = "poolCosignPublicDeposit";
    let objects = cosign_objects(
        "/custody/asked/deposit/record/public",
        &["/domain", "/lines/1/attested"],
    );
    let call = |b: &[u8]| pqz_pool_call(cmd, b, &h);
    let got = decoded(cmd, &body, &objects, &["payee"], call);
    decoded(cmd, &body, &[ASKED], &[], call);
    assert!(g.answered(&g.b, &got, &pool_tag(), &d.digest));
}

// ------------------------------------------------------------------ one wallet store (Codex P0)

/// Two wallets on one device. The public deposit: the handle of the other seed for this depositor's UA, with the depositor's
/// own key; and this seed opened a second time, so that nothing but the store differs. Nothing signed, no key used.
#[test]
fn public_deposit_of_two_wallets_refused() {
    let Some(w) = world() else { return };
    let (theirs, again) = (wallet(PAYEE), wallet(WORDS));
    let c = Counted::new(&w.k);
    let by = PqzPoolSigner::Ua(&c);
    let run = |h: &PqzPoolSpend, by: &PqzPoolSigner| {
        let e = w.public_shown(None, false);
        h.seal_and_sign_public_deposit(&w.public(None, LINEAGE), &e, &[], Some(by))
            .map(drop)
    };
    let before = uses();
    let h = theirs.pqz_pool_spend(w.ua).unwrap();
    assert_eq!(
        run(&h, &by),
        Err(Error::Argument),
        "another seed's handle, this UA's key"
    );
    let h = again.pqz_pool_spend(w.ua).unwrap();
    assert_eq!(run(&h, &by), Err(Error::Argument), "another store's handle");
    let k = again.ua_key(KIND, 0, 0).unwrap();
    assert_eq!(
        run(&w.h, &PqzPoolSigner::Ua(&k)),
        Err(Error::Argument),
        "another store's key"
    );
    assert_eq!(
        (uses(), c.count()),
        (before, 0),
        "no key used, nothing signed"
    );
    assert_eq!(run(&w.h, &by), Ok(()), "control");
    // an external signer (no store) passes: its binding is its caller's
    struct External<'a>(&'a UaKey);
    impl Signer for External<'_> {
        fn wallet_store(&self) -> Option<scaas_ua::wallet::StoreId> {
            None
        }
        fn key_ref(&self) -> KeyRef {
            self.0.key_ref()
        }
        fn sign_request(&self, r: &SignRequest) -> Result<Vec<u8>> {
            self.0.sign_request(r)
        }
    }
    assert_eq!(
        run(&w.h, &PqzPoolSigner::Ua(&External(&k))),
        Ok(()),
        "an external signer"
    );
}

/// The hidden deposit: the pool handle, the PQZ key and the signer, each of another store by itself, at step 1; the handle and
/// the PQZ key at step 2.
#[test]
fn hidden_deposit_of_two_wallets_refused() {
    let Some(mut w) = world() else { return };
    let (theirs, again) = (wallet(PAYEE), wallet(WORDS));
    let account = w.c.own(&w.ua, 16);
    let t = w.terms();
    let c = Counted::new(keep(w._w.ua_key(KIND, 0, 0).unwrap()));
    let (h2, h3) = (
        theirs.pqz_pool_spend(w.ua).unwrap(),
        again.pqz_pool_spend(w.ua).unwrap(),
    );
    let (key, k) = (
        again.pqz_key(0, 0).unwrap(),
        again.ua_key(KIND, 0, 0).unwrap(),
    );
    assert_eq!(key.pk(), w.key.pk(), "the same key of another store");
    let run = |w: &World, h: &PqzPoolSpend, key: &PqzKey, by: Option<&dyn Signer>| {
        let mut a = w.args(&account, t, None, LINEAGE);
        a.key = key.into();
        let shown = w.shown(t, None, LINEAGE, by.is_none());
        let by = by.map(PqzPoolSigner::Ua);
        h.prove_and_sign_hidden_deposit(&a, &shown, by.as_ref())
    };
    let before = uses();
    for (what, h, key, by) in [
        (
            "another seed's handle",
            &h2,
            &w.key,
            Some(&c as &dyn Signer),
        ),
        ("another store's handle", &h3, &w.key, Some(&c)),
        ("another store's PQZ key", &w.h, &key, Some(&c)),
        ("another store's PQZ key, unsigned", &w.h, &key, None),
        ("another store's signer", &w.h, &w.key, Some(&k)),
    ] {
        assert_eq!(
            run(&w, h, key, by).err(),
            Some(Error::Argument),
            "step 1: {what}"
        );
        assert_eq!(
            (uses(), c.count()),
            (before, 0),
            "{what}: no key used, nothing signed"
        );
    }
    let d = run(&w, &w.h, &w.key, Some(&c)).expect("control: step 1");
    let credit = w.land(&d);
    let step2 = |h: &PqzPoolSpend, key: &PqzKey| {
        let mut a = w.complete(&d, &credit, None, false, 0);
        a.key = key.into();
        h.prove_deposit_complete(&a).err()
    };
    let before = uses();
    assert_eq!(
        step2(&h3, &w.key),
        Some(Error::Argument),
        "step 2: another store's handle"
    );
    assert_eq!(
        step2(&w.h, &key),
        Some(Error::Argument),
        "step 2: another store's PQZ key"
    );
    assert_eq!(uses(), before, "step 2: no key used");
    assert_eq!(step2(&w.h, &w.key), None, "control: step 2");
}

/// Every public call of the module, and of the PQZ key's half of step 1, that takes a signing or PQZ key, by its source (comments
/// left out): the key is among its arguments, in any form of `Signer`, or in a struct of them, and the call (or the one inner
/// function named) makes the shared check; a call that takes no handle beside the key says so in the table. A new such call that is
/// not here, or one that lost its check, fails.
#[test]
fn every_call_of_a_handle_and_a_key_checks_the_store() {
    // no handle beside the key: a cosigner's own signature, or a struct with no value of a seed
    const NONE: &str = "";
    // (file, call, the function that checks, the check)
    const CALLS: &[(&str, &str, &str, &str)] = &[
        // the auditor's handle alone, and of it the public key: no second store to compare
        ("cmd.rs", "pqz_pool_link_statement", NONE, NONE),
        (
            "custody.rs",
            "custody_attest",
            "custody_attest",
            "self.0.one_wallet(key.wallet_store())?",
        ),
        // its two keys: the group's PQZ key and the slot's
        (
            "deposit.rs",
            "cosign_hidden_deposit",
            "cosign_hidden_deposit",
            "one_store(k.store_id(), s)?",
        ),
        ("deposit.rs", "cosign_public_deposit", NONE, NONE),
        ("deposit.rs", "hidden_deposit_amount", NONE, NONE),
        (
            "deposit.rs",
            "prove_and_sign_hidden_deposit",
            "hidden_deposit",
            "self.signs_here(s))?",
        ),
        (
            "deposit.rs",
            "prove_deposit_complete",
            "completed",
            "one_wallet(Some(a.key.store_id()))?",
        ),
        (
            "deposit.rs",
            "seal_and_sign_public_deposit",
            "public_deposit",
            "self.signs_here(s))?",
        ),
        (
            "deposit.rs",
            "vectors_sign_hidden_deposit",
            "hidden_deposit",
            "one_wallet(Some(a.key.store_id()))?",
        ),
        (
            "deposit.rs",
            "vectors_sign_public_deposit_at",
            "public_deposit",
            "self.signs_here(s))?",
        ),
        // the depositor's signature over an owner's finished operation: no value of a seed
        ("exit.rs", "sign_ragequit_handoff", NONE, NONE),
        (
            "recover.rs",
            "pool_recover",
            "credit",
            "slot.one_wallet(Some(key.store_id()))?",
        ),
        // no handle: a signer over a struct whose fields rebuild the digest, and a router's officer
        ("relayed.rs", "sign_envelope", NONE, NONE),
        ("relayed.rs", "sign_exclude", NONE, NONE),
        // through `Issuer::sign`, below
        (
            "request.rs",
            "sign_payment_request",
            "sign_payment_request",
            ".sign_current(key,",
        ),
        ("typed.rs", "sign_asp_root", NONE, NONE),
        ("typed.rs", "sign_ragequit", NONE, NONE),
        (
            "typed.rs",
            "vectors_sign_public_deposit",
            "sign_public_deposit",
            "self.signs_here(by)?",
        ),
        (
            "verdict.rs",
            "sign_verify_request",
            "sign_verify_request",
            "o.handle.signs_here(by)?",
        ),
    ];
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/src/");
    let mut files: Vec<(String, String)> = ["", "cmd/"]
        .into_iter()
        .flat_map(|d| {
            std::fs::read_dir(format!("{src}facade/pqz_pool/{d}"))
                .unwrap()
                .map(|e| e.unwrap())
                .filter(move |e| d == "cmd/" || e.file_name() != "cmd")
                .map(move |e| (format!("{d}{}", e.file_name().to_str().unwrap()), e.path()))
        })
        .chain([(
            "step1.rs".to_string(),
            format!("{src}facade/pqz/step1.rs").into(),
        )])
        .map(|(f, p): (String, std::path::PathBuf)| {
            let s = std::fs::read_to_string(p).unwrap();
            let code = |l: &&str| !l.trim_start().starts_with("//");
            (f, s.lines().filter(code).collect::<Vec<_>>().join("\n"))
        })
        .collect();
    files.sort();
    // the key types, and the module's structs that hold one
    let mut keys = ["Signer", "PqzPoolSigner", "UaKey", "PqzKey", "PqzHolderKey"]
        .map(String::from)
        .to_vec();
    // twice: a struct may hold a list of another
    for (_, s) in files.iter().chain(&files) {
        for part in s.split("\npub struct ").skip(1) {
            let body = &part[..part.find("\n}").unwrap_or(part.len())];
            let holds = |k: &String| {
                let form = |by: &str| body.contains(&format!(": &'a {by}{k}"));
                form("")
                    || body.contains(&format!(": {k}<'a>"))
                    || body.contains(&format!("({k}<'a>"))
                    || form("dyn ")
                    || body.contains(&format!("(&'a {k}"))
                    || body.contains(&format!("[{k}<"))
            };
            if keys.iter().any(holds) {
                keys.push(body.split(['<', ' ', '(']).next().unwrap().to_string());
            }
        }
    }
    for k in [
        "PqzPoolStep1Args",
        "PqzPoolCompleteArgs",
        "PqzPoolRecoverRead",
    ] {
        assert!(keys.iter().any(|x| x == k), "control: {k} holds a key");
    }
    let mut found = vec![];
    for (f, s) in &files {
        for part in s.split("pub fn ").skip(1) {
            let sig = &part[..part.find('{').unwrap()];
            if keys.iter().any(|k| sig.contains(k.as_str())) {
                let name = sig.split(['(', '<']).next().unwrap();
                found.push((f.clone(), name.to_string()));
            }
        }
    }
    found.sort();
    let table: Vec<(String, String)> = CALLS.iter().map(|c| (c.0.into(), c.1.into())).collect();
    assert_eq!(
        found, table,
        "a public call of a handle and a key not in the table, or gone"
    );
    let body_of = |s: &str, name: &str| {
        let method = s.contains(&format!("    fn {name}("))
            || s.contains(&format!("    pub fn {name}("))
            || s.contains(&format!("    pub(super) fn {name}("));
        let at = s
            .find(&format!("    fn {name}("))
            .or(s.find(&format!("fn {name}(")))
            .unwrap();
        let end = if method { "\n    }\n" } else { "\n}\n" };
        s[at..at + s[at..].find(end).unwrap()].to_string()
    };
    for (f, call, inner, check) in CALLS.iter().filter(|c| c.2 != NONE) {
        let s = &files.iter().find(|x| x.0 == *f).unwrap().1;
        assert!(
            body_of(s, inner).contains(check),
            "{call}: no store check in {inner}"
        );
    }
    // both pools' published requests sign through the one `Issuer::sign`
    let s = std::fs::read_to_string(format!("{src}wallet/pool/issue.rs")).unwrap();
    assert!(
        body_of(&s, "sign").contains("self.one_wallet(key)?;"),
        "Issuer::sign: no store check"
    );
}

/// PQP-0021, PQP-0032: what shapes the commitment (β from `ragequitMode`, the hash of `poolPsid`) is read under the caller's
/// agreement: without it each of the four calls refuses before any key, the same inputs with it accepted.
#[test]
fn a_deposit_needs_agreed_reads() {
    let Some(g) = Group::new() else { return };
    let (w, t) = (&g.w, g.w.terms());
    let r = w.request(3);
    let alone = |m: PqzPoolModes| PqzPoolModes {
        reads_agreed: false,
        ..m
    };
    let account = w.c.own(&w.ua, 16);
    let shown = w.shown(t, Some(&r), CREATOR, true);
    let (l, e) = (
        deposit_lines(CREATOR, true, false, false, None, None, None),
        w.public_shown(Some(&r), true),
    );
    let step1 = |m| {
        let a = w.args(&account, t, Some(&r), m);
        w.h.prove_and_sign_hidden_deposit(&a, &shown, None)
    };
    let public = |m| {
        w.h.seal_and_sign_public_deposit(&w.public(Some(&r), m), &e, &l, None)
    };
    let before = uses();
    let e1 = step1(alone(CREATOR)).err();
    assert_eq!(
        e1,
        Some(Error::Argument),
        "step 1 on reads that did not agree"
    );
    let e2 = public(alone(CREATOR)).err();
    assert_eq!(
        e2,
        Some(Error::Argument),
        "a public deposit on reads that did not agree"
    );
    assert_eq!(uses(), before, "no key used");
    let d = keep(step1(CREATOR).expect("control: step 1"));
    let p = keep(public(CREATOR).expect("control: the public deposit"));

    let hidden = || PqzPoolDepositRecord::Hidden {
        auth: &d.auth,
        op_memo_hash: &d.op_memo_hash,
        commitment: &d.commitment,
        delivery: &d.delivery,
    };
    let v = g.verified(hidden, Some(&r), true);
    let who = Some(ua_of(&w.k));
    let ok = PqzPoolStep1Shown {
        lines: deposit_lines(
            CREATOR,
            true,
            true,
            false,
            Some(w.vault()),
            who,
            Some(PqzPoolAmount::stated(AMOUNT)),
        ),
        ..shown.clone()
    };
    let c = Counted::new(&g.b);
    let sign = |m| {
        g.slot(&c, g.index(&g.b), |by| {
            cosign_hidden_deposit(&d.stmt, &d.proof, 0, None, m, &ok, &v, by)
        })
    };
    let got = sign(alone(CREATOR)).err();
    assert_eq!(
        (got, c.count()),
        (Some(Error::Argument), 0),
        "a cosigner of step 1, no agreement"
    );
    assert!(sign(CREATOR).is_ok(), "control: the cosigner of step 1");
    let public = || PqzPoolDepositRecord::Public {
        deposit: &p.deposit,
    };
    let v = g.verified(public, Some(&r), true);
    let l = deposit_lines(CREATOR, true, false, false, None, who, None);
    let c = Counted::new(&g.b);
    let sign = |m| {
        g.slot(&c, g.index(&g.b), |by| {
            cosign_public_deposit(&DOMAIN, &p.deposit, m, &e, &l, &v, by)
        })
    };
    let got = sign(alone(CREATOR)).err();
    assert_eq!(
        (got, c.count()),
        (Some(Error::Argument), 0),
        "a public cosigner, no agreement"
    );
    assert!(sign(CREATOR).is_ok(), "control: the public cosigner");
}

/// What the reads' agreement is for: a `LINEAGE` token's step 1 built under `CREATOR` lands, and no step 2 completes it.
#[test]
fn a_wrong_creator_read_cannot_be_completed() {
    let Some(mut w) = world() else { return };
    let r = w.request(2);
    let d = w.step1(w.terms(), Some(&r), CREATOR);
    let (credit, memo) = (w.land(&d), h(&d.delivery["creatorMemo"]));
    let complete = |creator| {
        let a = w.complete(&d, &credit, Some(&memo), creator, 0);
        w.h.prove_deposit_complete(&a).err()
    };
    assert_eq!(
        complete(false),
        Some(Error::Argument),
        "the token's own mode"
    );
    assert_eq!(complete(true), None, "control: the mode it was built under");
}

/// A request for another token or another chain, and one whose `kemPk` no encapsulation takes (its hash matching): refused
/// with the public inputs at both deposits, no key used.
#[test]
fn deposits_refuse_a_foreign_or_malformed_request() {
    let Some(w) = world() else { return };
    let (t, account, r) = (w.terms(), w.c.own(&w.ua, 16), w.request(3));
    let run = |r: &Req| {
        let a = w.args(&account, t, Some(r), LINEAGE);
        let s = w.shown(t, Some(r), LINEAGE, true);
        let l = deposit_lines(LINEAGE, true, false, false, None, None, None);
        let e = w.public_shown(Some(r), false);
        (
            w.h.prove_and_sign_hidden_deposit(&a, &s, None).err(),
            w.h.seal_and_sign_public_deposit(&w.public(Some(r), LINEAGE), &e, &l, None)
                .err(),
        )
    };
    let with = |k: &str, v: Vec<u8>| {
        let mut f = r.f.clone();
        f[k] = hx(&v).into();
        if k == "kemPk" {
            f["kemPkHash"] = hx(&keccak256(&v)).into();
        }
        Req::read(f)
    };
    let mut scheme = h(&r.f["kemPk"]);
    scheme[0] = 2;
    let mut small_order = h(&r.f["kemPk"]);
    small_order[1569..].fill(0);
    let before = uses();
    for (what, bad, want) in [
        (
            "another token",
            with("token", vec![0x12; 20]),
            Error::AnonRequestForeign,
        ),
        (
            "another chain",
            with("chainUid", vec![8; 32]),
            Error::AnonRequestForeign,
        ),
        ("scheme 2", with("kemPk", scheme), Error::KemCheck),
        (
            "a small-order point",
            with("kemPk", small_order),
            Error::KemCheck,
        ),
    ] {
        let got = run(&bad);
        assert_eq!(got, (Some(want), Some(want)), "a request of {what}");
        assert_eq!(uses(), before, "{what}: no key used");
    }
    assert_eq!(run(&r), (None, None), "control");
}

/// The mode shown against the mode read, by itself: a self-deposit's lines are the same in both modes, so only the shown
/// `creator` differs. The builder's call and the cosigner's; and each cosigner's modes against the lines shown.
#[test]
fn the_shown_mode_is_the_mode_read() {
    let Some(g) = Group::new() else { return };
    let w = &g.w;
    let same = |m| deposit_lines(m, false, false, false, None, None, None);
    assert_eq!(same(CREATOR), same(LINEAGE), "a self-deposit's lines");
    let build = |m, creator| {
        let e = w.public_shown(None, creator);
        w.h.seal_and_sign_public_deposit(&w.public(None, m), &e, &[], None)
    };
    let before = uses();
    for (m, creator) in [(CREATOR, false), (LINEAGE, true)] {
        let e = build(m, creator).err();
        assert_eq!(e, Some(Error::PolicyRefused), "the builder's shown mode");
    }
    assert_eq!(uses(), before);
    let c = Counted::new(&g.b);
    let who = Some(ua_of(&w.k));
    let d = keep(build(CREATOR, true).unwrap());
    let v = g.verified(
        || PqzPoolDepositRecord::Public {
            deposit: &d.deposit,
        },
        None,
        true,
    );
    let l = deposit_lines(CREATOR, false, false, false, None, who, None);
    let sign = |m, creator| {
        g.slot(&c, g.index(&g.b), |by| {
            let e = w.public_shown(None, creator);
            cosign_public_deposit(&DOMAIN, &d.deposit, m, &e, &l, &v, by)
        })
    };
    for (m, creator) in [(CREATOR, false), (LINEAGE, true)] {
        let e = sign(m, creator).err();
        assert_eq!(e, Some(Error::PolicyRefused), "the cosigner's shown mode");
    }
    assert_eq!(c.count(), 0, "nothing signed");
    assert!(sign(CREATOR, true).is_ok(), "control");

    // for another owner: the cosigner's own modes are not the ones shown
    let r = w.request(3);
    let account = w.c.own(&w.ua, 16);
    let a = w.args(&account, w.terms(), Some(&r), LINEAGE);
    let shown = w.shown(w.terms(), Some(&r), LINEAGE, true);
    let d = keep(w.h.prove_and_sign_hidden_deposit(&a, &shown, None).unwrap());
    let v = g.verified(
        || PqzPoolDepositRecord::Hidden {
            auth: &d.auth,
            op_memo_hash: &d.op_memo_hash,
            commitment: &d.commitment,
            delivery: &d.delivery,
        },
        Some(&r),
        false,
    );
    let ok = PqzPoolStep1Shown {
        lines: deposit_lines(
            LINEAGE,
            true,
            true,
            false,
            Some(w.vault()),
            who,
            Some(PqzPoolAmount::stated(AMOUNT)),
        ),
        ..shown
    };
    let c = Counted::new(&g.b);
    let sign = |m| {
        g.slot(&c, g.index(&g.b), |by| {
            cosign_hidden_deposit(&d.stmt, &d.proof, 0, None, m, &ok, &v, by)
        })
    };
    let asp = PqzPoolModes {
        named_asp: true,
        ..LINEAGE
    };
    for m in [CREATOR, asp] {
        let e = sign(m).err();
        assert_eq!(
            e,
            Some(Error::PolicyRefused),
            "the cosigner's modes at step 1"
        );
    }
    assert_eq!(c.count(), 0, "nothing signed");
    assert!(sign(LINEAGE).is_ok(), "control");
}

/// A relayed step 1 (an envelope's binding set): the header's word is the envelope's and the mode's; its cosigner is refused
/// for each changed term but the verification, in no signed word: a line of its display says so.
#[test]
fn a_relayed_step1_and_its_cosigner() {
    let Some(g) = Group::new() else { return };
    let w = &g.w;
    let t = PqzPoolStep1Terms {
        envelope: [0xE7; 32],
        ..w.terms()
    };
    let account = w.c.own(&w.ua, 16);
    let a = w.args(&account, t, None, LINEAGE);
    let shown = w.shown(t, None, LINEAGE, true);
    let d = keep(w.h.prove_and_sign_hidden_deposit(&a, &shown, None).unwrap());
    assert!(op1_ok(&d.stmt, &d.proof));
    let bound = bind_mode(&[0xE7; 32], Mode::Bundle, Verification::Precompile);
    assert_eq!(word(&d.stmt, st::H_ENVELOPE), bound, "the envelope's word");
    let v = g.verified(
        || PqzPoolDepositRecord::Hidden {
            auth: &d.auth,
            op_memo_hash: &d.op_memo_hash,
            commitment: &d.commitment,
            delivery: &d.delivery,
        },
        None,
        false,
    );
    let lines = |relayed| {
        deposit_lines(
            LINEAGE,
            false,
            true,
            relayed,
            Some(w.vault()),
            Some(ua_of(&w.k)),
            Some(PqzPoolAmount::stated(AMOUNT)),
        )
    };
    let ok = PqzPoolStep1Shown {
        lines: lines(true),
        ..shown
    };
    assert!(ok.lines.contains(&PqzPoolLine::VerificationStated));
    assert!(!lines(false).contains(&PqzPoolLine::VerificationStated));
    let c = Counted::new(&g.b);
    let sign = |s: &PqzPoolStep1Shown| {
        g.slot(&c, g.index(&g.b), |by| {
            cosign_hidden_deposit(&d.stmt, &d.proof, 0, None, LINEAGE, s, &v, by)
        })
    };
    for (what, terms) in changed_terms(t) {
        let s = PqzPoolStep1Shown {
            terms,
            ..ok.clone()
        };
        let got = sign(&s).err();
        if what == "verification" {
            assert_eq!(got, None, "{what}: in no signed word, a line says so");
        } else {
            assert_eq!(got, Some(Error::PolicyRefused), "relayed, changed: {what}");
        }
    }
    let s = PqzPoolStep1Shown {
        lines: lines(false),
        ..ok.clone()
    };
    let signed = c.count();
    assert_eq!(
        sign(&s).err(),
        Some(Error::PolicyRefused),
        "the verification's line not shown"
    );
    assert_eq!(c.count(), signed);
    // the builder's own call compares it with the account's words
    let offchain = PqzPoolStep1Terms {
        verification: Verification::Offchain { verifier_fee: 7 },
        ..t
    };
    let e = w.h.prove_and_sign_hidden_deposit(
        &w.args(&account, offchain, None, LINEAGE),
        &w.shown(offchain, None, LINEAGE, true),
        None,
    );
    assert_eq!(e.err(), Some(Error::Argument), "the builder's verification");
}

// ------------------------------------------------------------------ step 1's relayed envelope (Task 20)

const RELAYER: &str = "0x00000000000000000000000000000000000000aa";
const FEE_TO: &str = "0x00000000000000000000000000000000000000bb";
const NOW: u64 = 1_900_000_000;

/// The envelope's own fields of a relayed step 1 by `from` under `mode` (bit 1 binds the relayer, bit 2 the fee recipient, 0x20
/// a fixed fee).
fn relay(from: &Word, mode: u32) -> Value {
    let bound = |bit: u32, a: &str| if mode & bit != 0 { a } else { ZERO_ADDR }.to_string();
    json!({"from": hx(from), "batch": "4", "nonce": "9", "validUntil": (NOW + 100).to_string(), "mode": mode,
        "relayer": bound(1, RELAYER), "fee": "5", "feeRecipient": bound(2, FEE_TO)})
}
const ZERO_ADDR: &str = "0x0000000000000000000000000000000000000000";
/// Its binding, as the token computes it.
fn bound(e: &Value) -> Word {
    let n = |k: &str| -> Word {
        let v = &e[k];
        let n = v
            .as_u64()
            .unwrap_or_else(|| v.as_str().unwrap().parse().unwrap());
        st::u64_word(n)
    };
    let a = |k: &str| -> Word { [&[0u8; 12][..], &h(&e[k])].concat().try_into().unwrap() };
    let e = PqzEnvelope {
        from: h(&e["from"]).try_into().unwrap(),
        batch: n("batch"),
        nonce: n("nonce"),
        valid_until: n("validUntil"),
        mode: n("mode"),
        relayer: a("relayer"),
        fee: n("fee"),
        fee_recipient: a("feeRecipient"),
    };
    envelope_binding(CHAIN_ID, &UID, &TOKEN, &e)
}
/// The `UAPqzPoolDepositHidden` of the step 1 `d` built under the envelope fields `e`.
fn envelope(d: &PqzPoolHiddenDeposit, t: &PqzPoolStep1Terms, e: &Value) -> Value {
    let Ok(st::Stmt::Debit(s)) = st::parse(1, &d.stmt) else {
        panic!("op 1")
    };
    let none = json!({"mlkemCt": "0x", "x25519Eph": hx(&[0; 32]), "sealedSeed": "0x"});
    let lanes = |x: &[u64]| hx(&x.iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<u8>>());
    merge(
        e.clone(),
        json!({"args": {"p": d.p, "validUntilBlock": t.valid_until_block, "shieldIn": t.shield_in,
                "fromUA": hx(&t.depositor), "keyVersion": d.key_version, "toUA": hx(&sink()),
                "beneficiaryUA": hx(&t.beneficiary), "salt": hx(&d.salt), "ownTag": hx(&d.own_tag), "u": hx(s.u),
                "vTo": hx(s.v_t.unwrap()), "vFrom": hx(s.v_f), "vAuditor": hx(s.v_a.unwrap_or_default()), "uFrom": "0x",
                "sealedMemo": hx(d.memo.get(16..).unwrap_or_default()), "openingTo": none, "openingAuditor": none},
            "commitment": {"w0": lanes(&d.commitment[..4]), "w1": lanes(&d.commitment[4..])},
            "delivery": d.delivery, "proof": hx(&d.proof), "accHint": "0x"}),
    )
}
/// The whole struct as shown.
fn envelope_shown(m: &Value) -> Expect {
    Expect::Op {
        op: "UAPqzPoolDepositHidden".into(),
        contract: TOKEN,
        chain_id: CHAIN_ID,
        chain_uid: UID,
        message: m.clone(),
        max_fee: "6".into(),
        fee_recipient: Some(h(&FEE_TO.into()).try_into().unwrap()),
        relayer: None,
        now: NOW,
        max_window: 3600,
    }
}
fn envelope_digest(m: &Value) -> Word {
    let name = Some("SCaaS PqzToken");
    scaas_typed_data("UAPqzPoolDepositHidden", name, &TOKEN, CHAIN_ID, &UID, m)
        .unwrap()
        .digest()
        .unwrap()
}
/// `v` with the first leaf at `path` replaced.
fn with(v: &Value, path: &str, x: Value) -> Value {
    let mut v = v.clone();
    let at = v.pointer_mut(path).unwrap();
    assert_ne!(*at, x, "{path}");
    *at = x;
    v
}
/// The bytes at `path` with their last bit flipped.
fn flipped(v: &Value, path: &str) -> Value {
    let mut b = h(v.pointer(path).unwrap());
    *b.last_mut().unwrap() ^= 1;
    with(v, path, hx(&b).into())
}
/// A relayed step 1 of `w` under `mode`, signed by its own key: its terms, its answer, its envelope.
fn relayed(
    w: &World,
    mode: u32,
    t: PqzPoolStep1Terms,
    r: Option<&Req>,
) -> (PqzPoolStep1Terms, PqzPoolHiddenDeposit, Value) {
    let e = relay(&w.ua, mode);
    let t = PqzPoolStep1Terms {
        envelope: bound(&e),
        ..t
    };
    let d = w.step1(t, r, LINEAGE);
    let m = envelope(&d, &t, &e);
    (t, d, m)
}

/// The envelope of a relayed step 1 is signed under `PURPOSE_METATX` once its fields rebuild the `PqzAuth` its signer was shown:
/// on both modes, for a payee and for "self".
#[test]
fn envelope_signed_as_confirmed() {
    let Some(w) = world() else { return };
    let r = w.request(3);
    let hash = PqzPoolStep1Terms {
        auditor: true,
        mode: Mode::Hash,
        ..w.terms()
    };
    for (t, r) in [(w.terms(), None), (hash, Some(&r))] {
        let (_, d, m) = relayed(&w, 0x23, t, r);
        let s = sign_envelope(
            &DOMAIN,
            &d.stmt,
            &m,
            &PqzPoolStep1Ref::Shown(&d.digest),
            &envelope_shown(&m),
            &PqzPoolSigner::Ua(&w.k),
        );
        let metatx = purpose_tag("metatx").unwrap();
        let digest = envelope_digest(&m);
        assert!(over(&w.k, &Some(s.unwrap()), &metatx, &digest));
    }
}

/// PQP-0114's envelope row: every field changed alone, shown as changed, rebuilds another `PqzAuth`: nothing signed.
#[test]
fn envelope_not_signed_when_fields_rebuild_other_auth() {
    let Some(w) = world() else { return };
    let (_, d, m) = relayed(&w, 0x23, w.terms(), Some(&w.request(3)));
    let c = Counted::new(&w.k);
    let sign = |m: &Value, digest: &Word| {
        let (at, by) = (PqzPoolStep1Ref::Shown(digest), PqzPoolSigner::Ua(&c));
        sign_envelope(&DOMAIN, &d.stmt, m, &at, &envelope_shown(m), &by).err()
    };
    let num = |p: &str, x: u64| with(&m, p, x.into());
    let text = |p: &str, x: &str| with(&m, p, x.into());
    let other = "0x00000000000000000000000000000000000000cc";
    let mut cases = vec![
        ("batch", text("/batch", "5")),
        ("nonce", text("/nonce", "8")),
        ("validUntil", text("/validUntil", &(NOW + 101).to_string())),
        (
            "mode",
            with(&text("/relayer", ZERO_ADDR), "/mode", 0x22.into()),
        ),
        ("relayer", text("/relayer", other)),
        ("fee", text("/fee", "4")),
        ("p", num("/args/p", d.p + 1)),
        ("validUntilBlock", num("/args/validUntilBlock", 901)),
        ("shieldIn", num("/args/shieldIn", 1)),
        ("sealedMemo", text("/args/sealedMemo", "0x07")),
    ];
    for p in [
        "/args/beneficiaryUA",
        "/args/salt",
        "/args/ownTag",
        "/args/u",
        "/args/vTo",
        "/args/vFrom",
        "/commitment/w0",
        "/commitment/w1",
        "/delivery/kemCt",
        "/delivery/sealedNote",
        "/delivery/creatorMemo",
        "/proof",
    ] {
        cases.push((p, flipped(&m, p)));
    }
    cases.push(("vAuditor", text("/args/vAuditor", "0x07")));
    cases.push(("uFrom", text("/args/uFrom", "0x07")));
    for (what, x) in &cases {
        assert_eq!(
            sign(x, &d.digest),
            Some(Error::PolicyRefused),
            "other auth: {what}"
        );
    }
    let another = w.step1(w.terms(), None, LINEAGE);
    assert_eq!(
        sign(&m, &another.digest),
        Some(Error::PolicyRefused),
        "another step 1's digest"
    );
    for p in ["/from", "/args/fromUA", "/args/toUA"] {
        assert_eq!(
            sign(&flipped(&m, p), &d.digest),
            Some(Error::Argument),
            "{p}"
        );
    }
    assert_eq!(
        sign(&with(&m, "/proof", "0x".into()), &d.digest),
        Some(Error::Argument),
        "no proof"
    );
    assert_eq!(c.count(), 0, "nothing signed");
    assert_eq!(sign(&m, &d.digest), None, "control");
}

/// Each of the envelope's five terms shown changed alone, then not shown; the struct shown as the transfer's.
#[test]
fn envelope_signing_transfer_single_type_refused() {
    let Some(w) = world() else { return };
    let (_, d, m) = relayed(&w, 0x23, w.terms(), None);
    let c = Counted::new(&w.k);
    let sign = |shown: &Expect| {
        let (at, by) = (PqzPoolStep1Ref::Shown(&d.digest), PqzPoolSigner::Ua(&c));
        sign_envelope(&DOMAIN, &d.stmt, &m, &at, shown, &by).err()
    };
    let refused = Some(Error::PolicyRefused);
    let as_op = |op: &str, message: Value| {
        let Expect::Op { fee_recipient, .. } = envelope_shown(&m) else {
            panic!()
        };
        Expect::Op {
            op: op.into(),
            contract: TOKEN,
            chain_id: CHAIN_ID,
            chain_uid: UID,
            message,
            max_fee: "6".into(),
            fee_recipient,
            relayer: None,
            now: NOW,
            max_window: 3600,
        }
    };
    assert_eq!(
        sign(&as_op("UAPqzTransferSingle", m.clone())),
        refused,
        "shown as a transfer"
    );
    for (k, x) in [
        ("relayer", json!(FEE_TO)),
        ("fee", json!("4")),
        ("feeRecipient", json!(RELAYER)),
        ("validUntil", json!((NOW + 99).to_string())),
        ("mode", json!(0x13)),
    ] {
        let changed = with(&m, &format!("/{k}"), x);
        assert_eq!(
            sign(&as_op("UAPqzPoolDepositHidden", changed)),
            refused,
            "changed: {k}"
        );
        let mut less = m.clone();
        less.as_object_mut().unwrap().remove(k);
        assert_eq!(
            sign(&as_op("UAPqzPoolDepositHidden", less)),
            refused,
            "not shown: {k}"
        );
    }
    assert_eq!(c.count(), 0, "nothing signed");
    assert_eq!(sign(&envelope_shown(&m)), None, "control");
}

/// The policy's rule on a pool row: a relayer or a fee recipient the mode does not bind is refused, though the digest and the
/// step-1 binding are those of a zero one.
#[test]
fn envelope_unbound_relayer_nonzero_refused() {
    let Some(w) = world() else { return };
    let c = Counted::new(&w.k);
    let (_, d, m) = relayed(&w, 0x20, w.terms(), None);
    let sign = |m: &Value| {
        let (at, by) = (PqzPoolStep1Ref::Shown(&d.digest), PqzPoolSigner::Ua(&c));
        sign_envelope(&DOMAIN, &d.stmt, m, &at, &envelope_shown(m), &by).err()
    };
    for k in ["relayer", "feeRecipient"] {
        let x = with(&m, &format!("/{k}"), RELAYER.into());
        assert_eq!(envelope_digest(&x), envelope_digest(&m), "one digest");
        assert_eq!(sign(&x), Some(Error::PolicyRefused), "unbound {k}");
    }
    assert_eq!(c.count(), 0, "nothing signed");
    assert_eq!(sign(&m), None, "control");
}

/// P-R1: a slot of the group signs the envelope of an honest deposit over the `depositDigest` its verified attestation binds
/// (the attestation's own `recordDigest` is another word), and of no other.
#[test]
fn group_envelope_signed_on_the_attested_deposit_digest() {
    let Some(g) = Group::new() else { return };
    let w = &g.w;
    let e = relay(&w.ua, 0x23);
    let t = PqzPoolStep1Terms {
        envelope: bound(&e),
        ..w.terms()
    };
    let account = w.c.own(&w.ua, 16);
    let build = || {
        let a = w.args(&account, t, None, LINEAGE);
        let shown = w.shown(t, None, LINEAGE, true);
        keep(w.h.prove_and_sign_hidden_deposit(&a, &shown, None).unwrap())
    };
    let (d, other) = (build(), build());
    let of = |d: &'static PqzPoolHiddenDeposit| {
        g.verified(
            || PqzPoolDepositRecord::Hidden {
                auth: &d.auth,
                op_memo_hash: &d.op_memo_hash,
                commitment: &d.commitment,
                delivery: &d.delivery,
            },
            None,
            false,
        )
    };
    let (v, v2) = (of(d), of(other));
    let m = envelope(d, &t, &e);
    let c = Counted::new(&g.b);
    let sign = |at: &PqzPoolStep1Ref| {
        g.slot(&c, g.index(&g.b), |by| {
            sign_envelope(&DOMAIN, &d.stmt, &m, at, &envelope_shown(&m), by)
        })
    };
    assert_eq!(
        sign(&PqzPoolStep1Ref::Attested(&v2)).err(),
        Some(Error::PolicyRefused),
        "another PqzAuth attested"
    );
    assert_eq!(
        sign(&PqzPoolStep1Ref::Shown(&d.digest)).err(),
        Some(Error::Argument),
        "a cosigner without the attestation"
    );
    let single = sign_envelope(
        &DOMAIN,
        &d.stmt,
        &m,
        &PqzPoolStep1Ref::Attested(&v),
        &envelope_shown(&m),
        &PqzPoolSigner::Ua(&c),
    );
    assert_eq!(single.err(), Some(Error::Argument), "a single key");
    assert_eq!(c.count(), 0, "nothing signed");
    let s = sign(&PqzPoolStep1Ref::Attested(&v)).unwrap();
    let metatx = purpose_tag("metatx").unwrap();
    assert!(g.signed(&g.b, s, &metatx, &envelope_digest(&m)));
}

/// An envelope whose fields rebuild another `PqzAuth` than the attested one: refused, nothing signed.
#[test]
fn group_envelope_refused_on_another_pqzauth() {
    let Some(g) = Group::new() else { return };
    let w = &g.w;
    let e = relay(&w.ua, 0x23);
    let t = PqzPoolStep1Terms {
        envelope: bound(&e),
        ..w.terms()
    };
    let account = w.c.own(&w.ua, 16);
    let a = w.args(&account, t, None, LINEAGE);
    let shown = w.shown(t, None, LINEAGE, true);
    let d = keep(w.h.prove_and_sign_hidden_deposit(&a, &shown, None).unwrap());
    let v = g.verified(
        || PqzPoolDepositRecord::Hidden {
            auth: &d.auth,
            op_memo_hash: &d.op_memo_hash,
            commitment: &d.commitment,
            delivery: &d.delivery,
        },
        None,
        false,
    );
    let m = envelope(d, &t, &e);
    let c = Counted::new(&g.b);
    let sign = |m: &Value| {
        g.slot(&c, g.index(&g.b), |by| {
            let at = PqzPoolStep1Ref::Attested(&v);
            sign_envelope(&DOMAIN, &d.stmt, m, &at, &envelope_shown(m), by).err()
        })
    };
    for p in ["/args/beneficiaryUA", "/commitment/w1", "/proof"] {
        assert_eq!(
            sign(&flipped(&m, p)),
            Some(Error::PolicyRefused),
            "another PqzAuth: {p}"
        );
    }
    let nonce = with(&m, "/nonce", "10".into());
    assert_eq!(sign(&nonce), Some(Error::PolicyRefused), "another nonce");
    assert_eq!(c.count(), 0, "nothing signed");
    assert_eq!(sign(&m), None, "control");
}

// ------------------------------------------------------------------ an outside signer and the store's lease (P1-01)

/// A signer that calls `lock()` on the wallet of the handle it signs for: when asked who it is, or once it signed.
struct Locking<'a> {
    w: Arc<Wallet>,
    key: &'a UaKey,
    when: Asked,
}
/// The question a [`Locking`] signer answers with a `lock()`.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Asked {
    Store,
    KeyRef,
    Sign,
}
impl Locking<'_> {
    fn asked(&self, what: Asked) {
        if self.when == what {
            self.w.lock();
        }
    }
}
impl Signer for Locking<'_> {
    fn key_ref(&self) -> KeyRef {
        self.asked(Asked::KeyRef);
        self.key.key_ref()
    }
    fn wallet_store(&self) -> Option<StoreId> {
        self.asked(Asked::Store);
        None
    }
    fn sign_request(&self, req: &SignRequest) -> Result<Vec<u8>> {
        let s = self.key.sign_request(req);
        self.asked(Asked::Sign);
        s
    }
}
/// `call`, `true` for a signature. A `lock()` that finds a lease of its own thread fails here (feature `vectors`) instead of
/// waiting for ever.
fn answers(what: &str, call: impl FnOnce() -> Result<bool>) -> Result<bool> {
    #[cfg(feature = "vectors")]
    {
        let what = what.to_string();
        scaas_ua::wallet::vectors_before_lock_waits(move || {
            panic!("{what}: the signer's lock() waited on its caller's lease")
        });
    }
    let _ = what;
    call()
}

/// Every call that asks an outside signer asks it with no lease held: it may call `lock()` on the very wallet, when asked who
/// it is or for its store (the seed is gone then: `KeyRevoked`, nothing signed) or while it signs (the signature is given). The cosigner's
/// calls take no pool handle: they answer in both cases.
#[test]
fn a_signer_that_locks_the_wallet_does_not_deadlock() {
    if world().is_none() {
        return;
    }
    let revoked = |when| {
        if when == Asked::Sign {
            Ok(true)
        } else {
            Err(Error::KeyRevoked)
        }
    };
    for when in [Asked::Sign, Asked::KeyRef, Asked::Store] {
        let what = |call: &str| format!("{call}, lock() at {when:?}");
        let locking = move |w: &World, f: &dyn Fn(&PqzPoolSigner) -> Result<bool>| {
            let by = Locking {
                w: w._w.clone(),
                key: &w.k,
                when,
            };
            f(&PqzPoolSigner::Ua(&by))
        };
        let name = what("step 1");
        let got = answers(&name, move || {
            let w = world().unwrap();
            let (t, account) = (w.terms(), w.c.own(&w.ua, 16));
            let a = w.args(&account, t, None, LINEAGE);
            let shown = w.shown(t, None, LINEAGE, false);
            locking(&w, &|by| {
                let d = w.h.prove_and_sign_hidden_deposit(&a, &shown, Some(by))?;
                Ok(d.signature.is_some())
            })
        });
        assert_eq!(got, revoked(when), "{name}");
        let name = what("the public deposit");
        let got = answers(&name, move || {
            let w = world().unwrap();
            let shown = w.public_shown(None, false);
            locking(&w, &|by| {
                let a = w.public(None, LINEAGE);
                let d =
                    w.h.seal_and_sign_public_deposit(&a, &shown, &[], Some(by))?;
                Ok(d.signature.is_some())
            })
        });
        assert_eq!(got, revoked(when), "{name}");
        // its inner signature by itself: the signer's id is asked again there
        #[cfg(feature = "vectors")]
        {
            let name = what("the public deposit handed in");
            let got = answers(&name, move || {
                let w = world().unwrap();
                let d = w.sign_public(None, LINEAGE).deposit;
                let shown = w.public_shown(None, false);
                locking(&w, &|by| {
                    w.h.vectors_sign_public_deposit(&w.t, &DOMAIN, &d, None, &shown, by)
                        .map(|_| true)
                })
            });
            assert_eq!(got, revoked(when), "{name}");
        }

        // an msig: the building member's attestation, then a cosigner's slot over each deposit
        let locks = move |g: &Group, key: &UaKey| Locking {
            w: g.w._w.clone(),
            key: keep(g._b.ua_key(key.kind(), 1, 0).unwrap()),
            when,
        };
        let public = |g: &Group| {
            let w = &g.w;
            let shown = w.public_shown(None, false);
            keep(
                w.h.seal_and_sign_public_deposit(&w.public(None, LINEAGE), &shown, &[], None)
                    .unwrap(),
            )
        };
        let name = what("the attestation");
        let got = answers(&name, move || {
            let g = Group::new().unwrap();
            let d = public(&g);
            let record = PqzPoolCustodyRecord::Deposit {
                token: &g.w.t,
                domain: &DOMAIN,
                deposit: PqzPoolDepositRecord::Public {
                    deposit: &d.deposit,
                },
                payee: None,
                creator: false,
            };
            let shown = PqzPoolCustodyShown {
                msig: g.w.ua,
                member: ua_of(&g.w.k),
                role: 1,
                payee: None,
            };
            let by = Locking {
                w: g.w._w.clone(),
                key: &g.w.k,
                when,
            };
            let confirmed = g.w.h.custody_decode(&record)?;
            let a = g.w.h.custody_attest(&by, &record, &shown, &confirmed)?;
            Ok(!a.attestation.signature.is_empty())
        });
        assert_eq!(got, revoked(when), "{name}");
        let name = what("the public deposit's cosigner");
        let got = answers(&name, move || {
            let g = Group::new().unwrap();
            let d = public(&g);
            let v = g.verified(
                || PqzPoolDepositRecord::Public {
                    deposit: &d.deposit,
                },
                None,
                false,
            );
            let l = deposit_lines(
                LINEAGE,
                false,
                false,
                false,
                None,
                Some(ua_of(&g.w.k)),
                None,
            );
            let shown = g.w.public_shown(None, false);
            g.slot(&locks(&g, &g.b), g.index(&g.b), |by| {
                cosign_public_deposit(&DOMAIN, &d.deposit, LINEAGE, &shown, &l, &v, by)
            })
            .map(|_| true)
        });
        assert_eq!(got, Ok(true), "{name}");
        let name = what("step 1's cosigner");
        let got = answers(&name, move || {
            let g = Group::new().unwrap();
            let (w, t) = (&g.w, g.w.terms());
            let account = w.c.own(&w.ua, 16);
            let a = w.args(&account, t, None, LINEAGE);
            let mut shown = w.shown(t, None, LINEAGE, true);
            let d = keep(w.h.prove_and_sign_hidden_deposit(&a, &shown, None).unwrap());
            let v = g.verified(
                || PqzPoolDepositRecord::Hidden {
                    auth: &d.auth,
                    op_memo_hash: &d.op_memo_hash,
                    commitment: &d.commitment,
                    delivery: &d.delivery,
                },
                None,
                false,
            );
            shown.lines = deposit_lines(
                LINEAGE,
                false,
                true,
                false,
                Some(w.vault()),
                Some(ua_of(&w.k)),
                Some(PqzPoolAmount::stated(AMOUNT)),
            );
            g.slot(&locks(&g, &g.b), g.index(&g.b), |by| {
                cosign_hidden_deposit(&d.stmt, &d.proof, 0, None, LINEAGE, &shown, &v, by)
            })
            .map(|_| true)
        });
        assert_eq!(got, Ok(true), "{name}");
    }
}

fn load(f: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/{f}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("{p}"))).unwrap()
}

// ------------------------------------------------------------------ the rows

#[cfg(feature = "vectors")]
mod v {
    use super::lock_during::lock_during;
    use super::*;
    use scaas_ua::facade::pqz::{vectors_decrypts, vectors_prover_calls, Draw};
    pub use scaas_ua::facade::pqz_pool::Line;
    use scaas_ua::facade::pqz_pool::{
        vectors_pqz_pool_chain, vectors_pqz_pool_commitments, vectors_pqz_pool_fold_memo_hash,
        vectors_pqz_pool_note_in, vectors_pqz_pool_prove, vectors_pqz_pool_rng,
        vectors_pqz_pool_sink_key, Out, PqzPoolRng, PqzPoolUse,
    };

    /// Codex P0: every key of an `msig` slot, a nested slot's too, is of the handle's store at the public deposit's signature (the
    /// internal call; the public ones take no slot). The refusal comes before any key use.
    #[test]
    fn msig_slot_of_two_wallets_refused() {
        let Some(g) = Group::new() else { return };
        let (w, again) = (&g.w, wallet(WORDS));
        let shown = w.public_shown(None, false);
        let a = w.public(None, LINEAGE);
        let d = w.h.seal_and_sign_public_deposit(&a, &shown, &[], None);
        let d = d.unwrap().deposit;
        let k = again.ua_key(KIND, 0, 0).unwrap();
        let run = |slot: Slot| {
            let by = PqzPoolSigner::Msig {
                first: &g.first,
                current: &now,
                inner: &|_| None,
                slot: &slot,
                registry: None,
            };
            let before = uses();
            let r =
                w.h.vectors_sign_public_deposit(&w.t, &DOMAIN, &d, None, &shown, &by);
            (r.map(drop), uses() == before)
        };
        let index = g.index(&w.k);
        let member = |key| Slot::Member { index, key };
        assert_eq!(
            run(member(&k)),
            (Err(Error::Argument), true),
            "another store's member"
        );
        assert_eq!(run(member(&w.k)).0, Ok(()), "control: the member");
        let nested = |second| Slot::Msig {
            index,
            members: vec![(0, &w.k as &dyn Signer), (1, second)],
        };
        assert_eq!(
            run(nested(&k)),
            (Err(Error::Argument), true),
            "a nested slot's second key"
        );
        // this group nests no msig there: refused too, but only after the rebuild
        assert!(
            !run(nested(&w.k)).1,
            "control: matching keys reach the rebuild"
        );
    }

    /// P1-01: `lock()` waits while a deposit is built (the delivery sealed) and while the signed struct is rebuilt from the
    /// seed; it may come between two leased parts, so the call is whole or `KeyRevoked`, never half; after it, `KeyRevoked`.
    #[test]
    fn lock_waits_deposit_signed() {
        if world().is_none() {
            return;
        }
        for point in [PqzPoolUse::Copy, PqzPoolUse::Seal, PqzPoolUse::Rebuild] {
            let w = world().unwrap();
            let r = w.request(1);
            let account = w.c.own(&w.ua, 16);
            let shown = w.shown(w.terms(), Some(&r), LINEAGE, false);
            let step1 = || {
                let by = PqzPoolSigner::Ua(&w.k);
                let a = w.args(&account, w.terms(), Some(&r), LINEAGE);
                w.h.prove_and_sign_hidden_deposit(&a, &shown, Some(&by))
                    .map(|d| d.signature.is_some())
            };
            let got = lock_during(point, &w._w, step1);
            assert!(matches!(got, Ok(true) | Err(Error::KeyRevoked)), "{got:?}");
            assert_eq!(
                step1().err(),
                Some(Error::KeyRevoked),
                "step 1 after lock()"
            );
            let w = world().unwrap();
            let r = w.request(1);
            let public = || {
                let by = PqzPoolSigner::Ua(&w.k);
                let (a, e) = (w.public(Some(&r), LINEAGE), w.public_shown(Some(&r), false));
                let l = deposit_lines(LINEAGE, true, false, false, None, None, None);
                w.h.seal_and_sign_public_deposit(&a, &e, &l, Some(&by))
                    .map(|d| d.signature.is_some())
            };
            let got = lock_during(point, &w._w, public);
            assert!(matches!(got, Ok(true) | Err(Error::KeyRevoked)), "{got:?}");
            assert_eq!(
                public().err(),
                Some(Error::KeyRevoked),
                "public after lock()"
            );
        }
    }

    /// The cosigner's recovery by itself: the amount of a genuine statement; one refusal for a ciphertext
    /// that is not this key's encryption under the statement's own location and salt; `Argument` for a receiver that is not the sink.
    /// No ciphertext is decrypted. A false amount with a line to match is a statement whose leg is false: refused by the same.
    #[test]
    fn the_amount_is_read_by_re_encryption() {
        let Some(w) = world() else { return };
        let d = w.step1(w.terms(), None, LINEAGE);
        let pk_pool = vectors_pqz_pool_sink_key(&w.t.chain_uid).unwrap();
        let read = |s: &[u8]| w.key.vectors_step1_amount(s, &pk_pool);
        let before = vectors_decrypts();
        assert_eq!(read(&d.stmt), Ok(AMOUNT));
        let body = st::HEADER_BYTES + 2 * PK_BYTES + st::CT_BYTES;
        for (what, at) in [
            ("the counter", st::H_SEND_COUNTER * 32 + 31),
            ("the salt", st::H_SALT * 32 + 31),
            ("the depositor", st::H_FROM * 32 + 31),
            ("u", body + 7),
            ("v_t", body + PK_BYTES + 7),
        ] {
            let mut s = d.stmt.clone();
            s[at] ^= 1;
            assert_eq!(read(&s), Err(Error::PolicyRefused), "{what} changed");
        }
        let other = w.key.vectors_step1_amount(&d.stmt, &w.key.pk());
        assert_eq!(other, Err(Error::Argument), "not the sink's key");
        assert_eq!(vectors_decrypts(), before, "nothing decrypted");
    }

    /// P1-01: the public deposit's own rebuild before its signature (`sign_public_deposit`), by itself.
    #[test]
    fn lock_waits_public_deposit_rebuilt() {
        let Some(w) = world() else { return };
        let d = w.sign_public(None, LINEAGE).deposit;
        let shown = w.public_shown(None, false);
        let sign = || {
            let by = PqzPoolSigner::Ua(&w.k);
            w.h.vectors_sign_public_deposit(&w.t, &DOMAIN, &d, None, &shown, &by)
                .map(drop)
        };
        let got = lock_during(PqzPoolUse::Rebuild, &w._w, sign);
        assert!(matches!(got, Ok(()) | Err(Error::KeyRevoked)), "{got:?}");
        assert_eq!(sign().err(), Some(Error::KeyRevoked), "after lock()");
    }

    /// P1-01: step 2's witness (the note, and the credit's randomness, the PQZ key's) is in use until the proof is made: `lock()`
    /// waits; the proof is whole.
    #[test]
    fn lock_waits_prove() {
        let Some(mut w) = world() else { return };
        let d = w.step1(w.terms(), None, LINEAGE);
        let credit = w.land(&d);
        let step2 = || {
            w.h.prove_deposit_complete(&w.complete(&d, &credit, None, false, 0))
        };
        let c = lock_during(PqzPoolUse::Prove, &w._w, step2).unwrap();
        pqz_ffi::pool::init().unwrap();
        assert_eq!(pqz_ffi::pool::verify(8, &c.stmt, &c.proof), Ok(true));
        assert_eq!(step2().err(), Some(Error::KeyRevoked), "after lock()");
    }

    /// `π` of the token, from the rule (`derive.json`'s rows are Task 1's test).
    fn dom(set: PoolSet, uid: &Word, token: &[u8; 20]) -> [u64; 6] {
        let q = ph::constants(set, PoolMatrix::Mds).q;
        let b = below(q, &[&b"SCAAS-POOL-DOM-V0"[..], uid, token].concat(), 6);
        b.try_into().unwrap()
    }
    /// `n` words below `q` of `keccak256(seed ‖ be64(ctr))`.
    fn below(q: u64, seed: &[u8], n: usize) -> Vec<u64> {
        let mask = u64::MAX >> q.leading_zeros();
        let mut out = Vec::new();
        for ctr in 0u64.. {
            let d = keccak256(&[seed, &ctr.to_be_bytes()].concat());
            out.extend(
                d.as_chunks::<8>()
                    .0
                    .iter()
                    .map(|w| u64::from_be_bytes(*w) & mask),
            );
            out.retain(|w| *w < q);
            if out.len() >= n {
                break;
            }
        }
        out.truncate(n);
        out
    }
    /// L0's named fixture secret.
    fn w8(set: PoolSet, name: &str) -> Elem {
        let q = ph::constants(set, PoolMatrix::Mds).q;
        below(q, name.as_bytes(), 8).try_into().unwrap()
    }
    pub fn elem_line(h: &PqzPoolSpend, set: PoolSet, l: &Line) -> Elem {
        match h.vectors_derive(set, l).unwrap() {
            Out::W(w) => w,
            Out::Bytes(_) => panic!("an element"),
        }
    }
    pub fn rho(h: &PqzPoolSpend, set: PoolSet, t: &PqzPoolToken, salt: [u8; 16]) -> Elem {
        let l = Line::Rho {
            chain_uid: t.chain_uid,
            token: t.token,
            salt,
        };
        elem_line(h, set, &l)
    }
    pub fn commitments(
        set: PoolSet,
        t: &PqzPoolToken,
        a: &Elem,
        rho: &Elem,
        beta: bool,
    ) -> (Elem, Elem) {
        let d = dom(set, &t.chain_uid, &t.token);
        vectors_pqz_pool_commitments(set, t.matrix, &d, a, rho, beta).unwrap()
    }
    /// The payee, from what it opened and its own address alone: the leaf step 2 proved.
    pub fn payee_rebuilds(
        w: &World,
        d: &PqzPoolHiddenDeposit,
        r: &Req,
        beta: bool,
        no: u32,
        leaf: &Elem,
    ) {
        let at = delivery_at(&d.delivery, d.commitment, u64::from(no));
        let n = w.payee.vectors_open_note(&at).unwrap();
        assert_eq!(n.seed_leg, [0; 32], "no opening token's leg");
        let a = w.payee.address(w.set, w.t.matrix, 1, r.terms().k).unwrap();
        let (p, c) = commitments(w.set, &w.t, &a, &n.rho, beta);
        assert_eq!(c, d.commitment, "the payee's note is the committed one");
        let pi = dom(w.set, &UID, &TOKEN);
        let hash = |tag, m: &[u64]| {
            let mut o = [0; 8];
            ph::sponge(w.set, w.t.matrix, tag, &pi, m, &mut o).unwrap();
            o
        };
        let label = hash(6, &[u64::from(no)]);
        let head = [n.v & 0xFFFF_FFFF, n.v >> 32, u64::from(beta)];
        assert_eq!(hash(1, &[&head[..], &label, &p].concat()), *leaf);
    }

    fn sets_token(set: PoolSet, matrix: PoolMatrix) -> PqzPoolToken {
        PqzPoolToken {
            chain_uid: [7; 32],
            token: [0x11; 20],
            ..token(set, matrix)
        }
    }
    fn rows(f: &str) -> Option<Value> {
        let set = PoolSet::from_name(st::SET)?;
        Some(load(&format!("pqz-pool/{}/{f}", set.name())))
    }
    fn unhex(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
    }
    fn key_of(seed: &Value) -> PqzKey {
        PqzKey::vectors_from_seed32(&unhex(seed).try_into().unwrap()).unwrap()
    }
    fn pqz_file(f: &str) -> Value {
        let dir = if st::SET == "n2048-kmax1024" {
            String::new()
        } else {
            format!("{}/", st::SET)
        };
        load(&format!("pqz/{dir}{f}"))
    }
    /// A row's op-1 statement `want` as `rawProveTransfer`'s fields: every word but the outputs, which the facade makes.
    fn raw_of(want: &[u8], amount: u64, m1: &Word) -> Value {
        let st::Stmt::Debit(s) = st::parse(1, want).unwrap() else {
            panic!("op 1")
        };
        let w = |i: usize| hx(&s.header[i]);
        let n = |i: usize| st::word_u64(&s.header[i]).unwrap();
        let mut v = json!({"proofSystemId": w(1), "chainId": n(st::H_CHAIN_ID), "token": hx(&s.header[st::H_TOKEN][12..]),
            "registry": hx(&s.header[st::H_REGISTRY][12..]), "fromUA": w(st::H_FROM), "toUA": w(st::H_TO),
            "beneficiaryUA": w(st::H_BENEFICIARY), "fee": n(st::H_FEE), "sendCounter": n(st::H_SEND_COUNTER),
            "p": n(st::H_P), "validUntilBlock": n(st::H_VALID_UNTIL), "shieldIn": n(st::H_SHIELD_IN),
            "chainUid": w(st::H_CHAIN_UID), "envelopeBinding": w(st::H_ENVELOPE), "pkT": hx(s.pk_t.unwrap()),
            "T": hx(s.t), "amount": amount, "memoHash": hx(m1)});
        if let Some(a) = s.pk_a {
            v["pkA"] = hx(a).into();
        }
        v
    }
    fn salt_of(want: &[u8]) -> [u8; 16] {
        word(want, st::H_SALT)[16..].try_into().unwrap()
    }

    /// `step1.json` per class: the row's statement byte for byte from op 1's path with the sink's words and the fold, its
    /// proof verified. `R_TXS` (an opening token's) has no prover in this facade: the row's words are held to the sink's and
    /// the fold's, and the production call refuses its id (`step1_carries_no_opening_to`).
    #[test]
    fn step1_statement_rows() {
        let Some(f) = rows("step1.json") else { return };
        let base = pqz_file("statement_transfer.json");
        let fold_row = rows("typed.json").unwrap()["fold"][0].clone();
        let m1: Word = unhex(&fold_row["m1"]).try_into().unwrap();
        let c = digest_words(&fold_row["commitment"]);
        let mut seen = vec![];
        for r in f["rows"].as_array().unwrap() {
            let (class, want) = (r["class"].as_str().unwrap(), unhex(&r["stmt"]));
            assert_eq!(word(&want, st::H_TO), sink(), "{class}");
            let uid = word(&want, st::H_CHAIN_UID);
            let sink_key = vectors_pqz_pool_sink_key(&uid).unwrap();
            let at = st::HEADER_BYTES + PK_BYTES;
            assert_eq!(want[at..at + PK_BYTES], sink_key, "{class}: pk_t");
            let delivery = fold_row["delivery"].clone();
            let folded = vectors_pqz_pool_fold_memo_hash(&m1, &c, &delivery).unwrap();
            assert_eq!(word(&want, st::H_MEMO_HASH), folded, "{class}: memoHash");
            seen.push(class.to_string());
            if class == "R_TXS" {
                assert_eq!(word(&want, 1), st::PQZL_SPLIT_ID);
                continue;
            }
            let b = base["rows"].as_array().unwrap();
            let b = b.iter().find(|b| b["form"] == r["form"]).unwrap();
            let seed = |v: &Value| Some(unhex(v).try_into().unwrap());
            let d = Draw::vectors(
                [7; 32],
                seed(&b["objects"]["out"]["seed_enc"]),
                Some(salt_of(&want)),
                None,
            );
            let k = key_of(&b["objects"]["pk_f"]["keygen"]);
            let amount = b["objects"]["out"]["values"][0].as_u64().unwrap();
            let fold = move |m: &Word| vectors_pqz_pool_fold_memo_hash(m, &c, &delivery);
            let got = k
                .vectors_step1(&raw_of(&want, amount, &m1), d, fold)
                .unwrap();
            assert!(got.stmt == want, "{class}: the row's statement");
            assert!(op1_ok(&got.stmt, &got.proof), "{class}: its proof");
        }
        assert_eq!(seen, ["R_TX", "R_TX0", "R_TXS", "PQZH op 1"]);
    }

    /// The sink key's rows (`derive.json`).
    #[test]
    fn sink_key_rows() {
        let Some(f) = rows("derive.json") else { return };
        let sinks = f["sink"].as_array().unwrap();
        assert!(sinks.len() >= 2);
        for r in sinks {
            let k = vectors_pqz_pool_sink_key(&unhex(&r["chainUid"]).try_into().unwrap());
            let want: Word = unhex(&r["keyKeccak"]).try_into().unwrap();
            assert_eq!(keccak256(&k.unwrap()), want);
        }
    }

    /// `stmts.json`'s four `NOTE-IN` rows byte for byte from public words and L0's note (its synthetic witness words), each
    /// proved here and verified.
    #[test]
    fn step2_statement_row() {
        let Some(f) = rows("stmts.json") else { return };
        let set = PoolSet::from_name(st::SET).unwrap();
        let notes = rows("notes.json").unwrap();
        let s1 = &notes["ciphertexts"][0];
        assert_eq!(s1["kind"], "step1");
        let value: u64 = s1["value"].as_str().unwrap().parse().unwrap();
        let typed = rows("typed.json").unwrap();
        pqz_ffi::pool::init().unwrap();
        let mut n = 0;
        for r in f["rows"].as_array().unwrap() {
            if r["relation"] != "NOTE-IN" {
                continue;
            }
            let ctx = typed["ctx"].as_array().unwrap().iter().find(|x| {
                x["relation"] == r["relation"]
                    && x["flags"] == r["flags"]
                    && x["matrix"] == r["matrix"]
            });
            let args = &ctx.unwrap()["value"];
            let (matrix, creator) = (
                if r["matrix"] == "mds" {
                    PoolMatrix::Mds
                } else {
                    PoolMatrix::P2
                },
                r["flags"] == "A0C1L0U0",
            );
            let want = unhex(&r["stmt"]);
            let Body::NoteIn(b) = decode_pool(8, &want).unwrap().body else {
                panic!("a note in")
            };
            let ct: Vec<u8> =
                b.u.iter()
                    .chain(&b.v_t)
                    .flat_map(|x| x.to_be_bytes())
                    .collect();
            let p = w8(set, "p");
            let (got, note_in, leaf) = vectors_pqz_pool_note_in(
                &sets_token(set, matrix),
                word(&want, 2),
                creator,
                args["depositNo"].as_u64().unwrap() as u32,
                args["validUntilBlock"].as_u64().unwrap(),
                &ct,
                (value, false, &p),
            )
            .unwrap();
            assert!(
                got == want,
                "{} {}: the row's statement",
                r["flags"],
                r["matrix"]
            );
            assert_eq!(leaf, b.cm);
            assert_eq!(digest_words(&note_in["leaf"]), digest_words(&args["leaf"]));
            let small = |step: usize, x: i64| -> Vec<i64> {
                (0..st::N)
                    .map(|i| match (i % step, i % (2 * step)) {
                        (0, 0) => x,
                        (0, _) => -x,
                        _ => 0,
                    })
                    .collect()
            };
            let mut e2 = vec![0i64; 16];
            (e2[3], e2[9]) = (5, -7);
            let wit = pqz_ffi::pool::Wit::NoteIn(pqz_ffi::pool::NoteInWit {
                r: small(4, 1),
                e1: small(3, 2),
                e2,
                digits: pqz_ffi::selftest::digits(value).map(u64::from),
                beta: 0,
                p: pqz_ffi::pool::d8(&p),
            });
            let proof = vectors_pqz_pool_prove(8, &got, &wit).unwrap();
            assert_eq!(pqz_ffi::pool::verify(8, &got, &proof), Ok(true));
            n += 1;
        }
        assert_eq!(n, 4);
    }

    /// PQP-0090, review R2-1: `ρ` and the creator memo key are the depositor's own seed's, the owner the request's `a_k`; the
    /// payee opens that same `ρ`. For both deposits.
    #[test]
    fn deposit_for_other_owner_uses_depositors_seed() {
        let Some(w) = world() else { return };
        let r = w.request(2);
        let a_k = r.terms().a_k;
        let check = |what: &str, salt: [u8; 16], d: &Value, anchor: Elem, want: (Elem, Elem)| {
            let rho = rho(&w.h, w.set, &w.t, salt);
            assert_ne!(rho, v::rho(&w.payee, w.set, &w.t, salt), "two seeds");
            let (p, c) = commitments(w.set, &w.t, &a_k, &rho, true);
            assert!(
                (p, c) == want || p == want.0 || c == want.1,
                "{what}: the depositor's rho"
            );
            let memo = h(&d["creatorMemo"]);
            let id = scaas_ua::facade::pqz_pool::MemoId::Deposit(salt);
            let o = w.h.vectors_memo_open(&UID, &TOKEN, &id, &memo);
            assert_eq!(o.unwrap(), (a_k, true), "{what}: the depositor's memo");
            assert!(w.payee.vectors_memo_open(&UID, &TOKEN, &id, &memo).is_err());
            let n = w
                .payee
                .vectors_open_note(&delivery_at(d, anchor, 9))
                .unwrap();
            assert_eq!(
                (n.rho, n.beta),
                (rho, true),
                "{what}: the payee opens that rho"
            );
        };
        let d = w.step1(w.terms(), Some(&r), CREATOR);
        let none = [u64::MAX; 8];
        check(
            "hidden",
            d.salt,
            &d.delivery,
            d.commitment,
            (none, d.commitment),
        );
        let d = w.sign_public(Some(&r), CREATOR).deposit;
        let p = digest_words(&d["precommitment"]);
        check(
            "public",
            h(&d["salt"]).try_into().unwrap(),
            &d["delivery"],
            p,
            (p, none),
        );
    }

    /// `typed-signer.json`'s public deposits, built by the row's member seed at the row's salt: the same precommitment, and
    /// for "self" the same digest.
    #[test]
    fn public_deposit_precommitment_row() {
        let Some(f) = rows("typed-signer.json") else {
            return;
        };
        let set = PoolSet::from_name(st::SET).unwrap();
        let keys = load("ua/keys.json");
        let req = rows("requests.json").unwrap();
        let r = Req::read(req["requests"][0]["fields"].clone());
        let msig: Word = unhex(&f["custodyMsig"]["id"]).try_into().unwrap();
        for (name, member, paid) in [
            ("A/public/self", 0, false),
            ("A/public/X", 0, true),
            ("B/public/self", 1, false),
            ("B/public/X", 1, true),
        ] {
            let rows = f["custody"].as_array().unwrap();
            let row = &rows.iter().find(|r| r["name"] == name).unwrap()["record"];
            let id = &f["custodyMsig"]["members"][member]["mnemonic"];
            let m = keys["mnemonics"].as_array().unwrap();
            let m = m.iter().find(|m| m["id"] == *id).unwrap();
            let _ = wallet(WORDS);
            let words = m["words"].as_str().unwrap();
            let w = Wallet::from_mnemonic(words, m["passphrase"].as_str().unwrap()).unwrap();
            let h = w.pqz_pool_spend(msig).unwrap();
            let (v, creator) = (&row["value"], row["creator"] == true);
            let domain = PqzPoolDomain {
                contract: [0x11; 20],
                chain_id: 1,
                chain_uid: [7; 32],
            };
            let modes = PqzPoolModes {
                creator,
                named_asp: false,
                reads_agreed: true,
            };
            let text = |k: &str| v[k].to_string().trim_matches('"').to_string();
            let (batch, nonce) = (text("batch"), text("nonce"));
            let (denomination, until) = (
                v["denomination"].as_u64().unwrap(),
                v["validUntilBlock"].as_u64().unwrap(),
            );
            let a = PqzPoolPublicArgs {
                token: &sets_token(set, PoolMatrix::Mds),
                domain: &domain,
                modes,
                denomination,
                payee: paid.then_some(&r.r),
                batch: &batch,
                nonce: &nonce,
                valid_until_block: until,
            };
            let shown = Expect::PqzPoolPublicDeposit {
                token: [0x11; 20],
                chain_id: 1,
                chain_uid: [7; 32],
                depositor: msig,
                denomination,
                creator,
                payee: paid.then(|| r.terms()),
                batch: batch.clone(),
                nonce: nonce.clone(),
                valid_until_block: until,
            };
            let l = deposit_lines(modes, paid, false, false, None, None, None);
            let salt = unhex(&v["salt"]).try_into().unwrap();
            let d = h
                .vectors_sign_public_deposit_at(&a, &shown, &l, None, salt)
                .unwrap();
            assert_eq!(d.deposit["precommitment"], v["precommitment"], "{name}");
            assert_eq!(d.deposit["passed"], v["passed"], "{name}");
            if !paid {
                let want: Word = unhex(&row["digest"]).try_into().unwrap();
                assert_eq!(d.digest, want, "{name}: the row's digest");
            }
        }
    }

    /// PQP-0091's rows (`seeds.json`): the step-1 credit's digits from the encryption's seed, the credit equal to the
    /// re-encryption byte for byte; one byte changed is refused. Nothing decrypted, here or by a whole step 2.
    #[test]
    fn step1_digits_recovered_by_reencryption() {
        let Some(f) = rows("seeds.json") else { return };
        let k = {
            let _ = wallet(WORDS);
            PqzKey::vectors_from_seed32(&[1; 32]).unwrap()
        };
        let before = vectors_decrypts();
        let rs = f["step1Recovery"].as_array().unwrap();
        assert_eq!(rs.len(), 2);
        for r in rs {
            let split = r["credit"]["step1"]["class"] == "R_TXS";
            let seed = unhex(&r[if split { "seedLeg" } else { "seedEnc" }])
                .try_into()
                .unwrap();
            let uid = unhex(&r["chainUid"]).try_into().unwrap();
            let pk = vectors_pqz_pool_sink_key(&uid).unwrap();
            let ct = [unhex(&r["credit"]["u"]), unhex(&r["credit"]["vT"])].concat();
            // an opening token's leg goes to the sink and the auditor, op 1's to the sender too
            let at = |ct: &[u8]| k.vectors_sink_amount(&seed, &pk, !split, ct);
            let want = r["value"].as_u64().unwrap();
            assert_eq!(at(&ct).unwrap(), want, "the row's digits");
            for i in [7, PK_BYTES + 7, ct.len() - 1] {
                let mut bad = ct.clone();
                bad[i] ^= 1;
                assert_eq!(at(&bad).err(), Some(Error::Argument), "byte {i} changed");
            }
        }
        assert_eq!(vectors_decrypts(), before, "nothing decrypted");
        let Some(mut w) = world() else { return };
        let d = w.step1(w.terms(), None, LINEAGE);
        assert_eq!(
            vectors_decrypts(),
            before + 1,
            "control: step 1's own balance"
        );
        let credit = w.land(&d);
        w.h.prove_deposit_complete(&w.complete(&d, &credit, None, false, 0))
            .unwrap();
        assert_eq!(vectors_decrypts(), before + 1, "step 2 decrypts nothing");
    }

    /// PQP-0091 through `poolRecover` (Task 17): the pending deposit of a landed step 1 found from the seed and its records, for
    /// itself and for another owner, its amount the credit's; one byte of the stored `u` changed, still canonical: the credit
    /// is rejected and no amount shown. Nothing is decrypted. A full handle finds the same deposit without its amount.
    #[test]
    fn recover_rejects_altered_step1_credit() {
        use scaas_ua::facade::pqz_pool::{
            PqzPoolDepositWords, PqzPoolLineEnd, PqzPoolOwnDeposit, PqzPoolRecoverRead,
            PqzPoolWaits,
        };
        for paid in [false, true] {
            let Some(mut w) = world() else { return };
            let modes = if paid { CREATOR } else { LINEAGE };
            let r = paid.then(|| w.request(4));
            let d = w.step1(w.terms(), r.as_ref(), modes);
            let u = match st::parse(1, &d.stmt) {
                Ok(st::Stmt::Debit(x)) => x.u.to_vec(),
                _ => panic!("a debit"),
            };
            let at = d.stmt.windows(u.len()).position(|x| x == u).unwrap();
            let mut bad = d.clone();
            bad.stmt[at + 7] ^= 1;
            assert!(st::parse(1, &bad.stmt).is_ok(), "still canonical");
            let memo = h(&d.delivery["creatorMemo"]);
            let before = vectors_decrypts();
            let full = w.h.full_view().unwrap();
            for (d, genuine) in [(bad, false), (d, true)] {
                let credit = w.land(&d);
                let pending = [(
                    0,
                    PqzPoolDepositWords {
                        commitment: d.commitment,
                        leaf_index: 0,
                        source: 1,
                        status: 1,
                    },
                )];
                let own = |credit| {
                    [PqzPoolOwnDeposit {
                        deposit_no: 0,
                        salt: d.salt,
                        denomination: 0,
                        credit,
                        creator_memo: paid.then_some(&memo[..]),
                    }]
                };
                let with = own(Some(((&w.key).into(), &credit)));
                let read = PqzPoolRecoverRead {
                    token: &w.t,
                    creator: modes.creator,
                    opening: false,
                    reads_agreed: true,
                    next_index: Some(0),
                    deposit_count: Some(1),
                    leaf_page: (0, &[]),
                    leaves: &[],
                    deposits: &pending,
                    sinks: &[],
                    own: &with,
                    spends: &[],
                    deliveries: &[],
                    first_delivery: None,
                    delivery_count: None,
                    carries: &[],
                    entries: &[],
                };
                let l = w.h.pool_recover(&read).unwrap().lines.remove(0);
                if !genuine {
                    assert_eq!(l.end, PqzPoolLineEnd::Dropped, "an altered credit");
                    assert!(l.notes.is_empty() && l.entry.is_none());
                    continue;
                }
                assert_eq!(l.end, PqzPoolLineEnd::Pending);
                let n = l.notes[0];
                assert_eq!((n.v, n.position, n.passed), (Some(AMOUNT), None, paid));
                // the same key of the same seed opened in another store: refused before any key use
                let again = wallet(WORDS);
                let foreign = again.pqz_key(0, 0).unwrap();
                let bad = own(Some(((&foreign).into(), &credit)));
                let used = uses();
                let bad = PqzPoolRecoverRead { own: &bad, ..read };
                assert_eq!(
                    w.h.pool_recover(&bad).err(),
                    Some(Error::Argument),
                    "another store's PQZ key"
                );
                assert_eq!(uses(), used, "no key used");
                // the full handle: the same deposit, no amount; a credit handed to it is refused
                assert_eq!(full.pool_recover(&read).err(), Some(Error::Argument));
                let bare = own(None);
                let f = PqzPoolRecoverRead { own: &bare, ..read };
                let f = full.pool_recover(&f).unwrap().lines.remove(0);
                assert_eq!((f.end, f.notes[0].v), (PqzPoolLineEnd::Pending, None));
                assert_eq!((n.beta, n.passed), (f.notes[0].beta, f.notes[0].passed));
                // its step 2 lands: from its entry alone, at its leaf, sealed again
                let c = w.complete(&d, &credit, paid.then_some(&memo[..]), modes.creator, 0);
                let leaf = w.h.prove_deposit_complete(&c).unwrap().leaf;
                let mut landed = pending;
                landed[0].1.status = 2;
                let kept = l.entry.unwrap();
                let e = [&kept.entry[..]];
                let read = PqzPoolRecoverRead {
                    next_index: Some(1),
                    leaf_page: (0, core::slice::from_ref(&leaf)),
                    deposits: &landed,
                    own: &[],
                    entries: &e,
                    ..read
                };
                let l = w.h.pool_recover(&read).unwrap().lines.remove(0);
                assert_eq!((l.end, l.notes[0].v), (PqzPoolLineEnd::Live, Some(AMOUNT)));
                let again = l.entry.unwrap();
                assert_ne!(again.entry, kept.entry, "sealed again with its leaf");
                let e = [&again.entry[..]];
                let read = PqzPoolRecoverRead {
                    entries: &e,
                    ..read
                };
                let l = w.h.pool_recover(&read).unwrap().lines.remove(0);
                assert_eq!(
                    l.end,
                    PqzPoolLineEnd::Live,
                    "its deposit's record and its leaf"
                );
                let bare = PqzPoolRecoverRead {
                    deposits: &[],
                    ..read
                };
                let l = w.h.pool_recover(&bare).unwrap().lines.remove(0);
                let on = PqzPoolLineEnd::Waiting {
                    position: 0,
                    on: PqzPoolWaits::Deposit,
                };
                assert_eq!(l.end, on, "the record withheld (F-4)");
            }
            assert_eq!(vectors_decrypts(), before, "nothing decrypted");
        }
    }

    /// A generator that fails or leaves zeros: `Rng` for both deposits, nothing proved or signed.
    #[test]
    fn no_salt_no_deposit() {
        let Some(w) = world() else { return };
        let (t, account) = (w.terms(), w.c.own(&w.ua, 16));
        let c = Counted::new(&w.k);
        let by = PqzPoolSigner::Ua(&c);
        let before = vectors_prover_calls();
        for mode in [PqzPoolRng::Fails, PqzPoolRng::LeavesZero] {
            vectors_pqz_pool_rng(mode);
            let (a, s) = (
                w.args(&account, t, None, LINEAGE),
                w.shown(t, None, LINEAGE, false),
            );
            let e = w.h.prove_and_sign_hidden_deposit(&a, &s, Some(&by)).err();
            let (a, s) = (w.public(None, LINEAGE), w.public_shown(None, false));
            let e2 =
                w.h.seal_and_sign_public_deposit(&a, &s, &[], Some(&by))
                    .err();
            vectors_pqz_pool_rng(PqzPoolRng::Os);
            assert_eq!((e, e2), (Some(Error::Rng), Some(Error::Rng)), "{mode:?}");
        }
        assert_eq!((c.count(), vectors_prover_calls()), (0, before));
    }

    /// The token's own rows (`entries.json`, over each fixture token's deployed words): step 1's statement, folded, from the
    /// row's public words and the depositor's key; step 2's statement; the public deposit's leaf at its number. The notes are
    /// L0's synthetic ones.
    #[test]
    fn deposit_statements_equal_entries_rows() {
        let Some(e) = rows("entries.json") else {
            return;
        };
        let fx = rows("entries-fixture.json").unwrap();
        let set = PoolSet::from_name(st::SET).unwrap();
        let chain_id = fx["chainId"].as_u64().unwrap();
        let uid: Word = unhex(&fx["chainUid"]).try_into().unwrap();
        let k =
            key_of(&pqz_file("statement_transfer.json")["rows"][0]["objects"]["pk_f"]["keygen"]);
        let (mut n, mut built) = ((0, 0, 0), 0);
        let mut credit = vec![]; // any token's credit: a taxed token's script has the public deposit alone
        for tk in e["tokens"].as_array().unwrap() {
            let name = tk["variant"].as_str().unwrap();
            let f = fx["tokens"].as_array().unwrap();
            let f = f.iter().find(|f| f["variant"] == tk["variant"]).unwrap();
            let matrix = if f["poolConfig"]["hashMatrix"] == 0 {
                PoolMatrix::Mds
            } else {
                PoolMatrix::P2
            };
            let creator = f["poolConfig"]["ragequitMode"] == 1;
            let addr: [u8; 20] = unhex(&tk["address"]).try_into().unwrap();
            let t = PqzPoolToken {
                chain_uid: uid,
                token: addr,
                ..token(set, matrix)
            };
            assert_eq!(unhex(&f["poolPsid"]), t.pool_psid);
            let sink_key = vectors_pqz_pool_sink_key(&uid).unwrap();
            // the notes' openings: the ordinary owner's, and a CREATOR ragequit's
            let chain = |k: &str| w8(set, k);
            let (_, _, a) =
                vectors_pqz_pool_chain(set, matrix, &chain("ask"), &chain("nk"), &chain("d_k"))
                    .unwrap();
            let ps = [a, w8(set, "an address")]
                .map(|a| commitments(set, &t, &a, &w8(set, "rho"), false));
            let stmt = |r: &Value| unhex(&rows(r["rowFile"].as_str().unwrap()).unwrap()["stmt"]);
            let all = tk["rows"].as_array().unwrap();
            let mut credits = vec![];
            for r in all.iter().filter(|r| r["entry"] == "mtxPoolDepositHidden") {
                let (want, no) = (stmt(r), r["depositNo"].as_u64().unwrap());
                let seed = keccak256(
                    &[&b"SCAAS-PQZ-L2-ENTRIES-STEP1"[..], &addr, &no.to_be_bytes()].concat(),
                );
                let m1: Word = unhex(&r["m1"]).try_into().unwrap();
                let (c, d) = (
                    digest_words(&r["args"]["commitment"]),
                    r["args"]["delivery"].clone(),
                );
                assert!(ps.iter().any(|p| p.1 == c), "{name}: the note's commitment");
                let draw = Draw::vectors([7; 32], Some(seed), Some(salt_of(&want)), None);
                let fold = move |m: &Word| vectors_pqz_pool_fold_memo_hash(m, &c, &d);
                let args = &r["args"]["t"];
                let ct = [unhex(&args["u"]), unhex(&args["vTo"])].concat();
                let aud = !unhex(&args["vAuditor"]).is_empty();
                let v = k.vectors_sink_amount(&seed, &sink_key, aud, &ct).unwrap();
                // an OFFCHAIN fixture token reads a stub key of its scope, which has no secret: its row's own words are held
                if f["verifyMode"] == 0 {
                    let got = k
                        .vectors_step1(&raw_of(&want, v, &m1), draw, fold.clone())
                        .unwrap();
                    assert!(got.stmt == want, "{name}: step 1's statement");
                    built += 1;
                } else {
                    let offchain = Verification::Offchain {
                        verifier_fee: f["verifierFee"].as_u64().unwrap(),
                    };
                    let bind = bind_mode(&[0; 32], Mode::Bundle, offchain);
                    assert_eq!(word(&want, st::H_ENVELOPE), bind, "{name}");
                    assert_eq!(word(&want, st::H_TO), sink(), "{name}");
                    let at = st::HEADER_BYTES + PK_BYTES;
                    assert_eq!(want[at..at + PK_BYTES], sink_key, "{name}: pk_t");
                }
                assert_eq!(word(&want, st::H_MEMO_HASH), fold(&m1).unwrap(), "{name}");
                credits.push((no, ct, v, c));
                n.0 += 1;
            }
            for r in all
                .iter()
                .filter(|r| r["entry"] == "mtxPoolDepositComplete")
            {
                let (want, a) = (stmt(r), &r["args"]);
                let no = a["depositNo"].as_u64().unwrap();
                let (_, ct, v, c) = credits.iter().find(|x| x.0 == no).unwrap();
                let p = ps.iter().find(|p| p.1 == *c).unwrap().0;
                let (got, note_in, _) = vectors_pqz_pool_note_in(
                    &t,
                    st::u64_word(chain_id),
                    creator,
                    no as u32,
                    a["validUntilBlock"].as_u64().unwrap(),
                    ct,
                    (*v, false, &p),
                )
                .unwrap();
                assert!(got == want, "{name}: step 2's statement");
                assert_eq!(note_in["leaf"], a["leaf"], "{name}");
                n.1 += 1;
            }
            if let Some(x) = credits.first() {
                credit.clone_from(&x.1);
            }
            for r in all.iter().filter(|r| r["entry"] == "mtxPoolDepositPublic") {
                let a = &r["args"];
                let (no, d) = (
                    r["depositNo"].as_u64().unwrap(),
                    a["denomination"].as_u64().unwrap(),
                );
                let p = digest_words(&a["precommitment"]);
                // the leaf rule, through step 2's builder over any credit
                let (_, _, leaf) = vectors_pqz_pool_note_in(
                    &t,
                    st::u64_word(chain_id),
                    creator,
                    no as u32,
                    1,
                    &credit,
                    (d, a["passed"] == 1, &p),
                )
                .unwrap();
                assert_eq!(
                    leaf,
                    digest_words(&r["leaf"]),
                    "{name}: the public deposit's leaf"
                );
                n.2 += 1;
            }
        }
        // the taxed tokens (`…-TAX`, `…-TAX-FEE`, `…-TAX-FEE2`) have no hidden deposit
        let precompile = fx["tokens"].as_array().unwrap().iter();
        let precompile = precompile
            .filter(|f| f["verifyMode"] == 0 && !f["variant"].as_str().unwrap().contains("-TAX"))
            .count();
        // the fixture's size per set: n2304-kmax4096 scripts 22 tokens (16 with a hidden deposit, 14 of them PRECOMPILE), the
        // other pool sets 8 (every one PRECOMPILE, none taxed)
        let (rows_min, precompile_min) = if st::SET == "n2304-kmax4096" {
            (16, 12)
        } else {
            (8, 8)
        };
        assert!(n.0 >= rows_min && n.1 == n.0 && n.2 >= rows_min, "{n:?}");
        assert!(
            built >= precompile && precompile >= precompile_min,
            "{built} of {n:?}"
        );
    }
}
