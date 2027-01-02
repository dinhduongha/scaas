// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A request of the lean routes and the service it is asked of, over the fake chain of `world.rs`, under a clock the test sets.
#![allow(dead_code)] // each test file takes its part

use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use pqz_ffi::stmt;
use scaas_pqz_verifier::lean::{read, Encoding, Request, SIG_MAX_LEAST};
use scaas_pqz_verifier::records::{Record, Sqlite};
use scaas_pqz_verifier::{Config, Pqz, Service, WireSig};
use serde_json::{json, Value};
use tokio::sync::Semaphore;

use crate::common;
use crate::world::*;

/// The tests' time, a multiple of 60.
pub const NOW: u64 = 1_800_000_000;
pub const SINGLE: &str = "mtxConfidentialTransferSingle";
pub const TAX: &str = "mtxConfidentialPayWithTax";
/// The payments and the disclosure of an entry with a second auditor.
pub const TRANSFER_2: &str = "mtxConfidentialTransferSecondAuditor";
pub const TAX_2: &str = "mtxConfidentialPayWithTaxSecondAuditor";
pub const DISCLOSE_2: &str = "verifyTransferAmountSecondAuditor";

/// A connection of the test's own to the store in `dir`.
pub async fn store(dir: &Dir) -> sqlx::SqliteConnection {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(dir.0.join("records.sqlite"))
        .create_if_missing(true);
    sqlx::ConnectOptions::connect(&options).await.unwrap()
}

pub const PROOFS: &str = "SELECT id, item FROM kept_proofs ORDER BY at";
pub const KEYS: &str = "SELECT id, item FROM kept_keys ORDER BY at";

/// The items a query of the test's reads, each its key and its bytes, the oldest first; none where nothing ever made the table.
pub async fn kept(dir: &Dir, query: &'static str) -> Vec<(Vec<u8>, Vec<u8>)> {
    match sqlx::query_as(query).fetch_all(&mut store(dir).await).await {
        Err(e) if e.to_string().contains("no such table") => vec![],
        rows => rows.unwrap(),
    }
}

pub struct Lean {
    pub svc: Arc<Service>,
    /// the signer's store, which another endpoint of it may open too
    pub dir: Arc<Dir>,
    pub fake: Arc<Fake>,
    pub now: Arc<AtomicU64>,
}

impl Lean {
    /// The lean routes read by a block's hash alone, under both policies: the fake refuses any other read.
    pub fn new(w: World, pqz: Pqz, config: &str) -> Self {
        Self::at(&Arc::new(Dir::new()), w, pqz, config, signer(), |s| s)
    }

    /// An endpoint of the signer `key` whose store stands in `dir`, `with` what a test sets on the service.
    pub fn at(
        dir: &Arc<Dir>,
        w: World,
        pqz: Pqz,
        config: &str,
        key: impl VerdictSigner + 'static,
        with: impl FnOnce(Service) -> Service,
    ) -> Self {
        let w = World { by_hash: true, ..w };
        let fake = Arc::new(Fake(Mutex::new(w)));
        let now = Arc::new(AtomicU64::new(NOW));
        let clock = now.clone();
        let mut cfg = Config::parse(config).unwrap();
        cfg.record_store = dir.0.join("records.sqlite");
        let svc = Service::new(fake.clone(), pqz, key, &cfg).unwrap();
        let store = Sqlite::open(&cfg.record_store);
        let svc = svc
            .with_clock(Arc::new(move || clock.load(SeqCst)))
            .with_records(Arc::new(store));
        Self {
            svc: Arc::new(with(svc)),
            dir: dir.clone(),
            fake,
            now,
        }
    }
    pub fn world(&self) -> std::sync::MutexGuard<'_, World> {
        self.fake.0.lock().unwrap()
    }
    /// Whether `q` is admitted: refused with no record kept, or ended in its record.
    pub async fn ask(&self, q: &Value) -> Result<(), &'static str> {
        self.run(q).await.map(|_| ())
    }
    pub async fn run(&self, q: &Value) -> Result<Record, &'static str> {
        let r = self.svc.run(&decoded(q)?, Encoding::Json).await;
        r.map_err(|e| e.error)
    }
    /// The final result of `q`: the refusal's code, or the verdict, each word the request's or the token's and the signature the
    /// signer's over it.
    pub async fn answer(&self, q: &Value) -> Result<Value, String> {
        let v = result(&self.run(q).await?)?;
        assert_verdict(&v, q);
        Ok(v)
    }
    /// The record `q` left; nothing where it was refused before one.
    pub async fn left(&self, q: &Value) -> Option<Record> {
        let id = decoded(q).unwrap().id;
        self.svc.record(&id).await.unwrap()
    }
    /// What the chain was asked: heads and reads.
    pub fn asked(&self) -> usize {
        let w = self.world();
        w.heads + w.seen.len()
    }
}

/// A final record's JSON result: `Err` the code of a refusal.
pub fn result(r: &Record) -> Result<Value, String> {
    let v: Value = serde_json::from_slice(r.result.as_ref().expect("a final record")).unwrap();
    match v["refusal"]["code"].as_str() {
        Some(code) => Err(code.into()),
        None => Ok(v),
    }
}

/// The verdict `q` asks for (VS-0010), under the proof system its statement names.
pub fn verdict_of(q: &Value) -> PqzVerdict {
    let (st, proof) = (bytes(&q["statement"]), bytes(&q["proof"]));
    PqzVerdict {
        token: TOKEN,
        chainId: U256::from(CHAIN_ID),
        proofSystemId: st_word(&st, 1),
        statementHash: keccak256(&st),
        proofHash: keccak256(&proof),
        pqzVerifierEpoch: uint(&q["pqzVerifierEpoch"]) as u32,
        validUntil: uint(&q["verdictValidUntil"]),
    }
}

/// The result `v` is the verdict of `q` by this signer.
pub fn assert_verdict(v: &Value, q: &Value) {
    let want = verdict_of(q);
    let got = &v["pqzVerdict"];
    assert_eq!(v["requestId"], json!(decoded(q).unwrap().id));
    assert_eq!(got["token"], json!(TOKEN.to_string().to_lowercase()));
    for (field, word) in [
        ("proofSystemId", want.proofSystemId),
        ("statementHash", want.statementHash),
        ("proofHash", want.proofHash),
    ] {
        assert_eq!(got[field], json!(word), "{field}");
    }
    for (field, n) in [
        ("chainId", CHAIN_ID),
        ("pqzVerifierEpoch", want.pqzVerifierEpoch.into()),
        ("validUntil", want.validUntil),
    ] {
        assert_eq!(uint(&got[field]), n, "{field}");
    }
    let digest = ua_auth_digest_at(
        registry_separator(),
        signer().ua(),
        purpose_pqz_verdict(),
        verdict_digest(&want, CHAIN_UID),
    );
    let sig = bytes(&v["pqzVerdictSig"]["signature"]);
    let sig = Signature::from_raw(&sig[..65]).unwrap();
    let by = sig.recover_address_from_prehash(&digest).unwrap();
    assert_eq!(by, signer().address());
}

/// This signer, its signatures counted, each made `len` bytes long.
pub struct Signing {
    pub count: Arc<AtomicUsize>,
    pub len: usize,
}

impl VerdictSigner for Signing {
    fn ua(&self) -> B256 {
        signer().ua()
    }
    fn kind(&self) -> u16 {
        signer().kind()
    }
    fn sign_verdict(&self, registry: &Eip712Domain, digest: B256) -> anyhow::Result<WireSig> {
        self.count.fetch_add(1, SeqCst);
        let mut sig = signer().sign_verdict(registry, digest)?;
        let mut long = sig.signature.to_vec();
        long.resize(self.len.max(65), LONG);
        sig.signature = long.into();
        Ok(sig)
    }
    fn sign_member(&self, registry: &Eip712Domain, md: B256) -> anyhow::Result<Bytes> {
        self.count.fetch_add(1, SeqCst);
        signer().sign_member(registry, md)
    }
}

/// What fills a signature made longer.
pub const LONG: u8 = 0xc7;

pub fn decoded(q: &Value) -> Result<Request, &'static str> {
    read(q.to_string().as_bytes(), Encoding::Json, SIG_MAX_LEAST).map_err(|e| e.error)
}

/// clientkeys' request of `entry`, asked of this service on this token with `st` and `proof`, signed by the statement's sender.
pub fn asking(entry: &str, st: &[u8], proof: &[u8]) -> Value {
    asking_op(&common::request(entry)["op"], st, proof)
}

/// The same with the operation `op`, its numbers in the request's own form.
pub fn asking_op(op: &Value, st: &[u8], proof: &[u8]) -> Value {
    let mut q = common::request(op["entry"].as_str().unwrap());
    let form = q["op"].take();
    q["op"] = in_form(op, &form);
    // clientkeys' rows fill a nullifier with words over `q`, which are none
    for a in q["op"]["args"].as_object_mut().unwrap().values_mut() {
        if a.get("nullifier").is_some() {
            a["nullifier"] = json!({"w0": "61", "w1": "62"});
        }
    }
    q["chainId"] = json!(CHAIN_ID);
    q["token"] = json!(TOKEN);
    q["verifier"] = json!(signer().address().into_word());
    q["pqzVerifierEpoch"] = json!(EPOCH);
    q["statement"] = json!(hx(st));
    q["proof"] = json!(hx(proof));
    q["expiresAt"] = json!((NOW + 300).to_string());
    q["verdictValidUntil"] = json!((NOW + 600).to_string());
    by(q, st_word(st, stmt::H_FROM))
}

/// `v` with a number as a decimal string wherever `form` has a string, and `binding` where `form` has one.
fn in_form(v: &Value, form: &Value) -> Value {
    match (v, form) {
        (Value::Number(n), Value::String(_)) => json!(n.to_string()),
        (Value::Object(o), Value::Object(f)) => {
            let mut o: serde_json::Map<_, _> = o
                .iter()
                .map(|(k, v)| (k.clone(), in_form(v, &f[k])))
                .collect();
            if f.contains_key("binding") {
                o.entry("binding").or_insert(json!(B256::ZERO));
            }
            o.into()
        }
        _ => v.clone(),
    }
}

/// A disclosure of leg `leg` under `kind`, asked by `subject` in `role`.
pub fn disclosure(st: &[u8], proof: &[u8], leg: u64, kind: u8, role: u8, subject: B256) -> Value {
    let mut op = disclose(U256::from(leg), kind);
    op["args"]["subjectRole"] = json!(role);
    op["args"]["senderCounter"] = json!("0");
    by(asking_op(&op, st, proof), subject)
}

/// [`disclosure`] of the entry with a second auditor, at the key version `version`.
pub fn disclosure_2(
    (st, proof): (&[u8], &[u8]),
    (leg, kind, version): (u64, u8, u64),
    role: u8,
    subject: B256,
) -> Value {
    let mut q = disclosure(st, proof, leg, kind, role, subject);
    q["op"]["entry"] = json!(DISCLOSE_2);
    q["op"]["args"]["keyVersion"] = json!(version.to_string());
    by(q, subject)
}

/// A payment with a second auditor in the form `f`, and the chain on which it gets its verdict: the sender `A`'s key at version 5, a
/// payee's at 20 and up, the token's auditor's at 7 where the form has its copies, `SECOND`'s at 10, one key each.
pub fn payment_2(f: &stmt::aud2::Aud2Form) -> (Value, World) {
    let taxed = f.op == stmt::aud2::OP_TRANSFER_TAX_AUD2;
    let to: Vec<B256> = (0..f.place.len() as u8)
        .map(|i| B256::repeat_byte(0x10 + i))
        .collect();
    let mut st = blank(f.stmt, second_id(f.split).0);
    st[32 * stmt::H_AUDITOR_ON + 31] = f.aud.into();
    st[32 * stmt::H_FROM..][..32].copy_from_slice(&A[..]);
    let mut named = vec![(A, 5, 1)];
    named.extend(
        to.iter()
            .enumerate()
            .map(|(i, u)| (*u, 20 + i as u64, 0x20 + i as u8)),
    );
    if f.aud {
        named.push((AUD, 7, 3));
    }
    named.push((SECOND, 10, 7));
    let mut at = if taxed { 1_024 } else { 672 };
    for (_, _, n) in &named {
        st[at..at + PK].copy_from_slice(&[*n; PK]);
        at += PK;
    }
    let mut op = common::request(if taxed { TAX_2 } else { TRANSFER_2 })["op"].take();
    let t = &mut op["args"]["t"];
    (t["fromUA"], t["keyVersion"]) = (json!(A), json!("5"));
    if taxed {
        for (i, k) in ["payee", "taxAccount", "feePayee"].into_iter().enumerate() {
            t[k] = json!(to.get(i).unwrap_or(&B256::ZERO));
        }
    } else {
        let leg = |ua: &B256| {
            let mut l = t["legs"][0].clone();
            l["ua"] = json!(ua);
            l
        };
        let legs: Vec<Value> = to.iter().map(leg).collect();
        t["legs"] = legs.into();
    }
    let a = &mut op["args"]["a"];
    (a["auditorUA"], a["auditorKeyVersion"]) = if f.aud {
        (json!(AUD), json!("7"))
    } else {
        (json!(B256::ZERO), json!("0"))
    };
    a["auditorCheck"] = json!(0);
    (a["secondAuditorUA"], a["secondAuditorKeyVersion"]) = (json!(SECOND), json!("10"));
    let mut w = world(&st, &[]);
    (w.opening, w.own) = (f.split, f.split);
    if f.split {
        w.psid = stmt::PQZL_SPLIT_ID.into();
    }
    for (ua, v, n) in named {
        w.keys.insert((ua, v), key(&[n; PK], &[n; 8]));
        w.current.insert(ua, v);
    }
    (asking_op(&op, &st, b"proof"), w)
}

/// The entry of [`disclose`] on the chain with the second auditor `SECOND`: leg 0 to `B`, leg 1 to `D`, the token's auditor `AUD` with
/// its copies; the key the disclosure statement `st` names is `owner`'s at version 4.
pub fn disclosing_2(st: &[u8], owner: B256) -> World {
    let mut w = world(st, &[]);
    let entry = B256::repeat_byte(0xee);
    let second = SecondAuditorRecord {
        secondAuditorUA: SECOND,
        stateCopy: true,
        legs: 2,
        ..Default::default()
    };
    w.seconds.insert(entry, second);
    for (i, ua) in [B, D].into_iter().enumerate() {
        let leg = SecondAuditorLeg {
            ua,
            ..Default::default()
        };
        w.second_legs.insert((entry, i as u64), leg);
    }
    let at = stmt::DISC_WORDS * 32;
    for u in [A, B, C, D, AUD, SECOND] {
        w.keys.insert((u, 4), key(&[7; PK], &[8; 8]));
    }
    w.keys.insert((owner, 4), key(&st[at..at + PK], &[7; 8]));
    w
}

/// `q` as `subject` asks it, signed.
pub fn by(mut q: Value, subject: B256) -> Value {
    q["subject"] = json!(subject);
    sign(&mut q);
    q
}

/// The one signature of the request, as VS-0003 says it, built here from the request's words alone.
pub fn sign(q: &mut Value) {
    let (field, purpose, digest) = authentication(q);
    let seal = seal(word(&q["subject"]), purpose, digest);
    q[field] = json!({"keyData": "0x", "signature": seal, "members": []});
}

pub const ZETHER_AUTH: &str = "scaas.ua.purpose.zether-auth.v1";
pub const TAX_AUTH: &str = "scaas.ua.purpose.pqz-tax-auth.v1";

pub fn authentication(q: &Value) -> (&'static str, B256, B256) {
    let st = bytes(&q["statement"]);
    match q["op"]["entry"].as_str().unwrap() {
        TAX => {
            let class = q["op"]["args"]["taxClass"].as_u64().unwrap() as u8;
            ("pqzAuth", keccak256(TAX_AUTH), tax_digest(q, 1_024, class))
        }
        TRANSFER_2 => ("pqzAuth", keccak256(ZETHER_AUTH), second_digest(q)),
        TAX_2 => ("pqzAuth", keccak256(TAX_AUTH), second_digest(q)),
        e if e.starts_with("mtxConfidential")
            || e.starts_with("mtxUnshield")
            || e == "mtxPoolDepositHidden" =>
        {
            ("pqzAuth", keccak256(ZETHER_AUTH), debit_digest(q))
        }
        "mtxPoolRagequit" => {
            let r = &q["op"]["args"]["r"];
            let nf = ["w0", "w1"].map(|w| decimal(&r["nullifier"][w]));
            let mut words = vec![keccak256(format!("{RAGEQUIT_OP}{DIGEST}"))];
            words.push(word(&r["chainUid"]));
            words.push(left(&r["token"]));
            words.push(word(&r["depositor"]));
            words.push(decimal(&r["depositNo"]));
            words.push(decimal(&r["leafIndex"]));
            words.push(keccak256([keccak256(DIGEST), nf[0], nf[1]].concat()));
            words.extend(["payout", "amount", "keyVersion"].map(|f| decimal(&r[f])));
            let mut salt = [0; 32];
            salt[..16].copy_from_slice(&bytes(&r["salt"]));
            words.push(salt.into());
            words.push(word(&r["openingsHash"]));
            words.push(decimal(&r["validUntilBlock"]));
            let op = keccak256(words.concat());
            let fields = format!(
                "PqzPoolRagequitAuth(PqzPoolRagequit op,bytes32 proofHash){DIGEST}{RAGEQUIT_OP}"
            );
            let d = typed(q, &fields, &[op, keccak256(bytes(&q["proof"]))].concat());
            ("poolAuth", keccak256("scaas.ua.purpose.pqz-pool.v1"), d)
        }
        _ => {
            let n = |f: &str| B256::from(U256::from(uint(&q[f])));
            let words = [
                decoded(q).unwrap().id,
                keccak256(&st),
                keccak256(bytes(&q["proof"])),
                word(&q["verifier"]),
                word(&q["subject"]),
                n("pqzVerifierEpoch"),
                n("verdictValidUntil"),
                n("expiresAt"),
            ];
            let d = typed(q, REQUEST, &words.concat());
            let purpose = "scaas.ua.purpose.pqz-verify-request.v1";
            ("requestSig", keccak256(purpose), d)
        }
    }
}

/// A number of the request, decimal text or JSON's own, as a word.
fn decimal(v: &Value) -> B256 {
    let n = v.as_str().map_or_else(|| v.to_string(), str::to_owned);
    U256::from_str_radix(&n, 10).unwrap().into()
}

/// An address as a word.
fn left(v: &Value) -> B256 {
    B256::left_padding_from(&bytes(v))
}

const DIGEST: &str = "PqzPoolDigest(uint256 w0,uint256 w1)";
const RAGEQUIT_OP: &str = "PqzPoolRagequit(bytes32 chainUid,address token,bytes32 depositor,uint64 depositNo,uint32 leafIndex,\
    PqzPoolDigest nullifier,uint8 payout,uint64 amount,uint64 keyVersion,bytes16 salt,bytes32 openingsHash,uint64 validUntilBlock)";
const REQUEST: &str =
    "PqzVerifyRequest(bytes32 requestId,bytes32 statementHash,bytes32 proofHash,bytes32 verifier,\
    bytes32 subject,uint32 pqzVerifierEpoch,uint64 verdictValidUntil,uint64 expiresAt)";
const PAYMENT: &str = "uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,\
    bytes32 to,bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,\
    uint256 validUntilBlock,bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash";
const TAXED: &str = "bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,\
    uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes32 envHash,uint8 taxClass";
const HASHES: &str = "bytes32 bodyHash,bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck";

/// The EIP-712 digest in the domain of `q`'s token of the struct `fields` with the encoded members `words`.
fn typed(q: &Value, fields: &str, words: &[u8]) -> B256 {
    let domain = Eip712Domain::new(
        Some("SCaaS PqzToken".into()),
        Some("1".into()),
        Some(U256::from(CHAIN_ID)),
        Some(q["token"].as_str().unwrap().parse().unwrap()),
        Some(CHAIN_UID),
    );
    let s = keccak256([&keccak256(fields)[..], words].concat());
    keccak256([&[0x19, 1], &domain.separator()[..], &s[..]].concat())
}

/// The body's hash, the proof's and the named auditor's three words.
fn hashes(q: &Value, body: &[u8]) -> Vec<u8> {
    let op = &q["op"];
    let n = |f: &str| op.get(f).map_or(0, uint);
    let ua = op.get("auditorUA").map_or(B256::ZERO, word);
    let [version, check] = ["auditorKeyVersion", "auditorCheck"].map(|f| U256::from(n(f)).into());
    [
        keccak256(body),
        keccak256(bytes(&q["proof"])),
        ua,
        version,
        check,
    ]
    .concat()
}

/// `PqzAuth` of a payment or a burn.
pub fn debit_digest(q: &Value) -> B256 {
    let st = bytes(&q["statement"]);
    let e = q["op"]["entry"].as_str().unwrap();
    let op = match e.trim_end_matches("Compact") {
        SINGLE | "mtxPoolDepositHidden" => 1,
        "mtxConfidentialTransfer" => 7,
        TAX => 16,
        _ => 2,
    };
    let words = [
        &B256::with_last_byte(op)[..],
        &st[..640],
        &hashes(q, &st[640..]),
    ]
    .concat();
    typed(q, &format!("PqzAuth({PAYMENT},{HASHES})"), &words)
}

/// `PqzTaxAuth` with the body from byte `body` (1,024 as the token takes it) and the class `class`.
pub fn tax_digest(q: &Value, body: usize, class: u8) -> B256 {
    let st = bytes(&q["statement"]);
    let word = B256::with_last_byte;
    let words = [
        &word(16)[..],
        &st[..1_024],
        &word(class)[..],
        &hashes(q, &st[body..]),
    ];
    typed(
        q,
        &format!("PqzTaxAuth({PAYMENT},{TAXED},{HASHES})"),
        &words.concat(),
    )
}

/// `PqzSecondAuditorAuth` and `PqzTaxSecondAuditorAuth` (SAU-0031): the built struct's members, its auditor's words those of `a`, then C's.
pub fn second_digest(q: &Value) -> B256 {
    let st = bytes(&q["statement"]);
    let (t, a) = (&q["op"]["args"]["t"], &q["op"]["args"]["a"]);
    let taxed = q["op"]["entry"] == TAX_2;
    let n = |v: &Value| B256::from(U256::from(uint(v)));
    let (op, head) = if taxed { (19, 1_024) } else { (18, 640) };
    let mut words = vec![B256::with_last_byte(op)];
    words.extend(st[..head].chunks(32).map(B256::from_slice));
    if taxed {
        words.push(n(&t["taxClass"]));
    }
    words.push(keccak256(&st[head..]));
    words.push(keccak256(bytes(&q["proof"])));
    for name in ["auditor", "secondAuditor"] {
        words.push(word(&a[format!("{name}UA")]));
        words.push(n(&a[format!("{name}KeyVersion")]));
        if name == "auditor" {
            words.push(n(&a["auditorCheck"]));
        }
    }
    let second = "bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion";
    let fields = if taxed {
        format!("PqzTaxSecondAuditorAuth({PAYMENT},{TAXED},{HASHES},{second})")
    } else {
        words.extend([word(&a["payId"]), n(&a["recordMode"])]);
        format!("PqzSecondAuditorAuth({PAYMENT},{HASHES},{second},bytes32 payId,uint8 recordMode)")
    };
    typed(q, &fields, &words.concat())
}

/// The op blob of an entry to `owners` (CTR-PQZ-0023, CTR-PQZ-0040): `R ‖ [P(u_f)] ‖ P(v_f) ‖ [openings] ‖ tail`.
pub fn blob(opening: bool, aud: bool, owners: &[B256]) -> Vec<u8> {
    let group = (u64::BITS - stmt::Q.leading_zeros()) as usize / 2;
    let (pkp, vp) = (PK / 32 * group, stmt::V_BYTES / 32 * group);
    let a = usize::from(aud);
    let n = owners.len() + a;
    let mut b = vec![0x5e; 16 + pkp * stmt::groups(owners.len(), aud)];
    for o in owners {
        b.extend(vec![0x5e; vp * (1 + a)]);
        b.extend(o);
    }
    let open = if opening {
        pkp + n * (1568 + 32 + 48)
    } else {
        0
    };
    b.extend(vec![0x5e; vp + open]);
    b.extend(TAG);
    b.extend(vec![0; 8 * n]);
    b.extend(origin(1));
    b.push(n as u8);
    b
}

/// No proof is checked where this runner stands.
pub fn no_proof() -> Pqz {
    Arc::new(|_: &[u8]| panic!("a proof check"))
}

/// `n` zero bytes with the proof system `id` in word 1.
pub fn blank(n: usize, id: [u8; 32]) -> Vec<u8> {
    let mut st = vec![0; n];
    st[32..64].copy_from_slice(&id);
    st
}

/// A transfer's statement of the shortest form, blank.
pub fn transfer() -> Vec<u8> {
    blank(stmt::Form::Transfer0.stmt_len(), stmt::PQZL_ID)
}

/// A proof check that waits: each one says that it began and goes on when the test lets it.
pub struct Gate {
    began: Arc<Semaphore>,
    pub go: std::sync::mpsc::Sender<()>,
}

impl Gate {
    /// The first `held` checks of an operation wait; every answer is `VALID`.
    pub fn new(held: usize) -> (Self, Pqz) {
        let began = Arc::new(Semaphore::new(0));
        let (go, wait) = std::sync::mpsc::channel();
        let (at, wait, left) = (began.clone(), Mutex::new(wait), AtomicUsize::new(held));
        let pqz: Pqz = Arc::new(move |i: &[u8]| {
            let mine = i[0] != stmt::OP_REGISTER
                && left
                    .try_update(SeqCst, SeqCst, |n| n.checked_sub(1))
                    .is_ok();
            if mine {
                at.add_permits(1);
                wait.lock().unwrap().recv().unwrap();
            }
            Ok(VALID)
        });
        (Self { began, go }, pqz)
    }
    /// A check began.
    pub async fn arrived(&self) {
        self.began.acquire().await.unwrap().forget();
    }
    /// `work` is at its proof check; not where it ended before one.
    pub async fn began(&self, work: &mut tokio::task::JoinHandle<Record>) {
        tokio::select! {
            _ = self.arrived() => {}
            r = work => panic!("no proof check: {r:?}"),
        }
    }
}

/// What a service writes to its log while `f` runs.
pub async fn logged<F: std::future::Future>(f: F) -> (F::Output, String) {
    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Log {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let log = Log::default();
    let to = log.clone();
    let s = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .without_time()
        .with_writer(move || to.clone())
        .finish();
    let on = tracing::subscriber::set_default(s);
    let out = f.await;
    drop(on);
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    (out, text)
}
