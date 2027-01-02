// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! VS-0081: what a signer keeps of a token whose transactions may carry the proof's hash alone: kept before the verdict and said in its
//! answer, held for the time stated, served by the record of state, and taken again after the landing. UNAUDITED.
#![recursion_limit = "256"]

#[path = "common/cases.rs"]
mod cases;
mod common;
#[path = "common/lean.rs"]
mod lean;
#[cfg(not(feature = "set-n2816-kmax65536"))] // no pool at this set
#[path = "common/pool.rs"]
mod pool;
#[path = "common/world.rs"]
mod world;

use std::time::Duration;

use cases::*;
use lean::*;
use pqz_ffi::INVALID;
use scaas_pqz_verifier::lean::{body_limit, Encoding, SIG_MAX_LEAST};
use scaas_pqz_verifier::ShareUse;
use world::*;

const JSON: &str = "application/json";
const ABI: &str = "application/x-scaas-pqzv-abi";
const DAY: u64 = 86_400;
const HELD: &str = "SELECT id, item FROM held_proofs ORDER BY n";
/// A time stated, and shares that leave all the room to one token's items, landed or not.
const ALL_ROOM: &str =
    "keep_proofs_secs = 86400\nkeep_proofs_unlanded_share = 1.0\nkeep_proofs_token_share = 1.0";

struct Door {
    l: Lean,
    app: axum::Router,
    /// the proofs checked, registrations aside
    proofs: Arc<AtomicUsize>,
    signed: Arc<AtomicUsize>,
}

impl Door {
    /// A signer of the configuration `config` over `w`, whose token's transactions may carry the hash alone; every proof is valid but
    /// one that begins with [`BAD`].
    fn at(w: World, config: &str) -> Self {
        let (proofs, signed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let count = proofs.clone();
        let pqz: Pqz = Arc::new(move |i: &[u8]| {
            if i[0] == stmt::OP_REGISTER {
                return Ok(VALID);
            }
            count.fetch_add(1, SeqCst);
            Ok(if i.ends_with(&BAD) { INVALID } else { VALID })
        });
        let key = Signing {
            count: signed.clone(),
            len: 65,
        };
        let w = World {
            carry: 1,
            time: NOW,
            ..w
        };
        let l = Lean::at(&Arc::new(Dir::new()), w, pqz, config, key, |s| s);
        let app = http::router(l.svc.clone(), &Config::parse(config).unwrap());
        Self {
            l,
            app,
            proofs,
            signed,
        }
    }
    fn new(w: World, more: &str) -> Self {
        Self::at(w, &with(more))
    }
    async fn send(&self, q: axum::http::request::Builder, body: Body) -> (u16, String, Vec<u8>) {
        let q = q.extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 9))));
        let r = self.app.clone().oneshot(q.body(body).unwrap());
        let r = r.await.unwrap();
        let ctype = r.headers()["content-type"].to_str().unwrap().to_string();
        let status = r.status().as_u16();
        let b = axum::body::to_bytes(r.into_body(), usize::MAX).await;
        (status, ctype, b.unwrap().to_vec())
    }
    async fn get(&self, path: &str) -> (u16, String, Vec<u8>) {
        self.send(Request::get(path), Body::empty()).await
    }
    /// The kept item of `q` by the record that names its hash; `None` for the normal answer of none.
    async fn item(&self, q: &Value) -> Option<Vec<u8>> {
        self.l.svc.settled().await;
        let (token, hash) = (q["token"].as_str().unwrap(), hash_of(q));
        let path = format!("/v1/pqz-kept-proof/{token}/{}/{hash}", record_key(q));
        let (status, ctype, body) = self.get(&path).await;
        if status == 200 {
            assert_eq!(ctype, ABI);
            return Some(body);
        }
        assert_eq!((status, code(&body).as_str()), (404, "UNKNOWN_KEPT_PROOF"));
        None
    }
    /// The result of `q`, its statement what the token's view builds.
    async fn ask(&self, q: &Value) -> Result<Value, String> {
        self.l.world().statement = bytes(&q["statement"]);
        result(&self.l.run(q).await?)
    }
    /// What the result says of its proof: kept, or the reason.
    async fn kept(&self, q: &Value) -> Result<(), String> {
        said(&self.ask(q).await.unwrap())
    }
    /// The answer to `q` handed over again, `more` its query.
    async fn hand(&self, q: &Value, more: &str) -> Result<(), String> {
        self.hand_in(JSON, q.to_string().into(), more).await
    }
    async fn hand_in(&self, ctype: &str, body: Vec<u8>, more: &str) -> Result<(), String> {
        let path = format!("/v1/pqz-kept-proof{more}");
        let q = Request::post(path).header("content-type", ctype);
        let (status, ctype, body) = self.send(q, body.into()).await;
        if status != 200 {
            return Err(format!("{status} {}", code(&body)));
        }
        assert_eq!(ctype, JSON);
        said(&serde_json::from_slice(&body).unwrap())
    }
    /// The older route's answer to `q`'s operation, statement and proof.
    async fn old(&self, q: &Value) -> (u16, String) {
        {
            let mut w = self.l.world();
            w.statement = bytes(&q["statement"]);
            // it names its block by the number under `failover`
            w.by_hash = false;
        }
        let mut body = request(unshield(A, 0), &bytes(&q["statement"]), &bytes(&q["proof"]));
        body["token"] = q["token"].clone();
        let to = Request::post("/v1/pqz-verdict").header("content-type", JSON);
        let (status, _, body) = self.send(to, body.to_string().into()).await;
        (status, String::from_utf8(body).unwrap())
    }
    /// The debit `q` landed: its record names the hash of `q`'s proof.
    fn land(&self, q: &Value) {
        let st = bytes(&q["statement"]);
        let at = (
            st_word(&st, 5),
            U256::from_be_bytes(st_word(&st, 11).0).to(),
        );
        self.l.world().debits.insert(at, hash_of(q));
    }
    /// The clock and the chain's are `secs` after [`NOW`].
    fn after(&self, secs: u64) {
        self.l.now.store(NOW + secs, SeqCst);
        self.l.world().time = NOW + secs;
    }
    async fn drop_held(&self) {
        let q = sqlx::raw_sql("DELETE FROM held_proofs");
        q.execute(&mut store(&self.l.dir).await).await.unwrap();
    }
    async fn held(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        kept(&self.l.dir, HELD).await
    }
    fn checked(&self) -> usize {
        self.proofs.load(SeqCst)
    }
}

/// How a proof that does not verify ends.
const BAD: [u8; 8] = [0xbd; 8];

/// The older route's error, which has one name of it.
fn error(body: &str) -> Value {
    serde_json::from_str::<Value>(body).unwrap()["error"].take()
}

fn code(body: &[u8]) -> String {
    let v: Value = serde_json::from_slice(body).unwrap();
    assert_eq!(v["error"], v["code"]);
    v["code"].as_str().unwrap().into()
}

/// `kept` of a body and, where it is false, its reason; both fields are the last.
fn said(v: &Value) -> Result<(), String> {
    match (v["kept"].as_bool().expect("kept"), v.get("keptReason")) {
        (true, None) => Ok(()),
        (false, Some(why)) => Err(why.as_str().unwrap().into()),
        x => panic!("{x:?}"),
    }
}

fn hash_of(q: &Value) -> B256 {
    keccak256(bytes(&q["proof"]))
}

/// A burn of `token`, the sender's debit number `n`, asked `secs` after [`NOW`]; its item is as large as every other's.
fn debit(token: Address, n: u64, secs: u64) -> Value {
    let (mut q, _) = case("mtxUnshield");
    let mut st = bytes(&q["statement"]);
    st[32 * stmt::H_SEND_COUNTER..][..32].copy_from_slice(&U256::from(n).to_be_bytes::<32>());
    q["statement"] = json!(hx(&st));
    q["token"] = json!(token);
    q["expiresAt"] = json!(((NOW + secs).next_multiple_of(60) + 300).to_string());
    q["verdictValidUntil"] = json!((NOW + secs + 600).to_string());
    let proof = (token, n, secs).abi_encode();
    proven(&q, &proof)
}

/// The same operation and proof under another request id.
fn renamed(q: &Value) -> Value {
    let mut other = q.clone();
    other["expiresAt"] = json!((NOW + 360).to_string());
    sign(&mut other);
    assert_ne!(decoded(&other).unwrap().id, decoded(q).unwrap().id);
    other
}

/// The size of a [`debit`]'s item.
fn one() -> usize {
    item_of(&debit(TOKEN, 0, 0)).len()
}

fn burns() -> World {
    case("mtxUnshield").1
}

/// `n` items of a [`debit`]'s size are the store's bound.
fn room(n: usize, more: &str) -> String {
    format!("keep_proofs_bytes = {}\n{more}", n * one())
}

const FULL: &str = "PROOF_STORE_FULL";

// ------------------------------------------------------------------ the answer and the key

/// Of every entry of a token that may carry the hash alone: the answer says the proof is kept, state names it by the record of its
/// landing, and the service sees it land there; the other tokens' answers say nothing and their items are the same, by the same route.
#[tokio::test]
async fn every_landing_is_named_by_its_record() {
    let mut left = 0;
    for entry in served() {
        let (q, w) = case(entry);
        let plain = Lean::new(case(entry).1, all_valid(), &SERVED);
        let answer = plain.answer(&q).await.unwrap();
        assert!(answer.get("kept").is_none() && answer.get("keptReason").is_none());
        assert_eq!(kept(&plain.dir, HELD).await, [], "{entry}");

        let d = Door::new(w, "keep_proofs_secs = 86400");
        let got = d.ask(&q).await.unwrap();
        assert_verdict(&got, &q);
        if [DISCLOSE, DISCLOSE_2].contains(&entry) {
            assert_eq!(said(&got), Err("PROOFS_NOT_KEPT".into()), "{entry}");
            assert_eq!(d.hand(&q, "").await, Err("422 OP_NOT_SERVED".into()));
            continue;
        }
        left += 1;
        assert_eq!(said(&got), Ok(()), "{entry}");
        let item = d.item(&q).await.expect(entry);
        plain.svc.settled().await;
        let by = (&TOKEN, &record_key(&q), &hash_of(&q));
        let same = plain.svc.kept_proof(by.0, by.1, by.2).await;
        assert_eq!(same.as_ref(), Some(&item), "{entry}");
        if entry != "mtxPoolLink" {
            assert_eq!(item, item_of(&q), "{entry}");
        }
        assert_eq!(d.item(&proven(&q, b"no such")).await, None);

        // no record stands; then one of another proof; then its own
        let landed =
            "SELECT CAST(coalesce(landed, '-') AS BLOB), CAST(gone AS BLOB) FROM held_proofs";
        for (secs, hash, want) in [
            (0, None, "-".into()),
            (60, Some(B256::repeat_byte(9)), "-".into()),
            (120, Some(hash_of(&q)), (NOW + 120).to_string()),
        ] {
            if let Some(hash) = hash {
                landing(&mut d.l.world(), &q, hash);
            }
            d.after(secs);
            d.l.svc.landings().await.unwrap();
            let row = kept(&d.l.dir, landed).await;
            assert_eq!(row, [(want.into_bytes(), b"0".to_vec())], "{entry}");
        }
        // handed over, it is there
        assert_eq!(d.hand(&q, "").await, Ok(()), "{entry}");
    }
    assert!(left >= 7 && left == served().count() - 2);
}

/// The record of `q`'s landing names `hash`.
fn landing(w: &mut World, q: &Value, hash: B256) {
    let st = bytes(&q["statement"]);
    match q["op"]["entry"].as_str().unwrap() {
        #[cfg(not(feature = "set-n2816-kmax65536"))]
        e if e.starts_with("mtxPool") && e != pool::HIDDEN => {
            if e == pool::COMPLETE {
                w.deposits.entry(17).or_default().proofHash = hash;
                return;
            }
            let k = pool::nf(q);
            match e {
                pool::STEP_B | pool::PAY_TAX => w.steps.entry(k).or_default().proofHash = hash,
                pool::STEP_B_2 | pool::PAY_TAX_2 => {
                    w.second_steps.entry(k).or_default().stepA.proofHash = hash
                }
                pool::LINK => w.links.entry(k).or_default().proofHash = hash,
                _ => w.spends.entry(k).or_default().proofHash = hash,
            }
        }
        _ => {
            let at = (
                st_word(&st, 5),
                U256::from_be_bytes(st_word(&st, 11).0).to(),
            );
            w.debits.insert(at, hash);
        }
    }
}

/// A store that does not take the item is no verdict, and nothing is signed; of a token whose proofs the chain carries it is no one's
/// fault.
#[tokio::test]
async fn no_verdict_is_signed_over_a_proof_the_store_did_not_take() {
    let d = Door::new(burns(), "");
    assert_eq!(d.kept(&debit(TOKEN, 0, 0)).await, Ok(()));
    let broken = "DROP TABLE held_proofs; CREATE TABLE held_proofs (x)";
    let mut file = store(&d.l.dir).await;
    sqlx::raw_sql(broken).execute(&mut file).await.unwrap();
    let signed = d.signed.load(SeqCst);
    let q = debit(TOKEN, 1, 0);
    assert_eq!(d.ask(&q).await, Err("VERIFIER_FAULT".into()));
    assert_eq!(d.signed.load(SeqCst), signed);
    d.l.world().carry = 0;
    assert!(d.ask(&debit(TOKEN, 2, 0)).await.is_ok());
    assert_eq!(d.signed.load(SeqCst), signed + 1);
}

/// The older route holds the proof by the same rule, before its verdict is signed, until that verdict ends, and its answer's last fields
/// say so; of a token whose proofs the chain carries the answer is the two fields it always was. Under both policies.
#[tokio::test]
async fn the_older_route_holds_the_proof_too() {
    for config in [with(""), strict_config()] {
        let door = |more: &str| {
            let w = World {
                nodes: 3,
                ..burns()
            };
            let config = config.replace("[releases]", &format!("{more}\n[releases]"));
            Door::at(w, &config)
        };
        let d = door(&room(1, ALL_ROOM));
        let q = debit(TOKEN, 0, 0);
        let (status, text) = d.old(&q).await;
        assert_eq!(status, 200, "{text}");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert!(text.ends_with(r#"},"kept":true}"#), "{text}");
        assert_eq!(said(&v), Ok(()));
        assert_eq!(d.item(&q).await, Some(item_of(&q)));
        let until = "SELECT CAST(until AS BLOB), x'' FROM held_proofs";
        let until = kept(&d.l.dir, until).await.remove(0).0;
        let valid = v["pqzVerdict"]["validUntil"].to_string();
        assert_eq!(until, valid.as_bytes());
        // no room: signed, and said
        let next = debit(TOKEN, 1, 0);
        let (status, text) = d.old(&next).await;
        let end = r#"},"kept":false,"keptReason":"PROOF_STORE_FULL"}"#;
        assert!(status == 200 && text.ends_with(end), "{text}");
        assert_eq!((d.item(&next).await, d.signed.load(SeqCst)), (None, 2));
        // the chain carries them
        d.l.world().carry = 0;
        let (status, text) = d.old(&next).await;
        let v: Value = serde_json::from_str(&text).unwrap();
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(|k| &k[..]).collect();
        assert_eq!((status, keys), (200, vec!["pqzVerdict", "pqzVerdictSig"]));
        assert_eq!(d.held().await.len(), 1);

        // a proof that is not accepted is not kept
        let d = door(ALL_ROOM);
        let (status, text) = d.old(&proven(&q, &BAD)).await;
        assert_eq!((status, error(&text)), (422, json!("VERDICT_ZERO")));
        assert_eq!(d.held().await, []);

        let d = door("keep_proofs = false");
        let (status, text) = d.old(&q).await;
        let end = r#"},"kept":false,"keptReason":"PROOFS_NOT_KEPT"}"#;
        assert!(status == 200 && text.ends_with(end), "{text}");

        // a store that fails is no verdict
        let d = door("");
        assert_eq!(d.old(&q).await.0, 200);
        let broken = "DROP TABLE held_proofs; CREATE TABLE held_proofs (x)";
        let mut file = store(&d.l.dir).await;
        sqlx::raw_sql(broken).execute(&mut file).await.unwrap();
        let (status, text) = d.old(&next).await;
        assert_eq!((status, error(&text)), (503, json!("VERIFIER_FAULT")));
        assert_eq!(d.signed.load(SeqCst), 1);
    }
}

/// What a node answers for `pqzProofCarry` beside 0 and 1 is no answer.
#[tokio::test]
async fn an_unknown_way_to_carry_a_proof_is_refused() {
    let d = Door::new(burns(), "");
    d.l.world().carry = 2;
    let got = d.ask(&debit(TOKEN, 0, 0)).await;
    assert_eq!(got, Err("RPC_UNAVAILABLE".into()));
}

/// The operator's statement, and the settings that would make it a false one or none.
#[tokio::test]
async fn the_keeping_is_stated() {
    for (more, want) in [
        ("", r#"{"keepProofs":true,"keepProofsSecs":"0"}"#),
        (
            "keep_proofs_secs = 86400",
            r#"{"keepProofs":true,"keepProofsSecs":"86400"}"#,
        ),
        (
            "keep_proofs = false",
            r#"{"keepProofs":false,"keepProofsSecs":"0"}"#,
        ),
    ] {
        let d = Door::new(burns(), more);
        let (status, _, body) = d.get("/v1/pqz-keeping").await;
        assert_eq!(
            (status, String::from_utf8(body).unwrap().as_str()),
            (200, want)
        );
        assert_eq!(d.signed.load(SeqCst), 0);
    }
    for (bad, name) in [
        (
            "keep_proofs = false\nkeep_proofs_secs = 1",
            "keep_proofs_secs",
        ),
        (
            "keep_proofs_unlanded_share = 0.0",
            "keep_proofs_unlanded_share",
        ),
        (
            "keep_proofs_unlanded_share = nan",
            "keep_proofs_unlanded_share",
        ),
        ("keep_proofs_token_share = 1.5", "keep_proofs_token_share"),
    ] {
        let e = format!("{:#}", Config::parse(&with(bad)).unwrap_err());
        assert!(e.contains(name), "{e}");
    }
    let c = Config::parse(&with("")).unwrap();
    assert_eq!(c.keep_proofs_secs, 0);
    assert_eq!(c.keep_proofs_unlanded_share, 0.125);
    assert_eq!(c.keep_proofs_token_share, 0.25);
}

// ------------------------------------------------------------------ the room

/// A store without room, or that keeps none, stops no token: the verdict is signed, and says why its proof is not kept.
#[tokio::test]
async fn a_full_store_signs_and_says_so() {
    let d = Door::new(burns(), &room(1, ALL_ROOM));
    assert_eq!(d.kept(&debit(TOKEN, 0, 0)).await, Ok(()));
    let q = debit(TOKEN, 1, 0);
    let v = d.ask(&q).await.unwrap();
    assert_verdict(&v, &q);
    assert_eq!(said(&v), Err(FULL.into()));
    assert_eq!(d.item(&q).await, None);
    assert!(d.item(&debit(TOKEN, 0, 0)).await.is_some());
    // a proof that is there needs no room
    let mut again = debit(TOKEN, 0, 0);
    again["expiresAt"] = json!((NOW + 360).to_string());
    sign(&mut again);
    assert_eq!(d.kept(&again).await, Ok(()));

    let d = Door::new(burns(), "keep_proofs = false");
    let v = d.ask(&q).await.unwrap();
    assert_verdict(&v, &q);
    assert_eq!(said(&v), Err("PROOFS_NOT_KEPT".into()));
    assert_eq!(d.item(&q).await, None);
    assert_eq!(d.hand(&q, "").await, Err("PROOFS_NOT_KEPT".into()));
}

/// The share of the unlanded, an eighth: what has a verdict still valid is not pushed out, nor what landed within the time stated; what
/// did not land and no longer can goes first, and after the time a landed one.
#[tokio::test]
async fn a_flood_pushes_out_neither_the_unlanded_nor_the_landed() {
    let d = Door::new(
        burns(),
        &room(
            16,
            "keep_proofs_secs = 86400\nkeep_proofs_token_share = 1.0",
        ),
    );
    let q = |n, secs| debit(TOKEN, n, secs);
    let (honest, other) = (q(0, 0), q(1, 0));
    assert_eq!(d.kept(&honest).await, Ok(()));
    assert_eq!(d.kept(&other).await, Ok(()));
    for n in 2..6 {
        assert_eq!(d.kept(&q(n, 0)).await, Err(FULL.into()));
    }
    assert!(d.item(&honest).await.is_some());
    // one landed: its room among the unlanded is free
    d.land(&honest);
    d.l.svc.landings().await.unwrap();
    assert_eq!(d.kept(&q(6, 0)).await, Ok(()));
    assert_eq!(d.kept(&q(7, 0)).await, Err(FULL.into()));
    // the verdicts of the two that did not land end at 600: until a block after that they may
    for (secs, want) in [(600, Err(FULL.into())), (660, Ok(()))] {
        d.after(secs);
        d.l.svc.landings().await.unwrap();
        assert_eq!(d.kept(&q(secs, secs)).await, want, "{secs}");
    }
    assert_eq!(d.item(&other).await, None, "the first of those gone");
    assert!(d.item(&q(6, 0)).await.is_some(), "no more than it takes");
    // fifteen more land, one after another: with the first the store is full
    for n in 1..16 {
        let (secs, n) = (660 + 60 * n, 10 + n);
        d.after(secs);
        d.l.svc.landings().await.unwrap();
        assert_eq!(d.kept(&q(n, secs)).await, Ok(()), "{n}");
        d.land(&q(n, secs));
        d.l.svc.landings().await.unwrap();
    }
    assert_eq!(d.held().await.len(), 16);
    assert!(d.item(&honest).await.is_some());
    assert_eq!(d.kept(&q(30, 1_560)).await, Err(FULL.into()));
    d.after(DAY - 1);
    let more = q(31, DAY - 1);
    assert_eq!(d.kept(&more).await, Err(FULL.into()));
    assert!(d.item(&honest).await.is_some());
    d.after(DAY);
    assert_eq!(d.kept(&q(32, DAY)).await, Ok(()));
    assert_eq!(d.item(&honest).await, None, "its time is over");
}

/// The share of a token, a quarter: a full one takes none of another's room, and the fifth token finds the store full and is signed for.
#[tokio::test]
async fn one_tokens_landings_leave_the_others_their_room() {
    let tokens: Vec<Address> = (0..5u8).map(|n| Address::repeat_byte(0x70 + n)).collect();
    let mut w = burns();
    w.twins = tokens.iter().copied().collect();
    let share = "keep_proofs_secs = 86400\nkeep_proofs_unlanded_share = 1.0";
    let d = Door::new(w, &room(16, share));
    for token in &tokens[..4] {
        for n in 0..4 {
            assert_eq!(d.kept(&debit(*token, n, 0)).await, Ok(()), "{token} {n}");
        }
        assert_eq!(d.kept(&debit(*token, 4, 0)).await, Err(FULL.into()));
    }
    let q = debit(tokens[4], 0, 0);
    assert_eq!(d.kept(&q).await, Err(FULL.into()));
    assert_eq!(d.held().await.len(), 16);
}

/// The proofs the chain carries make room for the others, their oldest first, and take none of them.
#[tokio::test]
async fn a_proof_on_the_chain_makes_room_and_takes_none() {
    let d = Door::new(burns(), &room(3, ALL_ROOM));
    let of = |n| debit(TOKEN, n, 0);
    let plain = |on: bool| d.l.world().carry = u8::from(!on);
    plain(true);
    for n in 0..3 {
        d.ask(&of(n)).await.unwrap();
        d.l.svc.settled().await;
    }
    plain(false);
    assert_eq!(d.kept(&of(3)).await, Ok(()));
    assert_eq!(d.item(&of(0)).await, None);
    assert!(d.item(&of(1)).await.is_some() && d.item(&of(2)).await.is_some());
    plain(true);
    for n in 4..8 {
        d.ask(&of(n)).await.unwrap();
        d.l.svc.settled().await;
    }
    assert_eq!(kept(&d.l.dir, PROOFS).await.len(), 2);
    assert!(d.item(&of(3)).await.is_some());
    plain(false);
    for n in 8..10 {
        assert_eq!(d.kept(&of(n)).await, Ok(()));
    }
    assert_eq!(d.kept(&of(10)).await, Err(FULL.into()));
    assert_eq!(kept(&d.l.dir, PROOFS).await, []);
}

/// With no time stated none is held: the newest takes the room of the oldest, and state is not read for it.
#[tokio::test]
async fn with_no_time_stated_nothing_is_held() {
    let more = "keep_proofs_unlanded_share = 1.0\nkeep_proofs_token_share = 1.0";
    let d = Door::new(burns(), &room(2, more));
    for n in 0..4 {
        assert_eq!(d.kept(&debit(TOKEN, n, 0)).await, Ok(()));
    }
    let there = |n| {
        let d = &d;
        async move { d.item(&debit(TOKEN, n, 0)).await.is_some() }
    };
    assert_eq!(
        [
            there(0).await,
            there(1).await,
            there(2).await,
            there(3).await
        ],
        [false, false, true, true]
    );
    let asked = d.l.asked();
    d.l.svc.landings().await.unwrap();
    assert_eq!(d.l.asked(), asked);
}

/// A node that does not answer, or answers with another refusal, says nothing of an item; the next is asked.
#[tokio::test]
async fn a_failed_read_of_state_ends_no_item() {
    let d = Door::new(burns(), ALL_ROOM);
    let q = debit(TOKEN, 0, 0);
    d.kept(&q).await.unwrap();
    d.after(601);
    let view = T::pqzDebitRecordCall::SELECTOR;
    d.l.world().reverts.insert(view, vec![0]);
    d.l.world().revert_data = hex!("deadbeef").to_vec();
    assert!(d.l.svc.landings().await.is_err());
    let gone = "SELECT CAST(gone AS BLOB), x'' FROM held_proofs";
    assert_eq!(kept(&d.l.dir, gone).await[0].0, b"0");
    d.l.world().nodes = 2;
    // not within the minute
    let asked = d.l.asked();
    d.l.svc.landings().await.unwrap();
    assert_eq!(d.l.asked(), asked);
    d.after(661);
    d.l.svc.landings().await.unwrap();
    assert_eq!(kept(&d.l.dir, gone).await[0].0, b"1");
    // it is served as long as its room is not taken, and another verdict over it holds it again
    assert!(d.item(&q).await.is_some());
    let mut again = debit(TOKEN, 0, 661);
    again["proof"] = q["proof"].clone();
    sign(&mut again);
    d.l.world().reverts.clear();
    d.kept(&again).await.unwrap();
    assert_eq!(kept(&d.l.dir, gone).await[0].0, b"0");
}

/// The final block is the tag's, or so many behind the head, by the operator's setting, for every read of it and under both policies. A
/// tag that gives none is a fault that names the setting: the depth does not stand in for it, nor the tag for the depth.
#[tokio::test]
async fn the_final_block_is_by_the_setting() {
    const DEPTH_1: &str = "finality = { mode = \"depth\", depth = 1 }";
    const DEPTH_7: &str = "finality = { mode = \"depth\", depth = 7 }";
    const TAG: &str = "finality = { mode = \"tag\" }";
    let none = Some(Err("no block finalized"));
    // the heads are 100, 101 and 102: one node's first, a majority's second highest
    for (config, head, fault) in [
        (with(""), 100, "RPC_UNAVAILABLE"),
        (strict_config(), 101, "RPC_NO_MAJORITY"),
    ] {
        for (setting, tag, behind) in [
            ("", None, Some(10)),
            (TAG, None, Some(10)),
            ("", none, None),
            (TAG, none, None),
            (TAG, Some(Ok(0)), None),
            (DEPTH_1, none, Some(1)),
            (DEPTH_7, Some(Ok(95)), Some(7)),
        ] {
            let w = World {
                nodes: 3,
                tag,
                ..burns()
            };
            let more = format!("{ALL_ROOM}\n{setting}\n[releases]");
            let d = Door::at(w, &config.replace("[releases]", &more));
            let q = debit(TOKEN, 0, 0);
            d.kept(&q).await.unwrap();
            d.land(&q);
            d.l.world().seen.clear();
            let landings = d.l.svc.landings().await;
            let handed = d.l.svc.hand_over(&decoded(&q).unwrap(), None).await;
            let Some(behind) = behind else {
                let e = format!("{:#}", landings.unwrap_err());
                assert!(e.contains(fault) && e.contains("finality"), "{e}");
                let e = handed.unwrap_err();
                assert_eq!(e.error, fault);
                assert!(e.detail.contains("finality"), "{}", e.detail);
                assert_eq!(d.l.world().seen, [], "{setting}");
                continue;
            };
            landings.unwrap();
            handed.unwrap();
            let landed = "SELECT CAST(landed AS BLOB), x'' FROM held_proofs";
            let landed = kept(&d.l.dir, landed).await;
            assert_eq!(landed[0].0, NOW.to_string().as_bytes());
            let blocks: HashSet<u64> = d.l.world().seen.iter().map(|s| s.1).collect();
            assert_eq!(blocks, HashSet::from([head - behind]), "{setting}");
            // the block a client names is held against the same one
            d.drop_held().await;
            let other = renamed(&q);
            let over = format!("?block={}", head - behind + 1);
            let refused = Err("422 STATEMENT_BLOCK".into());
            assert_eq!(d.hand(&other, &over).await, refused, "{setting}");
            let at = format!("?block={}", head - behind);
            assert_eq!(d.hand(&other, &at).await, Ok(()), "{setting}");
        }
    }
    for bad in [
        "{ mode = \"depth\" }",
        "{ mode = \"depth\", depth = 0 }",
        "{ mode = \"depth\", depth = -1 }",
        "{ mode = \"tag\", depth = 1 }",
        "{ mode = \"head\" }",
        "{ depth = 1 }",
        "\"tag\"",
    ] {
        let e = Config::parse(&with(&format!("finality = {bad}")));
        let e = format!("{:#}", e.unwrap_err());
        assert!(e.contains("finality"), "{bad}: {e}");
    }
}

/// Each hour the log says how full the shares are, and warns from 80 %.
#[tokio::test]
async fn the_log_says_each_hour_how_full_the_shares_are() {
    let of = |bytes, share| ShareUse {
        what: "x".into(),
        bytes,
        share,
    };
    assert!(of(80, 100).nearly_full() && !of(79, 100).nearly_full());
    let d = Door::new(burns(), &room(5, ALL_ROOM));
    for n in 0..3 {
        d.kept(&debit(TOKEN, n, 0)).await.unwrap();
    }
    let run = || async {
        let keep = d.l.svc.keep_proofs(Duration::from_millis(1));
        let _ = tokio::time::timeout(Duration::from_millis(300), keep).await;
    };
    let lines = |log: &str, level: &str, what: &str| {
        let of = log
            .lines()
            .filter(|l| l.contains(level) && l.contains(what));
        of.count()
    };
    let what = [
        "all kept proofs".to_owned(),
        "unlanded".into(),
        format!("token {TOKEN}"),
    ];
    let ((), log) = logged(run()).await;
    for w in &what {
        assert_eq!(
            (lines(&log, "INFO", w), lines(&log, "WARN", w)),
            (1, 0),
            "{w}: {log}"
        );
    }
    d.kept(&debit(TOKEN, 3, 0)).await.unwrap();
    let hour = async {
        tokio::time::sleep(Duration::from_millis(150)).await;
        d.l.now.store(NOW + 3_600, SeqCst);
    };
    let (_, log) = logged(async { tokio::join!(run(), hour) }).await;
    for w in &what {
        assert_eq!(
            (lines(&log, "INFO", w), lines(&log, "WARN", w)),
            (0, 2),
            "{w}: {log}"
        );
    }
    let bytes = 4 * one() as u64;
    assert!(log.contains(&bytes.to_string()));
}

// ------------------------------------------------------------------ the second hand-over

/// With the record of the request it costs one hash, one read and no check: taken once its hash stands in state, in either encoding,
/// whoever signed it; the same proof with other arguments never, since their statement is another, and that closes nothing.
#[tokio::test]
async fn a_proof_checked_here_is_taken_after_its_landing_with_its_own_arguments() {
    let d = Door::new(burns(), ALL_ROOM);
    let q = debit(TOKEN, 0, 0);
    d.kept(&q).await.unwrap();
    d.drop_held().await;
    let checked = d.checked();
    let none = || Err("422 PROOF_NOT_LANDED".into());
    assert_eq!(d.hand(&q, "").await, none());
    d.land(&debit(TOKEN, 0, 7));
    assert_eq!(d.hand(&q, "").await, none(), "another proof landed");
    d.land(&q);
    let mut wrong = q.clone();
    wrong["op"]["amount"] = json!("6");
    d.l.world().statement = bytes(&debit(TOKEN, 9, 0)["statement"]);
    for (block, want) in [("", "STATEMENT_BLOCK"), ("?block=80", "STATEMENT_MISMATCH")] {
        for _ in 0..10 {
            let got = d.hand(&wrong, block).await;
            assert_eq!(got, Err(format!("422 {want}")));
        }
    }
    assert_eq!(d.held().await, []);
    let mut unsigned = q.clone();
    unsigned["pqzAuth"]["signature"] = json!("0x01");
    assert_eq!(d.hand(&unsigned, "").await, Ok(()));
    assert_eq!(d.item(&q).await, Some(item_of(&q)));
    d.drop_held().await;
    let abi = decoded(&q).unwrap().abi();
    assert_eq!(d.hand_in(ABI, abi, "").await, Ok(()));
    assert_eq!(d.checked(), checked);
    // kept, it is not replaced: not even by the same proof with other arguments
    let held = d.held().await;
    assert_eq!(d.hand(&wrong, "").await, Ok(()));
    assert_eq!(d.held().await, held);
    assert_eq!(d.item(&q).await, Some(item_of(&q)));
}

/// The same operation under another request id is another request: this signer holds no record of it, and takes it by a block.
#[tokio::test]
async fn the_same_arguments_under_another_id_are_taken_at_a_block() {
    let d = Door::new(burns(), ALL_ROOM);
    let q = debit(TOKEN, 0, 0);
    d.kept(&q).await.unwrap();
    d.drop_held().await;
    d.land(&q);
    let other = renamed(&q);
    let none = Err("422 STATEMENT_BLOCK".into());
    assert_eq!(d.hand(&other, "").await, none);
    assert_eq!(d.hand(&other, "?block=80").await, Ok(()));
    assert_eq!(d.item(&q).await, Some(item_of(&q)));
}

/// A kept item handed over is known to have landed from then on.
#[tokio::test]
async fn a_hand_over_notes_the_landing() {
    let d = Door::new(burns(), &room(2, "keep_proofs_secs = 86400\nkeep_proofs_unlanded_share = 0.5\nkeep_proofs_token_share = 1.0"));
    let q = debit(TOKEN, 0, 0);
    d.kept(&q).await.unwrap();
    assert_eq!(d.kept(&debit(TOKEN, 1, 0)).await, Err(FULL.into()));
    d.land(&q);
    assert_eq!(d.hand(&q, "").await, Ok(()));
    assert_eq!(d.kept(&debit(TOKEN, 2, 0)).await, Ok(()));
}

/// Without a record the proof is checked against the statement its arguments had at the block named; the block is one the nodes hold, not
/// after the final one; four proofs of an hour may fail. Only a proof that was checked is one of them: a block not taken and another
/// statement cost reads alone, and what bounds them is the rate of their address, `rate_per_minute`, as on every route.
#[tokio::test]
async fn a_proof_unknown_here_is_checked_at_the_block_named() {
    let q = debit(TOKEN, 0, 0);
    let fresh = |w: World| {
        let d = Door::new(w, ALL_ROOM);
        d.l.world().statement = bytes(&q["statement"]);
        d.land(&q);
        d
    };
    let d = fresh(burns());
    d.l.world().oldest = 50;
    let refused = |s: &str| Err::<(), String>(s.into());
    // the final block is ten behind the head, 100
    for block in ["", "?block=91", "?block=49", "?block=18446744073709551615"] {
        for _ in 0..5 {
            assert_eq!(
                d.hand(&q, block).await,
                refused("422 STATEMENT_BLOCK"),
                "{block}"
            );
        }
    }
    for bad in [
        "?block=x",
        "?block=+80",
        "?block=",
        "?blocks=80",
        "?block=80&x=1",
    ] {
        assert_eq!(d.hand(&q, bad).await, refused("400 BAD_REQUEST"), "{bad}");
    }
    assert_eq!(d.checked(), 0);
    d.l.world().seen.clear();
    assert_eq!(d.hand(&q, "?block=80").await, Ok(()));
    let blocks: HashSet<u64> = d.l.world().seen.iter().map(|s| s.1).collect();
    assert_eq!(blocks, HashSet::from([80, 90]));
    assert_eq!((d.checked(), d.item(&q).await), (1, Some(item_of(&q))));
    assert_eq!(d.signed.load(SeqCst), 0);

    // the block's statement is another
    let d = fresh(burns());
    let mine = std::mem::replace(
        &mut d.l.world().statement,
        bytes(&debit(TOKEN, 9, 0)["statement"]),
    );
    for _ in 0..10 {
        let got = d.hand(&q, "?block=80").await;
        assert_eq!(got, refused("422 STATEMENT_MISMATCH"));
    }
    assert_eq!(d.checked(), 0);
    d.l.world().statement = mine;
    // nor is a proof that verifies one of them
    for _ in 0..5 {
        assert_eq!(d.hand(&q, "?block=80").await, Ok(()));
        d.drop_held().await;
    }
    let slow = with(ALL_ROOM).replace("rate_per_minute = 1000", "rate_per_minute = 6");
    let d = Door::at(burns(), &slow);
    d.land(&q);
    d.l.world().statement = bytes(&debit(TOKEN, 9, 0)["statement"]);
    for _ in 0..6 {
        let got = d.hand(&q, "?block=80").await;
        assert_eq!(got, refused("422 STATEMENT_MISMATCH"));
    }
    let got = d.hand(&q, "?block=80").await;
    assert_eq!(got, refused("429 RATE_LIMITED"));

    // the proof is none of this statement
    let d = fresh(burns());
    let bad = proven(&q, &[1, 2, 3].into_iter().chain(BAD).collect::<Vec<u8>>());
    d.land(&bad);
    for _ in 0..4 {
        assert_eq!(d.hand(&bad, "?block=80").await, refused("422 VERDICT_ZERO"));
    }
    for (secs, want) in [
        (0, "429 HAND_OVER_LIMITED"),
        (3_599, "429 HAND_OVER_LIMITED"),
        (3_600, "422 VERDICT_ZERO"),
    ] {
        d.after(secs);
        let got = d.hand(&bad, "?block=80").await;
        assert_eq!(got, refused(want), "{secs}");
    }
    assert_eq!(d.held().await, []);
}

/// What is not the token's or not this signer's to keep is not taken, and no proof is checked for it.
#[tokio::test]
async fn only_its_own_tokens_proofs_are_taken() {
    type Change = fn(&mut World);
    let changes: [(Change, &str); 4] = [
        (|w| w.verifier = C, "NOT_THIS_VERIFIER"),
        (|w| w.carry = 0, "PROOF_ON_CHAIN"),
        (|w| w.release = ROGUE, "UNKNOWN_RELEASE"),
        (|w| w.named.0 = ROGUE, "FOREIGN_REGISTRY"),
    ];
    let q = debit(TOKEN, 0, 0);
    for (change, want) in changes {
        let d = Door::new(burns(), ALL_ROOM);
        d.l.world().statement = bytes(&q["statement"]);
        d.land(&q);
        change(&mut d.l.world());
        let got = d.hand(&q, "?block=80").await;
        assert_eq!(got, Err(format!("422 {want}")));
        assert_eq!((d.checked(), d.held().await.len()), (0, 0), "{want}");
    }
    // of a token whose proofs the chain carries, one it gave a verdict over neither
    let d = Door::new(burns(), ALL_ROOM);
    d.l.world().carry = 0;
    d.ask(&q).await.unwrap();
    d.land(&q);
    let got = d.hand(&q, "?block=80").await;
    assert_eq!(got, Err("422 PROOF_ON_CHAIN".into()));
    assert_eq!(d.held().await, []);
}

/// A flood of proofs whose hash state does not name causes no check and uses up no try; a full store checks nothing either.
#[tokio::test]
async fn a_flood_of_wrong_hashes_causes_no_check() {
    let d = Door::new(burns(), &room(1, ALL_ROOM));
    let q = debit(TOKEN, 0, 0);
    d.l.world().statement = bytes(&q["statement"]);
    d.land(&q);
    for n in 0..50u8 {
        let got = d.hand(&proven(&q, &[n; 32]), "?block=80").await;
        assert_eq!(got, Err("422 PROOF_NOT_LANDED".into()));
    }
    assert_eq!(d.checked(), 0);
    assert_eq!(d.hand(&q, "?block=80").await, Ok(()));
    assert_eq!(d.checked(), 1);
    let next = debit(TOKEN, 1, 0);
    d.land(&next);
    assert_eq!(d.hand(&next, "?block=80").await, Err(FULL.into()));
    assert_eq!(d.checked(), 1);
}

/// The sizes are looked at before the chain is: a body over a request's bound, a proof over its relation's.
#[tokio::test]
async fn a_hand_over_too_large_reads_no_chain() {
    let d = Door::new(burns(), ALL_ROOM);
    let q = debit(TOKEN, 0, 0);
    let asked = d.l.asked();
    let limit = body_limit(Encoding::Json, SIG_MAX_LEAST);
    let got = d.hand_in(JSON, vec![b' '; limit + 1], "").await;
    assert_eq!(got, Err("413 BODY_TOO_LARGE".into()));
    let mut over = q.clone();
    over["proof"] = json!(hx(&vec![1; stmt::MAX_PROOF_PQZL + 1]));
    assert_eq!(d.hand(&over, "").await, Err("422 PROOF_TOO_LARGE".into()));
    let mut short = q.clone();
    short["statement"] = json!(hx(&bytes(&q["statement"])[32..]));
    assert_eq!(d.hand(&short, "").await, Err("422 STATEMENT_LENGTH".into()));
    let mut chain = q.clone();
    chain["chainId"] = json!(1);
    assert_eq!(d.hand(&chain, "").await, Err("422 CHAIN_MISMATCH".into()));
    assert_eq!(d.l.asked(), asked);
    over["proof"] = json!(hx(&vec![1; stmt::MAX_PROOF_PQZL]));
    assert_eq!(d.hand(&over, "").await, Err("422 PROOF_NOT_LANDED".into()));
}

/// Under `strict_majority` the same, each read agreed by two of the three nodes.
#[tokio::test]
async fn under_majority_a_landing_is_what_most_nodes_say() {
    let config = strict_config().replace("[releases]", &format!("{ALL_ROOM}\n[releases]"));
    let w = World {
        nodes: 3,
        ..burns()
    };
    let d = Door::at(w, &config);
    let q = debit(TOKEN, 0, 0);
    d.kept(&q).await.unwrap();
    d.land(&q);
    d.l.svc.landings().await.unwrap();
    let landed = "SELECT CAST(landed AS BLOB), x'' FROM held_proofs";
    assert_eq!(
        kept(&d.l.dir, landed).await[0].0,
        NOW.to_string().as_bytes()
    );
    let blocks: HashSet<u64> = d.l.world().seen.iter().map(|s| s.1).collect();
    assert!(
        blocks.contains(&91),
        "the second highest final block: {blocks:?}"
    );
    d.drop_held().await;
    // without a record of the request
    let other = renamed(&q);
    assert_eq!(
        d.hand(&other, "?block=92").await,
        Err("422 STATEMENT_BLOCK".into())
    );
    assert_eq!(d.hand(&other, "?block=80").await, Ok(()));
}
