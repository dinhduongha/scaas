// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L4 Tasks 22 to 24: §20's pins. Every answer is a `lean` row of `pqz/verdict_wire.json` with the values a test varies; the
//! members' signatures are real ones, over the verdict the client expects. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
#[allow(clippy::duplicate_mod)]
#[path = "../../../tests/common/fake_chain.rs"]
mod fake_chain;
use fake_chain::fake_verifier::{lean, lean_refusal, same_form};

use super::super::price::{Encoding, Worst};
use super::*;
use scaas_rpc::verify::{StoreFuture, StoreReply};
use scaas_rpc::{Class, Endpoint, NodeList, Policy};
use scaas_ua::ua_portable::MsigMember;
use scaas_ua::wallet::{msig_slot_sig_current, Slot, Wallet};
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const UID: W = [0xC1; 32];
const TOKEN: [u8; 20] = [0x11; 20];
const DOMAIN: PqzPoolDomain = PqzPoolDomain {
    contract: TOKEN,
    chain_id: 22779,
    chain_uid: UID,
};
const REG: scaas_ua::Domain = scaas_ua::Domain {
    generation: 1,
    chain_id: 22779,
    registry: [0x22; 20],
    chain_uid: UID,
};
/// 12:00:00 of the day the pins are stated in.
const NOON: u64 = 1_800_000_000;

fn at(h: u64, m: u64, s: u64) -> u64 {
    NOON + (h - 12) * 3_600 + m * 60 + s
}

/// A verifier `msig` of an `mldsa65` key per weight, at `version`.
struct Quorum {
    _w: Wallet,
    keys: Vec<Box<dyn scaas_ua::wallet::Signer>>,
    first: Vec<u8>,
    version: u64,
    side: Side,
}

impl Quorum {
    fn new(threshold: u16, weights: &[u16], version: u64, accepted: u16) -> Quorum {
        let phrase = "legal winner thank year wave sausage worth useful legal winner thank yellow";
        let w = Wallet::from_mnemonic(phrase, "").unwrap();
        let mut m: Vec<(W, Vec<u8>, Box<dyn scaas_ua::wallet::Signer>)> = (0..weights.len() as u32)
            .map(|i| {
                let k = w.ua_key(0x0131, i, 0).unwrap();
                let d = k.key_data();
                let id = scaas_ua::derive_ua(0x0131, &d, false).unwrap();
                (id, d, Box::new(k) as Box<dyn scaas_ua::wallet::Signer>)
            })
            .collect();
        m.sort_by_key(|x| x.0);
        let member = |(x, weight): (&(W, Vec<u8>, _), &u16)| MsigMember {
            kind: 0x0131,
            id: x.0,
            weight: *weight,
        };
        let members: Vec<_> = m.iter().zip(weights).map(member).collect();
        let first = MsigStructure {
            threshold,
            members: members.clone(),
        }
        .key_data();
        let ua = scaas_ua::derive_ua(MSIG, &first, false).unwrap();
        let mut bits = [0u8; 32];
        bits[30..].copy_from_slice(&accepted.to_be_bytes());
        let rec = |kind: u16, key: &[u8], current: Value, version: u64, active: W| {
            let v = json!({"kind": kind, "key_data": key, "current": current, "version": version, "at": {}, "active": active});
            serde_json::from_value(v).unwrap()
        };
        let now = if version == 0 {
            Value::Null
        } else {
            json!((first.clone(), vec![0xffu8; 32]))
        };
        let mut recs = vec![(ua, rec(MSIG, &first, now, version, bits))];
        recs.extend(
            m.iter()
                .map(|x| (x.0, rec(0x0131, &x.1, Value::Null, 0, [0; 32]))),
        );
        let slots = members
            .iter()
            .zip(0u16..)
            .filter(|(_, i)| accepted >> i & 1 == 1);
        let slots = slots.map(|(x, index)| Signer {
            index,
            ua: x.id,
            kind: x.kind,
            weight: u64::from(x.weight),
        });
        let verifier = Verifier::Msig {
            version,
            threshold: u64::from(threshold),
            slots: slots.collect(),
        };
        let side = Side {
            ua,
            epoch: 7,
            psid: [0x9c; 32],
            pool_psid: [0x1a; 32],
            tax_psid: None,
            pool_tax_psid: None,
            verifier,
            recs: Recs::of_list(recs),
        };
        Quorum {
            _w: w,
            keys: m.into_iter().map(|x| x.2).collect(),
            first,
            version,
            side,
        }
    }

    fn sign(&self, i: usize, v: &Verdict) -> Vec<u8> {
        self.sign_on(i, &v.digest(&UID).unwrap(), &REG)
    }

    fn sign_on(&self, i: usize, digest: &W, on: &scaas_ua::Domain) -> Vec<u8> {
        let slot = Slot::Member {
            index: i as u16,
            key: &*self.keys[i],
        };
        let read = |id: W, v: Option<u64>| {
            let now = (self.first.clone(), [0xff; 32], self.version);
            (self.version > 0 && id == self.side.ua && v.is_none_or(|v| v == self.version))
                .then_some(now)
        };
        let purpose = scaas_ua::purpose_tag("pqz-verdict").unwrap();
        msig_slot_sig_current(
            &self.first,
            &read,
            &|_| None,
            &purpose,
            digest,
            Some(on),
            None,
            &slot,
        )
        .unwrap()
        .sig
    }

    fn on(&self) -> On<'_> {
        On {
            domain: &DOMAIN,
            registry: &REG,
            side: &self.side,
        }
    }

    fn admission(&self, of: &[u16]) -> Admission {
        Admission {
            signers: of.iter().map(|i| (*i, Encoding::Json)).collect(),
            worst: Worst::default(),
        }
    }

    fn life(&self, t: Times) -> Life {
        let all: Vec<u16> = self
            .side
            .verifier
            .signers()
            .iter()
            .map(|s| s.index)
            .collect();
        self.life_of(t, &all)
    }

    fn life_of(&self, t: Times, counted: &[u16]) -> Life {
        let sig = UASig {
            signature: vec![0x77; 65],
            ..UASig::default()
        };
        Life::new(
            &about(),
            &self.side,
            t,
            ("requestSig", &sig),
            &self.admission(counted),
        )
        .unwrap()
    }

    /// One round of `life`; the chain is asked of a single key's verdict alone, so a quorum's has none.
    async fn round(&self, life: &mut Life, p: &Paths, head: u64) -> Vec<(W, Action)> {
        let sdk = on_chain(&fake_chain::fake()).await;
        let out = life.round(&self.on(), (&sdk, "local"), p, head).await;
        life.put(&self.on(), (&sdk, "local"), p).await;
        out
    }

    /// `life` with slot `i`'s part held.
    fn with(&self, life: &mut Life, of: &[usize]) {
        for i in of {
            life.parts.push((*i as u16, self.sign(*i, &life.expected)));
        }
    }
}

/// A quorum of three `mldsa65` members, two of them enough, as the verifier of another suite's token, each member with a mailbox.
#[cfg_attr(not(feature = "vectors"), allow(dead_code))]
pub(in super::super) struct Board {
    q: Quorum,
    on: scaas_ua::Domain,
    pool_psid: W,
    pub(in super::super) asked: Mutex<Vec<Value>>,
    /// how many of its members answer
    pub(in super::super) answer: std::sync::atomic::AtomicUsize,
}

#[cfg_attr(not(feature = "vectors"), allow(dead_code))]
impl Board {
    pub(in super::super) fn new(on: scaas_ua::Domain, pool_psid: W) -> Arc<Board> {
        Arc::new(Board {
            q: Quorum::new(2, &[1, 1, 1], 0, 0b111),
            on,
            pool_psid,
            asked: Mutex::default(),
            answer: Default::default(),
        })
    }
    pub(in super::super) fn ua(&self) -> W {
        self.q.side.ua
    }
    /// What the registry answers of it.
    pub(in super::super) fn records(&self) -> Vec<(String, String, String)> {
        use alloy::primitives::{Bytes, B256};
        use alloy::sol_types::SolValue;
        let sel = |s: &str| fake_chain::keccak_hex(s.as_bytes())[..10].to_owned();
        let of = |name: &str, id: &W| format!("{}{}", sel(name), &hex(id)[2..]);
        let reg = hex(&self.on.registry);
        let ua = self.ua();
        let mut all = vec![(ua, MSIG, self.q.first.clone())];
        for i in 0..self.q.keys.len() as u32 {
            let k = self.q._w.ua_key(0x0131, i, 0).unwrap();
            all.push((k.ua().unwrap(), 0x0131, k.key_data()));
        }
        let mut out: Vec<_> = all
            .into_iter()
            .map(|(id, kind, key)| {
                let r = (kind, Bytes::from(key)).abi_encode_params();
                (reg.clone(), of("registrationOf(bytes32)", &id), hex(&r))
            })
            .collect();
        let on = B256::with_last_byte(0b111);
        let st = hex(&(0u64, on, on).abi_encode());
        out.push((reg, of("msigStateOf(bytes32)", &ua), st));
        out
    }
    /// The one way to it: each member's own mailbox.
    pub(in super::super) fn configure(self: &Arc<Board>, sdk: &Sdk) {
        let mut lean = super::super::ask::Lean::default();
        for (i, s) in self.q.side.verifier.signers().iter().enumerate() {
            let own: Arc<dyn VerifyStore> = Arc::new(Mailbox(i, self.clone()));
            lean.paths.stores.insert(s.ua, vec![("own".into(), own)]);
        }
        let mut l = sdk.lean.lock().unwrap();
        l.insert("local".into(), Arc::new(lean));
    }
}

/// The mailbox of a [`Board`]'s member.
#[cfg_attr(not(feature = "vectors"), allow(dead_code))]
struct Mailbox(usize, Arc<Board>);

impl VerifyStore for Mailbox {
    fn put_request<'a>(
        &'a self,
        row: &'a [u8],
        _: scaas_rpc::verify::Encoding,
    ) -> StoreFuture<'a, ()> {
        let row: Value = serde_json::from_slice(row).unwrap();
        assert_eq!(
            lean_refusal(&row["request"]),
            None,
            "{}",
            row["request"]["op"]
        );
        self.1.asked.lock().unwrap().push(row["request"].clone());
        Box::pin(async { Ok(()) })
    }
    fn results<'a>(&'a self, writer: &'a W, id: &'a W) -> StoreFuture<'a, StoreReply> {
        let Mailbox(i, b) = self;
        let asked = b.asked.lock().unwrap();
        let of = |r: &&Value| scaas_ua::facade::pqz_pool::pqz_request_id(r).unwrap() == *id;
        let r = asked.iter().find(of);
        let r = r.filter(|_| *i < b.answer.load(std::sync::atomic::Ordering::SeqCst));
        let part = |r: &Value| {
            let hash = |k: &str| {
                let x = crate::text::unhex(r[k].as_str().unwrap()).unwrap();
                hex(&scaas_ua::keccak256(&x))
            };
            let m = json!({"token": r["token"], "chainId": r["chainId"], "proofSystemId": hex(&b.pool_psid),
                "statementHash": hash("statement"), "proofHash": hash("proof"),
                "pqzVerifierEpoch": r["pqzVerifierEpoch"], "validUntil": r["verdictValidUntil"]});
            let token = crate::text::unhex(r["token"].as_str().unwrap()).unwrap();
            let token: [u8; 20] = token.try_into().unwrap();
            let (chain, uid) = (b.on.chain_id, &b.on.chain_uid);
            let d = scaas_ua::wallet::pqz_verdict_typed_data(&token, chain, uid, &m);
            let sig = b.q.sign_on(*i, &d.unwrap().digest().unwrap(), &b.on);
            let rows = lean()["answers"].as_array().unwrap().clone();
            let mut v: Value = serde_json::from_str(rows[2]["text"].as_str().unwrap()).unwrap();
            (v["requestId"], v["writer"], v["pqzVerdict"]) =
                (hex(id).into(), hex(writer).into(), m);
            v["part"]["index"] = (*i).into();
            v["part"]["sig"] = hex(&sig).into();
            json!({"v": 1, "requestId": v["requestId"], "writer": v["writer"], "expiresAt": "1800090000", "result": v})
        };
        let list: Vec<Value> = r.map(part).into_iter().collect();
        let body = json!(list).to_string().into_bytes();
        Box::pin(async { Ok(scaas_rpc::verify::whole(body)) })
    }
}

fn about() -> About {
    let digest = json!({"w0": "1", "w1": "2"});
    About {
        chain_id: 22779,
        token: TOKEN,
        entry: "mtxPoolDepositComplete",
        args: json!({"n": {"chainUid": hex(&UID), "token": hex(&TOKEN), "depositNo": "17", "leaf": digest,
            "validUntilBlock": "1000000"}}),
        named: Map::new(),
        statement: vec![0x5a; 64],
        proof: vec![0xb9; 64],
        subject: [0x21; 32],
    }
}

fn t(expires_at: u64, valid_until: u64) -> Times {
    Times {
        expires_at,
        valid_until,
    }
}

/// A `lean` answer row's text for `life` by `writer`: the row's form, this test's values.
fn answer(row: usize, life: &Life, writer: &W, index: u16, sig: &[u8]) -> String {
    let rows = lean()["answers"].as_array().unwrap().clone();
    let of: Value = serde_json::from_str(rows[row]["text"].as_str().unwrap()).unwrap();
    let mut v = of.clone();
    v["requestId"] = hex(&life.id).into();
    v["writer"] = hex(writer).into();
    if v.get("pqzVerdict").is_some() {
        v["pqzVerdict"] = life.expected.json();
    }
    if v.get("part").is_some() {
        v["part"]["index"] = index.into();
        v["part"]["sig"] = hex(sig).into();
    }
    assert!(same_form(&v, &of), "{v}");
    v.to_string()
}

fn refusal(life: &Life, writer: &W, code: &str) -> String {
    let mut v: Value = serde_json::from_str(&answer(3, life, writer, 0, &[])).unwrap();
    v["refusal"] = json!({"error": code, "code": code, "detail": "why"});
    v.to_string()
}

type Script = Arc<Mutex<Vec<(u16, String)>>>;
type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// One request: `METHOD path`, its body.
async fn received(c: &mut tokio::net::TcpStream) -> Option<(String, String)> {
    let mut b = vec![];
    loop {
        let mut chunk = [0; 4_096];
        let n = c.read(&mut chunk).await.ok()?;
        b.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&b).to_string();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let head = head.to_ascii_lowercase();
            let len = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "));
            if body.len() >= len.map_or(0, |n| n.trim().parse().unwrap()) {
                let line: Vec<_> = text.split(' ').take(2).collect();
                return Some((line.join(" "), body.into()));
            }
        }
        if n == 0 {
            return None;
        }
    }
}

/// An endpoint answering `script` in order, its last answer for ever, and the requests it saw.
async fn endpoint(script: Vec<(u16, String)>) -> (String, Script, Seen) {
    let (script, seen): (Script, Seen) = (Arc::new(Mutex::new(script)), Default::default());
    let (s, q) = (script.clone(), seen.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let Some((line, body)) = received(&mut c).await else {
                continue;
            };
            // a request in JSON is one the service takes; a fetch has no body, and an ABI one is no JSON
            let json = serde_json::from_str::<Value>(&body).ok();
            let json = json.filter(|_| line.starts_with("POST /v1/pqz-verify"));
            let no = json.and_then(|r| lean_refusal(&r));
            assert_eq!(no, None, "{line}: {body}");
            q.lock().unwrap().push((line, body));
            let (status, body) = {
                let mut s = s.lock().unwrap();
                if s.len() > 1 {
                    s.remove(0)
                } else {
                    s[0].clone()
                }
            };
            let n = body.len();
            let out = format!(
                "HTTP/1.1 {status} x\r\ncontent-length: {n}\r\nconnection: close\r\n\r\n{body}"
            );
            let _ = c.write_all(out.as_bytes()).await;
        }
    });
    (url, script, seen)
}

/// Each endpoint by its URL as its name.
fn client(urls: &[&str]) -> Direct {
    let e = urls
        .iter()
        .map(|u| Endpoint::new(u, Class::Named, None, None).unwrap());
    let l = NodeList::new(e.collect(), Policy::Failover, 5_000, 5_000, 10_000).unwrap();
    Direct {
        names: urls.iter().map(|u| (*u).to_owned()).collect(),
        client: VerifyClient::new(l).unwrap(),
    }
}

fn code(c: &str) -> (u16, String) {
    let rows = lean()["errorBodies"].as_array().unwrap().clone();
    let r = rows.iter().find(|r| r["error"] == c).unwrap();
    let body = json!({"error": c, "code": c, "detail": "why"}).to_string();
    (r["status"].as_u64().unwrap() as u16, body)
}

fn pending() -> (u16, String) {
    (202, lean()["pending"]["body"].to_string())
}

#[derive(Default)]
struct Shelf {
    put: Mutex<Vec<Vec<u8>>>,
    rows: Mutex<Vec<String>>,
    /// how often it was read
    read: Mutex<usize>,
}

impl VerifyStore for Shelf {
    fn put_request<'a>(&'a self, row: &'a [u8], _: verify::Encoding) -> StoreFuture<'a, ()> {
        if let Ok(r) = serde_json::from_slice::<Value>(row) {
            assert_eq!(lean_refusal(&r["request"]), None, "{}", r["request"]["op"]);
        }
        self.put.lock().unwrap().push(row.to_vec());
        Box::pin(async { Ok(()) })
    }
    fn results<'a>(&'a self, _: &'a W, _: &'a W) -> StoreFuture<'a, StoreReply> {
        *self.read.lock().unwrap() += 1;
        let rows = self.rows.lock().unwrap().clone();
        let body = format!("[{}]", rows.join(",")).into_bytes();
        Box::pin(async { Ok(verify::whole(body)) })
    }
}

fn store_row(result: &str) -> String {
    let r: Value = serde_json::from_str(result).unwrap();
    json!({"v": 1, "requestId": r["requestId"], "writer": r["writer"], "expiresAt": "1800090000", "result": r}).to_string()
}

fn paths(e: Vec<(W, Direct)>, s: Vec<(W, Arc<Shelf>)>) -> Paths {
    let stores = s
        .into_iter()
        .map(|(ua, s)| (ua, vec![("shelf".to_owned(), s as Arc<dyn VerifyStore>)]));
    Paths {
        endpoints: e.into_iter().collect(),
        stores: stores.collect(),
    }
}

fn restarted(l: &Life) -> Life {
    let mut l: Life = serde_json::from_str(&serde_json::to_string(l).unwrap()).unwrap();
    // as the row's reader makes it again
    l.id = scaas_ua::facade::pqz_pool::pqz_request_id(&l.request).unwrap();
    l
}

/// PQP-0101: the id by the entry, on a token whose four ids differ: a result of any entry a verifier is asked about under one of the
/// three others is no answer.
#[test]
fn swapped_psid_pair_refused_by_the_expected_verdict() {
    let mut q = Quorum::new(1, &[1], 0, 1);
    (q.side.tax_psid, q.side.pool_tax_psid) = (Some([0x7a; 32]), Some([0x7b; 32]));
    let ids = [[0x9c; 32], [0x1a; 32], [0x7a; 32], [0x7b; 32]];
    let own = |entry: &str| match entry {
        "mtxConfidentialPayWithTax" => ids[2],
        "mtxPoolPayWithTax" => ids[3],
        "mtxPoolDepositHidden" => ids[0],
        e if e.starts_with("mtxPool") => ids[1],
        _ => ids[0],
    };
    let row = q.life(t(at(12, 2, 0), at(12, 10, 0)));
    let row = answer(2, &row, &row.asked[0].ua, 0, &[0x77; 65]);
    let row: Value = serde_json::from_str(&row).unwrap();
    for entry in ENTRIES {
        let v = Verdict::expected(&About { entry, ..about() }, &q.side, at(12, 10, 0)).unwrap();
        assert_eq!(v.psid, own(entry), "{entry}");
        for id in ids {
            let mut said = row.clone();
            said["pqzVerdict"] = v.json();
            said["pqzVerdict"]["proofSystemId"] = hex(&id).into();
            let said = verify::read_result(said.to_string().as_bytes()).unwrap();
            let PqzOutcome::Part { verdict, .. } = said.outcome else {
                panic!("a part's row");
            };
            assert_eq!(
                v.is(&verdict),
                id == own(entry),
                "{entry} under {}",
                hex(&id)
            );
        }
    }
    let life = q.life(t(at(12, 2, 0), at(12, 10, 0)));
    let writer = life.asked[0].ua;
    let sig = q.sign(0, &life.expected);
    let good: Value = serde_json::from_str(&answer(2, &life, &writer, 0, &sig)).unwrap();
    let taken = |v: &Value| {
        let l = &life;
        let r = verify::read_result(v.to_string().as_bytes()).unwrap();
        matches!(l.take(0, r), Ok(Some(Brought::Part(0, _))))
    };
    assert!(taken(&good), "the control");
    for (field, value) in [
        ("proofSystemId", json!(hex(&q.side.psid))),
        ("statementHash", json!(hex(&[1; 32]))),
        ("proofHash", json!(hex(&[1; 32]))),
        ("pqzVerifierEpoch", json!(6)),
        ("validUntil", json!((at(12, 11, 0)).to_string())),
        ("chainId", json!(22777)),
        ("token", json!(hex(&[0x12; 20]))),
    ] {
        let mut v = good.clone();
        v["pqzVerdict"][field] = value;
        assert!(!taken(&v), "{field}");
    }
    // another signer's, another request's, another slot's
    for (field, value) in [("writer", hex(&[2; 32])), ("requestId", hex(&[2; 32]))] {
        let mut v = good.clone();
        v[field] = value.into();
        assert!(!taken(&v), "{field}");
    }
    let mut v = good.clone();
    v["part"]["index"] = 1.into();
    assert!(!taken(&v));
}

#[test]
fn msig_assembled_at_version_0_and_1() {
    for (version, tag) in [(0, vec![]), (1, vec![0, 0, 0, 0, 0, 0, 0, 1])] {
        let q = Quorum::new(2, &[1, 1, 1], version, 0b111);
        let mut l = q.life(t(at(12, 2, 0), at(12, 10, 0)));
        let all = q.admission(&[0, 1, 2]);
        q.with(&mut l, &[2]);
        assert!(
            q.on()
                .verdict(&[l.clone()], Some(&all), |_| true)
                .unwrap()
                .is_none(),
            "one of two"
        );
        q.with(&mut l, &[0, 1]);
        let (v, s) = q
            .on()
            .verdict(&[l.clone()], Some(&all), |_| true)
            .unwrap()
            .unwrap();
        let slots: Vec<_> = s.members.iter().map(|m| m.index).collect();
        assert_eq!(
            (slots, s.signature.clone()),
            (vec![0, 1], tag),
            "part_after_the_threshold_dropped"
        );
        assert_eq!(v["proofSystemId"], hex(&q.side.pool_psid));
        let attached = signed(v, &s);
        assert_eq!(attached["sig"]["members"].as_array().unwrap().len(), 2);
    }
}

#[test]
fn part_at_an_unaccepted_slot_dropped() {
    let q = Quorum::new(2, &[1, 1, 1], 1, 0b110);
    let mut l = q.life(t(at(12, 2, 0), at(12, 10, 0)));
    q.with(&mut l, &[0, 1]);
    assert!(q
        .on()
        .verdict(&[l.clone()], None, |_| true)
        .unwrap()
        .is_none());
    // a junk copy ahead of the genuine part of its slot hides nothing
    l.parts.push((2, vec![7; 3_309]));
    q.with(&mut l, &[2]);
    let (_, s) = q.on().verdict(&[l], None, |_| true).unwrap().unwrap();
    assert_eq!(
        s.members.iter().map(|m| m.index).collect::<Vec<_>>(),
        [1, 2]
    );
}

/// Parts combine by the verdict's digest: over two `validUntil` never, over two requests for one digest yes.
#[test]
fn parts_of_two_valid_until_never_combine() {
    let q = Quorum::new(2, &[1, 1], 0, 0b11);
    let mut a = q.life(t(at(12, 2, 0), at(12, 10, 0)));
    let mut b = q.life(t(at(12, 5, 0), at(12, 11, 0)));
    let mut same = q.life(t(at(12, 5, 0), at(12, 10, 0)));
    q.with(&mut a, &[0]);
    q.with(&mut b, &[1]);
    q.with(&mut same, &[1]);
    assert!(q
        .on()
        .verdict(&[b, a.clone()], None, |_| true)
        .unwrap()
        .is_none());
    assert_ne!(same.id, a.id);
    assert!(
        q.on()
            .verdict(&[same, a], None, |_| true)
            .unwrap()
            .is_some(),
        "one digest, two requests"
    );
}

/// PQP-0099: the client with the admission uses the counted signers alone; one without it tries its lists by length, then by slots.
#[test]
fn a_part_of_a_member_left_out_is_not_used() {
    let q = Quorum::new(2, &[1, 1, 1], 0, 0b111);
    let mut l = q.life(t(at(12, 2, 0), at(12, 10, 0)));
    q.with(&mut l, &[0, 1, 2]);
    let slots = |r: Option<(Value, UASig)>| {
        r.map(|(_, s)| s.members.iter().map(|m| m.index).collect::<Vec<_>>())
    };
    let l = [l];
    let own = |a: &[u16]| slots(q.on().verdict(&l, Some(&q.admission(a)), |_| true).unwrap());
    assert_eq!(own(&[1, 2]), Some(vec![1, 2]));
    assert_eq!(own(&[0, 1, 2]), Some(vec![0, 1]));
    // the final transaction takes no list with slot 0
    let fits = |s: &UASig| s.members.iter().all(|m| m.index != 0);
    let carried = |f: &dyn Fn(&UASig) -> bool| slots(q.on().verdict(&l, None, f).unwrap());
    assert_eq!(carried(&fits), Some(vec![1, 2]));
    assert_eq!(carried(&|_| true), Some(vec![0, 1]), "the control");
    assert_eq!(carried(&|_| false), None, "none fits: the parts are held");
    // weights 1 and 2, threshold 2: `[0, 1]` over, `[1]` used
    let q = Quorum::new(2, &[1, 2], 0, 0b11);
    let mut l = q.life(t(at(12, 2, 0), at(12, 10, 0)));
    q.with(&mut l, &[0, 1]);
    let one = q
        .on()
        .verdict(&[l], None, |s| s.members.len() == 1)
        .unwrap();
    assert_eq!(slots(one), Some(vec![1]));
}

/// PQP-0105's times: multiples of 60 within the caps, drawn and never a fixed offset, a minute of use at least beyond the margin.
#[test]
fn valid_until_is_not_a_fixed_offset() {
    let head = at(12, 0, 1);
    let draw = |caps, expires, pick: u64| times(head, caps, expires, 180, |n| pick % n);
    let drawn: std::collections::BTreeSet<_> = (0..40)
        .map(|i| {
            draw((600, 3_600), Some(at(12, 2, 0)), i)
                .unwrap()
                .valid_until
        })
        .collect();
    assert_eq!(
        *drawn.first().unwrap(),
        at(12, 5, 0),
        "the margin and a minute"
    );
    assert_eq!((drawn.len(), *drawn.last().unwrap()), (8, at(12, 12, 0)));
    assert!(drawn.iter().all(|v| v % 60 == 0));
    // a 300 s cap: 12:05:00 is the one time it leaves; the request's own cap 12:02:00
    for i in 0..3 {
        assert_eq!(
            draw((600, 300), Some(at(12, 1, 0)), i).unwrap().valid_until,
            at(12, 5, 0)
        );
    }
    assert_eq!(
        draw((120, 3_600), None, 0).unwrap().expires_at,
        at(12, 2, 0)
    );
    // caps that leave none: that signer is not asked
    for caps in [(600, 240), (600, 120), (30, 3_600)] {
        assert_eq!(draw(caps, None, 0), None, "{caps:?}");
    }
    assert_eq!(
        draw((600, 3_600), Some(at(12, 0, 0)), 0),
        None,
        "an expiry that passed"
    );
    // the largest the caps allow, `expiresAt` itself included, where the range is empty
    assert_eq!(
        draw((600, 300), None, 0),
        Some(t(at(12, 5, 0), at(12, 5, 0)))
    );
}

#[test]
fn verdict_of_12_01_used_until_12_10() {
    let q = Quorum::new(1, &[1], 0, 1);
    let l = q.life(t(at(12, 2, 0), at(12, 10, 0)));
    let (ua, epoch) = (q.side.ua, q.side.epoch);
    let p = |head| l.phase(head, &ua, epoch, 180);
    assert_eq!(
        (p(at(12, 1, 59)), p(at(12, 2, 0))),
        (Phase::Open, Phase::Expired)
    );
    assert_eq!(
        (p(at(12, 7, 0)), p(at(12, 7, 1))),
        (Phase::Expired, Phase::Over)
    );
    // another verifier, another epoch: discarded whole
    assert_eq!(l.phase(at(12, 1, 0), &[9; 32], epoch, 180), Phase::Over);
    assert_eq!(l.phase(at(12, 1, 0), &ua, 8, 180), Phase::Over);
}

/// PQP-0100's table, every code of the wire named; an unknown code is a wrong request's before a record and a new request's in one.
#[test]
fn every_answer_has_its_action() {
    use Action::*;
    let table = [
        ("AUDITOR_KEY_MOVED", ReadChain, ReadChain),
        ("AUDITOR_REFUSED", ReadChain, ReadChain),
        ("BAD_REQUEST", FixRequest, FixRequest),
        ("BODY_TIMEOUT", SameAgain, SameAgain),
        ("BODY_TOO_LARGE", FixRequest, FixRequest),
        ("BUSY", SameAgain, SameAgain),
        ("CHAIN_MISMATCH", NextEndpoint, NextEndpoint),
        ("FOREIGN_CHAIN_UID", NextEndpoint, NextEndpoint),
        ("FOREIGN_REGISTRY", NextEndpoint, NextEndpoint),
        ("JSON_TOO_DEEP", FixRequest, FixRequest),
        ("KEY_MISMATCH", EndStatement, EndStatement),
        ("KEY_NOT_STORED", EndStatement, EndStatement),
        ("KEY_OWNED_ELSEWHERE", EndStatement, EndStatement),
        ("KEY_RECORD_FULL", NewRequest, NewRequest),
        ("KEY_SINK_MISMATCH", EndStatement, EndStatement),
        ("NOT_A_TOKEN", NextEndpoint, NextEndpoint),
        ("NOT_THIS_VERIFIER", NextEndpoint, NextEndpoint),
        ("OP_NOT_SERVED", NextEndpoint, NextEndpoint),
        ("POP_HASH", EndStatement, EndStatement),
        ("POP_INVALID", EndStatement, EndStatement),
        ("POP_NOT_STORED", EndStatement, EndStatement),
        ("PROOF_SYSTEM", FixRequest, NewRequest),
        ("PROOF_TOO_LARGE", FixRequest, FixRequest),
        ("RATE_LIMITED", SameAgain, SameAgain),
        ("REQUEST_EXPIRED", ShorterTimes, ShorterTimes),
        ("RESULT_TOO_LARGE", AskInAbi, AskInAbi),
        ("RPC_NO_MAJORITY", SameAgain, NewRequest),
        ("RPC_UNAVAILABLE", SameAgain, NewRequest),
        ("SECOND_AUDITOR_KEY_MOVED", ReadChain, ReadChain),
        ("SECOND_AUDITOR_REFUSED", ReadChain, ReadChain),
        ("STATEMENT_LENGTH", FixRequest, FixRequest),
        ("STATEMENT_MISMATCH", ReadChain, ReadChain),
        ("STATEMENT_PROOF_SYSTEM", FixRequest, NewRequest),
        ("STATEMENT_VIEW_REVERTED", ReadChain, ReadChain),
        ("SUBJECT_MISMATCH", FixRequest, FixRequest),
        ("SUBJECT_SIG_INVALID", FixRequest, FixRequest),
        ("UNKNOWN_ENTRY", NextEndpoint, NextEndpoint),
        ("UNKNOWN_RELEASE", NextEndpoint, NextEndpoint),
        ("UNKNOWN_REQUEST", SameAgain, SameAgain),
        ("VALID_UNTIL_RANGE", ShorterTimes, ShorterTimes),
        ("VERDICT_ZERO", EndProof, EndProof),
        ("VERIFIER_FAULT", FixRequest, NewRequest),
    ];
    let wire = lean()["errorBodies"].as_array().unwrap().clone();
    // a code of the kept proofs' route alone (VS-0081) answers no request
    let asked = |r: &&Value| r["routes"] != json!(["/v1/pqz-kept-proof"]);
    let names = wire.iter().filter(asked);
    let names: Vec<_> = names.map(|r| r["error"].as_str().unwrap()).collect();
    assert_eq!(names, table.map(|r| r.0), "the wire's codes, none left out");
    for (c, direct, recorded) in table {
        assert_eq!(
            (action(c, false), action(c, true)),
            (direct, recorded),
            "{c}"
        );
    }
    assert_eq!(action("QUOTA_SPENT", true), NewRequest);
}

fn uas(l: &Life) -> Vec<W> {
    l.asked.iter().map(|a| a.ua).collect()
}

/// Both sign by 12:01, one part arrives before 12:02; the second is fetched at 12:03 by its id: no request leaves after 12:02 and the
/// verdict is assembled over the first signature of the request.
#[tokio::test]
async fn second_part_fetched_at_12_03_no_new_signature() {
    let q = Quorum::new(2, &[1, 1], 0, 0b11);
    let mut l = q.life(t(at(12, 2, 0), at(12, 10, 0)));
    let ua = uas(&l);
    let part = |i: usize, l: &Life| answer(2, l, &ua[i], i as u16, &q.sign(i, &l.expected));
    let (a, _, _) = endpoint(vec![(200, part(0, &l))]).await;
    let (b, _, seen) = endpoint(vec![pending(), (200, part(1, &l))]).await;
    let p = paths(vec![(ua[0], client(&[&a])), (ua[1], client(&[&b]))], vec![]);
    assert_eq!(q.round(&mut l, &p, at(12, 1, 0)).await, []);
    assert!(q
        .on()
        .verdict(&[l.clone()], None, |_| true)
        .unwrap()
        .is_none());
    let mut l = restarted(&l);
    assert_eq!(q.round(&mut l, &p, at(12, 3, 0)).await, []);
    let seen: Vec<_> = seen.lock().unwrap().iter().map(|s| s.0.clone()).collect();
    let id = format!("GET /v1/pqz-verify/{}", hex(&l.id));
    assert_eq!(seen, ["POST /v1/pqz-verify".to_owned(), id]);
    let (_, s) = q
        .on()
        .verdict(&[l.clone()], None, |_| true)
        .unwrap()
        .unwrap();
    assert_eq!(s.members.len(), 2);
    // held: nothing is asked again
    assert_eq!(q.round(&mut l, &p, at(12, 3, 1)).await, []);
}

#[tokio::test]
async fn no_dispatch_after_12_02_replacement_at_12_03() {
    let q = Quorum::new(1, &[1], 0, 1);
    let mut l = q.life(t(at(12, 2, 0), at(12, 10, 0)));
    let ua = uas(&l)[0];
    let (url, script, seen) = endpoint(vec![code("BUSY")]).await;
    let p = paths(vec![(ua, client(&[&url]))], vec![]);
    q.round(&mut l, &p, at(12, 1, 0)).await;
    assert_eq!(seen.lock().unwrap().len(), 1);
    q.round(&mut l, &p, at(12, 2, 0)).await;
    q.round(&mut l, &p, at(12, 3, 0)).await;
    let posts = |s: &Seen| {
        let s = s.lock().unwrap();
        s.iter().filter(|x| x.0.starts_with("POST")).count()
    };
    assert_eq!(posts(&seen), 1, "no dispatch at or after its expiry");
    let mut new = q.life(t(at(12, 5, 0), at(12, 10, 0)));
    assert_ne!(new.id, l.id);
    script.lock().unwrap()[0] = (200, answer(2, &new, &ua, 0, &q.sign(0, &new.expected)));
    q.round(&mut new, &p, at(12, 3, 0)).await;
    assert!(q.on().verdict(&[new, l], None, |_| true).unwrap().is_some());
}

/// A refusal before a record: the same bytes to the next endpoint; an endpoint that does not serve the request is left for the next, and
/// with none left the signer is not reached.
#[tokio::test]
async fn the_same_bytes_go_to_the_next_endpoint() {
    let q = Quorum::new(1, &[1], 0, 1);
    let l = q.life(t(at(12, 2, 0), at(12, 10, 0)));
    let ua = uas(&l)[0];
    let good = (200, answer(2, &l, &ua, 0, &q.sign(0, &l.expected)));
    for first in [
        "RPC_UNAVAILABLE",
        "RATE_LIMITED",
        "NOT_THIS_VERIFIER",
        "UNKNOWN_ENTRY",
    ] {
        let (a, _, seen_a) = endpoint(vec![code(first)]).await;
        let (b, _, seen_b) = endpoint(vec![good.clone()]).await;
        let p = paths(vec![(ua, client(&[&a, &b]))], vec![]);
        let mut l = l.clone();
        assert_eq!(q.round(&mut l, &p, at(12, 1, 0)).await, []);
        assert_eq!(q.round(&mut l, &p, at(12, 1, 1)).await, []);
        assert_eq!(l.parts.len(), 1, "{first}");
        let sent = |s: &Seen| {
            s.lock()
                .unwrap()
                .iter()
                .map(|x| x.1.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(sent(&seen_a), sent(&seen_b), "one body");
        let body: Value = serde_json::from_str(&sent(&seen_a)[0]).unwrap();
        let row = &lean()["requests"][0]["body"];
        assert!(same_form(&body, row), "a request row's form: {body}");
    }
    let (a, _, _) = endpoint(vec![code("NOT_THIS_VERIFIER")]).await;
    let p = paths(vec![(ua, client(&[&a]))], vec![]);
    assert_eq!(
        q.round(&mut l.clone(), &p, at(12, 1, 0)).await,
        [(ua, Action::NextEndpoint)]
    );
}

/// PQP-0100: a signer whose every endpoint says `UNKNOWN_ENTRY` is not reached, with that code, and the other signers' parts are fetched
/// on. The control: `BAD_REQUEST` ends the request, `NOT_THIS_VERIFIER` is another reason.
#[tokio::test]
async fn a_signer_without_the_entry_is_not_reached() {
    let q = Quorum::new(1, &[1, 1], 0, 0b11);
    for (no, out, named) in [
        ("UNKNOWN_ENTRY", Action::NextEndpoint, true),
        ("NOT_THIS_VERIFIER", Action::NextEndpoint, false),
        ("BAD_REQUEST", Action::FixRequest, false),
    ] {
        let mut l = q.life(t(at(12, 2, 0), at(12, 10, 0)));
        let ua = uas(&l);
        let part = (200, answer(2, &l, &ua[1], 1, &q.sign(1, &l.expected)));
        let (a, _, _) = endpoint(vec![code(no)]).await;
        let (b, _, _) = endpoint(vec![pending(), part]).await;
        let p = paths(vec![(ua[0], client(&[&a])), (ua[1], client(&[&b]))], vec![]);
        let said = q.round(&mut l, &p, at(12, 1, 0)).await;
        assert_eq!(said, [(ua[0], out)], "{no}");
        let mut l = restarted(&l);
        assert_eq!(q.round(&mut l, &p, at(12, 3, 0)).await, [], "{no}");
        assert_eq!(l.unserved(&p), &ua[..usize::from(named)], "{no}");
        assert_eq!(l.parts.len(), 1, "{no}");
    }
}

/// A final refusal answers the same request the same for ever: it is never sent again, a new request is due and the proof stays.
#[tokio::test]
async fn final_rpc_unavailable_never_resent() {
    let q = Quorum::new(1, &[1], 0, 1);
    let l = q.life(t(at(12, 2, 0), at(12, 10, 0)));
    let ua = uas(&l)[0];
    for (c, want) in [
        ("RPC_UNAVAILABLE", Action::NewRequest),
        ("VERIFIER_FAULT", Action::NewRequest),
        ("VERDICT_ZERO", Action::EndProof),
    ] {
        let mut l = l.clone();
        let (url, _, seen) = endpoint(vec![pending(), (200, refusal(&l, &ua, c))]).await;
        let p = paths(vec![(ua, client(&[&url]))], vec![]);
        assert_eq!(q.round(&mut l, &p, at(12, 1, 0)).await, []);
        assert_eq!(
            q.round(&mut l, &p, at(12, 1, 10)).await,
            [(ua, want)],
            "{c}"
        );
        assert_eq!(q.round(&mut l, &p, at(12, 1, 20)).await, []);
        assert_eq!(seen.lock().unwrap().len(), 2, "{c}: not sent again");
        assert_eq!(
            l.request["proof"],
            hex(&about().proof),
            "verdict_zero_never_reproves"
        );
    }
}

/// VS-0018 step 6: a refusal over the auditor a payment names, direct or a record's, is the chain's state: that request is not sent
/// again, and the signer is not ruled out for its statement, as a wrong request would be.
#[tokio::test]
async fn a_refusal_over_the_auditor_reads_the_chain() {
    let q = Quorum::new(1, &[1], 0, 1);
    let l = q.life(t(at(12, 2, 0), at(12, 10, 0)));
    let ua = uas(&l)[0];
    for c in ["AUDITOR_REFUSED", "AUDITOR_KEY_MOVED"] {
        for answer in [code(c), (200, refusal(&l, &ua, c))] {
            let mut l = l.clone();
            let (url, _, seen) = endpoint(vec![answer]).await;
            let p = paths(vec![(ua, client(&[&url]))], vec![]);
            let out = q.round(&mut l, &p, at(12, 1, 0)).await;
            assert_eq!(out, [(ua, Action::ReadChain)], "{c}");
            assert_eq!(q.round(&mut l, &p, at(12, 1, 10)).await, []);
            assert_eq!(seen.lock().unwrap().len(), 1, "{c}: not sent again");
        }
    }
}

/// PQP-0143 point 3: no endpoint took the request, so it is on the store. A store that shows only a refusal is silent: its signer's
/// endpoint is asked again at 60 s, and a part that arrives on the store wins.
#[tokio::test]
async fn store_silent_for_60s_asks_the_endpoint() {
    let q = Quorum::new(1, &[1], 0, 1);
    let mut l = q.life(t(at(12, 5, 0), at(12, 10, 0)));
    let ua = uas(&l)[0];
    let s = Arc::new(Shelf::default());
    s.rows
        .lock()
        .unwrap()
        .push(store_row(&refusal(&l, &ua, "VERDICT_ZERO")));
    let (url, _, seen) = endpoint(vec![code("BUSY"), pending()]).await;
    let p = paths(vec![(ua, client(&[&url]))], vec![(ua, s.clone())]);
    assert_eq!(q.round(&mut l, &p, at(12, 1, 0)).await, []);
    assert_eq!(q.round(&mut l, &p, at(12, 1, 59)).await, []);
    assert_eq!(
        (seen.lock().unwrap().len(), s.put.lock().unwrap().len()),
        (1, 1)
    );
    let row: Value = serde_json::from_slice(&s.put.lock().unwrap()[0]).unwrap();
    assert_eq!(
        (&row["verifier"], &row["expiresAt"]),
        (&l.request["verifier"], &l.request["expiresAt"])
    );
    assert_eq!(q.round(&mut l, &p, at(12, 2, 0)).await, []);
    assert_eq!(seen.lock().unwrap().len(), 2);
    // `the_same_through_a_store_across_a_restart`
    let mut l = restarted(&l);
    let part = answer(2, &l, &ua, 0, &q.sign(0, &l.expected));
    s.rows.lock().unwrap().push(store_row(&part));
    assert_eq!(
        q.round(&mut l, &p, at(12, 6, 0)).await,
        [],
        "valid_part_wins_over_a_refusal_whenever_received"
    );
    assert!(q.on().verdict(&[l], None, |_| true).unwrap().is_some());
    assert_eq!(s.put.lock().unwrap().len(), 1, "one row, put once");
}

/// A row put 45 s before the expiry: nothing leaves at 60 s, with an endpoint or without; the old digest's late part is still used.
#[tokio::test]
async fn store_row_put_45s_before_expiry_no_dispatch_then_replacement() {
    let q = Quorum::new(1, &[1], 0, 1);
    for has_endpoint in [true, false] {
        let mut l = q.life(t(at(12, 2, 0), at(12, 10, 0)));
        let ua = uas(&l)[0];
        let s = Arc::new(Shelf::default());
        let (url, _, seen) = endpoint(vec![code("BUSY")]).await;
        let e = if has_endpoint {
            vec![(ua, client(&[&url]))]
        } else {
            vec![]
        };
        let p = paths(e, vec![(ua, s.clone())]);
        q.round(&mut l, &p, at(12, 1, 15)).await;
        assert_eq!(q.round(&mut l, &p, at(12, 2, 15)).await, []);
        assert_eq!(seen.lock().unwrap().len(), usize::from(has_endpoint));
        assert_eq!(l.phase(at(12, 2, 15), &q.side.ua, 7, 180), Phase::Expired);
        s.rows
            .lock()
            .unwrap()
            .push(store_row(&answer(2, &l, &ua, 0, &q.sign(0, &l.expected))));
        q.round(&mut l, &p, at(12, 3, 0)).await;
        assert!(q.on().verdict(&[l], None, |_| true).unwrap().is_some());
        // well before the expiry and with no endpoint a new request is due
        let mut l = q.life(t(at(12, 5, 0), at(12, 10, 0)));
        s.rows.lock().unwrap().clear();
        q.round(&mut l, &p, at(12, 1, 0)).await;
        let due = q.round(&mut l, &p, at(12, 2, 0)).await;
        assert_eq!(due.is_empty(), has_endpoint, "{due:?}");
    }
}

/// VWF-0006, VS-0001: a request built from a row's values is that row, field for field, for every entry a verifier is asked about, and has
/// the row's `requestId`; an entry's request without the fields it names has none.
#[test]
fn a_request_carries_each_value_under_its_own_name() {
    let path = "/../../smartcontracts/vectors/pqz-pool/n2304-kmax4096/typed-signer.json";
    let typed = std::fs::read_to_string([env!("CARGO_MANIFEST_DIR"), path].concat()).unwrap();
    let typed: Value = serde_json::from_str(&typed).unwrap();
    let wire = typed["verifyWire"].as_array().unwrap().iter();
    let (lean, mut entries) = (lean(), BTreeSet::new());
    let service = lean["requests"].as_array().unwrap();
    let rows = wire.map(|w| (&w["request"], &w["requestId"]));
    for (row, id) in rows.chain(service.iter().map(|l| (&l["body"], &l["requestId"]))) {
        let bytes = |v: &Value| crate::op::unhex(v.as_str().unwrap()).unwrap();
        let word = |k: &str| -> W { bytes(&row[k]).try_into().unwrap() };
        let secs = |k: &str| row[k].as_str().unwrap().parse::<u64>().unwrap();
        let mut side = Quorum::new(1, &[1], 0, 1).side;
        side.ua = word("verifier");
        side.epoch = row["pqzVerifierEpoch"].as_u64().unwrap() as u32;
        let mut named = row["op"].as_object().unwrap().clone();
        let entry = named.remove("entry").unwrap().as_str().unwrap().to_owned();
        let a = About {
            chain_id: row["chainId"].as_u64().unwrap(),
            token: bytes(&row["token"]).try_into().unwrap(),
            entry: entry.clone().leak(),
            args: named.remove("args").unwrap(),
            named,
            statement: bytes(&row["statement"]),
            proof: bytes(&row["proof"]),
            subject: word("subject"),
        };
        let t = t(secs("expiresAt"), secs("verdictValidUntil"));
        let mut got = request(&a, &side, t);
        assert_eq!(hex(&pqz_request_id(&got).unwrap()), *id, "{entry}");
        if !a.named.is_empty() {
            let bare = About {
                named: Map::new(),
                ..a.clone()
            };
            assert!(
                pqz_request_id(&request(&bare, &side, t)).is_err(),
                "{entry}"
            );
        }
        for auth in ["pqzAuth", "poolAuth", "requestSig"] {
            if let Some(sig) = row.get(auth) {
                got[auth] = sig.clone();
            }
        }
        assert_eq!(got, *row, "{entry}");
        entries.insert(entry);
    }
    assert_eq!(entries.len(), 24);
    // VS-0007: the binary form the service reads is `ua-rs`'s
    let mut abis = 0;
    for r in service.iter().filter(|r| !r["abi"].is_null()) {
        let abi = scaas_ua::facade::pqz_pool::pqz_request_abi(&r["body"]).unwrap();
        assert_eq!(hex(&abi), r["abi"], "{}", r["name"]);
        abis += 1;
    }
    assert_eq!(abis, 26, "every row's");
}

/// PQP-0100, VS-0036: every field of a result is public, so a row with a junk signature is anyone's: it holds nothing, the store is read
/// on and the endpoint asked at 60 s, and the genuine part behind it is taken.
#[tokio::test]
async fn a_junk_part_on_the_store_hides_nothing() {
    let q = Quorum::new(1, &[1], 0, 1);
    for from_store in [true, false] {
        let mut l = q.life(t(at(12, 5, 0), at(12, 10, 0)));
        let ua = uas(&l)[0];
        let part = |sig: &[u8]| answer(2, &l, &ua, 0, sig);
        let (junk, good) = (part(&[7; 3_309]), part(&q.sign(0, &l.expected)));
        let s = Arc::new(Shelf::default());
        s.rows.lock().unwrap().push(store_row(&junk));
        let next = if from_store { pending() } else { (200, junk) };
        let (url, _, seen) = endpoint(vec![code("BUSY"), next, (200, good.clone())]).await;
        let p = paths(vec![(ua, client(&[&url]))], vec![(ua, s.clone())]);
        q.round(&mut l, &p, at(12, 1, 0)).await;
        assert!(l.parts.is_empty() && l.asked[0].state != State::Held);
        assert_eq!(q.round(&mut l, &p, at(12, 2, 0)).await, []);
        assert_eq!(seen.lock().unwrap().len(), 2, "asked again at 60 s");
        assert!(l.parts.is_empty());
        if from_store {
            s.rows.lock().unwrap().push(store_row(&good));
        }
        q.round(&mut l, &p, at(12, 2, 10)).await;
        assert_eq!(l.parts.len(), 1);
        assert!(q.on().verdict(&[l], None, |_| true).unwrap().is_some());
    }
}

/// The same for a single key, whose verdict the chain judges: `requireAuthorized` of the verifier, under the verdict's purpose, over the
/// expected verdict's digest; a chain that does not answer judges nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_junk_verdict_of_a_single_key_hides_nothing() {
    let mut q = Quorum::new(1, &[1], 0, 1);
    q.side.verifier = Verifier::Single(Signer {
        index: 0,
        ua: q.side.ua,
        kind: 0x0131,
        weight: 1,
    });
    let mut l = q.life(t(at(12, 5, 0), at(12, 10, 0)));
    let ua = q.side.ua;
    let verdict = |sig: u8| {
        let v = answer(0, &l, &ua, 0, &[]);
        let mut v: Value = serde_json::from_str(&v).unwrap();
        v["pqzVerdictSig"]["signature"] = hex(&[sig; 65]).into();
        v.to_string()
    };
    let row = |sig: u8| store_row(&verdict(sig));
    let direct = verdict(2);
    let s = Arc::new(Shelf::default());
    *s.rows.lock().unwrap() = vec![row(1), row(2), row(3)];
    let c = fake_chain::fake();
    let sdk = on_chain(&c).await;
    let want = (
        ua,
        scaas_ua::purpose_tag("pqz-verdict").unwrap(),
        l.expected.digest(&UID).unwrap(),
    );
    let judge = move |down: bool| -> fake_chain::RpcHook {
        Arc::new(move |_, r| {
            let d = r["params"][0]["input"].as_str().unwrap_or_default();
            let d = crate::op::unhex(d).ok()?;
            let c = requireAuthorizedCall::abi_decode(&d).ok()?;
            if down {
                return Some(json!({"error": {"code": -32000, "message": "timeout"}}));
            }
            let ok = (c.ua.0, c.purposeTag.0, c.digest.0) == want
                && c.auth.signature.as_ref() == [2; 65];
            Some(if ok {
                json!({"result": "0x"})
            } else {
                json!({"error": {"code": 3, "message": "execution reverted", "data": "0x735babb3"}})
            })
        })
    };
    // an endpoint's verdict that the chain could not be asked about is no wrong answer: it is fetched there again, no other endpoint is asked
    let (a, _, seen_a) = endpoint(vec![(200, direct)]).await;
    let (b, _, seen_b) = endpoint(vec![code("BUSY")]).await;
    let p = paths(vec![(ua, client(&[&a, &b]))], vec![]);
    let mut of = l.clone();
    c.lock().unwrap().on_rpc = Some(judge(true));
    for s in [0, 1] {
        of.round(&q.on(), (&sdk, "local"), &p, at(12, 1, s)).await;
        assert!(of.verdicts.is_empty());
    }
    c.lock().unwrap().on_rpc = Some(judge(false));
    of.round(&q.on(), (&sdk, "local"), &p, at(12, 1, 2)).await;
    assert_eq!(of.verdicts, [(vec![], vec![2; 65])]);
    let n = |s: &Seen| s.lock().unwrap().len();
    assert_eq!((n(&seen_a), n(&seen_b)), (3, 0), "one post, two fetches");
    let p = paths(vec![], vec![(ua, s)]);
    c.lock().unwrap().on_rpc = Some(judge(true));
    l.round(&q.on(), (&sdk, "local"), &p, at(12, 1, 0)).await;
    l.put(&q.on(), (&sdk, "local"), &p).await;
    assert!(l.verdicts.is_empty(), "no answer judges nothing");
    c.lock().unwrap().on_rpc = Some(judge(false));
    l.round(&q.on(), (&sdk, "local"), &p, at(12, 1, 1)).await;
    assert_eq!(l.verdicts, [(vec![], vec![2; 65])]);
    // of two that verify the first that fits
    l.verdicts.push((vec![], vec![4; 65]));
    let fits = |s: &UASig| s.signature == [4; 65];
    let (_, sig) = q.on().verdict(&[l], None, fits).unwrap().unwrap();
    assert_eq!(sig.signature, [4; 65]);
}

/// PQP-0100: a refusal ends the sending alone; the signer's part that reaches a store later is still read, and wins.
#[tokio::test]
async fn a_part_on_the_store_after_the_endpoints_refusal_wins() {
    let q = Quorum::new(1, &[1], 0, 1);
    let mut l = q.life(t(at(12, 5, 0), at(12, 10, 0)));
    let ua = uas(&l)[0];
    let s = Arc::new(Shelf::default());
    let (url, _, seen) = endpoint(vec![code("BUSY"), code("SUBJECT_MISMATCH")]).await;
    let p = paths(vec![(ua, client(&[&url]))], vec![(ua, s.clone())]);
    q.round(&mut l, &p, at(12, 1, 0)).await;
    let ended = q.round(&mut l, &p, at(12, 2, 0)).await;
    assert_eq!(ended, [(ua, Action::FixRequest)]);
    let part = answer(2, &l, &ua, 0, &q.sign(0, &l.expected));
    s.rows.lock().unwrap().push(store_row(&part));
    assert_eq!(q.round(&mut l, &p, at(12, 6, 0)).await, []);
    assert_eq!(l.parts.len(), 1);
    assert_eq!(seen.lock().unwrap().len(), 2, "not sent again");
}

/// An endpoint that was only busy still serves the signer whichever way the two are asked; a signer ends once each of its endpoints
/// answered that it does not serve the request.
#[tokio::test]
async fn a_busy_endpoint_is_no_endpoint_that_refused() {
    let q = Quorum::new(1, &[1], 0, 1);
    let l = q.life(t(at(12, 5, 0), at(12, 10, 0)));
    let ua = uas(&l)[0];
    let good = (200, answer(2, &l, &ua, 0, &q.sign(0, &l.expected)));
    let (busy, not) = (
        vec![code("BUSY"), good],
        vec![code("NOT_THIS_VERIFIER"), code("BUSY")],
    );
    for scripts in [[busy.clone(), not.clone()], [not.clone(), busy]] {
        let [(a, _, _), (b, _, _)] = [
            endpoint(scripts[0].clone()).await,
            endpoint(scripts[1].clone()).await,
        ];
        let p = paths(vec![(ua, client(&[&a, &b]))], vec![]);
        let mut l = l.clone();
        for i in 0..3 {
            assert_eq!(q.round(&mut l, &p, at(12, 1, i)).await, [], "{i}");
        }
        assert_eq!(l.parts.len(), 1);
    }
    let (a, _, _) = endpoint(not.clone()).await;
    let (b, _, _) = endpoint(not).await;
    let p = paths(vec![(ua, client(&[&a, &b]))], vec![]);
    let mut l = l.clone();
    let ended = q.round(&mut l, &p, at(12, 1, 0)).await;
    assert_eq!(ended, [(ua, Action::NextEndpoint)]);
}

/// A path is known by its name in the chain profile, never by its place: after a restart with the endpoints in another order the one
/// that does not serve the request is not asked again, and the one now at its place is.
#[tokio::test]
async fn an_endpoint_ruled_out_is_known_by_its_name_after_a_restart() {
    let q = Quorum::new(1, &[1], 0, 1);
    let mut l = q.life(t(at(12, 5, 0), at(12, 10, 0)));
    let ua = uas(&l)[0];
    let good = (200, answer(2, &l, &ua, 0, &q.sign(0, &l.expected)));
    let (a, _, seen) = endpoint(vec![code("NOT_THIS_VERIFIER")]).await;
    let (b, _, _) = endpoint(vec![code("BUSY"), good]).await;
    let p = paths(vec![(ua, client(&[&a, &b]))], vec![]);
    assert_eq!(q.round(&mut l, &p, at(12, 1, 0)).await, []);
    let mut l = restarted(&l);
    let p = paths(vec![(ua, client(&[&b, &a]))], vec![]);
    assert_eq!(q.round(&mut l, &p, at(12, 1, 1)).await, []);
    assert_eq!(l.parts.len(), 1);
    assert_eq!(seen.lock().unwrap().len(), 1);
}

/// PQP-0143 point 3: a store adds a reader of the whole request, so while an endpoint takes it no store is written or read, in the round
/// and after a restart.
#[tokio::test]
async fn no_store_is_touched_while_an_endpoint_has_the_request() {
    let q = Quorum::new(1, &[1], 0, 1);
    let mut l = q.life(t(at(12, 5, 0), at(12, 10, 0)));
    let ua = uas(&l)[0];
    let good = (200, answer(2, &l, &ua, 0, &q.sign(0, &l.expected)));
    let (url, _, _) = endpoint(vec![pending(), pending(), good]).await;
    let s = Arc::new(Shelf::default());
    let p = paths(vec![(ua, client(&[&url]))], vec![(ua, s.clone())]);
    assert_eq!(q.round(&mut l, &p, at(12, 1, 0)).await, []);
    let mut l = restarted(&l);
    assert_eq!(q.round(&mut l, &p, at(12, 1, 30)).await, []);
    assert_eq!(q.round(&mut l, &p, at(12, 1, 59)).await, []);
    assert_eq!(l.parts.len(), 1);
    assert_eq!(
        (s.put.lock().unwrap().len(), *s.read.lock().unwrap()),
        (0, 0)
    );
}

/// PQP-0143 point 3: "taken" lasts a minute. Then the next endpoint is asked, after the last one the store; the first one's late result
/// is still fetched and is the one verdict.
#[tokio::test]
async fn a_taken_request_with_no_result_is_passed_over_after_a_minute() {
    let q = Quorum::new(1, &[1], 0, 1);
    let mut l = q.life(t(at(12, 9, 0), at(12, 15, 0)));
    let ua = uas(&l)[0];
    let (a, late, seen_a) = endpoint(vec![pending()]).await;
    let (b, _, seen_b) = endpoint(vec![pending()]).await;
    let s = Arc::new(Shelf::default());
    let p = paths(vec![(ua, client(&[&a, &b]))], vec![(ua, s.clone())]);
    let posts = |s: &Seen| {
        let s = s.lock().unwrap();
        s.iter().filter(|x| x.0.starts_with("POST")).count()
    };
    let puts = || s.put.lock().unwrap().len();
    for (head, want) in [
        (at(12, 1, 0), (1, 0, 0)),
        (at(12, 1, 59), (1, 0, 0)),
        (at(12, 2, 0), (1, 1, 0)),
        (at(12, 2, 59), (1, 1, 0)),
        (at(12, 3, 0), (1, 1, 1)),
        (at(12, 3, 59), (1, 1, 1)),
    ] {
        l = restarted(&l);
        assert_eq!(q.round(&mut l, &p, head).await, []);
        assert_eq!((posts(&seen_a), posts(&seen_b), puts()), want, "{head}");
    }
    let good = answer(2, &l, &ua, 0, &q.sign(0, &l.expected));
    s.rows.lock().unwrap().push(store_row(&good));
    late.lock().unwrap()[0] = (200, good);
    assert_eq!(q.round(&mut l, &p, at(12, 3, 59)).await, []);
    assert_eq!(l.parts.len(), 1, "one result used of the two there");
    // a store that no endpoint was asked before of is the only path left: the endpoints again a minute after the put
    let mut l = q.life(t(at(12, 9, 0), at(12, 15, 0)));
    late.lock().unwrap()[0] = code("BUSY");
    let p = paths(
        vec![(ua, client(&[&a]))],
        vec![(ua, Arc::new(Shelf::default()))],
    );
    let before = posts(&seen_a);
    for (head, n) in [(at(12, 4, 0), 1), (at(12, 4, 59), 1), (at(12, 5, 0), 2)] {
        q.round(&mut l, &p, head).await;
        assert_eq!(posts(&seen_a), before + n, "{head}");
    }
}

/// Without a store in the chain profile nothing falls back: every endpoint blocked, the request waits and each round asks them again.
#[tokio::test]
async fn every_endpoint_blocked_and_no_store_waits() {
    let q = Quorum::new(1, &[1], 0, 1);
    let mut l = q.life(t(at(12, 5, 0), at(12, 10, 0)));
    let ua = uas(&l)[0];
    let (a, _, seen_a) = endpoint(vec![code("BUSY")]).await;
    let (b, _, seen_b) = endpoint(vec![code("RATE_LIMITED")]).await;
    let p = paths(vec![(ua, client(&[&a, &b]))], vec![]);
    for n in 1..4 {
        assert_eq!(q.round(&mut l, &p, at(12, 1, n)).await, []);
        assert!(l.goes_on());
        let seen = [&seen_a, &seen_b].map(|s| s.lock().unwrap().len());
        assert_eq!(seen, [n as usize; 2]);
    }
}

/// A put is on the row before it is made. A kill between the two costs one read that finds nothing, and the row goes on; after the put
/// its result is read there.
#[tokio::test]
async fn a_kill_on_either_side_of_the_put() {
    let q = Quorum::new(1, &[1], 0, 1);
    let mut l = q.life(t(at(12, 5, 0), at(12, 10, 0)));
    let ua = uas(&l)[0];
    let s = Arc::new(Shelf::default());
    let p = paths(vec![], vec![(ua, s.clone())]);
    let sdk = on_chain(&fake_chain::fake()).await;
    l.round(&q.on(), (&sdk, "local"), &p, at(12, 1, 0)).await;
    assert!(l.due() && s.put.lock().unwrap().is_empty());
    let mut l = restarted(&l);
    assert!(!l.due(), "what was due is this call's");
    l.round(&q.on(), (&sdk, "local"), &p, at(12, 1, 10)).await;
    assert_eq!(*s.read.lock().unwrap(), 1);
    l.put(&q.on(), (&sdk, "local"), &p).await;
    assert_eq!(s.put.lock().unwrap().len(), 1);
    let part = answer(2, &l, &ua, 0, &q.sign(0, &l.expected));
    s.rows.lock().unwrap().push(store_row(&part));
    let mut l = restarted(&l);
    assert_eq!(q.round(&mut l, &p, at(12, 1, 20)).await, []);
    assert_eq!(l.parts.len(), 1);
    assert_eq!(s.put.lock().unwrap().len(), 1, "put once");
}

/// PQP-0105: a request that was sent and whose answer was lost is fetched by its id once expired, at each endpoint; one never sent is not.
#[tokio::test]
async fn a_lost_answer_is_fetched_after_the_expiry() {
    let q = Quorum::new(1, &[1], 0, 1);
    let mut l = q.life(t(at(12, 2, 0), at(12, 10, 0)));
    let ua = uas(&l)[0];
    let good = (200, answer(2, &l, &ua, 0, &q.sign(0, &l.expected)));
    let gateway = (502, r#"{"error": "bad gateway"}"#.to_owned());
    let (a, _, seen) = endpoint(vec![gateway, good]).await;
    let (b, _, _) = endpoint(vec![code("UNKNOWN_REQUEST")]).await;
    let p = paths(vec![(ua, client(&[&a, &b]))], vec![]);
    let mut unsent = l.clone();
    assert_eq!(q.round(&mut l, &p, at(12, 1, 59)).await, [], "a proxy's");
    assert_eq!(q.round(&mut unsent, &p, at(12, 2, 0)).await, []);
    for s in 0..2 {
        assert_eq!(q.round(&mut l, &p, at(12, 2, s)).await, []);
    }
    assert_eq!(l.parts.len(), 1);
    let lines: Vec<_> = seen.lock().unwrap().iter().map(|s| s.0.clone()).collect();
    let id = format!("GET /v1/pqz-verify/{}", hex(&l.id));
    assert_eq!(lines, ["POST /v1/pqz-verify".to_owned(), id]);
}

/// PQP-0099: a caller without the admission finds the one kind of list that fits among every list of thirteen members, however many
/// shorter ones cannot reach the threshold.
#[test]
fn thirteen_members_searched_to_the_list_that_fits() {
    let q = Quorum::new(6, &[1; 13], 0, 0x1fff);
    let mut l = q.life(t(at(12, 2, 0), at(12, 10, 0)));
    q.with(&mut l, &(0..13).collect::<Vec<_>>());
    let fits = |s: &UASig| s.members.iter().all(|m| m.index != 0);
    let (_, s) = q.on().verdict(&[l], None, fits).unwrap().unwrap();
    let slots: Vec<_> = s.members.iter().map(|m| m.index).collect();
    assert_eq!(slots, [1, 2, 3, 4, 5, 6]);
}

/// PQP-0098 / PQP-0099: a signer the admission left out is never asked.
#[tokio::test]
async fn a_signer_not_counted_is_never_asked() {
    let q = Quorum::new(1, &[1, 1], 0, 0b11);
    let mut l = q.life_of(t(at(12, 2, 0), at(12, 10, 0)), &[1]);
    let all: Vec<W> = q.side.verifier.signers().iter().map(|s| s.ua).collect();
    let (a, _, seen_a) = endpoint(vec![pending()]).await;
    let (b, _, seen_b) = endpoint(vec![pending()]).await;
    let p = paths(
        vec![(all[0], client(&[&a])), (all[1], client(&[&b]))],
        vec![],
    );
    q.round(&mut l, &p, at(12, 1, 0)).await;
    assert_eq!(
        (seen_a.lock().unwrap().len(), seen_b.lock().unwrap().len()),
        (0, 1)
    );
    let r = reach(&q.side, &p, |_| (7_856, 600, 3_600));
    assert!(r.iter().all(|r| r.path) && r.len() == 2);
    let none = reach(&q.side, &Paths::default(), |_| (7_856, 600, 3_600));
    assert!(none.iter().all(|r| !r.path));
}

/// PQP-0104: a proof over its bound is refused unverified, one that fails is verified once, and the same proof over another statement is
/// another question.
#[test]
fn handed_proof_bounded_then_verified_once() {
    let mut p = Proofs::default();
    let runs = std::cell::Cell::new(0);
    let (psid, stmt, altered) = ([1; 32], [2u8; 64], [3u8; 64]);
    let bad = Err("ProofNotValid");
    // the outcome of a call that would verify and fail; a proof that holds is `scaas-ua`'s to say (`handoff_tests.rs`)
    let mut check = |stmt: &[u8], proof: &[u8]| {
        let r = p.check((&psid, 8), stmt, proof, Some(100), |held| {
            assert!(held.get().is_none());
            runs.set(runs.get() + 1);
            Err::<(), _>(SdkError::ProofNotValid)
        });
        (r.map_err(|e| e.code()), runs.get())
    };
    assert_eq!(
        check(&stmt, &[0; 101]),
        (bad, 0),
        "own_bound_plus_one_refused_before_verification"
    );
    assert_eq!(check(&stmt, &[]), (bad, 0));
    // the altered statement first; the stored one with the same proof is verified on its own
    assert_eq!(check(&altered, &[0; 100]), (bad, 1));
    assert_eq!(
        check(&altered, &[0; 100]),
        (bad, 1),
        "same_junk_proof_handed_twice_verified_once"
    );
    assert_eq!(check(&stmt, &[0; 100]), (bad, 2));
    // a verifier that could not run is no answer about the proof
    for r in [Err(SdkError::Internal), Ok(())] {
        let want = r.is_ok();
        let got = p.check((&psid, 9), &stmt, &[0; 9], Some(100), |_| r);
        assert_eq!(got.is_ok(), want);
    }
}

#[test]
fn renewal_by_class() {
    let mut side = Quorum::new(1, &[1], 0, 1).side;
    assert_eq!(
        renewal("mtxPoolDepositComplete", &side).unwrap(),
        Renewal::Depositor,
        "step2_renewal_never_signed_by_a_relayer_key"
    );
    for e in ["mtxPoolWithdraw", "mtxPoolWithdrawStepB", "mtxPoolLink"] {
        assert_eq!(renewal(e, &side).unwrap(), Renewal::RelayerOrRecipient);
    }
    assert_eq!(
        renewal("mtxPoolRagequit", &side).unwrap(),
        Renewal::Own("poolAuth")
    );
    for e in ["mtxPoolDepositHidden", "mtxUnshield", "mtxUnshieldUnwrap"] {
        assert_eq!(
            renewal(e, &side).unwrap(),
            Renewal::Own("pqzAuth"),
            "debit_renewal_needs_no_new_signature"
        );
    }
    // V-5, X-2: a taxed entry's verdict names the token's own tax id: asked for once that id, and no other, is held
    let taxed = [
        (
            "mtxConfidentialPayWithTax",
            Renewal::Own("pqzAuth"),
            [0x7a; 32],
        ),
        ("mtxPoolPayWithTax", Renewal::RelayerOrRecipient, [0x7b; 32]),
    ];
    let expected = |entry, side: &Side| {
        Verdict::expected(&About { entry, ..about() }, side, NOON).map(|v| v.psid)
    };
    for n in [0, 1] {
        (side.tax_psid, side.pool_tax_psid) = (None, None);
        let id = [&mut side.tax_psid, &mut side.pool_tax_psid];
        *id.into_iter().nth(n).unwrap() = Some(taxed[n].2);
        for (i, (e, r, id)) in taxed.iter().enumerate() {
            if i == n {
                assert_eq!(renewal(e, &side).unwrap(), *r, "{e}");
                assert_eq!(expected(e, &side).unwrap(), *id, "{e}");
            } else {
                assert!(renewal(e, &side).is_err(), "{e} by the other id");
                assert!(expected(e, &side).is_err(), "{e} by the other id");
            }
        }
    }
    assert!(renewal("mtxPoolPostAspRoot", &side).is_err());
    // R7-1: only `[1]` counted, both contributions in hand: the request carries `[1]`
    assert_eq!(signing_list(&[vec![1]], &[0, 1]), Some(vec![1]));
    assert_eq!(signing_list(&[vec![0, 1], vec![1]], &[1]), Some(vec![1]));
    assert_eq!(signing_list(&[vec![0, 1]], &[1]), None);
}

/// R9-1: the replacement of a restored wallet reuses the handed `verdictValidUntil`, goes to B alone and is assembled with A's held part.
#[tokio::test]
async fn a_restored_wallet_reuses_the_handed_valid_until() {
    let q = Quorum::new(2, &[1, 1], 0, 0b11);
    let mut old = q.life(t(at(12, 2, 0), at(12, 10, 0)));
    q.with(&mut old, &[0]);
    let mut new = q.life_of(t(at(12, 5, 0), at(12, 10, 0)), &[1]);
    let ua = uas(&new)[0];
    let (b, _, _) = endpoint(vec![(
        200,
        answer(2, &new, &ua, 1, &q.sign(1, &new.expected)),
    )])
    .await;
    let p = paths(vec![(ua, client(&[&b]))], vec![]);
    q.round(&mut new, &p, at(12, 3, 0)).await;
    let (_, s) = q
        .on()
        .verdict(&[new, old], None, |_| true)
        .unwrap()
        .unwrap();
    assert_eq!(s.members.len(), 2);
}

const REGISTRY: &str = "0x5ca00000000000000000000000000000000000a1";

/// An `Sdk` whose chain `local` is the fake `c`.
async fn on_chain(c: &fake_chain::Fake) -> Arc<Sdk> {
    let endpoint = |url: String| crate::EndpointConfig {
        url,
        class: Class::Named,
        label: None,
        auth: None,
    };
    let chain_profile = crate::ChainProfile {
        key: "local".into(),
        family: crate::Family::Evm,
        chain_id: Some(fake_chain::CHAIN_ID),
        chain_uid: fake_chain::uid(),
        rpc: vec![endpoint(fake_chain::serve(c.clone()).await)],
        rpc_policy: Policy::Failover,
        gateways: vec![],
        registry: Some(REGISTRY.into()),
        factory: None,
        router: None,
        finality: crate::Finality::Finalized,
        tx_gas_cap: None,
        tokens: vec![],
        gas: Default::default(),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: Policy::Failover,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        gas_opt_in: vec![],
        dexes: vec![],
        wrappers: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    };
    Sdk::open(crate::SdkConfig {
        chain_profiles: vec![chain_profile],
        store: crate::vault::MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: crate::RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Default::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap()
}

/// PQP-0097, PQP-0101 on a chain: the verifier read at one block, a read that cannot be made named, a verdict asked of the chain.
#[tokio::test(flavor = "multi_thread")]
async fn verifier_read_and_verdict_asked_of_the_chain() {
    let c = fake_chain::fake();
    let sdk = on_chain(&c).await;
    let token = hex(&TOKEN);
    let e = read(&sdk, "local", &token).await.unwrap_err();
    assert_eq!(
        e.code(),
        "RecipientUnverified",
        "unreadable_verifier_config_sends_nothing"
    );
    // a native verifier at epoch 7, and the pool's id
    let mut native = [0u8; 32];
    native[12..].copy_from_slice(&[0x33; 20]);
    let put = |label: &str, w: &W| {
        let slot = hex(&slot_of(label).0);
        c.lock()
            .unwrap()
            .storage
            .insert((token.clone(), slot), hex(w));
    };
    put("pqzVerifierUA", &native);
    let (_, b, _) = slot_of("pqzVerifierEpoch");
    let mut epoch = [0u8; 32];
    epoch[31 - b] = 7;
    put("pqzVerifierEpoch", &epoch);
    put("psid", &[0x9c; 32]);
    let sel = |s: &str| fake_chain::keccak_hex(s.as_bytes())[..10].to_owned();
    c.lock()
        .unwrap()
        .answers
        .push((token.clone(), sel("poolPsid()"), hex(&[0x1a; 32])));
    let (side, line) = read(&sdk, "local", &token).await.unwrap();
    assert_eq!((side.ua, side.epoch), (native, 7));
    assert_eq!((side.psid, side.pool_psid), ([0x9c; 32], [0x1a; 32]));
    assert_eq!((side.tax_psid, side.pool_tax_psid), (None, None), "no view");
    for (view, w) in [
        ("proofSystemIdTax()", [0x7a; 32]),
        ("poolTaxPsid()", [0; 32]),
    ] {
        let answer = (token.clone(), sel(view), hex(&w));
        c.lock().unwrap().answers.push(answer);
    }
    let (taxed, _) = read(&sdk, "local", &token).await.unwrap();
    let ids = (taxed.tax_psid, taxed.pool_tax_psid);
    assert_eq!(ids, (Some([0x7a; 32]), None), "0: a token without a pool");
    assert!(matches!(
        side.verifier,
        Verifier::Single(Signer { kind: 0, .. })
    ));
    assert_eq!(line.bound(), Address::from(addr20(REGISTRY).unwrap()));
    // the verdict: the registry's word, a revert its refusal
    let q = Quorum::new(1, &[1], 0, 1);
    let life = q.life(t(at(12, 2, 0), at(12, 10, 0)));
    let sig = UASig {
        signature: vec![1; 65],
        ..UASig::default()
    };
    let asked = |ok: bool| {
        let mut c = c.lock().unwrap();
        c.answers
            .retain(|(_, d, _)| !d.starts_with(&hex(&requireAuthorizedCall::SELECTOR)));
        if ok {
            c.answers.push((
                REGISTRY.into(),
                hex(&requireAuthorizedCall::SELECTOR),
                "0x".into(),
            ));
        }
        c.call_revert = !ok;
    };
    asked(true);
    assert!(q.on().authorized(&sdk, "local", &life, &sig).await.unwrap());
    asked(false);
    let refused = q.on().authorized(&sdk, "local", &life, &sig).await;
    assert!(
        !matches!(refused, Ok(true)),
        "assembled_verdict_checked_by_eth_call_before_use"
    );
}

/// PQP-0097: an `msig` verifier is read by its structure in force, its signers the slots that are both enabled and accepted.
#[tokio::test(flavor = "multi_thread")]
async fn an_msig_verifier_is_read_by_its_accepted_slots() {
    use alloy::sol_types::SolValue;
    let q = Quorum::new(3, &[1, 2, 1], 0, 0b111);
    let c = fake_chain::fake();
    let sdk = on_chain(&c).await;
    let token = hex(&TOKEN);
    let sel = |s: &str| fake_chain::keccak_hex(s.as_bytes())[..10].to_owned();
    let slot = |label: &str| hex(&slot_of(label).0);
    {
        let mut c = c.lock().unwrap();
        let ua = hex(&q.side.ua);
        c.storage
            .insert((token.clone(), slot("pqzVerifierUA")), ua.clone());
        c.answers
            .push((token.clone(), sel("poolPsid()"), hex(&[0x1a; 32])));
        let of = |name: &str, id: &W| format!("{}{}", sel(name), &hex(id)[2..]);
        let bytes = |b: &[u8]| alloy::primitives::Bytes::from(b.to_vec());
        let r = (MSIG, bytes(&q.first)).abi_encode_params();
        let call = of("registrationOf(bytes32)", &q.side.ua);
        c.answers.push((REGISTRY.into(), call, hex(&r)));
        // slot 1 is not accepted, whatever the enabled word says
        let bits = |b: u8| alloy::primitives::B256::with_last_byte(b);
        let st = (0u64, bits(0b111), bits(0b101)).abi_encode();
        let call = of("msigStateOf(bytes32)", &q.side.ua);
        c.answers.push((REGISTRY.into(), call, hex(&st)));
    }
    let (side, _) = read(&sdk, "local", &token).await.unwrap();
    let Verifier::Msig {
        version,
        threshold,
        slots,
    } = side.verifier
    else {
        panic!("a quorum");
    };
    assert_eq!((version, threshold), (0, 3));
    let all = q.side.verifier.signers();
    assert_eq!(slots, [all[0].clone(), all[2].clone()]);
}

/// PQP-0098, VS-0007: a `webauthn-p256` signer, whose longest result fits no JSON answer, is counted by an endpoint or by a store
/// alone, and asked in ABI at each: the request's form at the endpoint, its row's in the store.
#[tokio::test]
async fn a_webauthn_signer_is_counted_and_asked_in_abi() {
    let mut q = Quorum::new(1, &[1], 0, 1);
    let Verifier::Msig { slots, .. } = &mut q.side.verifier else {
        panic!("a quorum");
    };
    slots[0].kind = 0x0100;
    let ua = slots[0].ua;
    let (url, _, seen) = endpoint(vec![code("BUSY"), pending()]).await;
    let shelf = Arc::new(Shelf::default());
    let (both, store) = (
        paths(vec![(ua, client(&[&url]))], vec![(ua, shelf.clone())]),
        paths(vec![], vec![(ua, shelf.clone())]),
    );
    let asked = super::super::price::Asked {
        chain_id: 22779,
        epoch: 7,
        valid_until: NOON,
        auth: &[65],
        margin: 180,
    };
    let count = |p: &Paths| {
        let r = reach(&q.side, p, |_| (7_856, 600, 600));
        super::super::price::counted(&q.side.verifier.signers()[0], true, &r, &asked)
    };
    assert_eq!(count(&store), Some(Encoding::Abi));
    assert_eq!(count(&both), Some(Encoding::Abi));
    let sig = json!({"keyData": "0x", "signature": hex(&[0x77; 65]), "members": []});
    let admitted = Admission {
        signers: vec![(0, Encoding::Abi)],
        worst: Worst::default(),
    };
    let times = t(at(12, 2, 0), at(12, 10, 0));
    let mut l = Life::with_auth(&about(), &q.side, times, ("requestSig", sig), &admitted).unwrap();
    q.round(&mut l, &both, NOON).await;
    let r = &l.request;
    let row = json!({"v": 1, "verifier": r["verifier"], "expiresAt": r["expiresAt"], "request": r});
    let row = scaas_ua::facade::pqz_pool::pqz_request_row_abi(&row).unwrap();
    assert_eq!(*shelf.put.lock().unwrap(), [row]);
    // the store has it: its signer's endpoint again after a minute alone
    assert_eq!(seen.lock().unwrap().len(), 1);
    q.round(&mut l, &both, NOON + 60).await;
    let abi = pqz_request_abi(&l.request).unwrap();
    let sent = seen.lock().unwrap()[1].clone();
    assert_eq!(sent.0, "POST /v1/pqz-verify");
    assert_eq!(sent.1, String::from_utf8_lossy(&abi));
    assert_eq!(shelf.put.lock().unwrap().len(), 1);
}

#[path = "carrier_tests.rs"]
mod carrier;

/// ARCH-POS-0047: a node's block time so high that a sum passes the last one leaves no time to ask in, and no panic.
#[test]
fn a_head_at_the_end_of_time_leaves_none() {
    let draw = |head| times(head, (600, 3_600), None, 180, |_| 0);
    assert!(draw(at(12, 0, 0)).is_some(), "the control");
    for before in (0..1_500).step_by(20) {
        let _ = draw(u64::MAX - before);
    }
    assert_eq!(draw(u64::MAX - 100), None);
}

/// VS-0003, PQP-0104: the request of every class that its party authenticates by `requestSig`, as this client builds it, is clientkeys'
/// row: its `requestId` and the digest that party signs.
#[test]
fn each_class_asks_the_request_of_its_row() {
    use super::super::fixture::{arr, vectors, SET};
    use scaas_ua::facade::pqz_pool::PqzPoolVerifyClass::{NoteIn, NoteOut};
    let f = vectors(&format!("pqz-pool/{SET}/typed-signer.json"));
    let mut seen = vec![];
    for r in f["verifyRequests"].as_array().unwrap() {
        if r["class"] == "disclose" {
            continue;
        }
        let (name, q) = (r["name"].as_str().unwrap(), &r["request"]);
        let mut named = q["op"].as_object().unwrap().clone();
        let entry = named.remove("entry").unwrap();
        let bytes = |k: &str| crate::op::unhex(q[k].as_str().unwrap()).unwrap();
        let time = |k: &str| q[k].as_str().unwrap().parse().unwrap();
        let about = About {
            chain_id: q["chainId"].as_u64().unwrap(),
            token: arr(&q["token"]),
            entry: ENTRIES.iter().find(|e| entry == **e).unwrap(),
            args: named.remove("args").unwrap(),
            named,
            statement: bytes("statement"),
            proof: bytes("proof"),
            subject: arr(&q["subject"]),
        };
        let mut side = Quorum::new(1, &[1], 0, 1).side;
        side.ua = arr(&q["verifier"]);
        side.epoch = q["pqzVerifierEpoch"].as_u64().unwrap() as u32;
        let t = Times {
            expires_at: time("expiresAt"),
            valid_until: time("verdictValidUntil"),
        };
        let built = request(&about, &side, t);
        let id = pqz_request_id(&built).unwrap();
        assert_eq!(id, arr::<32>(&r["requestId"]), "{name}");
        let of = PqzPoolDomain {
            contract: arr(&r["domain"]["contract"]),
            chain_id: r["domain"]["chainId"].as_u64().unwrap(),
            chain_uid: arr(&r["domain"]["chainUid"]),
        };
        let (class_, by) = match entry == "mtxPoolDepositComplete" {
            true => (NoteIn, Renewal::Depositor),
            false => (NoteOut, Renewal::RelayerOrRecipient),
        };
        let td = verify_request_typed_data(&of, class_, &id, &built).unwrap();
        assert_eq!(td.digest().unwrap(), arr::<32>(&r["digest"]), "{name}");
        assert_eq!(class(about.entry).unwrap(), by, "{name}");
        seen.push(about.entry);
    }
    seen.dedup();
    assert_eq!(seen.len(), 6, "{seen:?}");
}
