// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! scripts/bench: the app cores' key operations through `AppKeys`' public API, a release build without a test feature: Argon2id
//! at PqVault's parameters, sealing an item, wrapping a key to a KEM key, and a PqChat tree session (genesis, a commit, and a
//! member's replay of each). `app_bench [runs, default 21] [members, default 8 64]`. One JSON line per operation, `prove` the
//! making side and `verify` the opening one. The tree's home is a model of the contract's views, honest and in memory. UNAUDITED.
use scaas_ua::ua_portable::{app_purpose, kem_record_digest};
use scaas_ua::wallet::tree::{
    key_of, path_from_list, tree_prepare, BuiltCommit, CommitInput, PathCt, TargetKey, TreeDevice,
    TreeReader, TreeScope, View, PQCHAT_TREE,
};
use scaas_ua::wallet::tree_public::{KemRecord, Leaf, Node, Tree, ZERO};
use scaas_ua::wallet::{AppKeys, Argon2Params, KemKeyPair, KeyUsage, Nonce, Result, UaKey, Wallet};
use scaas_ua::{keccak256, purpose_tag};
use serde_json::{json, Value};

#[path = "../../../scripts/bench/meter.rs"]
mod meter;

const WORDS: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const MLDSA65: u16 = 0x0131;
const INFO: &[u8] = br#"{"stores":[{"kind":"matrix","room":"!a:example.org"}]}"#;

/// PqChat's tree under a bench app's purpose, so no signature here is one of PqChat's.
const SCOPE: &TreeScope = &TreeScope {
    purpose: || app_purpose(&app()).unwrap(),
    ..PQCHAT_TREE
};
fn app() -> [u8; 32] {
    keccak256(b"scaas.bench.tree.v1")
}
fn hx(b: &[u8]) -> String {
    b.iter().fold("0x".into(), |s, x| s + &format!("{x:02x}"))
}

struct Member {
    ua: [u8; 32],
    key: UaKey,
    kem: KemKeyPair,
}
impl Member {
    fn new(w: &Wallet, i: u32) -> Member {
        let key = w.ua_key(MLDSA65, 0, i).unwrap();
        let (ua, kem) = (key.ua().unwrap(), KemKeyPair::generate_ephemeral().unwrap());
        Member { ua, key, kem }
    }
    /// The registry record of its KEM key at version 1.
    fn record(&self) -> KemRecord {
        let pk = self.kem.kem_pk();
        let d = kem_record_digest(&self.ua, 1, &pk).unwrap();
        KemRecord::Version {
            kind: MLDSA65,
            key_data: self.key.key_data(),
            kem_pk: pk,
            sig: self.key.sign_ua(&purpose_tag("kem").unwrap(), &d).unwrap(),
        }
    }
}

/// The session's state as the contract's views serve it: the genesis, and one commit after it.
struct Home<'a> {
    members: &'a [Member],
    records: &'a [KemRecord],
    tree_id: [u8; 32],
    genesis: Tree,
    session: (Value, Value),
    ids: Vec<[u8; 32]>,
    wraps: Vec<Value>,
    commit: Option<(BuiltCommit, Value)>,
}
impl Home<'_> {
    fn tree(&self) -> &Tree {
        self.commit.as_ref().map_or(&self.genesis, |c| &c.0.tree)
    }
    /// The commit's path nodes, in its node keys' order.
    fn path(&self) -> Vec<u32> {
        let c = self.commit.as_ref();
        c.and_then(|c| path_from_list(0, &c.0.ct_targets, c.0.tree.leaves))
            .unwrap_or_default()
    }
}
impl TreeReader for Home<'_> {
    fn read(&mut self, v: View) -> Result<Value> {
        let (t, path) = (self.tree(), self.path());
        let commit = || &self.commit.as_ref().expect("a commit").0;
        Ok(match v {
            View::SessionOf => json!({"record": self.session.0, "sig": self.session.1}),
            View::TreeOf => {
                json!({"treeId": hx(&self.tree_id), "leaves": t.leaves, "used": t.used, "treeHash": hx(&t.tree_hash()),
                    "genesisTreeHash": hx(&self.genesis.tree_hash()), "sincePath": t.since_path, "owed": 0})
            }
            View::TreeLeaves => (0..t.leaves)
                .map(|i| match t.leaf(i) {
                    Some(l) => {
                        json!({"ua": hx(&l.ua), "keyId": l.key_id, "joinEpoch": 0, "wrapIndex": i, "kemHash": hx(&l.kem_hash)})
                    }
                    None => {
                        json!({"ua": hx(&ZERO), "keyId": 0, "joinEpoch": 0, "wrapIndex": 0, "kemHash": hx(&ZERO)})
                    }
                })
                .collect(),
            View::TreeNodes => (0u32..)
                .zip(t.node_hashes())
                .map(|(x, h)| {
                    let key = match t.node(x) {
                        Node::Parent(k) => *k,
                        _ => ZERO,
                    };
                    json!({"hash": hx(&h), "keyHash": hx(&key), "epoch": u8::from(path.contains(&x))})
                })
                .collect(),
            View::TreeNodeKey(x) => {
                let i = path.iter().position(|y| *y == x);
                json!(i.map_or("0x".into(), |i| hx(&commit().node_keys[i])))
            }
            View::EpochsOf => self.ids.iter().map(|e| hx(e)).collect(),
            View::CommitOf(0) => json!({"record": self.session.0, "sig": self.session.1}),
            View::CommitOf(_) => {
                json!({"record": commit().record, "sig": self.commit.as_ref().map(|c| &c.1)})
            }
            View::PathListOf(0) => json!({"ctTargets": [], "ctHashes": []}),
            View::PathListOf(_) => {
                let hashes: Vec<_> = commit().ct_hashes.iter().map(|x| hx(x)).collect();
                json!({"ctTargets": commit().ct_targets, "ctHashes": hashes})
            }
            View::PathCtAt(_, j) => PathCt::to_json(&commit().cts[j]),
            View::WrapAt(_, i) => self.wraps[i].clone(),
            View::GoneOf(_) => json!({"kind": 0, "epoch": 0}),
            View::LeaveCount(_) | View::RemovalCount(_) => json!(0),
            View::LeaveAt(..) | View::RemovalAt(..) => Value::Null,
            View::GoneOwnKeyOf(..) | View::GoneKeyOf(_) => {
                json!({"gone": false, "joinEpoch": 0, "endEpoch": 0})
            }
            View::KemKeyAt(ua, _) => {
                let i = self.members.iter().position(|m| m.ua == *ua);
                match i.map(|i| &self.records[i]) {
                    Some(KemRecord::Version { kem_pk, sig, .. }) => {
                        json!({"kemPk": hx(kem_pk), "sig": hx(sig)})
                    }
                    _ => json!({"kemPk": "0x", "sig": "0x"}),
                }
            }
        })
    }
    fn ua_key_of(&self, ua: &[u8; 32]) -> Option<(u16, Vec<u8>)> {
        let m = self.members.iter().find(|m| m.ua == *ua)?;
        Some((MLDSA65, m.key.key_data()))
    }
    fn accepted(&self, _: &[u8; 32], _: u16) -> bool {
        true
    }
    fn msig_at(&self, _: &[u8; 32], _: u64) -> Option<(Vec<u8>, [u8; 32])> {
        None
    }
    fn registration(&self, _: &[u8; 32]) -> Option<(scaas_ua::ua_portable::UAAttrs, Vec<u8>)> {
        None
    }
}

fn tree(w: &Wallet, keys: &AppKeys, n: usize, size: u32) {
    let members: Vec<Member> = (0..size).map(|i| Member::new(w, i)).collect();
    let records: Vec<KemRecord> = members.iter().map(Member::record).collect();
    let list = |m: &Member| json!({"ua": hx(&m.ua), "keyId": 1, "via": hx(&ZERO)});
    let session = json!({"creator": hx(&members[0].ua), "nonce": 1, "homeChain": hx(&[7; 32]),
        "homeChatContract": hx(&[0xc4; 20]), "admins": [hx(&members[0].ua)],
        "members": members.iter().map(list).collect::<Vec<_>>(), "groupMode": 1, "pathRefreshBound": 0, "treeLeaves": 512});
    let (s, g) = meter::run(n, |_| {
        let made = keys.tree_create_genesis(SCOPE, &session, &records, INFO);
        made.expect("a genesis")
    });
    let digest = (SCOPE.typed)("PqChatSession", g.record.clone())
        .and_then(|t| t.digest())
        .unwrap();
    let sig = members[0].key.sign_ua_app(&app(), &digest).unwrap();
    let cold: Vec<Leaf> = members
        .iter()
        .map(|m| Leaf {
            ua: m.ua,
            key_id: 1,
            kem_hash: keccak256(&m.kem.kem_pk()),
        })
        .collect();
    let mut home = Home {
        members: &members,
        records: &records,
        tree_id: g.tree_id,
        genesis: Tree::cold_with(&cold, 0, false, 512).unwrap(),
        session: (g.record, json!(hx(&sig))),
        ids: vec![g.session_id],
        wraps: g.wraps,
        commit: None,
    };
    let last = &members[members.len() - 1];
    let device = TreeDevice {
        ua: last.ua,
        key_id: 1,
        kem: &last.kem,
    };
    let replay = |home: &mut Home| {
        let (s, r) = meter::run(n, |_| {
            let r = keys.tree_replay(SCOPE, home, &device, None, 0);
            r.expect("replays").expect("a member")
        });
        assert!(r.epochs.iter().all(|e| e.k.is_some()), "every epoch opened");
        s
    };
    let v = replay(&mut home);
    let op = format!("group session, {size} members: create / a member opens it");
    meter::line(&op, Some(&s), Some(&v), &[]);

    let prep = tree_prepare(SCOPE, &mut home, None).expect("the head");
    let parent = prep.tree().clone();
    let (s, made) = meter::run(n, |_| {
        let mut key = |x: u32| match parent.node(x) {
            Node::Leaf(l) => {
                let i = members.iter().position(|m| m.ua == l.ua).unwrap();
                Ok(TargetKey::Record(Box::new(records[i].clone())))
            }
            _ => key_of(&mut home, &parent, x).map(TargetKey::Key),
        };
        let input = CommitInput {
            parent: &prep,
            session_id: g.session_id,
            tree_id: g.tree_id,
            author: members[0].ua,
            leaf: 0,
            key_id: 1,
            kem: &members[0].kem,
            removes: vec![],
            adds: vec![],
            admins: vec![members[0].ua],
            info: None,
            key_of: &mut key,
        };
        let p = keys.tree_prepare_commit(SCOPE, input).expect("a commit");
        p.sign(&members[0].key).expect("signs")
    });
    home.ids.push(made.0.epoch_id);
    home.commit = Some((made.0, json!(hx(&made.1.signature))));
    let v = replay(&mut home);
    let op = format!("group key refresh, {size} members: commit / a member replays both epochs");
    meter::line(&op, Some(&s), Some(&v), &[]);
}

fn main() {
    let n = meter::count(1, 21);
    let w = Wallet::from_mnemonic(WORDS, "").unwrap();
    let keys = w.app_keys();
    let vault = Argon2Params {
        m_kib: 65_536,
        t: 3,
        p: 4,
    };
    let (s, _) = meter::run(n, |_| {
        keys.argon2id(b"a bench passphrase", &[7; 16], vault)
            .unwrap()
    });
    meter::line("Argon2id, 64 MiB, 3 passes, 4 lanes", Some(&s), None, &[]);

    let data = keys.random_key(KeyUsage::Data).unwrap();
    for (name, len) in [("4 KiB", 4 << 10), ("1 MiB", 1 << 20)] {
        let item = vec![0x42; len];
        let seal = |_| keys.seal(&data, Nonce::Random, b"bench", &item).unwrap();
        let (s, ct) = meter::run(n, seal);
        let (v, _) = meter::run(n, |_| {
            keys.open(&data, Nonce::Random, b"bench", &ct).unwrap()
        });
        let op = format!("seal / open an item of {name} (AES-256-GCM-SIV)");
        meter::line(&op, Some(&s), Some(&v), &[]);
    }

    let (kem, key) = (
        KemKeyPair::generate_ephemeral().unwrap(),
        keys.random_key(KeyUsage::KeyWrap).unwrap(),
    );
    let pk = kem.kem_pk();
    let wrap = |_| keys.kem_wrap(&key, b"bench", b"aad", &pk).unwrap();
    let (s, x) = meter::run(n, wrap);
    let (v, _) = meter::run(n, |_| {
        let k = keys.kem_unwrap(&kem, &x, b"bench", b"aad", KeyUsage::KeyWrap);
        k.unwrap()
    });
    let op = "wrap / unwrap a key (ML-KEM-1024 with X25519)";
    meter::line(op, Some(&s), Some(&v), &[]);

    let sizes: Vec<u32> = std::env::args()
        .skip(2)
        .map(|a| a.parse().expect("members: a number"))
        .collect();
    for size in if sizes.is_empty() { vec![8, 64] } else { sizes } {
        tree(&w, &keys, n, size);
    }
}
