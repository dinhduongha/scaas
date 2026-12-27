// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A Zether pool on a [`World`]'s fake chain: a history of `smartcontracts/vectors/zether-pool/state.json` (forge's words), its
//! token in the factory's catalogue, at the rows `namespaces.json` pins, as the SDK's own tests load it. UNAUDITED.
use super::zether_world::{add, be, hex, map_slot, put, unhex};
use super::*;
use scaas_ua::facade::zether_pool::cmd::PoolHandles;
use scaas_ua::facade::zether_pool::tree::{
    asp_tree, association_tree, note_tree, AspEntry, DepositPosition, PathFollow, TreeRun,
    TreeState,
};
use scaas_ua::factory::{clone_runtime, ChainEnv};
use serde_json::json;
use std::sync::OnceLock;

type W = [u8; 32];

fn read_json(path: &str) -> Value {
    let p = format!("{}/../../smartcontracts/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn word(s: &str) -> W {
    unhex(s).try_into().unwrap()
}

/// The row `(slot, inner, byte)` of `label` in the pool's pinned layout.
fn row(label: &str) -> (W, u64, usize) {
    static PIN: OnceLock<Value> = OnceLock::new();
    let p =
        PIN.get_or_init(|| read_json("evm/test/v2/layout/namespaces.json")["zetherPool"].clone());
    let i = p["labels"]
        .as_array()
        .unwrap()
        .iter()
        .position(|l| l == label);
    let i = i.unwrap_or_else(|| panic!("{label} not in the pin"));
    let at = |k: &str| p[k][i].as_u64().unwrap();
    let slot = add(&word(p["root"].as_str().unwrap()), at("slots"));
    (slot, at("inner"), at("bytes") as usize)
}

fn get(w: &World, token: &str, slot: &W) -> W {
    let c = w.chain.lock().unwrap();
    let k = (token.to_owned(), hex(slot));
    c.storage.get(&k).map_or([0; 32], |x| word(x))
}

/// The byte of `label`'s row, in the word at `slot`, set to `to`.
fn set_byte(w: &World, token: &str, label: &str, slot: &W, to: u8) {
    let mut x = get(w, token, slot);
    x[31 - row(label).2] = to;
    put(&w.chain, token, slot, &x);
}

/// The history `name` at its page set `at`, on `w`'s chain: its token.
pub fn pool(w: &World, name: &str, at: &str) -> String {
    let state = read_json("vectors/zether-pool/state.json");
    let named = |of: &Value, n: &str| {
        of.as_array()
            .unwrap()
            .iter()
            .find(|x| x["name"] == n)
            .unwrap()
            .clone()
    };
    let h = named(&state["histories"], name);
    let set = named(&h["pageSets"], at);
    let token = h["token"].as_str().unwrap().to_ascii_lowercase();
    let pairs = |k: &str| -> Vec<(String, String)> {
        let lower = |v: &Value| v.as_str().unwrap().to_ascii_lowercase();
        set[k]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (lower(&p[0]), lower(&p[1])))
            .collect()
    };
    let env = ChainEnv {
        chain_uid: word(&fake_chain::uid()),
        registry: unhex(World::REGISTRY).try_into().unwrap(),
        gov_router: [0; 20],
        smart_key_account_impl: [0; 20],
        hedera: false,
        deps: vec![],
        params: vec![],
    };
    {
        let mut c = w.chain.lock().unwrap();
        for (k, v) in pairs("words") {
            c.storage.insert((token.clone(), k), v);
        }
        c.code.extend(pairs("code"));
        c.code
            .insert(token.clone(), hex(&clone_runtime(&[0xd0; 20], &env)));
    }
    // the factory's record: class 1, kind 2 (NORMAL_ZETHER)
    let mut rec = [0u8; 32];
    (rec[29], rec[31]) = (2, 1);
    let mut key = [0u8; 32];
    key[12..].copy_from_slice(&unhex(&token));
    put(
        &w.chain,
        World::FACTORY,
        &add(&map_slot(&key, &be(8)), 1),
        &rec,
    );
    token
}

fn flag(label: &W) -> W {
    let (slot, inner, _) = row("deposits[V].excluded");
    add(&map_slot(label, &slot), inner)
}

/// The labels of the pool's deposits, in their order.
pub fn labels(w: &World, token: &str) -> Vec<W> {
    let len = row("depositLabels.length").0;
    let n = get(w, token, &len)[31];
    (0..n)
        .map(|i| get(w, token, &add(&scaas_ua::keccak256(&len), i.into())))
        .collect()
}

fn association(w: &World, token: &str, follow: Option<u32>) -> TreeRun {
    let at = row("deposits[V].excluded").2;
    let of = |label: W| DepositPosition {
        label,
        excluded: get(w, token, &flag(&label))[31 - at] != 0,
    };
    let all: Vec<_> = labels(w, token).into_iter().map(of).collect();
    association_tree(
        &TreeState::empty(),
        &[&all],
        follow.map(PathFollow::new).as_ref(),
    )
    .unwrap()
}

/// The 32 siblings of deposit `i` in the association tree now.
pub fn siblings(w: &World, token: &str, i: u32) -> Vec<String> {
    association(w, token, Some(i))
        .path()
        .unwrap()
        .iter()
        .map(|s| hex(s))
        .collect()
}

/// The pool is `CHAIN_DERIVED`, its window the root of the deposits it holds, at `epoch`.
pub fn chain_derived(w: &World, token: &str, epoch: u32) {
    set_byte(w, token, "associationMode", &row("associationMode").0, 1);
    put(
        &w.chain,
        token,
        &row("assocRoots[0]").0,
        &association(w, token, None).root,
    );
    let mut x = [0u8; 32];
    x[24..28].copy_from_slice(&1u32.to_be_bytes());
    x[28..].copy_from_slice(&epoch.to_be_bytes());
    put(&w.chain, token, &row("assocEpoch").0, &x);
}

/// The issuer excluded deposit `i`: every other label's path is another now.
pub fn excluded(w: &World, token: &str, i: usize) {
    set_byte(
        w,
        token,
        "deposits[V].excluded",
        &flag(&labels(w, token)[i]),
        1,
    );
    chain_derived(w, token, 1);
}

/// The pool is `NAMED_ASP`.
pub fn named_asp(w: &World, token: &str) {
    set_byte(w, token, "associationMode", &row("associationMode").0, 2);
}

/// `x` with the big-endian field of `label`'s row holding `v`, or what that field holds.
fn with(mut x: W, label: &str, v: u64) -> W {
    let r = field(label);
    let n = r.len();
    x[r].copy_from_slice(&v.to_be_bytes()[8 - n..]);
    x
}

fn held(x: &W, label: &str) -> u64 {
    let of = &x[field(label)];
    of.iter().fold(0, |a, b| (a << 8) | u64::from(*b))
}

fn field(label: &str) -> std::ops::Range<usize> {
    let p = read_json("evm/test/v2/layout/namespaces.json")["zetherPool"].clone();
    let i = p["labels"]
        .as_array()
        .unwrap()
        .iter()
        .position(|l| l == label)
        .unwrap();
    let end = 32 - row(label).2;
    end - p["widths"][i].as_u64().unwrap() as usize..end
}

/// The slot of `label`'s entry for `key`.
fn entry(label: &str, key: &W) -> W {
    let (slot, inner, _) = row(label);
    add(&map_slot(key, &slot), inner)
}

/// The wallet of the words `m`, one for the whole run: one dropped locks its handles, and a pool handle takes no other's signer.
pub fn kept(m: &str) -> &'static scaas_ua::wallet::Wallet {
    type All = Vec<(String, &'static scaas_ua::wallet::Wallet)>;
    static ALL: std::sync::Mutex<All> = std::sync::Mutex::new(vec![]);
    let mut all = ALL.lock().unwrap();
    if let Some((_, w)) = all.iter().find(|(x, _)| x == m) {
        return w;
    }
    let w = scaas_ua::wallet::Wallet::from_mnemonic(m, "").unwrap();
    let w = Box::leak(Box::new(w));
    all.push((m.to_owned(), w));
    w
}

/// The pool handle of the UA `ua` of the words `m`.
pub fn handle(m: &str, ua: W, token: &str) -> scaas_ua::wallet::ZetherPoolSpend {
    let w = kept(m);
    let uid = word(&fake_chain::uid());
    w.zether_pool_spend(ua, uid, unhex(token).try_into().unwrap())
        .unwrap()
}

pub fn call(h: &scaas_ua::wallet::ZetherPoolSpend, cmd: &str, body: &Value) -> Value {
    let out = h.pool_call(cmd, body.to_string().as_bytes(), &PoolHandles::default());
    serde_json::from_str(&out.unwrap_or_else(|e| panic!("{cmd}: {e:?}"))).unwrap()
}

/// A public deposit as the pool holds it.
pub struct Deposit {
    /// its leaf index
    pub at: u64,
    pub label: W,
    /// its salt, as the depositor kept it
    pub salt: String,
    pub nonce: u64,
}

/// The history's own deposits, spends and deliveries are none of the pool's; its leaves are.
pub fn emptied(w: &World, token: &str) {
    put(&w.chain, token, &row("depositLabels.length").0, &be(0));
    let counters = row("nextIndex").0;
    let c = with(
        with(get(w, token, &counters), "spendCount", 0),
        "deliveryCount",
        0,
    );
    put(&w.chain, token, &counters, &c);
}

/// Whether the history of `token` is of a pool that lets a note's owner alone read its line.
fn creator(token: &str) -> bool {
    let state = read_json("vectors/zether-pool/state.json");
    let all = state["histories"].as_array().unwrap();
    let h = all
        .iter()
        .find(|h| h["token"].as_str().unwrap().eq_ignore_ascii_case(token));
    h.unwrap()["name"].as_str().unwrap().starts_with("creator")
}

/// A public withdraw written as the contract writes it: the nullifier `nf` spent, its change at `leaf`.
pub fn withdrawn(w: &World, token: &str, nf: &W, leaf: &W, (amount, fee): (u64, u64)) {
    let mut all = leaves(w, token);
    let at = all.len() as u64;
    all.push(*leaf);
    let to = |slot: &W, x: &W| put(&w.chain, token, slot, x);
    to(&entry("leaves[U]", &be(at)), leaf);
    let root = note_tree(&TreeState::empty(), &[&all.concat()], None)
        .unwrap()
        .root;
    to(&row("roots[0]").0, &root);
    let counters = row("nextIndex").0;
    to(
        &counters,
        &with(
            with(get(w, token, &counters), "nextIndex", at + 1),
            "rootCount",
            1,
        ),
    );
    spent(w, token, nf, 1, at as u32, amount);
    let slot = entry("nullifiers[V]", nf);
    let mut r = get(w, token, &slot);
    r[11..19].copy_from_slice(&fee.to_be_bytes());
    to(&slot, &r);
}

/// The leaves of the pool, in their order.
pub fn leaves(w: &World, token: &str) -> Vec<W> {
    let n = held(&get(w, token, &row("nextIndex").0), "nextIndex");
    (0..n)
        .map(|i| get(w, token, &entry("leaves[U]", &be(i))))
        .collect()
}

/// The public deposit of `v` by `ua` (`h`), for itself or on `payee`'s request, written as the contract writes it, its delivery
/// record with it unless `lost`.
pub fn deposited(
    w: &World,
    token: &str,
    (h, ua): (&scaas_ua::wallet::ZetherPoolSpend, &W),
    v: u64,
    payee: Option<&Value>,
    lost: bool,
) -> Deposit {
    let nonces = entry("poolNonce[U]", ua);
    let nonce = held(&get(w, token, &nonces), "poolNonce[U]");
    let mut args = json!({"domain": {"contract": token, "chainId": fake_chain::CHAIN_ID, "chainUid": fake_chain::uid()},
        "denomination": v, "nonce": nonce, "validUntilBlock": 1u64 << 40, "creator": creator(token), "dummy": false});
    let mut shown = json!({"amount": v, "fee": 0, "auditor": false, "groupTerms": false});
    if let Some(p) = payee {
        args["payee"] = p.clone();
        let n = |k: &str| u64::from_str_radix(&p[k].as_str().unwrap()[2..], 16).unwrap();
        shown["payee"] = json!({"recipient": p["recipient"], "kemVersion": n("kemVersion"), "kemPkHash": p["kemPkHash"],
            "k": n("k"), "aK": p["aK"]});
    }
    let b = call(
        h,
        "poolDepositPublic",
        &json!({"args": args, "shown": shown}),
    );
    let mut d = b["fields"]["delivery"].clone();
    if lost {
        let n = d["sealedNote"].as_str().unwrap().len();
        d["sealedNote"] = json!(format!("0x{}", "01".repeat(n / 2 - 1)));
    }
    let built = json!({"label": b["label"], "leaf": b["leaf"], "salt": b["fields"]["salt"], "nonce": nonce, "delivery": d});
    landed(w, token, ua, v, &built)
}

/// The public deposit `b` of `ua`, by its named fields, written as the contract writes it.
pub fn landed(w: &World, token: &str, ua: &W, v: u64, b: &Value) -> Deposit {
    let text = |k: &str| b[k].as_str().unwrap().to_owned();
    let (label, leaf, salt) = (word(&text("label")), word(&text("leaf")), text("salt"));
    let nonce = b["nonce"].as_u64().unwrap();
    let nonces = entry("poolNonce[U]", ua);
    let mut all = leaves(w, token);
    let at = all.len() as u64;
    all.push(leaf);
    let to = |slot: &W, x: &W| put(&w.chain, token, slot, x);
    to(&entry("leaves[U]", &be(at)), &leaf);
    let root = note_tree(&TreeState::empty(), &[&all.concat()], None)
        .unwrap()
        .root;
    to(&row("roots[0]").0, &root);
    let len = row("depositLabels.length").0;
    let n = held(&get(w, token, &len), "depositLabels.length");
    to(&add(&scaas_ua::keccak256(&len), n), &label);
    to(&len, &be(n + 1));
    to(&entry("deposits[V].depositor", &label), ua);
    let mut r = [0u8; 32];
    r[..8].copy_from_slice(&v.to_be_bytes());
    r[8..24].copy_from_slice(&unhex(&salt));
    to(&entry("deposits[V].ref", &label), &r);
    let x = with([0; 32], "deposits[V].leafIndex", at);
    to(
        &entry("deposits[V].leafIndex", &label),
        &with(x, "deposits[V].source", 2),
    );
    to(&nonces, &with([0; 32], "poolNonce[U]", nonce + 1));
    let counters = row("nextIndex").0;
    let mut c = with(get(w, token, &counters), "nextIndex", at + 1);
    c = with(c, "rootCount", 1);
    let d = &b["delivery"];
    let of = |k: &str| unhex(d[k].as_str().unwrap());
    if !of("kemCt").is_empty() {
        let i = held(&c, "deliveryCount");
        let ptr = [0xe0 + i as u8; 20];
        let scheme = d["kemScheme"]
            .as_u64()
            .or_else(|| d["kemScheme"].as_str()?.parse().ok())
            .unwrap() as u8;
        let data = [
            vec![0, scheme],
            of("kemCt"),
            of("sealedNote"),
            of("creatorMemo"),
        ]
        .concat();
        w.chain.lock().unwrap().code.insert(hex(&ptr), hex(&data));
        let mut r = with([0; 32], "deliveries[U].leafIndex", at);
        r[8..28].copy_from_slice(&ptr);
        to(&entry("deliveries[U].leafIndex", &be(i)), &r);
        c = with(c, "deliveryCount", i + 1);
    }
    to(&counters, &c);
    Deposit {
        at,
        label,
        salt,
        nonce,
    }
}

/// The nullifier of the live note of `ua`'s own deposit `d`, as its seed derives it.
pub fn nullifier(w: &World, token: &str, h: &scaas_ua::wallet::ZetherPoolSpend, d: &Deposit) -> W {
    let of = |l: &str| hex(&get(w, token, &entry(l, &d.label)));
    let all = leaves(w, token);
    let body = json!({"creator": creator(token), "group": false,
        "run": {"start": 0, "pages": [all.iter().map(|l| hex(l)).collect::<Vec<_>>()], "nextIndex": all.len(), "deliveries": []},
        "deliveryFirst": 0, "deliveryCount": 0,
        "deposits": [{"label": hex(&d.label), "depositor": of("deposits[V].depositor"), "reference": of("deposits[V].ref"),
            "leafIndex": d.at, "source": 2}],
        "spends": [], "publicNonceFirst": d.nonce, "publicNonces": 1, "transfers": [], "credits": [], "versions": [], "entries": []});
    let r = call(h, "poolRecover", &body);
    word(r["lines"][0]["nullifier"].as_str().unwrap())
}

/// The pool's last spend is of `nf`, of the kind `kind`, its change at `change`.
pub fn spent(w: &World, token: &str, nf: &W, kind: u8, change: u32, amount: u64) {
    let counters = row("nextIndex").0;
    let c = get(w, token, &counters);
    let i = held(&c, "spendCount");
    put(&w.chain, token, &counters, &with(c, "spendCount", i + 1));
    put(&w.chain, token, &entry("spends[U]", &be(i)), nf);
    let mut r = [0u8; 32];
    r[31] = kind;
    r[27..31].copy_from_slice(&change.to_be_bytes());
    r[19..27].copy_from_slice(&amount.to_be_bytes());
    put(&w.chain, token, &entry("nullifiers[V]", nf), &r);
}

/// A taxed payment of class 1 written as the contract writes it (`clients/scaas-sdk/src/confidential/pool_tax_tests.rs`), its legs'
/// copies to the account `AUDITOR`: the nullifier `nf` spent, its credit and its record.
pub fn taxed_spend(w: &World, token: &str, nf: &W, legs: &[(u32, u64)]) {
    use super::zether_world::{cipher, ua, who, AUDITOR};
    withdrawn(w, token, nf, &be(0x7a4), (0, 0));
    let at = entry("nullifiers[V]", nf);
    let mut kind = get(w, token, &at);
    kind[31] = 4;
    put(&w.chain, token, &at, &kind);
    let mut record = vec![0u8];
    for (a, amount) in legs {
        record.extend(who(*a).1);
        record.extend(
            [cipher(*a, *amount), cipher(AUDITOR, *amount)]
                .concat()
                .concat(),
        );
    }
    let at = [0xe7; 20];
    w.chain.lock().unwrap().code.insert(hex(&at), hex(&record));
    let mut ptr = [0; 32];
    ptr[12..].copy_from_slice(&at);
    let mut class = [0; 32];
    (class[31], class[30]) = (1, 2);
    let to = |i: usize| legs.get(i).map_or([0; 32], |(a, _)| ua(*a));
    for (name, x) in [
        ("poolTaxCredits[V].pointer", ptr),
        ("poolTaxRecords[V].taxClass", class),
        ("poolTaxRecords[V].payee", to(0)),
        ("poolTaxRecords[V].taxAccount", to(1)),
        ("poolTaxRecords[V].feePayee", to(2)),
        ("poolTaxRecords[V].payId", [7; 32]),
    ] {
        put(&w.chain, token, &entry(name, nf), &x);
    }
}

/// An ASP's whole leaf list as it publishes one, and its root.
pub fn leaf_list(entries: &[(u32, W)]) -> (Vec<u8>, W) {
    let bytes = entries
        .iter()
        .flat_map(|(p, l)| [&p.to_be_bytes()[..], l].concat())
        .collect();
    let e: Vec<AspEntry> = entries
        .iter()
        .map(|(position, label)| AspEntry {
            position: *position,
            label: *label,
        })
        .collect();
    (bytes, asp_tree(&e, None).unwrap().0)
}

/// The pool is `NAMED_ASP`, its ASP having posted `roots`, oldest first.
pub fn posted(w: &World, token: &str, roots: &[W]) {
    named_asp(w, token);
    for (i, r) in roots.iter().enumerate() {
        put(&w.chain, token, &add(&row("aspRoots[0]").0, i as u64), r);
    }
    let seq = row("aspSeq").0;
    put(
        &w.chain,
        token,
        &seq,
        &with(get(w, token, &seq), "aspSeq", roots.len() as u64),
    );
}
