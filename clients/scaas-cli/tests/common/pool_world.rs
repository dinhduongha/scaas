// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A Zether pool on a [`World`]'s fake chain: a history of `smartcontracts/vectors/zether-pool/state.json` (forge's words), its
//! token in the factory's catalogue, at the rows `namespaces.json` pins, as the SDK's own tests load it. UNAUDITED.
use super::zether_world::{add, be, hex, map_slot, put, unhex};
use super::*;
use scaas_ua::facade::zether_pool::tree::{
    association_tree, DepositPosition, PathFollow, TreeRun, TreeState,
};
use scaas_ua::factory::{clone_runtime, ChainEnv};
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
