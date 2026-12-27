// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A Zether pool on a [`World`]'s fake chain: a history of `smartcontracts/vectors/zether-pool/state.json` (forge's words), its
//! token in the factory's catalogue, at the rows `namespaces.json` pins, as the SDK's own tests load it. UNAUDITED.
use super::zether_world::{add, be, hex, map_slot, put, unhex};
use super::*;
use scaas_ua::factory::{clone_runtime, ChainEnv};

type W = [u8; 32];

fn read_json(path: &str) -> Value {
    let p = format!("{}/../../smartcontracts/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn word(s: &str) -> W {
    unhex(s).try_into().unwrap()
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
