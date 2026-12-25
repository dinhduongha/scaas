// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 10 (ZAP-0055, ZAP-0074 "a received note's ρ", its Change of 2026-12-09 and of 2026-12-14, "The
//! SDK's own records", "The dummy delivery record"): the payer's seal of a checked request, the payee's open and its
//! leaf check, the creator memo, the kept entries (each sealed on its own under the handle's `boxKey`, used only
//! against the canonical leaf), the SDK's records in their second form, the dummy delivery. Rows:
//! `smartcontracts/vectors/zether-pool/delivery.json` (`sealing`, Task 6) and `derivations.json` (`box`, `record`; Tasks
//! 5 and 10), clientkeys' generators. Product calls in every cell; the fixed-randomness and secret-reporting entries
//! only under feature `vectors`. UNAUDITED.
use scaas_ua::facade::zether_pool::wire::{request_check, PaymentRequest};
use scaas_ua::wallet::{Wallet, ZetherPoolSpend};
use serde_json::{json, Value};

type Word = [u8; 32];

fn vec_dir(f: &str) -> String {
    format!(
        "{}/../../smartcontracts/vectors/{f}",
        env!("CARGO_MANIFEST_DIR")
    )
}
#[cfg(not(target_arch = "wasm32"))]
fn load(f: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(vec_dir(f)).unwrap()).unwrap()
}
/// In wasm32 (Task 24's Node run, tests/fndsa/wasm): the file compiled into the harness.
#[cfg(target_arch = "wasm32")]
fn load(f: &str) -> Value {
    serde_json::from_str(crate::vector(f)).unwrap()
}
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn b32(v: &Value) -> Word {
    bytes(v).try_into().unwrap()
}
fn b20(v: &Value) -> [u8; 20] {
    bytes(v).try_into().unwrap()
}
fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
fn num(v: &Value) -> u64 {
    match v {
        Value::String(s) => s.parse().unwrap(),
        v => v.as_u64().unwrap(),
    }
}
fn sealing() -> Value {
    load("zether-pool/delivery.json")["sealing"].clone()
}
fn code<T>(r: scaas_ua::wallet::Result<T>) -> String {
    match r {
        Ok(_) => "accept".into(),
        Err(e) => e.code().into(),
    }
}
fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn wallet(id: &str) -> Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let k = load("ua/keys.json");
    let m = k["mnemonics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == id)
        .unwrap();
    Wallet::from_mnemonic(
        m["words"].as_str().unwrap(),
        m["passphrase"].as_str().unwrap(),
    )
    .unwrap()
}

/// The control's wallet (`pq_kat`) and its spend handle on the control's pool.
fn control() -> (Wallet, ZetherPoolSpend, Value) {
    let c = sealing()["control"].clone();
    let w = wallet(c["seed"].as_str().unwrap());
    let q = &c["request"];
    let h = w
        .zether_pool_spend(b32(&c["ua"]), b32(&q["chainUid"]), b20(&q["token"]))
        .unwrap();
    (w, h, c)
}

/// A request of `w`'s own payment KEM key of `kem_version`, paying to address `k` of version `addr_version`.
fn own_request(
    w: &Wallet,
    h: &ZetherPoolSpend,
    kem_version: u64,
    addr_version: u64,
    k: u32,
) -> PaymentRequest {
    let key = w.payment_kem_key(h.ua(), 1, kem_version).unwrap();
    let f = json!({
        "chainUid": hx(&h.chain_uid()),
        "token": hx(&h.token()),
        "recipient": hx(&h.ua()),
        "family": "0x01",
        "kemVersion": hx(&kem_version.to_be_bytes()),
        "kemPkHash": hx(&key.kem_pk_hash()),
        "kemPk": hx(&key.kem_pk()),
        "k": hx(&k.to_be_bytes()),
        "aK": hx(&h.address(addr_version, k).unwrap()),
    });
    request_check(&f, &h.chain_uid(), &h.token()).unwrap()
}

const LABEL: Word = [0x11; 32];

/// The control opened by the product call: the opened note's public outputs equal the row's, and no `ρ` in them.
#[cfg_attr(not(target_arch = "wasm32"), test)]
pub(crate) fn control_opened_by_its_seed() {
    let (_w, h, c) = control();
    let o = h
        .open_delivery(
            1,
            41,
            &b32(&c["leaf"]),
            &bytes(&c["kemCt"]),
            &bytes(&c["sealedNote"]),
        )
        .unwrap();
    let n = &c["opened"];
    assert_eq!(o.position, 41);
    assert_eq!(o.v, num(&n["v"]));
    assert_eq!(hx(&o.label), n["label"].as_str().unwrap());
    assert_eq!(u64::from(o.passed), n["passed"].as_u64().unwrap());
    assert_eq!(u64::from(o.k), n["k"].as_u64().unwrap());
    assert_eq!(o.entry.len(), scaas_ua::wallet::POOL_ENTRY_LEN);
}

/// Review A-6 (ZAP-0076: a resend's `kemVersion` comes from another party): a payment KEM key that opens no note is
/// derived for the call and stored nowhere; the key whose note rebuilt its leaf is stored, once.
#[cfg(feature = "vectors")]
#[test]
fn open_stores_a_key_only_after_its_note_rebuilt() {
    let (w, h, c) = control();
    let (leaf, ct, sn) = (b32(&c["leaf"]), bytes(&c["kemCt"]), bytes(&c["sealedNote"]));
    let used = w.vectors_arena_used().unwrap();
    for v in [2, 3, 1 << 40] {
        assert_eq!(code(h.open_delivery(v, 41, &leaf, &ct, &sn)), "Aead");
    }
    assert_eq!(
        w.vectors_arena_used().unwrap(),
        used,
        "A-6: a version that opened no note left its key in the store"
    );
    let o = h.open_delivery(1, 41, &leaf, &ct, &sn).unwrap();
    assert_eq!(format!("{o:?}"), "Opened { .. }", "no amount printed");
    let stored = w.vectors_arena_used().unwrap();
    // the 96-byte payment KEM seed (the three refused versions above would have left 3 x 96)
    assert!(
        stored >= used + 96,
        "the opening key is stored: {used} -> {stored}"
    );
    h.open_delivery(1, 41, &leaf, &ct, &sn).unwrap();
    assert_eq!(w.vectors_arena_used().unwrap(), stored, "stored once");
}

/// Re-review FR1-4 (A-6 through `poolScan`): the scan's open, its keys built once per call, stores the key whose note
/// rebuilt its leaf, once, and none of the versions that opened nothing.
#[cfg(feature = "vectors")]
#[test]
fn scan_stores_a_key_only_after_its_note_rebuilt() {
    use scaas_ua::wallet::{DeliveryRecord, PoolPages};
    let (w, h, c) = control();
    let mut leaves = vec![[0; 32]; 42];
    leaves[41] = b32(&c["leaf"]);
    let code = [
        &[0x00, 0x01][..],
        &bytes(&c["kemCt"]),
        &bytes(&c["sealedNote"]),
    ]
    .concat();
    let recs = [DeliveryRecord {
        leaf_index: 41,
        code: &code,
    }];
    let pp = PoolPages {
        start: 0,
        leaves: &leaves,
        next_index: 42,
        deliveries: &recs,
    };
    let used = w.vectors_arena_used().unwrap();
    let out = h.pool_scan(&[2, 3], false, &pp, &[]).unwrap();
    assert!(out.notes.is_empty(), "versions 2 and 3 open nothing");
    assert_eq!(w.vectors_arena_used().unwrap(), used, "A-6: no key stored");
    let out = h.pool_scan(&[2, 3, 1], false, &pp, &[]).unwrap();
    assert_eq!(out.notes.len(), 1, "version 1 opens the record");
    let stored = w.vectors_arena_used().unwrap();
    assert!(
        stored >= used + 96,
        "the scan stores the opening key: {used} -> {stored}"
    );
    h.pool_scan(&[1], false, &pp, &[]).unwrap();
    assert_eq!(w.vectors_arena_used().unwrap(), stored, "stored once");
}

/// `open_returns_no_rho`: neither the opened outputs nor the kept entry carry the note's `ρ` in clear.
#[test]
fn open_returns_no_rho() {
    let (_w, h, c) = control();
    let rho = b32(&c["note"]["rho"]);
    let o = h
        .open_delivery(
            1,
            41,
            &b32(&c["leaf"]),
            &bytes(&c["kemCt"]),
            &bytes(&c["sealedNote"]),
        )
        .unwrap();
    let shown = format!("{o:?}");
    assert!(
        !shown.contains(&format!("{rho:?}")) && !shown.contains(&hex::encode(rho)),
        "the open returned rho"
    );
    assert!(!contains(o.entry.as_bytes(), hex::encode(rho).as_bytes()));
}

/// `kept_box_holds_no_clear_entry`: the entry's ciphertext does not hold the fixture's `ρ`.
#[test]
fn kept_box_holds_no_clear_entry() {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let (_w, h, c) = control();
    let rho = b32(&c["note"]["rho"]);
    let o = h
        .open_delivery(
            1,
            41,
            &b32(&c["leaf"]),
            &bytes(&c["kemCt"]),
            &bytes(&c["sealedNote"]),
        )
        .unwrap();
    let e: Value = serde_json::from_str(&o.entry).unwrap();
    let ct = Base64UrlUnpadded::decode_vec(e["ct"].as_str().unwrap()).unwrap();
    assert!(!contains(&ct, &rho), "the kept entry holds rho in clear");
}

/// `kept_box_round_trips`: the entry the open returned is used by the next call alone, the delivery record withheld;
/// the same entry opened after a restore from the seed.
#[test]
fn kept_box_round_trips() {
    let (_w, h, c) = control();
    let leaf = b32(&c["leaf"]);
    let o = h
        .open_delivery(1, 3, &leaf, &bytes(&c["kemCt"]), &bytes(&c["sealedNote"]))
        .unwrap();
    let leaves = [[0x01; 32], [0x02; 32], [0x03; 32], leaf];
    let r = h
        .kept_read(&[3], std::slice::from_ref(&o.entry), 0, &leaves, Some(4))
        .unwrap();
    assert_eq!(r.notes.len(), 1);
    let n = &r.notes[0];
    assert_eq!(
        (n.position, n.v, n.label, n.passed, n.k),
        (3, o.v, o.label, o.passed, o.k)
    );
    assert_eq!(n.mark, scaas_ua::wallet::POOL_MARK_REOPENABLE);
    assert_eq!(r.kept, vec![o.entry.clone()]);
    assert!(r.stale.is_empty());
    // a restore from the seed: another wallet of the same words opens the entry
    let (_w2, h2, _) = control();
    let r2 = h2.kept_read(&[3], &[o.entry], 0, &leaves, Some(4)).unwrap();
    assert_eq!(r2.notes.len(), 1, "the box opened after a restore");
}

/// An entry of the control at position 3 (the wallet kept: dropping it locks the store), and the leaf.
fn control_entry() -> (Wallet, ZetherPoolSpend, String, Word, Value) {
    let (w, h, c) = control();
    let leaf = b32(&c["leaf"]);
    let o = h
        .open_delivery(1, 3, &leaf, &bytes(&c["kemCt"]), &bytes(&c["sealedNote"]))
        .unwrap();
    (w, h, o.entry, leaf, c)
}

/// `kept_box_of_another_handle_refused`: the spend handle of another token and of another UA refuse the entry (`Aead`),
/// nothing returned; the own handle the control.
#[test]
fn kept_box_of_another_handle_refused() {
    let (w, h, e, leaf, _c) = control_entry();

    let leaves = [[1; 32], [2; 32], [3; 32], leaf];
    assert!(h
        .kept_read(&[3], std::slice::from_ref(&e), 0, &leaves, Some(4))
        .is_ok());
    let d = load("zether-pool/derivations.json");
    let other_token = w
        .zether_pool_spend(h.ua(), h.chain_uid(), b20(&d["fixture"]["token2"]))
        .unwrap();
    let other_ua = w
        .zether_pool_spend(b32(&d["seeds"][1]["ua"]), h.chain_uid(), h.token())
        .unwrap();
    // the same UA, chain word and token in a wallet of another seed: another handle
    let other_seed_wallet = wallet("bip39_test");
    let other_seed = other_seed_wallet
        .zether_pool_spend(h.ua(), h.chain_uid(), h.token())
        .unwrap();
    for (name, o) in [
        ("token", &other_token),
        ("ua", &other_ua),
        ("seed", &other_seed),
    ] {
        assert_eq!(
            code(o.kept_read(&[3], std::slice::from_ref(&e), 0, &leaves, Some(4))),
            "Aead",
            "another {name}"
        );
    }
}

/// `kept_box_one_byte_off_refused`: one character of the ciphertext changed: `Aead`; the entry as made: used.
#[test]
fn kept_box_one_byte_off_refused() {
    let (_w, h, e, leaf, _) = control_entry();
    let leaves = [[1; 32], [2; 32], [3; 32], leaf];
    let at = e.find("\"ct\":\"").unwrap() + 10;
    let mut b = e.clone().into_bytes();
    b[at] = if b[at] == b'A' { b'B' } else { b'A' };
    let off = String::from_utf8(b).unwrap();
    assert_eq!(code(h.kept_read(&[3], &[off], 0, &leaves, Some(4))), "Aead");
    assert_eq!(
        h.kept_read(&[3], &[e], 0, &leaves, Some(4))
            .unwrap()
            .notes
            .len(),
        1
    );
}

/// A balance-cache box (the Zether account's key) of an entry's length: `Aead`.
#[test]
fn balance_cache_box_refused() {
    let (w, h, e, leaf, _c) = control_entry();

    let z = w.zether_key(60, 0, 7).unwrap();
    let cache = z
        .seal_balance_cache(&[b'0'; scaas_ua::wallet::POOL_ENTRY_PLAIN])
        .unwrap();
    assert_eq!(
        cache.len(),
        e.len(),
        "the same length: refused by the key, not the length"
    );
    let leaves = [[1; 32], [2; 32], [3; 32], leaf];
    assert_eq!(
        code(h.kept_read(&[3], &[cache], 0, &leaves, Some(4))),
        "Aead"
    );
}

/// An entry one character over its length, and a command with one entry more than the count: `Argument` before any
/// parse; the accepted twins beside them.
#[test]
fn entry_length_and_count_bound() {
    let (_w, h, e, leaf, _) = control_entry();
    let leaves = [[1; 32], [2; 32], [3; 32], leaf];
    let parses = || {
        #[cfg(feature = "vectors")]
        return scaas_ua::wallet::vectors_pool_entry_parses();
        #[cfg(not(feature = "vectors"))]
        0
    };
    let before = parses();
    let long = format!("{e} ");
    assert_eq!(
        code(h.kept_read(&[3], &[long], 0, &leaves, Some(4))),
        "Argument"
    );
    let short = e[..e.len() - 1].to_string();
    assert_eq!(
        code(h.kept_read(&[3], &[short], 0, &leaves, Some(4))),
        "Argument"
    );
    let many = vec![e.clone(); scaas_ua::wallet::POOL_KEPT_MAX + 1];
    assert_eq!(
        code(h.kept_read(&[3], &many, 0, &leaves, Some(4))),
        "Argument"
    );
    assert_eq!(parses(), before, "an entry parsed before its bound");
    let at_max = vec![e; scaas_ua::wallet::POOL_KEPT_MAX];
    let r = h.kept_read(&[3], &at_max, 0, &leaves, Some(4)).unwrap();
    assert_eq!(r.notes.len(), scaas_ua::wallet::POOL_KEPT_MAX);
}

/// The count fits the command reader's cap beside a page run at its bound (controller call 12).
#[test]
fn kept_count_fits_the_reader_cap() {
    use scaas_ua::facade::zether_pool::tree::{PAGE_MAX, RUN_MAX_PAGES};
    // each entry a JSON string (its quotes escaped), each word a 0x-hex string, a comma after each
    let entries = scaas_ua::wallet::POOL_KEPT_MAX * (scaas_ua::wallet::POOL_ENTRY_LEN + 8 + 3);
    let words = RUN_MAX_PAGES * PAGE_MAX * (2 + 64 + 3);
    assert!(entries + words + 4096 <= scaas_ua::facade::zether::CMD_MAX);
}

/// `kept_entry_of_replaced_leaf_dropped`: the pages hold another leaf at the entry's index: not used, not shown, absent
/// from the returned box, named stale; the canonical entry beside it kept and used.
#[test]
fn kept_entry_of_replaced_leaf_dropped() {
    let (_w, h, e, leaf, c) = control_entry();
    let o = h
        .open_delivery(1, 5, &leaf, &bytes(&c["kemCt"]), &bytes(&c["sealedNote"]))
        .unwrap();
    // index 3 now holds another leaf, index 5 the canonical one
    let leaves = [[1; 32], [2; 32], [3; 32], [9; 32], [4; 32], leaf];
    let r = h
        .kept_read(&[3, 5], &[e.clone(), o.entry.clone()], 0, &leaves, Some(6))
        .unwrap();
    assert_eq!(r.notes.len(), 1, "the replaced leaf's entry used");
    assert_eq!(r.notes[0].position, 5);
    assert_eq!(r.kept, vec![o.entry]);
    assert_eq!(r.stale, vec![3]);
}

/// `kept_entry_past_the_tree_end_dropped`: the leaf count at the entry's index and below it, no word given: stale;
/// above it with the word withheld: returned as it was, not used; with no count: `Argument`.
#[test]
fn kept_entry_past_the_tree_end_dropped() {
    let (_w, h, e, _leaf, _) = control_entry();
    for next in [3, 2] {
        let r = h
            .kept_read(&[3], std::slice::from_ref(&e), 0, &[], Some(next))
            .unwrap();
        assert!(r.notes.is_empty() && r.kept.is_empty(), "count {next}");
        assert_eq!(r.stale, vec![3], "count {next}");
    }
    let r = h
        .kept_read(&[3], std::slice::from_ref(&e), 0, &[], Some(4))
        .unwrap();
    assert!(r.notes.is_empty() && r.stale.is_empty());
    assert_eq!(r.kept, vec![e.clone()], "returned as it was");
    assert_eq!(code(h.kept_read(&[3], &[e], 0, &[], None)), "Argument");
}

/// `call_uses_named_entries_only`: an entry of another line beside the call's own: the own used, the other returned as
/// it was (its index holding another leaf changes nothing of it).
#[test]
fn call_uses_named_entries_only() {
    let (_w, h, e, leaf, c) = control_entry();
    let o = h
        .open_delivery(1, 5, &leaf, &bytes(&c["kemCt"]), &bytes(&c["sealedNote"]))
        .unwrap();
    let leaves = [[1; 32], [2; 32], [3; 32], [9; 32], [4; 32], leaf];
    let r = h
        .kept_read(&[5], &[e.clone(), o.entry.clone()], 0, &leaves, Some(6))
        .unwrap();
    assert_eq!(r.notes.len(), 1);
    assert_eq!(r.notes[0].position, 5);
    assert!(r.stale.is_empty(), "the other line's entry changed");
    assert_eq!(r.kept, vec![e, o.entry]);
}

/// `entry_under_another_name_not_used_there`: entries handed in another order than the positions the call names are
/// each used at their own position; one handed for a position the call names under another's: not used there.
#[test]
fn entry_under_another_name_not_used_there() {
    let (_w, h, e3, leaf, c) = control_entry();
    let e5 = h
        .open_delivery(1, 5, &leaf, &bytes(&c["kemCt"]), &bytes(&c["sealedNote"]))
        .unwrap()
        .entry;
    let leaves = [[1; 32], [2; 32], [3; 32], leaf, [4; 32], leaf];
    let r = h
        .kept_read(&[3, 5], &[e5.clone(), e3.clone()], 0, &leaves, Some(6))
        .unwrap();
    let mut at: Vec<u64> = r.notes.iter().map(|n| n.position).collect();
    at.sort();
    assert_eq!(at, vec![3, 5], "each used at its own position");
    assert!(r.stale.is_empty());
    // the call names 3 only and is handed 5's entry: not used at 3
    let r = h
        .kept_read(&[3], std::slice::from_ref(&e5), 0, &leaves, Some(6))
        .unwrap();
    assert!(
        r.notes.is_empty(),
        "an entry used at a position it was not sealed for"
    );
    assert_eq!(r.kept, vec![e5]);
}

/// `seal_refuses_unchecked_request`: a request checked for another pool handed to this pool's handle:
/// `AnonRequestForeign`, nothing sealed; the own pool's request seals (the control).
#[test]
fn seal_refuses_unchecked_request() {
    let (w, h, _) = control();
    let d = load("zether-pool/derivations.json");
    let other = w
        .zether_pool_spend(h.ua(), h.chain_uid(), b20(&d["fixture"]["token2"]))
        .unwrap();
    let req = own_request(&w, &other, 1, 1, 1);
    assert_eq!(
        code(h.seal_delivery(&req, 5, &LABEL, false, 2, 4, false)),
        "AnonRequestForeign"
    );
    assert!(other
        .seal_delivery(&req, 5, &LABEL, false, 2, 4, false)
        .is_ok());
}

/// The product seal draws its randomness inside: two seals of one note differ in `kemCt` (no randomness input exists:
/// the call takes none), and each opens to the note it sealed.
#[test]
fn seal_draws_fresh_randomness() {
    let (w, h, _) = control();
    let req = own_request(&w, &h, 1, 1, 2);
    let a = h.seal_delivery(&req, 9, &LABEL, true, 2, 4, false).unwrap();
    let b = h.seal_delivery(&req, 9, &LABEL, true, 2, 4, false).unwrap();
    assert_ne!(
        a.delivery.kem_ct[..1568],
        b.delivery.kem_ct[..1568],
        "mlkemCt"
    );
    assert_ne!(
        a.delivery.kem_ct[1568..],
        b.delivery.kem_ct[1568..],
        "x25519Eph"
    );
    assert_ne!(a.salt, b.salt, "rho's salt");
    for s in [&a, &b] {
        assert_eq!(s.delivery.kem_ct.len(), 1600);
        assert_eq!(s.delivery.sealed_note.len(), 93);
        assert!(s.delivery.creator_memo.is_empty(), "LINEAGE: no memo");
        let o = h
            .open_delivery(1, 0, &s.leaf, &s.delivery.kem_ct, &s.delivery.sealed_note)
            .unwrap();
        assert_eq!((o.v, o.label, o.passed, o.k), (9, LABEL, true, 2));
    }
}

/// Review F-4 (ZAP-0053: `d_0` is the own-note address, receiving addresses are `k ≥ 1`): a delivery sealing `k = 0`
/// to the own-note address `a_0` (sealed by a payer who knows `a_0`, past the request checks) is refused by the open
/// (`LeafMismatch`, the note dropped), the same seal at `k = 1` opens (the control); a request naming `k = 0` is refused
/// by the payer's checks, so no checked payment seals one.
#[cfg(feature = "vectors")]
#[test]
fn delivered_own_note_address_refused() {
    let (w, h, _) = control();
    let kem_pk = w.payment_kem_key(h.ua(), 1, 1).unwrap().kem_pk();
    for (k, want) in [(1, "accept"), (0, "LeafMismatch")] {
        let (kem_ct, sealed_note, leaf) = scaas_ua::wallet::vectors_seal_to(
            &kem_pk,
            &[0x6d; 32],
            &[0x65; 32],
            &h.chain_uid(),
            &h.token(),
            9,
            &LABEL,
            &[0x42; 32],
            true,
            k,
            &h.address(1, k).unwrap(),
        )
        .unwrap();
        let got = h.open_delivery(1, 0, &leaf, &kem_ct, &sealed_note);
        assert_eq!(code(got), want, "F-4: a delivered k = {k}");
    }
    let mut req = json!({});
    let key = w.payment_kem_key(h.ua(), 1, 1).unwrap();
    for (name, v) in [
        ("chainUid", hx(&h.chain_uid())),
        ("token", hx(&h.token())),
        ("recipient", hx(&h.ua())),
        ("family", "0x01".into()),
        ("kemVersion", hx(&1u64.to_be_bytes())),
        ("kemPkHash", hx(&key.kem_pk_hash())),
        ("kemPk", hx(&key.kem_pk())),
        ("k", hx(&0u32.to_be_bytes())),
        ("aK", hx(&h.address(1, 0).unwrap())),
    ] {
        req[name] = json!(v);
    }
    assert_eq!(
        code(request_check(&req, &h.chain_uid(), &h.token())),
        "Argument",
        "F-4: a request of k = 0"
    );
}

/// R-6: a note for `a_k` of version 7 delivered under version 1's KEM key: version 1 opens it and the leaf does not
/// rebuild (`LeafMismatch`, the note dropped); version 7's key does not open it (`Aead`).
#[test]
fn note_under_another_version_dropped() {
    let (w, h, _) = control();
    let req = own_request(&w, &h, 1, 7, 1);
    let s = h
        .seal_delivery(&req, 5, &LABEL, false, 2, 4, false)
        .unwrap();
    let d = &s.delivery;
    assert_eq!(
        code(h.open_delivery(1, 0, &s.leaf, &d.kem_ct, &d.sealed_note)),
        "LeafMismatch"
    );
    assert_eq!(
        code(h.open_delivery(7, 0, &s.leaf, &d.kem_ct, &d.sealed_note)),
        "Aead"
    );
    let ok = own_request(&w, &h, 7, 7, 1);
    let s = h.seal_delivery(&ok, 5, &LABEL, false, 2, 4, false).unwrap();
    let d = &s.delivery;
    assert!(h
        .open_delivery(7, 0, &s.leaf, &d.kem_ct, &d.sealed_note)
        .is_ok());
}

/// Under `CREATOR` the seal adds the creator memo (49 B); a `passed = 0` delivery is reported unpassed (controller call
/// 110).
#[test]
fn creator_seal_and_unpassed() {
    let (w, h, _) = control();
    let req = own_request(&w, &h, 1, 1, 1);
    let s = h.seal_delivery(&req, 5, &LABEL, false, 2, 4, true).unwrap();
    assert_eq!(s.delivery.creator_memo.len(), 49);
    let o = h
        .open_delivery(1, 0, &s.leaf, &s.delivery.kem_ct, &s.delivery.sealed_note)
        .unwrap();
    assert!(!o.passed, "reported unpassed");
}

/// The dummy under `LINEAGE` and `CREATOR`: the mode's lengths; every own family-1 version opens nothing for it; two
/// builds of one leaf's creator memo byte-identical, the sealed fields not.
#[test]
fn dummy_lengths_and_no_own_open() {
    let (_w, h, _) = control();
    let leaf = [0x22; 32];
    let l = h.dummy_delivery(&leaf, false).unwrap();
    assert_eq!(
        (l.kem_ct.len(), l.sealed_note.len(), l.creator_memo.len()),
        (1600, 93, 0)
    );
    let a = h.dummy_delivery(&leaf, true).unwrap();
    let b = h.dummy_delivery(&leaf, true).unwrap();
    assert_eq!(
        (a.kem_ct.len(), a.sealed_note.len(), a.creator_memo.len()),
        (1600, 93, 49)
    );
    assert_eq!(
        a.creator_memo, b.creator_memo,
        "one leaf's creator memo, two builds"
    );
    assert_ne!(a.kem_ct, b.kem_ct);
    assert_ne!(a.sealed_note, b.sealed_note);
    for d in [&l, &a] {
        for v in [1, 2, 7] {
            assert_eq!(
                code(h.open_delivery(v, 0, &leaf, &d.kem_ct, &d.sealed_note)),
                "Aead",
                "version {v}"
            );
        }
    }
}

/// The SDK's records: sealed and opened under the UA's scope and a pool's; another UA, type or scope refused; one byte
/// changed refused; the two forms never cross.
#[test]
fn record_sealed_and_opened_under_ua_scope() {
    let (_w, h, c) = control();
    let (_w2, h2, _) = control(); // a restore: a fresh wallet of the same words
    let d = load("zether-pool/derivations.json");
    let w = wallet(c["seed"].as_str().unwrap());
    // the UA's scope spans pools: another chain's handle of the same UA opens it
    let other_chain = w
        .zether_pool_spend(h.ua(), b32(&d["fixture"]["chainUid2"]), h.token())
        .unwrap();
    let r = h.seal_record(4, true, b"dedications").unwrap();
    assert_eq!(&*h2.open_record(4, true, &r).unwrap(), b"dedications");
    assert_eq!(
        &*other_chain.open_record(4, true, &r).unwrap(),
        b"dedications"
    );
    let p = h.seal_record(2, false, b"paid").unwrap();
    assert_eq!(&*h.open_record(2, false, &p).unwrap(), b"paid");
    assert_eq!(
        code(other_chain.open_record(2, false, &p)),
        "Aead",
        "a pool's record on another pool"
    );
}

#[test]
fn record_refused_under_other_ua_type_scope() {
    let (w, h, _) = control();
    let d = load("zether-pool/derivations.json");
    let other_ua = w
        .zether_pool_spend(b32(&d["seeds"][1]["ua"]), h.chain_uid(), h.token())
        .unwrap();
    let r = h.seal_record(4, true, b"dedications").unwrap();
    assert!(h.open_record(4, true, &r).is_ok(), "the matching open");
    assert_eq!(
        code(other_ua.open_record(4, true, &r)),
        "Aead",
        "another UA"
    );
    assert_eq!(code(h.open_record(5, true, &r)), "Aead", "another type");
    assert_eq!(code(h.open_record(4, false, &r)), "Aead", "another scope");
    assert_eq!(
        code(h.seal_record(0, true, b"x")),
        "Argument",
        "no such type"
    );
    assert_eq!(
        code(h.seal_record(10, true, b"x")),
        "Argument",
        "no such type"
    );
}

/// The index of the caller's store (owner 2026-12-25): longer than a record may be, opened by a restore of the same words,
/// refused for another UA, scope or wallet and to the record calls, as a record is to its own; the names it is found by are the
/// seed's, the UA's, the pool's and the caller's.
#[test]
fn store_index_is_its_own_form() {
    let (w, h, _) = control();
    let (_w2, h2, _) = control();
    let d = load("zether-pool/derivations.json");
    let other_ua = w
        .zether_pool_spend(b32(&d["seeds"][1]["ua"]), h.chain_uid(), h.token())
        .unwrap();
    let other_pool = w
        .zether_pool_spend(h.ua(), b32(&d["fixture"]["chainUid2"]), h.token())
        .unwrap();
    let other_wallet = Wallet::generate().unwrap().0;
    let theirs = other_wallet
        .zether_pool_spend(h.ua(), h.chain_uid(), h.token())
        .unwrap();
    let plain = vec![b'x'; (1 << 20) + 1];
    let sealed = h.seal_index(false, &plain).unwrap();
    assert_eq!(*h2.open_index(false, &sealed).unwrap(), plain);
    for (what, r) in [
        ("another UA", other_ua.open_index(false, &sealed)),
        ("another pool", other_pool.open_index(false, &sealed)),
        ("another wallet", theirs.open_index(false, &sealed)),
        ("another scope", h.open_index(true, &sealed)),
    ] {
        assert_eq!(code(r), "Aead", "{what}");
    }
    let short = h.seal_index(false, b"index").unwrap();
    for t in 1..=9 {
        assert_eq!(code(h.open_record(t, false, &short)), "Aead", "type {t}");
        let r = h.seal_record(t, false, b"record").unwrap();
        assert_eq!(code(h.open_index(false, &r)), "Aead", "type {t}");
    }
    assert_eq!(
        code(h.seal_index(false, &vec![0; (11 << 20) + 1])),
        "Argument"
    );
    let name = h.store_name(b"index").unwrap();
    assert_eq!(h2.store_name(b"index").unwrap(), name, "a restore finds it");
    for other in [
        other_ua.store_name(b"index"),
        other_pool.store_name(b"index"),
        theirs.store_name(b"index"),
        h.store_name(b"head"),
    ] {
        assert_ne!(other.unwrap(), name);
    }
}

#[test]
fn record_one_byte_changed_refused() {
    let (_w, h, _) = control();
    let r = h.seal_record(1, false, b"deposit").unwrap();
    let at = r.find("\"ct\":\"").unwrap() + 8;
    let mut b = r.clone().into_bytes();
    b[at] = if b[at] == b'A' { b'B' } else { b'A' };
    assert_eq!(
        code(h.open_record(1, false, &String::from_utf8(b).unwrap())),
        "Aead"
    );
    assert!(h.open_record(1, false, &r).is_ok());
}

#[test]
fn kept_entry_refused_by_record_call() {
    let (_w, h, e, _, _) = control_entry();
    for t in 1..=9 {
        for ua in [false, true] {
            assert_eq!(code(h.open_record(t, ua, &e)), "Aead", "type {t}");
        }
    }
}

#[test]
fn record_refused_as_entry_by_a_pool_call() {
    let (_w, h, e, leaf, _) = control_entry();
    let leaves = [[1; 32], [2; 32], [3; 32], leaf];
    let r = h
        .seal_record(1, false, &[0u8; scaas_ua::wallet::POOL_ENTRY_PLAIN])
        .unwrap();
    assert_eq!(r.len(), e.len(), "a record of an entry's length");
    assert_eq!(code(h.kept_read(&[3], &[r], 0, &leaves, Some(4))), "Aead");
    let short = h.seal_record(1, false, b"deposit").unwrap();
    assert_eq!(
        code(h.kept_read(&[3], &[short], 0, &leaves, Some(4))),
        "Argument"
    );
}

/// Feature `vectors`: the rows reproduced byte for byte, the known answers, and the dummy's draws.
#[cfg(feature = "vectors")]
pub(crate) mod rows {
    use super::*;

    fn cref<T>(r: &scaas_ua::wallet::Result<T>) -> String {
        match r {
            Ok(_) => "accept".into(),
            Err(e) => e.code().into(),
        }
    }

    use scaas_ua::wallet::{
        vectors_box_key_aad, vectors_creator_memo_open, vectors_creator_memo_seal,
        vectors_delivery_aad, vectors_delivery_key, vectors_open_with, vectors_record_key_aad,
        vectors_seal_to, POOL_DUMMY_DRAWS,
    };

    /// Every `sealing.sealed` row: `kemCt`, `sealedNote`, the leaf, the key and AAD, and the creator memo, byte for byte.
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    pub(crate) fn sealed_rows() {
        let rows = sealing()["sealed"].as_array().unwrap().clone();
        assert_eq!(rows.len(), 3);
        for r in &rows {
            let name = r["name"].as_str().unwrap();
            let kem_seed: [u8; 96] = bytes(&r["kemSeed"]).try_into().unwrap();
            let kem_pk = scaas_ua::wallet::KemKeyPair::vectors_ephemeral(&kem_seed)
                .unwrap()
                .kem_pk();
            assert_eq!(
                hx(&scaas_ua::keccak256(&kem_pk)),
                r["kemPkHash"].as_str().unwrap()
            );
            let n = &r["note"];
            let (c, t) = (b32(&r["chainUid"]), b20(&r["token"]));
            let (ct, sn, leaf) = vectors_seal_to(
                &kem_pk,
                &b32(&r["m"]),
                &b32(&r["e"]),
                &c,
                &t,
                num(&n["v"]),
                &b32(&n["label"]),
                &b32(&n["rho"]),
                n["passed"].as_u64().unwrap() == 1,
                num(&n["k"]) as u32,
                &b32(&r["owner"]),
            )
            .unwrap();
            assert_eq!(hx(&ct), r["kemCt"].as_str().unwrap(), "{name}");
            assert_eq!(hx(&sn), r["sealedNote"].as_str().unwrap(), "{name}");
            assert_eq!(hx(&leaf), r["leaf"].as_str().unwrap(), "{name}");
            assert_eq!(
                hx(&vectors_delivery_key(&b32(&r["kemSecret"]), &c, &t, &leaf).unwrap()),
                r["key"].as_str().unwrap(),
                "{name}"
            );
            assert_eq!(
                hx(&vectors_delivery_aad(&c, &t, &leaf)),
                r["aad"].as_str().unwrap(),
                "{name}"
            );
            if let Some(m) = r.get("creatorMemo") {
                let memo = vectors_creator_memo_seal(
                    &b32(&m["fvkSeed"]),
                    &c,
                    &t,
                    &leaf,
                    &b32(&r["owner"]),
                    n["passed"].as_u64().unwrap() == 1,
                )
                .unwrap();
                assert_eq!(hx(&memo), m["memo"].as_str().unwrap(), "{name}");
            }
        }
    }

    /// Every `sealing.openings` row with its outcome (RFP-0004: the count, the exact code, nothing produced on a
    /// refusal).
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    pub(crate) fn opening_rows() {
        let rows = sealing()["openings"].as_array().unwrap().clone();
        assert_eq!(rows.len(), 26);
        for r in &rows {
            let name = r["name"].as_str().unwrap();
            let (c, t) = (b32(&r["chainUid"]), b20(&r["token"]));
            let want = r["outcome"].as_str().unwrap();
            match r["mode"].as_str().unwrap() {
                "delivery" => {
                    let got = vectors_open_with(
                        &bytes(&r["kemSeed"]).try_into().unwrap(),
                        &bytes(&r["kemCt"]),
                        &bytes(&r["sealedNote"]),
                        &c,
                        &t,
                        &b32(&r["leaf"]),
                        &b32(&r["owner"]),
                    );
                    assert_eq!(cref(&got), want, "{name}");
                    if let Ok((v, label, rho, passed, k)) = got {
                        let n = &r["note"];
                        assert_eq!(v, num(&n["v"]), "{name}");
                        assert_eq!(hx(&label), n["label"].as_str().unwrap(), "{name}");
                        assert_eq!(hx(&rho), n["rho"].as_str().unwrap(), "{name}");
                        assert_eq!(u64::from(passed), n["passed"].as_u64().unwrap(), "{name}");
                        assert_eq!(u64::from(k), num(&n["k"]), "{name}");
                    }
                }
                "aead" => {
                    let anchor = b32(&r["anchor"]);
                    let aad = bytes(&r["aad"]);
                    // the facade builds family 1's AAD only: the family-2 row's AAD is not its
                    assert_eq!(
                        vectors_delivery_aad(&c, &t, &anchor) == aad,
                        r["family"].as_u64().unwrap() == 1,
                        "{name}"
                    );
                    let key: [u8; 32] = b32(&r["key"]);
                    let got = scaas_ua::wallet::aead_open(
                        scaas_ua::wallet::Alg::Aes256GcmSiv,
                        &key,
                        &[0; 12],
                        &aad,
                        &bytes(&r["sealedNote"]),
                    );
                    assert_eq!(cref(&got), want, "{name}");
                    if let Ok(p) = got {
                        assert_eq!(hx(&p), r["plaintext"].as_str().unwrap(), "{name}");
                    }
                }
                "creatorMemo" => {
                    let got = vectors_creator_memo_open(
                        &b32(&r["fvkSeed"]),
                        &c,
                        &t,
                        &b32(&r["leaf"]),
                        &bytes(&r["memo"]),
                    );
                    assert_eq!(cref(&got), want, "{name}");
                    if let Ok((a, passed)) = got {
                        assert_eq!(hx(&a), r["owner"].as_str().unwrap(), "{name}");
                        assert_eq!(u64::from(passed), r["passed"].as_u64().unwrap(), "{name}");
                    }
                }
                m => panic!("{name}: mode {m}"),
            }
        }
    }

    /// The control sealed by the product path at the row's randomness: `kemCt` and `sealedNote` byte for byte.
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    pub(crate) fn control_sealed_byte_for_byte() {
        let (w, h, c) = control();
        let q = &c["request"];
        let req = request_check(q, &h.chain_uid(), &h.token()).unwrap();
        let fx = sealing()["sealed"][0].clone();
        let n = &c["note"];
        let s = h
            .vectors_seal_delivery(
                &req,
                num(&n["v"]),
                &b32(&n["label"]),
                &b32(&n["rho"]),
                false,
                &b32(&fx["m"]),
                &b32(&fx["e"]),
                false,
            )
            .unwrap();
        assert_eq!(hx(&s.leaf), c["leaf"].as_str().unwrap());
        assert_eq!(hx(&s.delivery.kem_ct), c["kemCt"].as_str().unwrap());
        assert_eq!(
            hx(&s.delivery.sealed_note),
            c["sealedNote"].as_str().unwrap()
        );
        drop(w);
    }

    /// `box_key_and_aad_known_answers`: the spend handle's key and AAD equal derivations.json's spend row; the key and
    /// AAD functions equal every handle row and every changed-field row.
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    pub(crate) fn box_key_and_aad_known_answers() {
        let (_w, h, _) = control();
        let b = load("zether-pool/derivations.json")["box"].clone();
        let spend = &b["handles"][0];
        assert_eq!(spend["name"], "spend");
        let (k, a) = h.vectors_box_key_aad().unwrap();
        assert_eq!(
            hx(&k),
            spend["key"].as_str().unwrap(),
            "the spend handle's box key"
        );
        assert_eq!(
            hx(&a),
            spend["aad"].as_str().unwrap(),
            "the spend handle's box AAD"
        );
        let mut rows: Vec<Value> = b["handles"].as_array().unwrap().clone();
        rows.extend(b["changed"]["rows"].as_array().unwrap().iter().cloned());
        assert_eq!(rows.len(), 10);
        for r in &rows {
            let (k, a) = vectors_box_key_aad(
                &bytes(&r["branchSeed"]),
                &b32(&r["ua"]),
                &b32(&r["chainUid"]),
                &b20(&r["token"]),
                r["tier"].as_u64().unwrap() as u8,
                r["scope"].as_u64().unwrap() as u8,
                num(&r["version"]),
            )
            .unwrap();
            let name = r.get("name").or(r.get("field")).unwrap();
            assert_eq!(hx(&k), r["key"].as_str().unwrap(), "{name}");
            assert_eq!(hx(&a), r["aad"].as_str().unwrap(), "{name}");
        }
    }

    /// `record_key_and_aad_known_answers`: the spend handle's record key and AAD under a pool's scope and the UA's equal
    /// derivations.json's rows; the functions equal each changed-field row (the label, the type, the scope byte).
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    pub(crate) fn record_key_and_aad_known_answers() {
        let (_w, h, _) = control();
        let rec = load("zether-pool/derivations.json")["record"].clone();
        for (i, ua_scope) in [(0, false), (1, true)] {
            let r = &rec["handles"][i];
            let (k, a) = h
                .vectors_record_key_aad(r["type"].as_u64().unwrap() as u8, ua_scope)
                .unwrap();
            let name = r["name"].as_str().unwrap();
            assert_eq!(hx(&k), r["key"].as_str().unwrap(), "record key {name}");
            assert_eq!(hx(&a), r["aad"].as_str().unwrap(), "record AAD {name}");
        }
        let mut rows: Vec<Value> = rec["handles"].as_array().unwrap().clone();
        rows.extend(rec["changed"]["rows"].as_array().unwrap().iter().cloned());
        assert_eq!(rows.len(), 5);
        for r in &rows {
            let (k, a) = vectors_record_key_aad(
                r["label"] == "SCAAS-ZAP-RECORD-V1",
                &bytes(&r["branchSeed"]),
                &b32(&r["ua"]),
                &b32(&r["chainUid"]),
                &b20(&r["token"]),
                r["tier"].as_u64().unwrap() as u8,
                r["scope"].as_u64().unwrap() as u8,
                num(&r["version"]),
                r["type"].as_u64().unwrap() as u8,
                r["recordScope"].as_u64().unwrap() as u8,
            )
            .unwrap();
            let name = r.get("name").or(r.get("field")).unwrap();
            assert_eq!(hx(&k), r["key"].as_str().unwrap(), "{name}");
            assert_eq!(hx(&a), r["aad"].as_str().unwrap(), "{name}");
        }
    }

    fn draws(tag: u8) -> [u8; POOL_DUMMY_DRAWS] {
        core::array::from_fn(|i| (i as u8).wrapping_mul(31).wrapping_add(tag))
    }

    /// `dummy_recipient_and_draws`: the key the dummy encapsulated to is no own version's; two draws give two key pairs
    /// and two 77-byte plaintexts, one draw the same ones.
    #[test]
    fn dummy_recipient_and_draws() {
        let (w, h, _) = control();
        let leaf = [0x22; 32];
        let (d1, pk1, p1) = h.vectors_dummy(&leaf, false, &draws(1)).unwrap();
        let (d1b, pk1b, p1b) = h.vectors_dummy(&leaf, false, &draws(1)).unwrap();
        let (d2, pk2, p2) = h.vectors_dummy(&leaf, false, &draws(2)).unwrap();
        for v in [1, 2, 3, 7] {
            let own = w.payment_kem_key(h.ua(), 1, v).unwrap().kem_pk_hash();
            assert_ne!(pk1, own, "sealed to own version {v}");
        }
        assert_eq!(
            (&d1, pk1, &p1),
            (&d1b, pk1b, &p1b),
            "one draw, the same dummy"
        );
        assert_ne!(pk1, pk2, "two draws, two key pairs");
        assert_ne!(p1, p2, "two draws, two plaintexts");
        assert_ne!(d1.sealed_note, d2.sealed_note);
    }

    /// `dummy_keeps_no_drawn_key`: nothing added to the wallet's arena by the call; neither the drawn key seed's parts
    /// nor the encapsulation's secrets in the returned record.
    #[test]
    fn dummy_keeps_no_drawn_key() {
        let (w, h, _) = control();
        let leaf = [0x22; 32];
        let x = draws(3);
        let _ = h.address(0, 0).unwrap(); // the handle's own slot taken before the count
        let before = w.vectors_arena_used().unwrap();
        let (d, _, _) = h.vectors_dummy(&leaf, true, &x).unwrap();
        assert_eq!(w.vectors_arena_used().unwrap(), before, "a slot taken");
        let all = [
            d.kem_ct.clone(),
            d.sealed_note.clone(),
            d.creator_memo.clone(),
        ]
        .concat();
        for (name, part) in [
            ("d", &x[0..32]),
            ("z", &x[32..64]),
            ("sk_X", &x[64..96]),
            ("m", &x[96..128]),
            ("e", &x[128..160]),
        ] {
            assert!(!contains(&all, part), "{name} in the record");
        }
        // under CREATOR the memo is the leaf's real one: (a_0, unpassed) under the creator memo key
        let fvk = h.vectors_chain().unwrap().fvk_seed;
        let (a, passed) =
            vectors_creator_memo_open(&fvk, &h.chain_uid(), &h.token(), &leaf, &d.creator_memo)
                .unwrap();
        assert_eq!((a, passed), (h.address(0, 0).unwrap(), false));
    }

    /// `no_entry_displaced`: more entries made one after another than one command takes: no call names an earlier one
    /// removed, and each earlier one handed back alone is still used.
    #[test]
    fn no_entry_displaced() {
        let (_w, h, _) = control();
        let n = scaas_ua::wallet::POOL_KEPT_MAX + 1;
        let mut entries = Vec::new();
        let mut leaves = Vec::new();
        for i in 0..n as u64 {
            let mut label = [0u8; 32];
            label[24..].copy_from_slice(&(i + 1).to_be_bytes());
            let (e, leaf) = h
                .vectors_keep(
                    1,
                    i,
                    1000 + i,
                    &label,
                    &[7; 32],
                    false,
                    1,
                    &h.address(1, 1).unwrap(),
                )
                .unwrap();
            entries.push(e);
            leaves.push(leaf);
        }
        let positions: Vec<u64> = (0..n as u64).collect();
        for chunk in [0..n - 1, n - 1..n] {
            let r = h
                .kept_read(
                    &positions[chunk.clone()],
                    &entries[chunk.clone()],
                    0,
                    &leaves,
                    Some(n as u64),
                )
                .unwrap();
            assert!(r.stale.is_empty(), "an entry named removed");
            assert_eq!(r.kept, entries[chunk.clone()].to_vec());
            assert_eq!(r.notes.len(), chunk.len());
        }
        for i in [0, n / 2, n - 1] {
            let r = h
                .kept_read(
                    &[i as u64],
                    &[entries[i].clone()],
                    0,
                    &leaves,
                    Some(n as u64),
                )
                .unwrap();
            assert_eq!(r.notes.len(), 1, "entry {i} handed back alone");
            assert_eq!(r.notes[0].v, 1000 + i as u64);
        }
    }
}
