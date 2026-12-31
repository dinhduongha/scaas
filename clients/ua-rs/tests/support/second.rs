// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The words the token keeps of a payment with a second auditor beside the entry itself (SAU-0034, SAU-0035, SAU-0039), as a reading
//! layer hands them over. UNAUDITED.
#![allow(dead_code)] // each test file uses a part
use super::ztax::*;
use serde_json::{json, Value};

pub const INDEX: u64 = 5;
pub const BLOCK: u64 = 0x0102_0304_0506_0708;

/// `entrySecondAuditorMeta` by the spec's fields from the low bit.
pub fn meta_word(copy: bool, pool: bool, legs: usize, form: u8) -> Word {
    let mut o = [0; 32];
    let mut set = |at: usize, width: usize, x: u64| {
        for i in (0..width).filter(|i| x >> i & 1 == 1) {
            o[31 - (at + i) / 8] |= 1 << ((at + i) % 8);
        }
    };
    set(0, 64, INDEX);
    set(64, 1, copy.into());
    set(65, 1, pool.into());
    set(66, 8, legs as u64);
    set(74, 8, form.into());
    set(82, 64, BLOCK);
    o
}
/// The entry's two words, which every reader takes.
pub fn two_words(ua: &Word, copy: bool, pool: bool, legs: usize, form: u8) -> Value {
    json!({"entrySecondAuditor": hw(ua), "entrySecondAuditorMeta": hw(&meta_word(copy, pool, legs, form))})
}
/// The word of `ua`'s list at [`INDEX`], and the reference's commitment of the forms that keep it apart.
pub fn list_words(ua: &Word, entry_ref: &Word) -> Value {
    let first = scaas_ua::keccak256(&slot_at(ua, 29, 0));
    json!([word(&plus(first, INDEX as u8), entry_ref)])
}
pub fn pay_words(entry_ref: &Word, pay_id: &Word) -> Value {
    json!([word(&slot_at(entry_ref, 28, 0), pay_id)])
}
/// `v` with the fields of `more`.
pub fn with(v: &Value, more: &Value) -> Value {
    let mut v = v.clone();
    for (k, x) in more.as_object().unwrap() {
        v[k] = x.clone();
    }
    v
}
pub fn g1(v: &Value) -> Vec<u8> {
    ["x0", "x1", "y0", "y1"].map(|k| h(&v[k])).concat()
}
pub fn on(v: &Value) -> bool {
    g1(v) != [0; 128]
}
/// `v` with the last bit of the hex string at `path` flipped.
pub fn flipped(v: &Value, path: &str) -> Value {
    let mut v = v.clone();
    let x = v.pointer_mut(path).expect(path);
    let mut b = h(x);
    *b.last_mut().unwrap() ^= 1;
    *x = json!(hw(&b));
    v
}
/// One change each, every one of them refused by C's reader on the words alone.
pub fn refusals(v: &Value) -> Vec<(&'static str, Value)> {
    let without = |k: &str| {
        let mut v = v.clone();
        v.as_object_mut().unwrap().remove(k).expect(k);
        v
    };
    let zero = json!({"entrySecondAuditor": hw(&[0; 32]), "entrySecondAuditorMeta": hw(&[0; 32])});
    let mut copy = v.clone();
    let mut m = h(&v["entrySecondAuditorMeta"]);
    m[23] ^= 1;
    copy["entrySecondAuditorMeta"] = json!(hw(&m));
    let changed = [
        ("another auditor's entry", "/entrySecondAuditor"),
        ("another index", "/entrySecondAuditorMeta"),
        ("another reference", "/entryRef"),
        ("another reference in the list", "/listWords/0/word"),
        ("a list word of another place", "/listWords/0/slot"),
        ("another token", "/token"),
        ("another chain", "/chainUid"),
    ];
    // a payee's request has no `entryRef` and no list: its index names the entry
    let changed = changed.into_iter().filter(|(_, p)| v.pointer(p).is_some());
    let mut rows = vec![
        ("the UA word not supplied", without("entrySecondAuditor")),
        (
            "the meta word not supplied",
            without("entrySecondAuditorMeta"),
        ),
        ("an entry without a second auditor", with(v, &zero)),
        ("the state's copy denied or claimed", copy),
    ];
    rows.extend(changed.map(|(what, p)| (what, flipped(v, p))));
    rows
}
