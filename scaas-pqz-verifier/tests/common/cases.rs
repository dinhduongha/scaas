// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A request of every entry that gets its verdict, and the item it leaves, over `world.rs`, `lean.rs` and `pool.rs`.
#![allow(dead_code)] // each test file takes its part

use pqz_ffi::stmt::{self, Form};
use scaas_pqz_verifier::lean::ENTRIES;
use serde_json::{json, Value};

use crate::lean::*;
#[cfg(not(feature = "set-n2816-kmax65536"))]
use crate::pool;
use crate::world::*;

#[cfg(not(feature = "set-n2816-kmax65536"))]
pub use crate::pool::POOL as SERVED;
#[cfg(feature = "set-n2816-kmax65536")]
pub use crate::world::CONFIG as SERVED;

pub const DISCLOSE: &str = "verifyTransferAmount";

/// The configuration with the settings `more`.
pub fn with(more: &str) -> String {
    SERVED.replace("[releases]", &format!("{more}\n[releases]"))
}

/// A request of `entry` that gets its verdict where every proof is valid, on its chain.
pub fn case(entry: &str) -> (Value, World) {
    let named = |mut op: Value| {
        op["entry"] = json!(entry);
        op
    };
    match entry {
        "mtxConfidentialTransferSingle" | "mtxConfidentialTransferSingleCompact" => {
            let (st, proof) = vector("TRANSFER", None);
            let q = asking_op(&named(single(A, 0, B)), &st, &proof);
            (q, world(&st, &[A, B, AUD]))
        }
        "mtxConfidentialTransfer" | "mtxConfidentialTransferCompact" => {
            let (st, proof) = vector("TRANSFER", None);
            let q = asking_op(&named(multi(A, &[B], true)), &st, &proof);
            (q, world(&st, &[A, B, AUD]))
        }
        TAX => {
            let (st, proof) = tax_vector("S0F1A1");
            let q = asking_op(&tax_op(&st, false), &st, &proof);
            (q, tax_world(&st, false))
        }
        "mtxUnshield" | "mtxUnshieldUnwrap" => {
            let mut st = blank(Form::Burn.stmt_len(), stmt::PQZL_ID);
            st[32 * stmt::H_FROM..][..32].copy_from_slice(&A[..]);
            let mut op = named(unshield(A, 0));
            if entry == "mtxUnshieldUnwrap" {
                let o = op.as_object_mut().unwrap();
                let (amount, to) = (o.remove("amount"), o.remove("recipient"));
                op["unwrap"] =
                    json!({"underlying": ROGUE, "recipient": to, "amount": amount, "minOut": "4"});
            }
            (asking_op(&op, &st, b"proof"), world(&st, &[A]))
        }
        DISCLOSE => {
            let (st, proof) = vector("DISCLOSE-RECEIVER", None);
            let at = stmt::DISC_WORDS * 32;
            let mut w = world(&st, &[]);
            w.blob = blob(false, true, &[C, D]);
            w.keys.insert((D, 0), key(&st[at..at + PK], &[7; 8]));
            (disclosure(&st, &proof, 1, 1, 2, D), w)
        }
        TRANSFER_2 => payment_2(&stmt::aud2::AUD2_FORMS[0]),
        TAX_2 => {
            let mut forms = stmt::aud2::AUD2_FORMS.iter();
            payment_2(forms.find(|f| f.op == 19 && !f.split).unwrap())
        }
        DISCLOSE_2 => {
            let (st, proof) = second_vector("DISCLOSE-AUD2-w0");
            let q = disclosure_2((&st, &proof), (0, 3, 4), 4, SECOND);
            (q, disclosing_2(&st, SECOND))
        }
        #[cfg(not(feature = "set-n2816-kmax65536"))]
        _ => pool::case(entry),
        #[cfg(feature = "set-n2816-kmax65536")]
        _ => unreachable!(),
    }
}

/// The entries this set serves.
pub fn served() -> impl Iterator<Item = &'static str> {
    let all = ENTRIES.into_iter();
    all.filter(|e| SERVED.contains(&format!("\"{e}\"")))
}

pub fn has(b: &[u8], part: &[u8]) -> bool {
    b.windows(part.len()).any(|w| w == part)
}

pub fn at(b: &[u8], word: usize) -> usize {
    U256::from_be_slice(&b[32 * word..][..32]).to()
}

/// `op` of a request as its ABI form has it, by that form's offsets (VS-0007).
pub fn op_of(q: &Value) -> Vec<u8> {
    let whole = decoded(q).unwrap().abi()[32..].to_vec();
    whole[at(&whole, 5)..at(&whole, 6)].to_vec()
}

/// What an entry without a word of state for its proof leaves, written here from VS-0027's words.
pub fn item_of(q: &Value) -> Vec<u8> {
    let (op, proof) = (op_of(q), Bytes::from(bytes(&q["proof"])).abi_encode());
    let head = [
        U256::from(CHAIN_ID),
        U256::from_be_bytes(TOKEN.into_word().0),
        U256::from(128),
        U256::from(128 + op.len()),
    ];
    let head = head.map(|w| w.to_be_bytes::<32>()).concat();
    [&head, &op, &proof[32..]].concat()
}

/// `q` with the proof `p`, signed again.
pub fn proven(q: &Value, p: &[u8]) -> Value {
    let mut q = q.clone();
    q["proof"] = json!(hx(p));
    sign(&mut q);
    q
}

/// The state key of the record that names `q`'s proof, from VS-0081's rule.
pub fn record_key(q: &Value) -> B256 {
    let st = bytes(&q["statement"]);
    match q["op"]["entry"].as_str().unwrap() {
        "mtxPoolDepositComplete" => B256::from(U256::from(17)),
        #[cfg(not(feature = "set-n2816-kmax65536"))]
        e if e.starts_with("mtxPool") && e != pool::HIDDEN => pool::nf(q),
        // the words the statement has its sender and counter at
        _ => keccak256([st_word(&st, 5), st_word(&st, 11)].concat()),
    }
}
