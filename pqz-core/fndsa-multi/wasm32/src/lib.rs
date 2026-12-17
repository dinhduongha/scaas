// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The entropy check of the Akita patch `0001-integer-min-entropy` (owner 2026-12-14) over one grid, natively and in
//! wasm32: `grid()` is the text of every row (`D pm1 pm2 bit_length ok@128`); `run.sh` compares the native text with
//! the wasm32 one under Node.
use akita_challenges::SparseChallengeConfig;

pub const DIMS: [usize; 6] = [64, 128, 256, 512, 1024, 2048];

fn ok128(d: usize, c: &SparseChallengeConfig) -> bool {
    match d {
        64 => c.validate_min_entropy::<64>(128).is_ok(),
        128 => c.validate_min_entropy::<128>(128).is_ok(),
        256 => c.validate_min_entropy::<256>(128).is_ok(),
        512 => c.validate_min_entropy::<512>(128).is_ok(),
        1024 => c.validate_min_entropy::<1024>(128).is_ok(),
        _ => c.validate_min_entropy::<2048>(128).is_ok(),
    }
}

/// One line per (D, pm1 in 0..64, pm2 in 0..24).
#[must_use]
pub fn grid() -> String {
    let mut s = String::new();
    for d in DIMS {
        for count_pm1 in 0..64 {
            for count_pm2 in 0..24 {
                let c = SparseChallengeConfig {
                    count_pm1,
                    count_pm2,
                };
                s += &format!(
                    "{d} {count_pm1} {count_pm2} {} {}\n",
                    c.support_bit_length(d),
                    u8::from(ok128(d, &c))
                );
            }
        }
    }
    s
}

static mut OUT: Vec<u8> = Vec::new();

/// wasm32 export: writes the grid, returns its length; `grid_ptr` gives its address.
#[no_mangle]
pub extern "C" fn grid_len() -> usize {
    // SAFETY: one thread (wasm32 under Node), called before grid_ptr
    unsafe {
        OUT = grid().into_bytes();
        (*core::ptr::addr_of!(OUT)).len()
    }
}

#[no_mangle]
pub extern "C" fn grid_ptr() -> *const u8 {
    // SAFETY: as grid_len
    unsafe { (*core::ptr::addr_of!(OUT)).as_ptr() }
}

// ---- plan Task 9 (CTR-PQZ-0050, 0051): one verdict on every target ----

/// One line per row of `vectors.json` (`kat`, `negative`), `<id> <verdict> ok|MISMATCH`: `verify`'s result against
/// the row's word and named refusal. run.sh compares the native text with the wasm32 one.
#[must_use]
pub fn report_verify(json: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(json).expect("vectors.json");
    let mut s = String::new();
    for row in rows(&v, "kat").iter().chain(rows(&v, "negative")) {
        let want = match row["refusal"].as_str() {
            None => Ok(()),
            Some(name) => Err(named(row, name)),
        };
        let have = fndsa_multi::verify(&hex(&row["input"]));
        s += &format!("{} {have:?} {}\n", id(row), verdict(have == want));
    }
    s
}

/// One line per prover-side row (`prove`) and the `kat-8` row: `prove`'s result against the row's (`badIndex` named,
/// the control and `kat-8` proving); for `kat-8`, whether the proof is the row's bytes. Returns the `kat-8` proof too.
#[must_use]
pub fn report_prove(json: &str) -> (String, Vec<u8>) {
    use fndsa_multi::ProveRefusal;
    let v: serde_json::Value = serde_json::from_str(json).expect("vectors.json");
    let kat8 = rows(&v, "kat")
        .iter()
        .find(|r| id(r) == "kat-8")
        .expect("kat-8");
    let mut s = String::new();
    let mut proof8 = Vec::new();
    for row in rows(&v, "prove").iter().chain([kat8]) {
        let (keys, signatures) = (hexes(&row["keys"]), hexes(&row["signatures"]));
        let have = fndsa_multi::prove(&hex(&row["message"]), &refs(&keys), &refs(&signatures));
        let ok = match (row["badIndex"].as_u64(), &have) {
            (Some(i), Err(ProveRefusal::BadSignature { index })) => *index as u64 == i,
            (None, Ok(proof)) if id(row) == "kat-8" => *proof == hex(&row["proof"]),
            (None, Ok(_)) => true,
            _ => false,
        };
        let shown = match &have {
            Ok(proof) => format!("Ok({} B)", proof.len()),
            Err(e) => format!("{e:?}"),
        };
        s += &format!("{} prove {shown} {}\n", id(row), verdict(ok));
        if let (Ok(proof), "kat-8") = (have, id(row)) {
            proof8 = proof;
        }
    }
    (s, proof8)
}

fn refs(v: &[Vec<u8>]) -> Vec<&[u8]> {
    v.iter().map(Vec::as_slice).collect()
}

fn verdict(ok: bool) -> &'static str {
    if ok {
        "ok"
    } else {
        "MISMATCH"
    }
}

fn rows<'a>(v: &'a serde_json::Value, section: &str) -> &'a [serde_json::Value] {
    v[section].as_array().expect("section")
}

fn id(row: &serde_json::Value) -> &str {
    row["id"].as_str().expect("id")
}

fn hex(v: &serde_json::Value) -> Vec<u8> {
    let s = v.as_str().expect("hex").strip_prefix("0x").expect("0x");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn hexes(v: &serde_json::Value) -> Vec<Vec<u8>> {
    v.as_array().expect("list").iter().map(hex).collect()
}

/// CTR-PQZ-0051's names
fn named(row: &serde_json::Value, name: &str) -> fndsa_multi::Refusal {
    use fndsa_multi::Refusal;
    match name {
        "BAD_OP" => Refusal::BadOp,
        "BAD_LENGTH" => Refusal::BadLength,
        "BAD_COUNT" => Refusal::BadCount,
        "BAD_KEY" => Refusal::BadKey {
            index: row["keyIndex"].as_u64().expect("keyIndex") as usize,
        },
        "BAD_FRAME" => Refusal::BadFrame,
        "PROOF_TOO_LONG" => Refusal::ProofTooLong,
        "REJECTED" => Refusal::Rejected,
        other => panic!("{}: unknown refusal {other}", id(row)),
    }
}

// The wasm32 side, through wasm-bindgen (nodejs target; Aerie's prover asks getrandom's `js` backend for a seed
// (spongefish's `StdRng::from_entropy`), which needs the glue; no proof byte reads it, proving is deterministic, Task 8):
// vectors.mjs calls `run_verify` or `run_prove` (each in its own instance) with vectors.json's text and prints the
// report; after `run_prove`, `kat8_proof` is kat-8's proof. A panic's message and place stay in `panic_message` after
// the trap: an unpatched clock read shows there (Step 1).
#[cfg(target_arch = "wasm32")]
mod node {
    use std::sync::Mutex;
    use wasm_bindgen::prelude::wasm_bindgen;

    static PANIC: Mutex<String> = Mutex::new(String::new());
    static PROOF: Mutex<Vec<u8>> = Mutex::new(Vec::new());

    fn hook() {
        std::panic::set_hook(Box::new(|info| {
            if let Ok(mut text) = PANIC.lock() {
                *text = info.to_string();
            }
        }));
    }

    #[wasm_bindgen]
    pub fn run_verify(json: &str) -> String {
        hook();
        super::report_verify(json)
    }

    #[wasm_bindgen]
    pub fn run_prove(json: &str) -> String {
        hook();
        let (text, proof) = super::report_prove(json);
        *PROOF.lock().expect("one thread") = proof;
        text
    }

    #[wasm_bindgen]
    pub fn kat8_proof() -> Vec<u8> {
        PROOF.lock().expect("one thread").clone()
    }

    #[wasm_bindgen]
    pub fn panic_message() -> String {
        PANIC.lock().map(|t| t.clone()).unwrap_or_default()
    }
}
