//! WASM bindings: one JSON entry point over [`crate::api::call`] (same commands as the CLI).
//! Nothing is persisted. Early audit CZT-3, what is wiped: the request string handed in (`input`), every string of the
//! parsed request and of the answer, seeds, keys, witnesses, the Σ and range-proof nonces and vectors, the memo keystream.
//! A secret joined to its context (the key scalar `x` with a Schnorr, PoP or opening message, the salt's context, the witness
//! scalars with the statement, the EIP-2333 seed with its `0` byte) is built in one buffer at its final size (`secret_cat`,
//! `witness_bytes`; Fable F-3, cx D-12): no grown buffer frees an unwiped copy (`tests/secret_heap.rs`). What is not: scalar copies on the stack (see `TransferWitness`),
//! the scratch of arkworks' multi-scalar multiplication (its heap copies of the scalars it is given, a range proof's bits and
//! blinds among them), serde_json's scratch copy of an escaped string, the
//! answer string once it is handed to JS, and every copy on the JS side (the caller's strings, which no wasm code can
//! reach). Freed linear memory is never returned to the host and stays readable by the embedding page.

use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

/// The request's cap in bytes (core-l0 ZP-CZT-7), as `ua-rs`'s Zether facade bounds its command JSON (`CMD_MAX`).
pub const INPUT_MAX: usize = 1 << 20;

/// `zetherCall("proveTransfer", JSON.stringify(req))` → JSON string, throws on error. A request above [`INPUT_MAX`] bytes is
/// refused before it is parsed.
#[wasm_bindgen(js_name = zetherCall)]
pub fn zether_call(cmd: &str, input: String) -> Result<String, JsError> {
    let input = Zeroizing::new(input);
    bounded(&input)?;
    crate::api::call(cmd, &input).map_err(|e| JsError::new(&e))
}

fn bounded(input: &str) -> Result<(), JsError> {
    if input.len() > INPUT_MAX {
        return Err(JsError::new(&format!(
            "the request is above {INPUT_MAX} bytes"
        )));
    }
    Ok(())
}
