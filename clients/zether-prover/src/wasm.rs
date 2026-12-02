//! WASM bindings: one JSON entry point over [`crate::api::call`] (same commands as the CLI).
//! Nothing is persisted. Early audit CZT-3, what is wiped: the request string handed in (`input`), every string of the
//! parsed request and of the answer, seeds, keys, witnesses, the Σ and range-proof nonces and vectors, the memo keystream.
//! What is not: scalar copies on the stack (see `TransferWitness`), serde_json's scratch copy of an escaped string, the
//! answer string once it is handed to JS, and every copy on the JS side (the caller's strings, which no wasm code can
//! reach). Freed linear memory is never returned to the host and stays readable by the embedding page.

use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

/// `zetherCall("proveTransfer", JSON.stringify(req))` → JSON string, throws on error.
#[wasm_bindgen(js_name = zetherCall)]
pub fn zether_call(cmd: &str, input: String) -> Result<String, JsError> {
    let input = Zeroizing::new(input);
    crate::api::call(cmd, &input).map_err(|e| JsError::new(&e))
}
