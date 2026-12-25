// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A public file named by its length and its SHA-256, from a list of sources each serving the whole file at its own URL.
use crate::endpoint::NodeList;
use crate::error::{EndpointFailure, FailureKind};
use crate::http::Http;
use crate::RpcError;

/// The file of exactly `len` bytes whose SHA-256 is `sha256`, from the first source of `list` that serves it, in the list's
/// order: no byte past `len` is read, and nothing of one source is kept for another. The content is fixed by its hash, so
/// one source is enough whatever the list's policy. `EndpointAllFailed`: no source served it (its `last` is
/// `AnswerRefused` when the last one served other bytes).
pub async fn fetch(list: &NodeList, len: usize, sha256: &[u8; 32]) -> Result<Vec<u8>, RpcError> {
    let http = Http::new(list.slow_timeout_ms)?;
    let mut last = None;
    for i in 0..list.len() {
        match http.get_exact(list, i, None, len, None).await {
            Ok((b, h)) if h == *sha256 => return Ok(b),
            Ok(_) => {
                tracing::warn!(endpoint = i, len, "file: another content; next source");
                last = Some(EndpointFailure::new(
                    i,
                    FailureKind::AnswerRefused,
                    "another content",
                ));
            }
            Err(f) => last = Some(f),
        }
    }
    Err(RpcError::EndpointAllFailed {
        last,
        failover_revert: None,
    })
}
