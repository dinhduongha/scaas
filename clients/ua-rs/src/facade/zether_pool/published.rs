// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0076's published request (ZAP-0054's payer rule; controller calls 79, 93, 94, 102, 105 and 106): the request form
//! built from the registry's storage words at the pinned layout and the code of the `SSTORE2` pointers they name. The
//! check itself (both digests rebuilt, both stored signatures verified under key data whose hash is the payee's UA, an
//! `msig` payee only when the caller's reads agreed, the KEM record's pieces counted first) is one rule for both
//! families, `wallet::published` (pqz-pool L3 controller call 6), called here with family 1; then the request form's
//! checks (`a_k < r`, `kemPk` against the key record's `kemPkHash`) and the request's own non-zero word
//! (`KemHashMismatch`). Public data only. UNAUDITED.
use super::tree::Word;
use super::wire::{request_check, PaymentRequest};
pub use crate::wallet::published::PublishedCarry;
use crate::wallet::published::{published_step, PublishedStep, CODE_LEN_MAX, CODE_MAX, WORDS_MAX};
use crate::wallet::Result;

/// The most storage words, pointers and bytes of one pointer's code a check takes (`Argument` past them, before any
/// read): a family-1 request reads about 30 words and 6 pointers; an `msig` of 16 slots updated a few times stays far
/// under. A pointer's code is at most `SSTORE2.write`'s bound plus its STOP byte.
pub const PUB_WORDS_MAX: usize = WORDS_MAX;
pub const PUB_CODE_MAX: usize = CODE_MAX;
pub const PUB_CODE_LEN_MAX: usize = CODE_LEN_MAX;

/// The request form of `payee`'s published request `seq` for `token` (family 1) on the registry whose chain word is
/// `chain_uid`, from the words and the pointer code `reads` gives, `agreed` whether those reads agreed under
/// ARCH-POS-0015's majority option with at least three nodes. `Argument`: more reads than the bounds, a slot or a
/// pointer given twice with two values (before any is used).
pub fn published_request_check(
    words: &[(Word, Word)],
    code: &[([u8; 20], Vec<u8>)],
    chain_uid: &Word,
    payee: &Word,
    token: &[u8; 20],
    seq: u32,
    agreed: bool,
) -> Result<PaymentRequest> {
    match published_request_step(words, code, chain_uid, payee, token, seq, agreed, None)? {
        PublishedRequestStep::Done(q) => Ok(q),
        PublishedRequestStep::More(_) => Err(crate::wallet::Error::AnonRequestUnverified),
    }
}

/// A step of [`published_request_step`]: the request, or where the walk over an `msig`'s updates stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishedRequestStep {
    Done(PaymentRequest),
    More(PublishedCarry),
}

/// [`published_request_check`] in resumable steps (Codex P2-2; one rule for both families, `wallet::published`): an
/// `msig` payee updated more often than one call's reads hold is read from its current version down to the lowest
/// version its stored tags name, each step with the bounds of one call, `carry` the last step's `More` (`None` first).
/// What the caller owes between steps: reads of one block, each step's holding the registration, the current blob, the
/// request and its key record again. `Argument` for a carry whose state is not this step's reads'.
#[allow(clippy::too_many_arguments)]
pub fn published_request_step(
    words: &[(Word, Word)],
    code: &[([u8; 20], Vec<u8>)],
    chain_uid: &Word,
    payee: &Word,
    token: &[u8; 20],
    seq: u32,
    agreed: bool,
    carry: Option<&PublishedCarry>,
) -> Result<PublishedRequestStep> {
    let p = match published_step(words, code, chain_uid, payee, 1, token, seq, agreed, carry)? {
        PublishedStep::Done(p) => p,
        PublishedStep::More(c) => return Ok(PublishedRequestStep::More(c)),
    };
    // the request form, with the payer's checks of a request that came as fields (`a_k < r`, `kemPk` against the key
    // record's hash), then the request's own word
    let hx = |b: &[u8]| {
        format!(
            "0x{}",
            b.iter().map(|x| format!("{x:02x}")).collect::<String>()
        )
    };
    let form = serde_json::json!({
        "chainUid": hx(chain_uid),
        "token": hx(token),
        "recipient": hx(payee),
        "family": "0x01",
        "kemVersion": hx(&p.kem_version.to_be_bytes()),
        "kemPkHash": hx(&p.key_hash),
        "kemPk": hx(&p.kem_pk),
        "k": hx(&p.k.to_be_bytes()),
        "aK": hx(&p.a_k),
    });
    let q = request_check(&form, chain_uid, token)?;
    p.request_word_check()?;
    Ok(PublishedRequestStep::Done(q))
}
