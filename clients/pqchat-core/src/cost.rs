// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The cost of a message on a chain store, asked before a session is created or accepted (docs/clients/pqchat-core.md,
//! message-cost): no session, epoch key or signature, two sizes that bound every message between them, each figure from the gas
//! table's row of `storeMessage`. No request names the store's contract, a session or a member: a node learns nothing of what a
//! pending session's preview opened. Rust-only, as the tree mode: its answer holds the SDK's own quote. UNAUDITED.
use crate::model::hex;
use crate::session::StoreEntry;
use crate::{PqChat, PqChatError};
use scaas_sdk::op::{KeyRef, SubmitQuote};
use scaas_sdk::pqchat_keys::pqchat_envelope_len;
use scaas_sdk::SdkError;
use serde_json::{json, Value};

const STORE: &str = "IPqChat.storeMessage";

/// What a size of [`MessageCost`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageSize {
    /// the smallest padded message, a chain's first
    ShortText,
    /// the longest text the crate sends ([`crate::content::BODY_MAX`]), with the most parents
    Largest,
}

impl MessageSize {
    pub const ALL: [MessageSize; 2] = [MessageSize::ShortText, MessageSize::Largest];

    /// The bytes of its envelope signed by a key of `kind`; `None`: no single key of that kind signs a message.
    pub fn bytes(self, kind: u16) -> Option<usize> {
        let (padded, parents) = match self {
            MessageSize::ShortText => (256, 0),
            MessageSize::Largest => (16_384, crate::order::PARENTS_MAX),
        };
        pqchat_envelope_len(kind, padded, parents)
    }
}

/// One size's cost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SizeCost {
    pub size: MessageSize,
    /// the envelope's bytes
    pub bytes: usize,
    /// the payer's quote of one `storeMessage`; `None`: no figure, never 0
    pub quote: Option<SubmitQuote>,
    /// why there is no figure, by its code: `GasUnquoted` (the chain has no row, or its fees follow
    /// the call itself: `L1Fee::Linea`), `GasCountUnknown` (above the lengths the row
    /// was measured at), `GasAboveTxCap`, `FeeAboveCap`
    pub code: Option<&'static str>,
}

/// The cost of one message on one chain store ([`PqChat::message_cost`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageCost {
    pub chain: String,
    pub contract: String,
    /// both sizes, in [`MessageSize::ALL`]'s order
    pub sizes: Vec<SizeCost>,
}

/// `storeMessage`'s arguments with an envelope of `n` zero bytes: what the row prices is its length.
fn args(n: usize) -> Value {
    json!({"v": "1", "hint": hex(&[0; 8]), "env": hex(&vec![0; n])})
}

impl PqChat {
    /// What one message costs `payer` on the chain store `contract` of `chain`, for each of [`MessageSize::ALL`], signed by a
    /// sender's key of `signer_kind`. For a creation before the session exists and for a pending one: no session is read, nothing
    /// is signed, and the requests are the chain's fee read and the payer's own (`contract` is answered back, asked of no
    /// node). `Err` where a chain is not served (`InstanceUnlisted`), the question is malformed (`Argument`: no contract address, a
    /// kind that signs no message) or a read failed; a size without a figure is in the answer.
    #[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
    pub async fn message_cost(
        &self,
        chain: &str,
        contract: &str,
        payer: &KeyRef,
        signer_kind: u16,
    ) -> Result<MessageCost, PqChatError> {
        let c = self.conf(chain)?;
        let contract = contract.to_ascii_lowercase();
        if !crate::model::unhex(&contract).is_ok_and(|b| b.len() == 20) {
            return Err(SdkError::Argument.into());
        }
        let sizes = MessageSize::ALL
            .iter()
            .map(|s| Some((*s, s.bytes(signer_kind)?)))
            .collect::<Option<Vec<_>>>()
            .ok_or(SdkError::Argument)?;
        let calls = sizes.iter().map(|(_, n)| args(*n)).collect();
        let quotes = self.net.cost(&c.chain, STORE, calls, payer).await?;
        if quotes.len() != sizes.len() {
            return Err(PqChatError::Internal);
        }
        let cost = |((size, bytes), q): (_, Result<SubmitQuote, PqChatError>)| {
            let (quote, code) = match q {
                Ok(q) => (Some(q), None),
                Err(e) => (None, Some(e.code())),
            };
            SizeCost {
                size,
                bytes,
                quote,
                code,
            }
        };
        Ok(MessageCost {
            chain: c.chain.clone(),
            contract,
            sizes: sizes.into_iter().zip(quotes).map(cost).collect(),
        })
    }

    /// Whether this release has a figure for a message signed by a key of `kind` on every chain store of `stores` (one at least):
    /// what a consent given without one is asked again for. The short text's: where it has none, no size has. No request.
    pub(crate) fn has_figure(&self, stores: &[StoreEntry], kind: u16) -> bool {
        let Some(n) = MessageSize::ShortText.bytes(kind) else {
            return false;
        };
        let mut on = stores.iter().filter(|e| e.on_chain()).peekable();
        on.peek().is_some()
            && on.all(|e| {
                self.chain_of(e)
                    .is_some_and(|c| self.net.measured(&c.chain, STORE, args(n)))
            })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::content::{Content, BODY_MAX, INT_MAX};

    /// The largest size is the envelope of the longest text: its content with a clock pads to the bucket priced, 16,384 B.
    #[test]
    fn the_largest_size_holds_the_longest_text() {
        let longest = Content::Text {
            media_type: None,
            body: "a".repeat(BODY_MAX),
        };
        let v = longest.value(Some(INT_MAX)).unwrap().to_string();
        assert!((4_097..=16_384).contains(&(4 + v.len())), "{}", v.len());
        assert_eq!(MessageSize::ShortText.bytes(0x0121), None, "a group");
    }
}
