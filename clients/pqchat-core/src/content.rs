// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Message contents (UA-7 §6.4.1, P49; CLI-PQC-0002's types in scope: `text`, `edit`, `redact`, `react`, `receipt`, `typing`).
//! The crate builds and reads JSON values only: the SDK canonicalises, pads and seals a content (S5) and checks a received
//! one canonical (K4); here only P49's fields and bounds. A field the reader does not know is ignored; a type it does not know
//! or does not act on in this round (the call types), or a content that breaks a bound or a field's type, is shown as
//! unsupported and never acted on. A `file` (plan T10b) is read by its public fields only, `url` an `ar://` one; its `key`
//! is never read here (the SDK's `pqchat_open_file` reads it inside `scaas-ua`) and never written here (entered there). Rust-only (plan T12, owner 2026-11-22): the bindings get a content only as the SDK's
//! `SecretBytes` handle; the crate parses it where it acts on it (type, target, bounds).
use crate::PqChatError;
use serde_json::{json, Map, Value};

/// A `text` or `edit` body's bound in bytes (a longer text goes as a `file`).
pub const BODY_MAX: usize = 16_000;
/// `ts` and every integer: at most 2^53 − 1.
pub const INT_MAX: u64 = (1 << 53) - 1;

/// A content of a type in scope, or [`Content::Unsupported`]. Rust-only (owner 2026-11-23): the bindings send a content's
/// JSON as a handle ([`Content::from_json`]).
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// `media_type` `text/plain` (absent) or `text/markdown`
    Text {
        media_type: Option<String>,
        body: String,
    },
    /// a new body of the `text` `target` (its sender's only)
    Edit {
        target: String,
        media_type: Option<String>,
        body: String,
    },
    /// hides `target` (its sender's only); the bytes stay in every store
    Redact {
        target: String,
        reason: Option<String>,
    },
    React {
        target: String,
        reaction: String,
    },
    /// read up to `target`
    Receipt {
        target: String,
    },
    Typing {
        on: bool,
    },
    /// an attachment (UA-7 §6.4.1 with its 2026-11-21 Change): its public fields; hashes `0x` hex, `url` `ar://<id>`
    File {
        media_type: String,
        name: String,
        size: u64,
        sha256: String,
        ct_sha256: String,
        url: String,
    },
    /// an unknown type, a type out of this round's scope, or a content out of P49's bounds: shown so, never acted on
    Unsupported,
}

/// A received content: its value, and the common fields `ts` and `onBehalfOf` (display only).
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub content: Content,
    pub ts: Option<u64>,
    pub on_behalf_of: Option<String>,
}

type Obj = Map<String, Value>;

/// A string member of `o` of `lo..=hi` bytes; `Ok(None)` when absent, `Err` for another type or length.
fn text(o: &Obj, k: &str, lo: usize, hi: usize) -> Result<Option<String>, ()> {
    match o.get(k) {
        None => Ok(None),
        Some(Value::String(s)) if (lo..=hi).contains(&s.len()) => Ok(Some(s.clone())),
        Some(_) => Err(()),
    }
}

fn need(o: &Obj, k: &str, lo: usize, hi: usize) -> Result<String, ()> {
    text(o, k, lo, hi)?.ok_or(())
}

/// A 32-byte id: lower-case `0x` hex.
pub(crate) fn id_ok(s: &str) -> bool {
    s.len() == 66
        && s.starts_with("0x")
        && s.bytes()
            .skip(2)
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn id(o: &Obj, k: &str) -> Result<String, ()> {
    let s = need(o, k, 66, 66)?;
    id_ok(&s).then_some(s).ok_or(())
}

/// A `file`'s largest `size` (UA-7 §6.4.1).
pub const FILE_SIZE_MAX: u64 = (1 << 36) - 32;

/// `text/plain` (absent) or `text/markdown`.
fn media(o: &Obj) -> Result<Option<String>, ()> {
    match text(o, "mediaType", 1, 64)? {
        None => Ok(None),
        Some(m) if m == "text/plain" || m == "text/markdown" => Ok(Some(m)),
        Some(_) => Err(()),
    }
}

impl Content {
    /// The content of a received value (the SDK's canonical JSON): P49's form and bounds, else `Unsupported`.
    #[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
    pub fn parse(bytes: &[u8]) -> Parsed {
        let unsupported = Parsed {
            content: Content::Unsupported,
            ts: None,
            on_behalf_of: None,
        };
        match serde_json::from_slice::<Value>(bytes) {
            Ok(Value::Object(o)) => Self::of(&o).unwrap_or(unsupported),
            _ => unsupported,
        }
    }

    /// The content an app hands to [`crate::PqChat::send`] as its JSON (owner 2026-11-23, plan T12): exactly a content of a
    /// type in scope in P49's form, as [`Content::value`] writes it without `ts` (no `ts` or `onBehalfOf`, no null, no other
    /// field; keys in any order). A `text` or `edit` body above [`BODY_MAX`] `ContentTooLarge`; anything else
    /// `ContentInvalid`.
    #[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
    pub fn from_json(bytes: &[u8]) -> Result<Content, PqChatError> {
        let v: Value = serde_json::from_slice(bytes).map_err(|_| PqChatError::ContentInvalid)?;
        let o = v.as_object().ok_or(PqChatError::ContentInvalid)?;
        let long = matches!(o.get("type").and_then(Value::as_str), Some("text" | "edit"))
            && o.get("body")
                .and_then(Value::as_str)
                .is_some_and(|b| b.len() > BODY_MAX);
        if long {
            return Err(PqChatError::ContentTooLarge);
        }
        let c = Self::of(o)
            .map_err(|_| PqChatError::ContentInvalid)?
            .content;
        // what is sent is exactly what was handed in (an unsupported type has no value)
        if c.value(None)? != v {
            return Err(PqChatError::ContentInvalid);
        }
        Ok(c)
    }

    fn of(o: &Obj) -> Result<Parsed, ()> {
        let ty = need(o, "type", 1, 32)?;
        if !ty.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err(());
        }
        let ts = match o.get("ts") {
            None => None,
            Some(v) => Some(v.as_u64().filter(|t| *t <= INT_MAX).ok_or(())?),
        };
        let on_behalf_of = match o.get("onBehalfOf") {
            None => None,
            Some(_) => Some(id(o, "onBehalfOf")?),
        };
        let content = match ty.as_str() {
            "text" => Content::Text {
                media_type: media(o)?,
                body: need(o, "body", 1, BODY_MAX)?,
            },
            "edit" => Content::Edit {
                target: id(o, "target")?,
                media_type: media(o)?,
                body: need(o, "body", 1, BODY_MAX)?,
            },
            "redact" => Content::Redact {
                target: id(o, "target")?,
                reason: text(o, "reason", 0, 512)?,
            },
            "react" => Content::React {
                target: id(o, "target")?,
                reaction: need(o, "reaction", 1, 64)?,
            },
            "receipt" => Content::Receipt {
                target: id(o, "target")?,
            },
            "typing" => Content::Typing {
                on: o.get("on").and_then(Value::as_bool).ok_or(())?,
            },
            "file" => Content::File {
                media_type: need(o, "mediaType", 1, 64)?,
                name: need(o, "name", 1, 255)?,
                size: o
                    .get("size")
                    .and_then(Value::as_u64)
                    .filter(|s| (1..=FILE_SIZE_MAX).contains(s))
                    .ok_or(())?,
                sha256: id(o, "sha256")?,
                ct_sha256: id(o, "ctSha256")?,
                url: Some(need(o, "url", 1, 2048)?)
                    .filter(|u| u.starts_with("ar://"))
                    .ok_or(())?,
            },
            _ => Content::Unsupported,
        };
        Ok(Parsed {
            content,
            ts,
            on_behalf_of,
        })
    }

    /// The content's `type`.
    #[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
    pub fn kind(&self) -> &'static str {
        match self {
            Content::Text { .. } => "text",
            Content::Edit { .. } => "edit",
            Content::Redact { .. } => "redact",
            Content::React { .. } => "react",
            Content::Receipt { .. } => "receipt",
            Content::Typing { .. } => "typing",
            Content::File { .. } => "file",
            Content::Unsupported => "unsupported",
        }
    }

    /// The value to send, with the sender's clock `ts` (milliseconds, display only): a body above [`BODY_MAX`]
    /// `ContentTooLarge`; anything else out of P49's bounds, or `Unsupported`, `ContentInvalid`. The SDK canonicalises it.
    #[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
    pub fn value(&self, ts: Option<u64>) -> Result<Value, PqChatError> {
        let mut v = match self {
            Content::Text { media_type, body } => {
                json!({"type": "text", "mediaType": media_type, "body": body})
            }
            Content::Edit {
                target,
                media_type,
                body,
            } => json!({"type": "edit", "target": target, "mediaType": media_type, "body": body}),
            Content::Redact { target, reason } => {
                json!({"type": "redact", "target": target, "reason": reason})
            }
            Content::React { target, reaction } => {
                json!({"type": "react", "target": target, "reaction": reaction})
            }
            Content::Receipt { target } => json!({"type": "receipt", "target": target}),
            Content::Typing { on } => json!({"type": "typing", "on": on}),
            // the sealer's input: every field but `key`, which the SDK enters inside `scaas-ua`
            Content::File {
                media_type,
                name,
                size,
                sha256,
                ct_sha256,
                url,
            } => {
                json!({"type": "file", "mediaType": media_type, "name": name, "size": size, "sha256": sha256,
                "ctSha256": ct_sha256, "url": url})
            }
            Content::Unsupported => return Err(PqChatError::ContentInvalid),
        };
        if let Content::Text { body, .. } | Content::Edit { body, .. } = self {
            if body.len() > BODY_MAX {
                return Err(PqChatError::ContentTooLarge);
            }
        }
        let o = v.as_object_mut().ok_or(PqChatError::Internal)?;
        o.retain(|_, x| !x.is_null());
        if let Some(t) = ts {
            o.insert("ts".into(), t.into());
        }
        // what is sent reads back as itself
        match Self::of(o) {
            Ok(p) if p.content == *self && p.ts == ts => Ok(v),
            _ => Err(PqChatError::ContentInvalid),
        }
    }

    /// Whether the content acts on its `target` (`edit`, `redact`, `react`, `receipt`).
    #[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
    pub fn target(&self) -> Option<&str> {
        match self {
            Content::Edit { target, .. }
            | Content::Redact { target, .. }
            | Content::React { target, .. }
            | Content::Receipt { target } => Some(target),
            _ => None,
        }
    }
}
