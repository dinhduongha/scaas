// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The QR payloads' format core (CLI-QR-0001): the canonical bytes, both `scaas:` text forms, the split into parts and their
//! assembly, every decode bounded by length and depth before it allocates (CLI-QR-0003). Of the payload kinds it holds
//! `pay-request`; the other three the format defines are [`QrError::NotBuilt`].
//!
//! Nothing here signs, verifies, encrypts, decrypts or asks anything: a payload is untrusted data from whoever made it, its
//! signature is bytes that are there or not, and its digest is the sender's word until `ua-rs` rebuilds it. UNAUDITED.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod cbor;
mod parts;
mod request;
mod text;

pub use parts::{Member, NestedMember, PayeeSignature, Payload, PayoutKeys, UaSig};
pub use request::{Bundle, ChainPair, Meta, PayRequest, Payment, Pool, TokenAmount, TokenPolicy};
pub use text::{part_from_uri, part_to_uri, ChainKey, ChainKeys};

/// One part's canonical bytes: one symbol at version 40, level L.
pub const PART: usize = 2_953;
/// The most data one signature part carries, and the least a caller may ask for (also a bulk frame's).
pub const DATA: usize = 2_825;
pub const DATA_LEAST: usize = 1_140;
/// The signature parts of one slot.
pub const SIG_PARTS: u32 = 16;
/// The bulk object, and its frames.
pub const BULK: usize = 82_080;
pub const BULK_PARTS: u32 = 72;
/// A line of text in either form.
pub const LINE: usize = 3_944;
/// A `.scaasqr` text, and its lines.
pub const FILE: usize = 512 * 1024;
pub const LINES: usize = 128;

/// A refusal by its name in the format's list (§13). None holds a value of what was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrError {
    /// not the subset, a wrong type, a missing field, a value no request has
    Malformed,
    NotCanonical,
    FieldUnknown,
    FieldDuplicate,
    Version,
    KindUnknown,
    /// the format defines it and this build does not read it yet: another payload kind, a repair frame of the bulk
    NotBuilt,
    Depth,
    TooLarge,
    InfoTooLarge,
    InfoConflict,
    PartForeign,
    PartConflict,
    PartIndex,
    PartCount,
    /// declared parts that are missing: the signature's and the bulk's
    Incomplete {
        signature: u32,
        bulk: u32,
    },
    PinRefused,
    BulkMismatch,
    BulkMissing,
    NotScaas,
    NoReadableForm,
    PayeeFeeRefused,
    SchemaRefused,
    /// a chain key, or a chain pair, the caller's table does not hold: "unknown chain key"
    ChainUnknown,
}

impl QrError {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Malformed => "QrMalformed",
            Self::NotCanonical => "QrNotCanonical",
            Self::FieldUnknown => "QrFieldUnknown",
            Self::FieldDuplicate => "QrFieldDuplicate",
            Self::Version => "QrVersion",
            Self::KindUnknown => "QrKindUnknown",
            Self::NotBuilt => "QrNotBuilt",
            Self::Depth => "QrDepth",
            Self::TooLarge => "QrTooLarge",
            Self::InfoTooLarge => "QrInfoTooLarge",
            Self::InfoConflict => "QrInfoConflict",
            Self::PartForeign => "QrPartForeign",
            Self::PartConflict => "QrPartConflict",
            Self::PartIndex => "QrPartIndex",
            Self::PartCount => "QrPartCount",
            Self::Incomplete { .. } => "QrIncomplete",
            Self::PinRefused => "QrPinRefused",
            Self::BulkMismatch => "QrBulkMismatch",
            Self::BulkMissing => "QrBulkMissing",
            Self::NotScaas => "QrNotScaas",
            Self::NoReadableForm => "QrNoReadableForm",
            Self::PayeeFeeRefused => "QrPayeeFeeRefused",
            Self::SchemaRefused => "QrSchemaRefused",
            Self::ChainUnknown => "ChainProfileMismatch",
        }
    }
}

impl core::fmt::Display for QrError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}
impl std::error::Error for QrError {}

/// The type alone in a log line: a request holds its price, its reference and the salt (CLI-SDK-0002).
macro_rules! name_only {
    ($($t:ident),* $(,)?) => {$(
        impl core::fmt::Debug for $t {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(stringify!($t))
            }
        }
    )*};
}
pub(crate) use name_only;
