// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed confidential payment's rules that name no proof system (spec 2026-12-22-pqz-taxed-payment §3, §6.5): the token's
//! terms as its views answer them (`terms`), the seller's invoice ([`invoice`]), its comparison with a landed payment ([`seller`])
//! and whether a payment fits the chain ([`fit`]). No key, no ciphertext. The rule itself is `scaas_ua::tax`. UNAUDITED.
pub mod fit;
#[cfg(feature = "evm")]
pub mod invoice;
#[cfg(feature = "evm")]
pub mod seller;
#[cfg(any(feature = "admin", feature = "pqz", feature = "zether"))]
pub(crate) mod terms;

use scaas_ua::tax::{TaxClass, TaxWords};

/// A tax class of a token with its words in force (PTX-0003), as a wallet shows it: rates in ppm, amounts in shielded units.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct TaxClassView {
    pub id: u8,
    pub retired: bool,
    /// the mode the issuer set (1 T1 an exact rate, 2 T2 within two rates, 3 T3 above an amount); `None`: words handed
    /// alone
    pub mode: Option<u8>,
    pub rate_min_ppm: u32,
    pub floor: u64,
    pub rate_max_ppm: u32,
    pub cap: u64,
}

/// The words a landed taxed payment was held to (PFS-0011, PFS-0012), read from state by the versions its record keeps: what
/// was in force in its own block, whatever changed since. Every amount is in shielded units, the public fee too.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct TaxLanding {
    /// the class's words; `retired` is false: it was not when the payment landed
    pub terms: TaxClassView,
    /// the least net amount
    pub min_amt: u64,
    /// a hidden fee's least rate and least amount; 0 and 0 without a hidden fee
    pub fee_rate_min_ppm: u32,
    pub fee_floor: u64,
    /// the public fee as its statement holds it, decimal, in shielded units: the token pays `fee * shieldScale` public base units
    pub fee: String,
}

impl From<&TaxClass> for TaxClassView {
    fn from(c: &TaxClass) -> Self {
        TaxClassView {
            id: c.id,
            retired: c.retired,
            mode: None,
            rate_min_ppm: c.words.rate_lo,
            floor: c.words.floor,
            rate_max_ppm: c.words.rate_hi,
            cap: c.words.cap,
        }
    }
}

impl From<&TaxClassView> for TaxClass {
    fn from(c: &TaxClassView) -> Self {
        TaxClass {
            id: c.id,
            retired: c.retired,
            words: TaxWords {
                rate_lo: c.rate_min_ppm,
                floor: c.floor,
                rate_hi: c.rate_max_ppm,
                cap: c.cap,
            },
        }
    }
}
