// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Why a taxed payment does not fit the connected chain, told before its proof is made (PTX-0041, ZTX-0030): its regular and
//! state gas, the chain's own two limits and what would fit. Each route makes the decision beside its form's rows
//! ([`crate::confidential`]). UNAUDITED.

/// Something that fits this chain where the payment asked for does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum TaxFitOffer {
    /// the same payment without a hidden fee: sent by the buyer itself, or relayed for a public fee
    WithoutHiddenFee,
    /// the same payment without its envelopes
    WithoutEnvelope,
    /// the same payment without its sealed reference
    WithoutReference,
}

/// Why a payment does not fit: its two figures, the chain's two limits (`regular_cap` `None`: the chain names none) and what
/// would fit.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct TaxFit {
    pub regular_gas: u64,
    /// regular and state gas together
    pub total_gas: u64,
    pub regular_cap: Option<u64>,
    pub block_gas_limit: u64,
    pub fits: Vec<TaxFitOffer>,
}
