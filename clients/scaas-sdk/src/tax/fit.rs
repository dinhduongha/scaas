// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Whether a taxed payment fits the connected chain, decided before its proof is made (PTX-0041, ZTX-0030): the measured regular
//! and state gas of this payment, not of its form alone, against the chain's own two limits ([`decide`]: one rule for every
//! family). No gas figure is here. A PQZ payment's figures are base rows of the chain's gas tables under entry
//! `mtxConfidentialPayWithTax`, one `kind` a part (`pqz.<S><F><A>` the form with the opening, the hidden fee and the auditor's
//! copy; the additions of `chain::execution`, which the quote reads too), and the buyer's verify row for each of its two signatures, as one transaction of the
//! form's calldata at its longest proof ([`crate::op::gas::with_calldata`], the quote's own figure: CLI-SDK-0009); a Zether payment's
//! are beside its forms (`confidential::zether_tax_fit`). A chain whose tables have no row of the form has no answer and refuses nothing; a
//! PQZ form row without the row of a part the payment has is `GasUnquoted`. UNAUDITED.
#[cfg(any(feature = "pqz", feature = "zether"))]
use crate::SdkError;

/// Something that fits this chain where the payment asked for does not; a taxed payment's but for the last.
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
    /// a Zether payment to the same recipients and decoys by its compact entry (`prepare_zether_transfer_compact`)
    Compact,
}

/// Why a payment does not fit: its two figures, the chain's two limits (`regular_cap` `None`: the chain names none) and what
/// would fit.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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

/// A hidden fee that does not fit the connected chain where a public one does (SAU-0070): refused, never replaced. The payment with
/// the public fee is built only when the caller asks for that one.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct HiddenFeeFit {
    /// the payment as asked, with the chain's limits; what fits is `WithoutHiddenFee`
    pub hidden: TaxFit,
    /// the same payment with a public fee in its place
    pub public_regular_gas: u64,
    pub public_total_gas: u64,
}

/// The payees of a payment with both auditors and how many the token takes in one (`secondAuditorBothMaxPayees()`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PayeesOverCap {
    pub payees: u64,
    pub cap: u64,
}

/// Whether a transaction of `(regular, regular + state)` gas is within the chain's two limits (EIP-8037).
#[cfg(any(feature = "pqz", feature = "zether"))]
pub(crate) fn within((regular, total): (u64, u64), cap: Option<u64>, block: u64) -> bool {
    cap.is_none_or(|c| regular <= c) && total <= block
}

/// Refuses the payment `f` where its regular gas is above `cap` or its regular and state gas together above `block`
/// (`TxExceedsChainLimit`), naming which of `without`, the changes of it that apply, fit; the payment itself is never changed.
/// `cost`: a form's two figures, `None` where the chain has no row of it, which refuses nothing.
#[cfg(any(feature = "pqz", feature = "zether"))]
pub(crate) fn decide<F>(
    cost: impl Fn(&F) -> Result<Option<(u64, u64)>, SdkError>,
    f: &F,
    without: impl IntoIterator<Item = (bool, TaxFitOffer, F)>,
    cap: Option<u64>,
    block: u64,
) -> Result<(), SdkError> {
    let within = |c| within(c, cap, block);
    let Some(over) = cost(f)?.filter(|c| !within(*c)) else {
        return Ok(());
    };
    let fits = without
        .into_iter()
        .filter(|(has, _, g)| *has && matches!(cost(g), Ok(Some(c)) if within(c)))
        .map(|(_, offer, _)| offer)
        .collect();
    Err(SdkError::TxExceedsChainLimit(Box::new(TaxFit {
        regular_gas: over.0,
        total_gas: over.1,
        regular_cap: cap,
        block_gas_limit: block,
        fits,
    })))
}

#[cfg(feature = "pqz")]
pub(crate) use chain::*;
#[cfg(feature = "pqz")]
mod chain {
    use super::{decide, TaxFitOffer};
    use crate::op::gas::{self, GasSources};
    use crate::{GasRows, GasTable, SdkError};
    use scaas_ua::facade::pqz::lengths::{ENVELOPE, MAX_PROOF_PQZL, MLKEM_CT, SEALED, SEALED_REF};
    use scaas_ua::facade::pqz::{pqz_set, V_BYTES};

    pub(crate) const ENTRY: &str = "mtxConfidentialPayWithTax";
    /// The same payment with a second auditor, with rows of its own under every `kind`.
    pub(crate) const ENTRY_SECOND: &str = "mtxConfidentialPayWithTaxSecondAuditor";

    /// What moves a payment's gas and is known before its proof.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub(crate) struct TaxForm {
        pub opening: bool,
        /// the token's verdicts are its verifier's
        pub offchain: bool,
        pub hidden_fee: bool,
        pub audited: bool,
        /// 0, 1 (the payee's) or 2 (and the tax account's)
        pub envelopes: u8,
        pub reference: bool,
        /// the token's `proofStore`: 1 logs the proof
        pub proof_store: u8,
        /// the entry records its auditor in a word of its own (`entryAuditorMeta`)
        pub auditor_word: bool,
        /// the buyer's kind
        pub signer: u16,
        /// credits the payment folds
        pub credits: u64,
        /// the account's `acc` is in state words and the payment gives no hint
        pub materialised: bool,
        /// the token's every payment is compact: it keeps the memo
        pub memo: bool,
        /// the buyer's first debit, at another key version than 0: its record has a second word
        pub version: bool,
        /// the envelope pays its relayer a fee above 0
        pub public_fee: bool,
        /// the payment names a second auditor
        pub second: bool,
    }

    /// The words of `mtxConfidentialPayWithTax(UAEnvelope, …)` with every `bytes` empty.
    const WORDS: usize = 125;
    /// What `PqzTaxSecondAuditorArgs` with every `bytes` empty adds to them, the three words of the token's auditor moved into it.
    const WORDS_SECOND: usize = 13;

    /// The bytes a `bytes` of `n` takes in calldata, its length apart.
    pub(crate) fn pad(n: usize) -> usize {
        n.div_ceil(32) * 32
    }

    /// The execution `(regular, regular + state)` of the payment `f` of `entry`, for the fit and for the quote alike: its form's row
    /// (`pqz.<S><F><A>`, with what a derived buyer and a public fee add) and the row of each part it has as often as it has it; and
    /// the coarsest source among them. No signature is in it, the buyer's or a verifier's, no calldata and no margin. `None`: no row of its form;
    /// `GasUnquoted`: a part it has has none.
    pub(crate) fn execution(
        rows: &GasRows,
        opt_in: &[String],
        tables: &[GasTable],
        entry: &str,
        f: &TaxForm,
    ) -> Result<Option<gas::Sum>, SdkError> {
        let row = |kind: &str, variant, fee, ua| {
            gas::plain_gas(rows, opt_in, tables, (entry, kind, variant), fee, ua)
        };
        let derived = f.signer != gas::NATIVE_EVM;
        // an opening form is an `OFFCHAIN` token's alone, and its row is of one
        let path = (f.offchain && !f.opening).then_some(gas::offchain(true, false));
        let Some((mut sum, mut from)) = row(&f.kind(), path, f.public_fee, derived) else {
            return Ok(None);
        };
        let parts = [
            ("pqz.envelope", u64::from(f.envelopes)),
            ("pqz.reference", u64::from(f.reference)),
            ("pqz.log", u64::from(f.proof_store == 1)),
            ("pqz.epoch", u64::from(f.auditor_word)),
            ("pqz.credit", f.credits),
            ("pqz.materialised", u64::from(f.materialised)),
            ("pqz.memo", u64::from(f.memo)),
            ("pqz.version", u64::from(f.version)),
        ];
        for (kind, n) in parts.into_iter().filter(|p| p.1 > 0) {
            let ((regular, total), of) =
                row(kind, None, false, false).ok_or(SdkError::GasUnquoted)?;
            sum.0 = sum.0.saturating_add(regular.saturating_mul(n));
            sum.1 = sum.1.saturating_add(total.saturating_mul(n));
            from = gas::coarser(from, &of);
        }
        Ok(Some((sum, from)))
    }

    impl TaxForm {
        /// The `kind` of its form's row.
        pub(crate) fn kind(&self) -> String {
            let [s, f, a] = [self.opening, self.hidden_fee, self.audited].map(u8::from);
            format!("pqz.{s}{f}{a}")
        }

        /// The bytes of the entry's unsigned calldata at a proof of `proof` bytes, as a `HASH` token's, whose memo the other mode
        /// leaves out. No verdict's signature is among them.
        pub(crate) fn calldata_at(&self, proof: usize) -> usize {
            let [s, f, a] = [self.opening, self.hidden_fee, self.audited].map(usize::from);
            let legs = 2 + f;
            let ciphertexts = pqz_set().pk_len * (1 + f + s) + V_BYTES * (1 + legs + a * legs);
            // `sealedMemo`: two bytes and forty a leg, its salt in a word of its own
            let memo = pad(2 + 40 * legs);
            4 + 32 * WORDS + ciphertexts + self.second_bytes() + self.sealed() + memo + pad(proof)
        }

        /// What a second auditor adds: its words, its copy of the net leg, its opening, and a randomness group of the tax leg where the
        /// set's groups part it from the payee's, a hidden fee's leg then in that one (SAU-0024).
        fn second_bytes(&self) -> usize {
            if !self.second {
                return 0;
            }
            let group = usize::from(self.apart() && !self.hidden_fee) * pqz_set().pk_len;
            let opening = usize::from(self.opening) * (MLKEM_CT + pad(SEALED));
            32 * WORDS_SECOND + V_BYTES + group + opening
        }

        /// Whether the set's groups part the tax leg from the payee's where both auditors have a copy; an opening token's stay one.
        pub(crate) fn apart(&self) -> bool {
            self.audited && !self.opening && &*pqz_set().name == "n2048-kmax1024"
        }

        /// The entry its rows are of.
        pub(crate) fn entry(&self) -> &'static str {
            match self.second {
                true => ENTRY_SECOND,
                false => ENTRY,
            }
        }

        /// The bytes of what the payment seals to its readers: the openings, the envelopes and the reference.
        pub(crate) fn sealed(&self) -> usize {
            let [s, f, a] = [self.opening, self.hidden_fee, self.audited].map(usize::from);
            s * (2 + f + a * (1 + f)) * (MLKEM_CT + pad(SEALED))
                + usize::from(self.envelopes) * pad(ENVELOPE)
                + usize::from(self.reference) * pad(SEALED_REF)
        }

        /// [`Self::calldata_at`] the longest proof the verifier takes: none is made yet (PQP-0098's rule).
        pub(crate) fn calldata(&self) -> usize {
            self.calldata_at(MAX_PROOF_PQZL)
        }
    }

    /// The gas tables of one chain and the verifiers it has.
    pub(crate) struct Tables<'a> {
        /// the entry the rows are of
        pub entry: &'static str,
        /// the bytes of the entry's unsigned calldata, by the form
        pub calldata: fn(&TaxForm) -> usize,
        pub rows: &'a GasRows,
        pub opt_in: &'a [String],
        pub registry: Option<&'a str>,
        pub tables: &'a [GasTable],
        pub precompiled: &'a [u16],
        /// what the signatures of the token's verifier add to the payment, `(gas, calldata bytes)`: the verify row of each signer's
        /// own kind, over the one native signature an opening form's row holds. `(0, 0)`: a token without a verifier
        pub verdict: (u64, u64),
    }

    impl Tables<'_> {
        /// The payment's `(regular, regular + state)` gas as the chain counts its transaction, no margin on it; `None`: no row of
        /// its form.
        pub(crate) fn cost(&self, f: &TaxForm) -> Result<Option<(u64, u64)>, SdkError> {
            let of = execution(self.rows, self.opt_in, self.tables, self.entry, f)?;
            let Some(((regular, total), base)) = of else {
                return Ok(None);
            };
            // the buyer's signatures, its envelope's and its statement's, all of it regular (as the quote holds a verify row)
            let (one, verify) = gas::signature_gas(
                self.rows,
                self.opt_in,
                self.tables,
                f.signer,
                self.registry,
                self.precompiled,
            )
            .ok_or(SdkError::GasUnquoted)?;
            let (v, sig) = gas::own_checks(f.signer, one, gas::statement(self.entry, "pqz"));
            let v = v.saturating_add(self.verdict.0);
            let (regular, total) = (regular.saturating_add(v), total.saturating_add(v));
            let tx =
                gas::tx_gas(self.rows, self.opt_in, self.tables).ok_or(SdkError::GasUnquoted)?;
            let n = u64::try_from((self.calldata)(f)).map_err(|_| SdkError::Internal)?;
            let from = GasSources { base, verify };
            let n = n.saturating_add(sig).saturating_add(self.verdict.1);
            let of = gas::with_calldata(total, regular, n, &tx, from);
            Ok(Some((of.regular, of.whole)))
        }
    }

    /// Refuses `f` where its regular gas is above `cap` or its regular and state gas together above `block` (EIP-8037), naming
    /// the changes of it that fit; the payment itself is never changed.
    pub(crate) fn fits(
        t: &Tables,
        f: &TaxForm,
        cap: Option<u64>,
        block: u64,
    ) -> Result<(), SdkError> {
        let without = [
            (
                f.hidden_fee,
                TaxFitOffer::WithoutHiddenFee,
                TaxForm {
                    hidden_fee: false,
                    ..*f
                },
            ),
            (
                f.envelopes > 0,
                TaxFitOffer::WithoutEnvelope,
                TaxForm { envelopes: 0, ..*f },
            ),
            (
                f.reference,
                TaxFitOffer::WithoutReference,
                TaxForm {
                    reference: false,
                    ..*f
                },
            ),
        ];
        decide(|g| t.cost(g), f, without, cap, block)
    }
}

#[cfg(all(test, feature = "pqz"))]
#[path = "fit_tests.rs"]
mod tests;
