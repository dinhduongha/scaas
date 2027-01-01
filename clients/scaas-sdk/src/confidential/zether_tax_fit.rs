// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Whether a taxed Zether payment fits the connected chain, decided before its proof is made (ZTX-0030, ZPX-0014): the measured
//! regular and state gas of this payment, not of its form alone, against the chain's own two limits. No gas figure is here. The
//! form's figure is the row of its variant ([`TaxForm::variant`]), as the operation's own quote reads it, measured with every
//! credit a first one; what an account's written slots save is a row of its own, taken off per slot. A chain without the form's
//! row has no answer yet and refuses nothing; one with it and without the signer's or the transaction's is `GasUnquoted`; a slot
//! without its row saves nothing.
//!
//! The answer is the payer's early one and guards nothing: the node reads the chain itself at send time. UNAUDITED.
use super::zether_second::{over, HiddenFeeFit};
use super::zether_tax_read::Occupied;
use crate::config::PAID_LEGS;
use crate::op::gas::{self, OpGas};
use crate::op::Limits;
use crate::tax::fit::{decide, within, TaxFit, TaxFitOffer};
use crate::{ChainProfile, Sdk, SdkError};
use scaas_ua::tax::TaxClass;
use zether_prover::tax::Block;

/// The base rows of what a written slot saves, one per credit and slot, under the entry's name.
const POINT_HELD: &str = "zether.point-held";
const COUNTERS_HELD: &str = "zether.counters-held";

/// What moves a payment's gas and is known before its proof.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TaxForm {
    /// `mtxConfidentialPayWithTax`, or the pool's entry
    pub entry: &'static str,
    /// the range proofs of the class's bounds beyond the ones every form has, 64 and 128 bits wide ([`bounds`])
    pub bounds: [u8; 2],
    pub fee_leg: bool,
    /// the hidden fee has a floor by rate: one more 128-bit proof
    pub fee_rate: bool,
    pub audited: bool,
    pub envelopes: u8,
    /// the route's own columns, empty for a payment from the balance
    pub route: String,
    /// the kind of the key whose signature the entry checks; `None`: no key signs it
    pub signer: Option<u16>,
    /// the envelope pays its relayer
    pub paid_relayer: bool,
    /// what each credit finds; `None` for an account added at a retry, priced at the dearest row
    pub credits: Vec<Option<Occupied>>,
    /// the bytes of the route's calldata beside the proofs, the memo and the envelopes
    pub calldata: usize,
}

/// The bounds' range proofs of `class` (ZTX-0013's rows 5 and 6), by width.
pub(crate) fn bounds(class: &TaxClass, min_amt: u64) -> Result<[u8; 2], SdkError> {
    let w = class.words;
    let b = Block {
        payee: [1; 32],
        tax_account: [2; 32],
        fee_payee: [0; 32],
        tax_rate_lo: w.rate_lo.into(),
        tax_floor: w.floor.into(),
        tax_rate_hi: w.rate_hi.into(),
        tax_cap: w.cap.into(),
        min_amt: min_amt.into(),
        fee_rate_lo: 0,
        fee_floor: 0,
        pay_id: [0; 32],
        env_hash: [0; 32],
    };
    let all = b.ranges().map_err(|_| SdkError::Argument)?;
    let of = |w: usize| {
        let n = all.iter().filter(|r| r.row > 4 && r.width == w).count();
        u8::try_from(n).map_err(|_| SdkError::Internal)
    };
    Ok([of(64)?, of(128)?])
}

/// The `(regular, regular + state)` gas of a call of `entry` whose row is keyed by `variant`, signed by a key of kind `signer` that no
/// slot of the account is warm for, `saved` off its row; `paid_legs` as [`gas::item_count`] counts them. `None`: no row of the form;
/// `GasUnquoted`: none of another part; `GasCountUnknown`: a `decoyFee` the row has no figure of.
pub(super) fn figures(
    (sdk, chain, precompiled): (&Sdk, &ChainProfile, &[u16]),
    (entry, signer): (&str, Option<u16>),
    paid: bool,
    paid_legs: u64,
    variant: &str,
    calldata: usize,
    saved: (u64, u64),
) -> Result<Option<(u64, u64)>, SdkError> {
    let op = OpGas {
        len: &|_| None,
        count: &|item| (item == PAID_LEGS).then_some(paid_legs),
        saves: false,
        fee: paid,
        attached: None,
        attached_slots: &[],
        statement: None,
        holder: false,
        registry: chain.registry.as_deref(),
        precompiled,
        variant: Some(variant),
        sum: None,
        check: gas::Check::None,
        slots: &[],
    };
    let key = (entry, "zether", signer.unwrap_or(gas::NATIVE_EVM), true);
    let (rows, opt_in, tables) = (&chain.gas, &chain.gas_opt_in, &sdk.gas_tables);
    let of = gas::measured(rows, opt_in, tables, key, calldata, &op, saved)?;
    Ok(of.map(|f| (f.regular, f.whole)))
}

/// What a second auditor adds to a taxed payment's calldata: its copy, its UA, and one point more in the proof.
const SECOND: usize = 128 + 32 + 128;

impl TaxForm {
    /// The form's column values, joined as a pool entry's variant is.
    pub(crate) fn variant(&self) -> String {
        let mut c = vec![
            format!("legs-{}", 2 + u8::from(self.fee_leg)),
            format!("bounds-{}-{}", self.bounds[0], self.wide()),
            if self.audited { "audited" } else { "no-copy" }.to_owned(),
            format!("envelopes-{}", self.envelopes),
        ];
        if !self.route.is_empty() {
            c.push(self.route.clone());
        }
        c.join(".")
    }

    fn wide(&self) -> u8 {
        self.bounds[1] + u8::from(self.fee_leg && self.fee_rate)
    }

    /// The bytes of the entry's calldata before it is signed.
    pub(super) fn calldata(&self) -> usize {
        let legs = 2 + usize::from(self.fee_leg);
        let (n64, n128) = (usize::from(self.bounds[0]), usize::from(self.wide()));
        let padded = |n: usize| n.div_ceil(32) * 32;
        // spec §8: a proof's length by its range proofs, a sealed memo's by its legs, an envelope's. From a note only the range
        // proofs and the envelopes vary, a range proof for each leg among them; the rest is the route's
        let proof = match self.signer {
            Some(_) => {
                let p = 8_992 + 2_944 * (legs - 2) + 2_208 * n64 + 2_464 * n128;
                padded(p) + padded(1 + 40 * legs)
            }
            None => 2_208 * (legs + n64) + 2_464 * n128,
        };
        let second = if self.second() { SECOND } else { 0 };
        self.calldata + proof + second + usize::from(self.envelopes) * padded(1_680)
    }

    /// Whether the entry is the one with a second auditor.
    fn second(&self) -> bool {
        self.entry.ends_with("SecondAuditor")
    }

    /// The payment's `(regular, regular + state)` gas on `chain`; `None`: no row of its form; `GasUnquoted`: none of another part.
    pub(crate) fn cost(
        &self,
        sdk: &Sdk,
        chain: &ChainProfile,
        precompiled: &[u16],
    ) -> Result<Option<(u64, u64)>, SdkError> {
        let (rows, opt_in, tables) = (&chain.gas, &chain.gas_opt_in, &sdk.gas_tables);
        let held = |kind| {
            Ok::<_, SdkError>(
                gas::base_gas(rows, opt_in, tables, self.entry, kind, 0)?
                    .map_or((0, 0), |(total, regular, _)| (regular, total)),
            )
        };
        let (point, counters) = (held(POINT_HELD)?, held(COUNTERS_HELD)?);
        let mut saved = (0u64, 0u64);
        for c in self.credits.iter().flatten() {
            for ((regular, total), n) in [
                (point, u64::from(c.points)),
                (counters, u64::from(c.counters)),
            ] {
                let state = total.saturating_sub(regular);
                saved.0 = saved.0.saturating_add(regular.saturating_mul(n));
                saved.1 = saved.1.saturating_add(state.saturating_mul(n));
            }
        }
        figures(
            (sdk, chain, precompiled),
            (self.entry, self.signer),
            self.paid_relayer,
            0,
            &self.variant(),
            self.calldata(),
            saved,
        )
    }

    /// `TxExceedsChainLimit` where the payment's regular gas is above the chain's cap or its regular and state gas together
    /// above the block's limit (EIP-8037), with what of it fits; the payment itself is never changed.
    pub(crate) fn fits(&self, sdk: &Sdk, chain: &ChainProfile, l: &Limits) -> Result<(), SdkError> {
        let without_fee = TaxForm {
            fee_leg: false,
            credits: self.credits.iter().take(2).copied().collect(),
            ..self.clone()
        };
        let without_envelope = TaxForm {
            envelopes: 0,
            ..self.clone()
        };
        if self.second() {
            return self.fits_second(sdk, chain, l, &without_fee);
        }
        let without = [
            (self.fee_leg, TaxFitOffer::WithoutHiddenFee, without_fee),
            (
                self.envelopes > 0,
                TaxFitOffer::WithoutEnvelope,
                without_envelope,
            ),
        ];
        let cost = |f: &TaxForm| f.cost(sdk, chain, &l.precompiled);
        decide(cost, self, without, l.regular, l.block)
    }

    /// The same of a payment with a second auditor (SAU-0070): a chain without its row says `GasUnquoted`, never a guess; a hidden fee
    /// that does not fit where a public one does (`public`, its relayer then paid by the envelope) is `HiddenFeeUnfit` with both
    /// figures, and no form is replaced here.
    fn fits_second(
        &self,
        sdk: &Sdk,
        chain: &ChainProfile,
        l: &Limits,
        public: &TaxForm,
    ) -> Result<(), SdkError> {
        let cost = |f: &TaxForm| f.cost(sdk, chain, &l.precompiled);
        let Some(over) = over(cost(self)?.ok_or(SdkError::GasUnquoted)?, l) else {
            return Ok(());
        };
        if self.fee_leg {
            let public = TaxForm {
                paid_relayer: true,
                ..public.clone()
            };
            if let Some(c) = cost(&public)?.filter(|c| within(*c, l.regular, l.block)) {
                return Err(SdkError::HiddenFeeUnfit(Box::new(HiddenFeeFit {
                    hidden: TaxFit {
                        fits: vec![TaxFitOffer::WithoutHiddenFee],
                        ..over
                    },
                    public_regular_gas: c.0,
                    public_total_gas: c.1,
                })));
            }
        }
        Err(SdkError::TxExceedsChainLimit(Box::new(over)))
    }
}
