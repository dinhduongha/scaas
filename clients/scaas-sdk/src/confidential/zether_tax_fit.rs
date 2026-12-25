// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Whether a taxed Zether payment fits the connected chain, decided before its proof is made (ZTX-0030, ZPX-0014): the measured
//! regular and state gas of this payment, not of its form alone, against the chain's own two limits. No gas figure is here. The
//! form's figure is the row of its variant ([`TaxForm::variant`]), as the operation's own quote reads it, measured with every
//! credit a first one; what an account's written slots save is a row of its own, taken off per slot. A chain without the form's
//! row has no answer yet and refuses nothing; a slot without its row saves nothing.
//!
//! The answer is the payer's early one and guards nothing: the node reads the chain itself at send time. UNAUDITED.
use super::zether_tax_read::Occupied;
use crate::op::gas::{self, OpGas};
use crate::op::Limits;
use crate::tax::fit::{TaxFit, TaxFitOffer};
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
        self.calldata + proof + usize::from(self.envelopes) * padded(1_680)
    }

    /// The payment's `(regular, regular + state)` gas on `chain`; `None`: no row of its form.
    pub(crate) fn cost(
        &self,
        sdk: &Sdk,
        chain: &ChainProfile,
        precompiled: &[u16],
    ) -> Result<Option<(u64, u64)>, SdkError> {
        let (rows, opt_in, tables) = (&chain.gas, &chain.gas_opt_in, &sdk.gas_tables);
        let op = OpGas {
            len: &|_| None,
            count: &|_| None,
            saves: false,
            fee: self.paid_relayer,
            attached: None,
            holder: false,
            registry: chain.registry.as_deref(),
            precompiled,
            variant: None,
        };
        let key = (
            self.entry,
            "zether",
            self.signer.unwrap_or(gas::NATIVE_EVM),
            true,
        );
        let form = self.variant();
        let op = OpGas {
            variant: Some(&form),
            ..op
        };
        let of = gas::measured(rows, opt_in, tables, key, self.calldata(), &op)?;
        let Some(mut sum) = of else {
            return Ok(None);
        };
        let held = |kind| {
            Ok::<_, SdkError>(
                gas::base_gas(rows, opt_in, tables, self.entry, kind, 0)?
                    .map_or((0, 0), |(total, regular, _)| (regular, total)),
            )
        };
        let (point, counters) = (held(POINT_HELD)?, held(COUNTERS_HELD)?);
        for c in self.credits.iter().flatten() {
            for (row, n) in [
                (point, u64::from(c.points)),
                (counters, u64::from(c.counters)),
            ] {
                sum.0 = sum.0.saturating_sub(row.0.saturating_mul(n));
                sum.1 = sum.1.saturating_sub(row.1.saturating_mul(n));
            }
        }
        Ok(Some(sum))
    }

    /// `TxExceedsChainLimit` where the payment's regular gas is above the chain's cap or its regular and state gas together
    /// above the block's limit (EIP-8037), with what of it fits; the payment itself is never changed.
    pub(crate) fn fits(&self, sdk: &Sdk, chain: &ChainProfile, l: &Limits) -> Result<(), SdkError> {
        let within = |c: (u64, u64)| l.regular.is_none_or(|r| c.0 <= r) && c.1 <= l.block;
        let cost = |f: &TaxForm| f.cost(sdk, chain, &l.precompiled);
        let Some(over) = cost(self)?.filter(|c| !within(*c)) else {
            return Ok(());
        };
        let without_fee = TaxForm {
            fee_leg: false,
            credits: self.credits.iter().take(2).copied().collect(),
            ..self.clone()
        };
        let without_envelope = TaxForm {
            envelopes: 0,
            ..self.clone()
        };
        let mut fits = vec![];
        for (has, offer, f) in [
            (self.fee_leg, TaxFitOffer::WithoutHiddenFee, without_fee),
            (
                self.envelopes > 0,
                TaxFitOffer::WithoutEnvelope,
                without_envelope,
            ),
        ] {
            if has && cost(&f)?.is_some_and(within) {
                fits.push(offer);
            }
        }
        Err(SdkError::TxExceedsChainLimit(Box::new(TaxFit {
            regular_gas: over.0,
            total_gas: over.1,
            regular_cap: l.regular,
            block_gas_limit: l.block,
            fits,
        })))
    }
}
