// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Whether a token's pool takes a hidden deposit now (`pqz_anon_availability`, spec §10 "Deposit availability", PQP-0098): its
//! step 2 at its longest proof and the dearest verdict of the token's current verifier, from one read at one block. A deposit
//! decides by the same [`Fit::step_two`], with its own signer's signatures. UNAUDITED.
use super::ask::Lean;
use super::door::W;
use super::gas::{Entry, Modes, Tables};
use super::pages::{Known, Reader, Refusal, CREATOR};
use super::price::{
    continuations, fresh_slots, key_data_len, max_proof, pad32, Asked, Availability, Chain,
    Continuation, Later, Tx, Unfit, Worst,
};
use super::public::By;
use super::verifier::{reach, side_at, Paths, Side};
use crate::confidential::pqz_debit::no_verdict;
use crate::confidential::Confidential;
use crate::line::read_line;
use crate::op::gas::{Check, MSIG};
use crate::op::quote::regular_cap;
use crate::op::{addr20, evm, final_block, hex, unhex};
use crate::{ChainProfile, Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::Purpose;
use scaas_ua::facade::pqz_pack::{PKP, VP};
use scaas_ua::facade::pqz_pool::{POOL_CREATOR_MEMO, POOL_KEM_CT, POOL_SEALED_NOTE};
use serde_json::json;

/// The calldata of a step 2 beside its proof: the selector, the struct, an empty verdict and their framing.
const STEP_TWO_BYTES: usize = 772;

/// The calldata of a first spend, a step B, a link or a ragequit beside its proof's own bytes, its verdict empty: the entry encoded with every other field at its
/// length. An opening's parts are not counted: no measured row prices an opening token's payout.
fn shell(e: Entry, m: &Modes) -> Result<u64, SdkError> {
    let (w, zero) = (hex(&[0; 32]), hex(&[0; 20]));
    let part = |n: usize| hex(&vec![1; n]);
    let mut s = json!({"chainUid": w, "token": zero, "nullifier": {"w0": w, "w1": w}, "relayer": zero,
        "feeRecipient": w, "validUntilBlock": "0"});
    let none = json!({"mlkemCt": "0x", "x25519Eph": w, "sealedSeed": "0x"});
    let none_out = json!({"u": "0x", "vRecipient": "0x", "vAuditor": "0x", "openingTo": none, "openingAuditor": none});
    let paid = json!({"u": part(PKP), "vRecipient": part(VP), "vAuditor": part(if m.audited { VP } else { 0 }),
        "openingTo": none, "openingAuditor": none});
    let (name, args) = match e {
        Entry::Ragequit { hidden } => {
            let r = json!({"chainUid": w, "token": zero, "depositor": w, "depositNo": "0", "leafIndex": 0,
                "nullifier": {"w0": w, "w1": w}, "payout": 1, "amount": "0", "keyVersion": "0", "salt": hex(&[0; 16]),
                "openingsHash": w, "validUntilBlock": "0"});
            let auth = json!({"keyData": "0x", "signature": "0x", "members": []});
            let out = if hidden { paid } else { none_out };
            (
                "PqzPoolRagequit",
                json!({"r": r, "out": out, "poolAuth": auth}),
            )
        }
        Entry::StepB => {
            super::door::set(&mut s, "recipientKeyVersion", "0".into())?;
            super::door::set(&mut s, "openingsHash", w.clone().into())?;
            ("PqzPoolWithdrawStepB", json!({"b": s, "out": paid}))
        }
        Entry::Withdraw { delivery }
        | Entry::WithdrawHidden { delivery }
        | Entry::StepA { delivery } => {
            let digest = json!({"w0": w, "w1": w});
            let n = |n: usize| part(if delivery == Some(false) { 0 } else { n });
            let mut more = vec![
                ("root", digest.clone()),
                ("changeLeaf", digest.clone()),
                ("vMemo", digest.clone()),
                ("salt", hex(&[0; 16]).into()),
                ("recipient", json!(w)),
                ("fee", "0".into()),
                (
                    "delivery",
                    json!({"kemScheme": 1, "kemCt": n(POOL_KEM_CT), "sealedNote": n(POOL_SEALED_NOTE),
                        "creatorMemo": n(POOL_CREATOR_MEMO)}),
                ),
            ];
            let name = match e {
                Entry::WithdrawHidden { .. } => {
                    more.extend([
                        ("recipientKeyVersion", "0".into()),
                        ("openingsHash", json!(w)),
                    ]);
                    "PqzPoolWithdrawHidden"
                }
                _ => {
                    more.extend([
                        ("aspRoot", digest.clone()),
                        ("linkCommit", digest.clone()),
                        ("feeL", "0".into()),
                    ]);
                    match e {
                        Entry::StepA { .. } => {
                            more.extend([
                                ("cw", digest),
                                ("wMemo", hex(&[0; 8]).into()),
                                ("feeB", "0".into()),
                            ]);
                            "PqzPoolWithdrawStepA"
                        }
                        _ => {
                            more.push(("amount", "0".into()));
                            "PqzPoolWithdraw"
                        }
                    }
                }
            };
            for (k, v) in more {
                super::door::set(&mut s, k, v)?;
            }
            match name {
                "PqzPoolWithdrawHidden" => (name, json!({"w": s, "out": paid})),
                _ => (name, json!({"w": s})),
            }
        }
        _ => {
            super::door::set(&mut s, "linkHash", w.clone().into())?;
            (
                "PqzPoolLinkOpen",
                json!({"l": s, "link": {"u": part(PKP), "v": part(VP)}}),
            )
        }
    };
    let (mut args, mut name) = (args, name);
    if m.second {
        let v = part(VP);
        let (twin, a) = match e {
            Entry::StepA { .. } => (
                "PqzPoolWithdrawStepASecondAuditor",
                json!({"secondAuditorUA": w, "payId": w}),
            ),
            Entry::StepB => (
                "PqzPoolWithdrawStepBSecondAuditor",
                json!({"secondAuditorKeyVersion": "0", "vSecondAuditor": v, "openingSecondAuditor": none}),
            ),
            Entry::WithdrawHidden { .. } => (
                "PqzPoolWithdrawHiddenSecondAuditor",
                json!({"secondAuditorUA": w, "secondAuditorKeyVersion": "0", "payId": w, "vSecondAuditor": v,
                    "openingSecondAuditor": none}),
            ),
            _ => return Err(SdkError::Internal),
        };
        super::door::set(&mut args, "a", a)?;
        name = twin;
    }
    super::door::set(&mut args, "proof", "0x".into())?;
    super::door::set(&mut args, "pqzVerdict", no_verdict())?;
    let b = scaas_ua::wallet::entries::unsigned_entry(name, &[0; 20], &args)?;
    Ok(b.calldata.len() as u64)
}

/// What [`Confidential::pqz_anon_availability`] says of a token's hidden deposits, for the pool's view and the deposit's screen.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonAvailability {
    pub available: bool,
    /// the continuation that does not fit
    pub entry: Option<String>,
    /// where a verdict is what does not fit: the most signers of the verifier's dearest kind that do; 0: none
    pub quorum: Option<u16>,
    /// no signer list the token accepts is reached from this configuration
    pub unreached: bool,
}

/// What the decision reads, at one block.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Fit {
    /// of an `OFFCHAIN` token
    pub side: Option<Side>,
    pub modes: Modes,
    /// what a later entry finds written
    known: Known,
    /// the block's gas limit
    limit: u64,
    /// a plain debit's: where this configuration reaches no signer, any of them may answer through the chain profile's own verifier
    anyone: bool,
    /// the kinds a precompile checks, of the verifier's signers and of the entry's own: a fact of the registry's release, asked beside the read
    precompiled: Vec<u16>,
}

/// [`Fit::read`] of an entry nobody signs, the verifier's signers of an `OFFCHAIN` token held to [`super::ask::listed`].
pub(crate) async fn asked(sdk: &Sdk, chain: &str, token: [u8; 20]) -> Result<Fit, SdkError> {
    let f = Fit::read(sdk, chain, token, None).await?;
    super::ask::listed(sdk, chain, f.side.as_ref(), &UNSIGNED)?;
    Ok(f)
}

/// A leaf signature of a request whose signer is not known yet, or is the relayer: an EOA's or a stored key's longest.
const UNSIGNED: [usize; 1] = [super::price::SIG_MAX_FLOOR];

/// What the check of a verdict adds to a plain debit of the `OFFCHAIN` token `token` (CLI-SDK-0009's Change of 2026-12-29): by the
/// signers this configuration asks, else by every one of the verifier's, since a debit's verdict may come by the chain profile's own
/// verifier. `Unquoted` too where no node answers: the debit goes relayed, its own transaction has no figure.
pub(crate) async fn check(
    sdk: &Sdk,
    chain: &str,
    token: &[u8; 20],
    limit: u64,
) -> Result<Check, SdkError> {
    let (chain_profile, _, rpc) = evm(sdk, chain)?;
    let Ok((side, ..)) = super::verifier::read(sdk, chain, &hex(token)).await else {
        return Ok(Check::Unquoted);
    };
    let kinds: Vec<u16> = side.verifier.signers().iter().map(|s| s.kind).collect();
    let registry = chain_profile.registry.as_deref();
    let precompiled = crate::line::precompiled(&rpc, registry, &kinds).await;
    let f = Fit {
        side: Some(side),
        modes: Modes {
            offchain: true,
            ..Modes::default()
        },
        known: Known::default(),
        limit,
        anyone: true,
        precompiled,
    };
    match f.check((sdk, &chain_profile)) {
        // reached in part: no list of these gives it
        Err(SdkError::NoFittingPath) => Ok(Check::Unquoted),
        c => c,
    }
}

impl Fit {
    /// Read at the chain profile's final block. A read that cannot be made ends by its own error, a refused token by its own name.
    /// `signer`: who signs the entry itself, where one does.
    pub(super) async fn read(
        sdk: &Sdk,
        chain: &str,
        token: [u8; 20],
        signer: Option<&By>,
    ) -> Result<Fit, SdkError> {
        let (chain_profile, _, rpc) = evm(sdk, chain)?;
        let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
        let factory = Address::from(addr20(&factory.to_ascii_lowercase())?);
        let uid = unhex(&chain_profile.chain_uid)?.try_into();
        let (chain_uid, token) = (uid.map_err(|_| SdkError::Argument)?, Address::from(token));
        let block = final_block(&chain_profile);
        let a = read_line(
            sdk,
            chain,
            block,
            Purpose::Plain,
            |pool, at, line| async move {
                let r = Reader {
                    pool: &pool,
                    factory,
                    chain_uid,
                    token,
                    ua: [0; 32],
                };
                let f = match r.pooled(&at).await? {
                    Ok(f) => f,
                    Err(r) => return Ok(Err(r)),
                };
                let side = match f.offchain {
                    true => Some(side_at(&pool, &at, token, &line).await?),
                    false => None,
                };
                Ok(Ok(Fit {
                    side,
                    modes: Modes {
                        creator: f.config.ragequitMode == CREATOR,
                        poseidon2: f.config.hashMatrix == 1,
                        offchain: f.offchain,
                        assoc_step: f.step,
                        opening: f.opening,
                        ..Modes::default()
                    },
                    known: f.known,
                    limit: pool.gas_limit_at(&at).await?,
                    anyone: false,
                    precompiled: vec![],
                }))
            },
        );
        let (f, _) = a.await?;
        let mut f = f.map_err(|r: Refusal| SdkError::from(r))?;
        let signers = f.side.as_ref().map_or(&[][..], |s| s.verifier.signers());
        let own = signer.map_or(&[][..], By::kinds);
        let kinds: Vec<u16> = signers.iter().map(|s| s.kind).collect();
        let kinds = [&kinds, own].concat();
        f.precompiled =
            crate::line::precompiled(&rpc, chain_profile.registry.as_deref(), &kinds).await;
        Ok(f)
    }

    /// [`Fit::read`] for a hidden deposit by `signer`, whose step 2 cannot be judged without it: one that no node answers is
    /// `AnonDepositUnavailable` (PQP-0116); a refused token keeps its name.
    pub(super) async fn of_deposit(
        sdk: &Sdk,
        chain: &str,
        token: [u8; 20],
        signer: Option<&By>,
    ) -> Result<Fit, SdkError> {
        let f = Fit::read(sdk, chain, token, signer).await;
        f.map_err(|e| match e {
            SdkError::Rpc(_) => SdkError::AnonDepositUnavailable,
            e => e,
        })
    }

    /// Whether a payout to the auditor of `modes` writes a word of its own (ABS-0008).
    pub(super) fn copies(&self, modes: &Modes) -> bool {
        modes.audited && self.known.listed
    }

    fn tables<'a>(&'a self, sdk: &'a Sdk, c: &'a ChainProfile) -> Tables<'a> {
        Tables {
            rows: &c.gas,
            opt_in: &c.gas_opt_in,
            tables: &sdk.gas_tables,
            registry: c.registry.as_deref(),
            precompiled: &self.precompiled,
        }
    }

    /// The chain's limits on one transaction, the SDK's own with them.
    fn chain(&self, sdk: &Sdk, c: &ChainProfile) -> Result<Chain, SdkError> {
        let limit = crate::op::quote::total_cap(&sdk.limits, self.limit);
        let cap = regular_cap(&sdk.limits, c);
        Chain::of(&self.tables(sdk, c), cap, limit).ok_or(SdkError::GasUnquoted)
    }

    /// The entry's own gas under `modes` beside `bytes` of calldata.
    fn tx(
        &self,
        (sdk, c): (&Sdk, &ChainProfile),
        e: Entry,
        modes: &Modes,
        bytes: u64,
        slots: u64,
    ) -> Result<Tx, SdkError> {
        let row = self.tables(sdk, c).row(e, modes);
        let ((regular, total), _) = row.ok_or(SdkError::GasUnquoted)?;
        Ok(Tx {
            bytes,
            regular,
            state: total.saturating_sub(regular),
            slots,
        })
    }

    /// A step 2 at its longest proof, without its verdict.
    fn budget(&self, sdk: &Sdk, c: &ChainProfile) -> Result<Tx, SdkError> {
        let e = Entry::DepositComplete;
        let proof = max_proof(e, &self.modes).ok_or(SdkError::GasUnquoted)?;
        let slots = fresh_slots(Later::Complete {
            assoc_step: self.modes.assoc_step,
            terminal: self.known.last,
            excluded: false,
            rooted: self.known.rooted,
        });
        let bytes = (STEP_TWO_BYTES + pad32(proof)) as u64;
        self.tx((sdk, c), e, &self.modes, bytes, slots)
    }

    /// The regular and the whole gas of a payer's own transaction of the step 2 that `later` admits, no margin on them, and
    /// its calldata (CLI-SDK-0009).
    pub(crate) fn step_two_figure(
        &self,
        sdk: &Sdk,
        c: &ChainProfile,
        later: &Availability,
    ) -> Result<(u64, u64, u64), SdkError> {
        let Availability::Available(all) = later else {
            return Err(SdkError::AnonDepositUnavailable);
        };
        let worst = all.first().and_then(|a| a.as_ref()).map(|a| &a.worst);
        let (tx, chain) = (self.budget(sdk, c)?, self.chain(sdk, c)?);
        let (regular, whole) = tx.gas(&chain, worst);
        Ok((regular, whole, tx.bytes))
    }

    /// A step 1 of `bytes` of unsigned calldata, signed by `by`, beside the step 2 it owes: `AnonDepositUnavailable`,
    /// `AnonPayeeDepositUnfit`, `AnonBlockTooSmall`, `GasAboveTxCap`; `GasUnquoted`: no row of its own or of its signer's check on
    /// this chain's path. Of an `msig` both signatures at their longest; one that names no slot yet: its checks are its quote's alone.
    /// `parts`: what the depositor's account adds ([`crate::op::gas::debit_parts`]).
    pub(super) fn step_one(
        &self,
        (sdk, c): (&Sdk, &ChainProfile),
        (bytes, by): (u64, &By),
        (for_other, audited): (bool, bool),
        parts: &[(&str, u64)],
        later: &Availability,
    ) -> Result<(), SdkError> {
        let e = Entry::DepositHidden {
            delivery: Some(for_other),
        };
        let modes = Modes {
            audited,
            ..self.modes
        };
        let t = self.tables(sdk, c);
        let (checks, sig) = if by.kind != MSIG {
            t.signatures(e, by.kind).ok_or(SdkError::GasUnquoted)?.0
        } else {
            let check = match by.slots.as_slice() {
                [] => 0,
                s => t.msig(s).ok_or(SdkError::GasUnquoted)?.0 .0,
            };
            let of = crate::op::gas::statement(e.name(), "pqz");
            crate::op::gas::own_checks(MSIG, (check, by.members_len()), of)
        };
        let mut tx = self.tx((sdk, c), e, &modes, bytes.saturating_add(sig), 0)?;
        tx.regular = tx.regular.saturating_add(checks);
        let rows = (&c.gas, &c.gas_opt_in[..], &sdk.gas_tables[..]);
        if let Some(((regular, total), _)) = crate::op::gas::debit_parts(rows, parts)? {
            tx.regular = tx.regular.saturating_add(regular);
            tx.state = tx.state.saturating_add(total.saturating_sub(regular));
        }
        super::price::deposit(&tx, for_other, later, &self.chain(sdk, c)?)
    }

    /// How the step 2 of a deposit made now stands; `auth`: the leaf signatures its requests would carry. `GasUnquoted`: no figure
    /// of the chain's prices it.
    pub(crate) fn step_two(
        &self,
        sdk: &Sdk,
        c: &ChainProfile,
        lean: Option<&Lean>,
        auth: &[usize],
        now: u64,
    ) -> Result<Availability, SdkError> {
        let all = [Continuation {
            entry: Entry::DepositComplete,
            tx: self.budget(sdk, c)?,
            verdict: self.modes.offchain,
        }];
        self.admitted((sdk, c), lean, auth, now, &all)
    }

    /// How the continuations a withdraw commits to stand, each at its longest proof (PQP-0116 `AnonContinuationUnfit`); `modes`: the
    /// token's words at the head, `fees`: the first spend's own and the link's are paid with the link.
    pub(crate) fn owed(
        &self,
        (sdk, c): (&Sdk, &ChainProfile),
        lean: Option<&Lean>,
        now: u64,
        modes: &Modes,
        (owed, fees): (&[super::ops::Tx], &super::relay::Fees),
    ) -> Result<Availability, SdkError> {
        let of = |tx: &super::ops::Tx| {
            let paid = |f: Option<u64>| f.is_some_and(|f| f > 0);
            let (entry, later) = match tx {
                super::ops::Tx::StepB => (
                    Entry::StepB,
                    Later::StepB {
                        fee: paid(fees.fee_b),
                        auditor: self.copies(modes),
                    },
                ),
                super::ops::Tx::Link => (
                    Entry::Link,
                    Later::Link {
                        after_step_a: owed.contains(&super::ops::Tx::StepB),
                        fee: fees.fee > 0,
                        link_fee: paid(fees.fee_l),
                    },
                ),
                _ => return Err(SdkError::Internal),
            };
            let proof = max_proof(entry, modes).ok_or(SdkError::GasUnquoted)?;
            let bytes = shell(entry, modes)?.saturating_add(pad32(proof) as u64);
            Ok(Continuation {
                entry,
                tx: self.tx((sdk, c), entry, modes, bytes, fresh_slots(later))?,
                verdict: modes.offchain,
            })
        };
        let all: Vec<Continuation> = owed.iter().map(of).collect::<Result<_, _>>()?;
        self.admitted((sdk, c), lean, &UNSIGNED, now, &all)
    }

    /// The regular and the whole gas of `entry` at its longest proof, its verdict with it; `slots`: those it may create. `NoFittingPath`:
    /// no verdict its signers give is one the chain takes there.
    pub(crate) fn cost(
        &self,
        (sdk, c): (&Sdk, &ChainProfile),
        modes: &Modes,
        (entry, slots): (Entry, u64),
    ) -> Result<(u64, u64), SdkError> {
        let proof = max_proof(entry, modes).ok_or(SdkError::GasUnquoted)?;
        let bytes = shell(entry, modes)?.saturating_add(pad32(proof) as u64);
        let tx = self.tx((sdk, c), entry, modes, bytes, slots)?;
        let chain = self.chain(sdk, c)?;
        if !modes.offchain {
            return Ok(tx.gas(&chain, None));
        }
        // above every limit: the caller's own comparison says so
        let worst = self.worst((sdk, c), entry, tx)?;
        Ok(worst.map_or((u64::MAX, u64::MAX), |w| tx.gas(&chain, Some(&w))))
    }

    /// The dearest verdict of the token's verifier over `tx`; `None`: with one the transaction is above a limit. `NoFittingPath`: no
    /// list of the signers this configuration reaches gives one; `GasUnquoted`: no verify row for one's kind.
    fn worst(
        &self,
        (sdk, c): (&Sdk, &ChainProfile),
        entry: Entry,
        tx: Tx,
    ) -> Result<Option<Worst>, SdkError> {
        let all = [Continuation {
            entry,
            tx,
            verdict: true,
        }];
        let lean = sdk.lean(&c.key);
        match self.admitted((sdk, c), lean.as_deref(), &UNSIGNED, sdk.now(), &all)? {
            Availability::Available(all) => {
                let first = all.into_iter().next().flatten();
                Ok(Some(first.ok_or(SdkError::Internal)?.worst))
            }
            Availability::Unavailable { why, .. } => match why {
                Some(Unfit::Over { .. }) => Ok(None),
                Some(Unfit::Unquoted) => Err(SdkError::GasUnquoted),
                _ => Err(SdkError::NoFittingPath),
            },
        }
    }

    /// What the check of its verdict adds to an entry of this token, for its quote. `NoFittingPath`: a pool entry's alone.
    pub(crate) fn check(&self, c: (&Sdk, &ChainProfile)) -> Result<Check, SdkError> {
        match self.verdict(c) {
            _ if self.side.is_none() => Ok(Check::None),
            Ok((gas, bytes)) => Ok(Check::Of { gas, bytes }),
            Err(SdkError::GasUnquoted) => Ok(Check::Unquoted),
            Err(e) => Err(e),
        }
    }

    /// What the signatures of the token's verifier add to a taxed payment, `(gas, calldata bytes)`, each the dearest list's over the
    /// signers this configuration reaches; `(0, 0)`: a token without a verifier. Errors as [`Self::worst`]'s.
    // ponytail: a member of no fixed length counts here where the lists of one transaction could still leave it out
    pub(crate) fn verdict(&self, c: (&Sdk, &ChainProfile)) -> Result<(u64, u64), SdkError> {
        if self.side.is_none() {
            return Ok((0, 0));
        }
        let none = Tx::default();
        let w = self.worst(c, Entry::PayWithTax, none)?;
        Ok(w.map_or((u64::MAX, u64::MAX), |w| (w.gas, w.bytes)))
    }

    /// The gas check of an exit before the pages (CLI-SDK-0042, PQP-0116). `by`: the depositor that signs it; none: any, so that it is
    /// refused only where no kind of key a depositor may have sends it, and no verdict is counted, which that depositor asks.
    /// `AnonExitUnfit`, `NoFittingPath`: an `OFFCHAIN` token's; `GasAboveTxCap`: any other's; `GasUnquoted`: no figure of the chain's prices
    /// a hidden one. The public one is not held back for want of a measured row: its quote names its own figure.
    pub(super) fn exits(
        &self,
        one: (&Sdk, &ChainProfile),
        modes: &Modes,
        hidden: bool,
        by: Option<&By>,
    ) -> Result<(), SdkError> {
        let (sdk, c) = one;
        let lean = sdk.lean(&c.key);
        let of = |by: &By, verdict| {
            let a = self.exit(
                one,
                lean.as_deref(),
                sdk.now(),
                modes,
                (hidden, by, verdict),
            )?;
            super::price::ragequit(&a)
        };
        let unfit = |r: &Result<(), SdkError>| matches!(r, Err(SdkError::AnonExitUnfit));
        let got = match by {
            Some(by) => of(by, modes.offchain),
            None => {
                let any = By::any_holder();
                let mut said = Err(SdkError::AnonExitUnfit);
                for k in any.kinds() {
                    match of(&By::holder(*k), false) {
                        Ok(()) => return Ok(()),
                        // a kind without a figure leaves it open, one that is over says nothing of the others
                        r if !unfit(&r) => said = r,
                        _ => {}
                    }
                }
                said
            }
        };
        match got {
            Err(SdkError::GasUnquoted) if !hidden => Ok(()),
            r if unfit(&r) && !modes.offchain => Err(SdkError::GasAboveTxCap),
            r => r,
        }
    }

    /// How a ragequit signed by `by` stands, at its longest proof and its signature's longest form, `verdict` with it (PQP-0116
    /// `AnonExitUnfit`). `GasUnquoted`: no figure of the chain's prices it.
    pub(super) fn exit(
        &self,
        (sdk, c): (&Sdk, &ChainProfile),
        lean: Option<&Lean>,
        now: u64,
        modes: &Modes,
        (hidden, by, verdict): (bool, &By, bool),
    ) -> Result<Availability, SdkError> {
        let entry = Entry::Ragequit { hidden };
        let proof = max_proof(entry, modes).ok_or(SdkError::GasUnquoted)?;
        let sigs = by.lens().ok_or(SdkError::GasUnquoted)?;
        let single = match by.kind == MSIG {
            true => 0,
            false => sigs.iter().map(|n| pad32(*n)).sum::<usize>() + pad32(key_data_len(by.kind)),
        };
        let parts = [pad32(proof) as u64, single as u64, by.members_len()];
        let bytes = parts
            .iter()
            .fold(shell(entry, modes)?, |a, n| a.saturating_add(*n));
        let slots = fresh_slots(Later::Ragequit { hidden });
        let mut tx = self.tx((sdk, c), entry, modes, bytes, slots)?;
        let t = self.tables(sdk, c);
        let key = match by.kind == MSIG {
            true => t.msig(&by.slots),
            false => t.signature(by.kind),
        };
        tx.regular = tx
            .regular
            .saturating_add(key.ok_or(SdkError::GasUnquoted)?.0 .0);
        let all = [Continuation { entry, tx, verdict }];
        self.admitted((sdk, c), lean, &sigs, now, &all)
    }

    /// The gas check of `entry`, the transaction about to be built, at its longest proof and without a margin (CLI-SDK-0042), before a page, a
    /// note or a credit is read. `NoFittingPath`: no verdict the reached signers of an `OFFCHAIN` token's verifier give is one the chain
    /// takes in it; `GasAboveTxCap`: it is above a cap without one. One no row prices is told by its quote.
    pub(crate) fn takes(
        &self,
        (sdk, c): (&Sdk, &ChainProfile),
        modes: &Modes,
        entry: Entry,
        slots: u64,
    ) -> Result<(), SdkError> {
        let verdict = self.side.is_some();
        let it = || {
            let tx = match entry {
                Entry::DepositComplete => self.budget(sdk, c)?,
                _ => {
                    let proof = max_proof(entry, modes).ok_or(SdkError::GasUnquoted)?;
                    let bytes = shell(entry, modes)?.saturating_add(pad32(proof) as u64);
                    self.tx((sdk, c), entry, modes, bytes, slots)?
                }
            };
            let all = [Continuation { entry, tx, verdict }];
            let lean = sdk.lean(&c.key);
            self.admitted((sdk, c), lean.as_deref(), &UNSIGNED, sdk.now(), &all)
        };
        match it() {
            Err(SdkError::GasUnquoted) => Ok(()),
            // over by itself: the name its quote would give
            Ok(Availability::Unavailable { why: None, .. }) => Err(SdkError::GasAboveTxCap),
            a => super::price::listed(&a?),
        }
    }

    fn admitted(
        &self,
        (sdk, c): (&Sdk, &ChainProfile),
        lean: Option<&Lean>,
        auth: &[usize],
        now: u64,
        all: &[Continuation],
    ) -> Result<Availability, SdkError> {
        let (t, chain) = (self.tables(sdk, c), self.chain(sdk, c)?);
        let caps = |ua: &W| {
            let of = lean.and_then(|l| l.caps.get(ua));
            of.copied().unwrap_or(super::ask::CAPS)
        };
        let none = Paths::default();
        let paths = lean.map_or(&none, |l| &l.paths);
        let mut reached = self
            .side
            .as_ref()
            .map_or_else(Vec::new, |s| reach(s, paths, caps));
        if self.anyone && !reached.iter().any(|r| r.path) {
            reached.iter_mut().for_each(|r| r.path = true);
        }
        let asked = Asked {
            chain_id: c.chain_id.ok_or(SdkError::Argument)?,
            epoch: self.side.as_ref().map_or(0, |s| s.epoch.into()),
            valid_until: now,
            auth,
            margin: sdk.limits.verdict_margin_secs,
        };
        let verifier = self.side.as_ref().map(|s| &s.verifier);
        let alone = matches!(verifier, Some(super::price::Verifier::Single(_)));
        let verify = |kinds: &[u16]| {
            let of = match kinds {
                [k] if alone => t.signature(*k),
                k => t.msig(k),
            };
            of.map(|((g, _), _)| g)
        };
        Ok(continuations(
            all, verifier, &reached, &asked, &chain, verify,
        ))
    }
}

impl From<Availability> for PqzAnonAvailability {
    fn from(a: Availability) -> Self {
        let (entry, why) = match a {
            Availability::Available(_) => (None, None),
            Availability::Unavailable { entry, why } => (Some(entry.to_owned()), why),
        };
        PqzAnonAvailability {
            available: entry.is_none(),
            entry,
            quorum: match why {
                Some(Unfit::Over { quorum }) => Some(quorum),
                _ => None,
            },
            unreached: why == Some(Unfit::NoPath),
        }
    }
}

impl Confidential {
    /// Whether `token`'s pool on `chain` takes a hidden deposit now, to be shown before any funding is approved: what does not fit,
    /// where it does not. `AnonDepositUnavailable`: no node answers
    /// the read it rests on; `GasUnquoted`; `Argument`: a token without a pool.
    pub async fn pqz_anon_availability(
        &self,
        chain: String,
        token: String,
    ) -> Result<PqzAnonAvailability, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let token = addr20(&token.to_ascii_lowercase())?;
                let f = Fit::of_deposit(&sdk, &chain, token, None).await?;
                let (chain_profile, ..) = evm(&sdk, &chain)?;
                let lean = sdk.lean(&chain);
                let a = f.step_two(&sdk, &chain_profile, lean.as_deref(), &[], sdk.now())?;
                if matches!(
                    &a,
                    Availability::Unavailable {
                        why: Some(Unfit::Unquoted),
                        ..
                    }
                ) {
                    return Err(SdkError::GasUnquoted);
                }
                Ok(a.into())
            })
            .await
    }
}

#[cfg(all(test, feature = "vectors"))]
#[path = "availability_tests.rs"]
mod tests;
