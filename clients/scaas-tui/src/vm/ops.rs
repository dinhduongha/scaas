// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The account operations of plan T7 (spec §5.4, §5.5; CLI-TUI-02, CLI-TUI-08 (8), CLI-TUI-13): a UA key's registration (a
//! split one is two operations, `register` then `storePqzPop`, each reviewed and confirmed), the EVM native send of a value,
//! the mandate wallet's entries, the `SmartKeyAccount`'s, and the token kinds' entries no earlier task named (controller
//! ruling after T5a). Each is a form of one text field per named field of the SDK's request, read here into it as typed, then
//! the same review, gate and activity row as a send. No field takes calldata, a digest or raw bytes to sign: `Execute` takes a
//! named call (an ERC-20 transfer), a key is given by its EVM address. UNAUDITED.

use super::seeds::{Form, Kind};
use super::send::{
    self, envelope, meta, needed, optional, path, yes_no, Ctx, Req, Smart, EMPTY, LANE, NOTE,
    NUMBER, PATH, PAYER, PAY_NO, RECIPIENT, RELAYER, SAVE, TO, TOKEN, VALID, VALUE,
};
use crate::input::secret::Field;
use scaas_sdk::account::{
    AccountInfo, Register, RegisterAttrs, SmartCall, SmartOp, SubjectKeyArgs,
};
use scaas_sdk::op::{KeyRef, SubmitPath};
use scaas_sdk::wallet as w;

/// An operation of this module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Register,
    NativeSend,
    Burn,
    Wrap,
    WrapLeg,
    Unwrap,
    UnwrapLeg,
    AddReserve,
    WrapToUa,
    UnwrapToUa,
    PayeeFee,
    PayWithTax,
    RelayFee,
    SetMandate,
    SetPayee,
    RevokeMandate,
    DelegateRevoke,
    PayUnderMandate,
    Execute,
    SmartAddKey,
    SmartRemoveKey,
    SmartRotateKey,
    SmartSetGuardian,
    SmartCancelRecovery,
    SmartCancelNonce,
    SmartExecute,
    InitiateRecovery,
}

// the fields beside `send`'s
const AMOUNT: &str = "amount";
const UNDERLYING: &str = "underlying";
const WRAPPED: &str = "wrapped";
const RECEIVER: &str = "recipient";
const MIN_OUT: &str = "min out";
const WALLET: &str = "wallet";
const DELEGATE: &str = "delegate";
const MAX_PAY: &str = "max per pay";
const MAX_PERIOD: &str = "max per period";
const PERIOD: &str = "period secs";
const EXPIRY: &str = "expiry";
const PAYEE: &str = "payee";
const ALLOWED: &str = "allowed";
const EPOCH: &str = "epoch";
const CALL_TOKEN: &str = "call token";
const CALL_TO: &str = "call to";
const CALL_AMOUNT: &str = "call amount";
const TAX_MODE: &str = "tax mode";
const TAX: &str = "tax";
const PAY_FROM: &str = "payer id";
const PAY_UNTIL: &str = "pay until";
const PAY_RELAYER: &str = "pay relayer";
const PAYER_KEY: &str = "payer key";
const PAYER_SIG: &str = "payer sig";
const FEE_UNTIL: &str = "fee until";
const CALL_OP: &str = "call op";
const ACCOUNT: &str = "account";
const KEY_INDEX: &str = "key index";
const KEY_ADDR: &str = "key address";
const INDEX: &str = "index";
const GUARDIAN: &str = "guardian";
const GUARDED: &str = "guarded";
const PQZ: &str = "pqz key";
const KEM: &str = "kem";
const FEE: &str = send::FEE;
const MODE: &str = send::MODE;

/// The envelope's fields and the path, last on every form that has them.
const E: [&str; 7] = [VALID, MODE, FEE, RELAYER, RECIPIENT, PATH, PAYER];

/// Notes of these forms.
pub const KEY_NOTE: &str =
    "key address: an EVM address (0x and 40 hex): the key added is its secp256k1 key";
pub const TAX_NOTE: &str = "tax mode is a whole number from 0 to 255";
pub const REGISTER_PAYER: &str =
    "payer: the address of a native EVM account of this seed; its transaction sends the writes";

impl Op {
    pub const ALL: [Op; 27] = [
        Op::Register,
        Op::NativeSend,
        Op::Burn,
        Op::Wrap,
        Op::WrapLeg,
        Op::Unwrap,
        Op::UnwrapLeg,
        Op::AddReserve,
        Op::WrapToUa,
        Op::UnwrapToUa,
        Op::PayeeFee,
        Op::PayWithTax,
        Op::RelayFee,
        Op::SetMandate,
        Op::SetPayee,
        Op::RevokeMandate,
        Op::DelegateRevoke,
        Op::PayUnderMandate,
        Op::Execute,
        Op::SmartAddKey,
        Op::SmartRemoveKey,
        Op::SmartRotateKey,
        Op::SmartSetGuardian,
        Op::SmartCancelRecovery,
        Op::SmartCancelNonce,
        Op::SmartExecute,
        Op::InitiateRecovery,
    ];

    /// The SDK's entry row it prepares (`scaas-ua`'s struct and entry); `None`: not an entry row (a registry write, a native
    /// send).
    pub fn row(self) -> Option<(&'static str, &'static str)> {
        Some(match self {
            Op::Register | Op::NativeSend => return None,
            Op::Burn => ("UABurn", "mtxBurn"),
            Op::Wrap => ("Wrap", "mtxWrap"),
            Op::WrapLeg => ("WrapLeg", "mtxWrapLeg"),
            Op::Unwrap => ("UAUnwrap", "mtxUnwrap"),
            Op::UnwrapLeg => ("UAUnwrapLeg", "mtxUnwrapLeg"),
            Op::AddReserve => ("AddReserve", "mtxAddReserve"),
            Op::WrapToUa => ("WrapToUA", "mtxWrapToUA"),
            Op::UnwrapToUa => ("UAUnwrapToUA", "mtxUnwrapToUA"),
            Op::PayeeFee => ("UAPayeeFee", "mtxPayWithPayeeFee"),
            Op::PayWithTax => ("UAPayWithTax", "mtxPayWithTax"),
            Op::RelayFee => ("UARelayFee", "mtxRelayFee"),
            Op::SetMandate => ("UASetMandate", "mtxSetMandate"),
            Op::SetPayee => ("UASetPayee", "mtxSetPayee"),
            Op::RevokeMandate => ("UARevokeMandate", "mtxRevokeMandate"),
            Op::DelegateRevoke => ("UADelegateRevoke", "mtxDelegateRevoke"),
            Op::PayUnderMandate => ("UAPayUnderMandate", "mtxPayUnderMandate"),
            Op::Execute => ("UAExecute", "mtxExecute"),
            Op::SmartAddKey => ("AddKey", "mtxAddKey"),
            Op::SmartRemoveKey => ("RemoveKey", "mtxRemoveKey"),
            Op::SmartRotateKey => ("RotateKey", "mtxRotateKey"),
            Op::SmartSetGuardian => ("SetGuardian", "mtxSetGuardian"),
            Op::SmartCancelRecovery => ("CancelRecovery", "mtxCancelRecovery"),
            Op::SmartCancelNonce => ("CancelNonce", "mtxCancelNonce"),
            Op::SmartExecute | Op::InitiateRecovery => ("Execute", "mtxExecute"),
        })
    }

    pub fn title(self) -> &'static str {
        match self {
            Op::Register => "Register the UA key (its payer sends it)",
            Op::NativeSend => "Send the native coin (an EVM transaction)",
            Op::Burn => "Burn (UABurn)",
            Op::Wrap => "Wrap (Wrap)",
            Op::WrapLeg => "Wrap one leg (WrapLeg)",
            Op::Unwrap => "Unwrap (UAUnwrap)",
            Op::UnwrapLeg => "Unwrap one leg (UAUnwrapLeg)",
            Op::AddReserve => "Add to the reserve (AddReserve)",
            Op::WrapToUa => "Wrap to a UA (WrapToUA)",
            Op::UnwrapToUa => "Unwrap to a UA (UAUnwrapToUA)",
            Op::PayeeFee => "Co-sign a payee fee (UAPayeeFee)",
            Op::PayWithTax => "Pay with its tax (UAPayWithTax)",
            Op::RelayFee => "Pay a relay fee (UARelayFee)",
            Op::SetMandate => "Set a mandate (UASetMandate)",
            Op::SetPayee => "Allow a payee (UASetPayee)",
            Op::RevokeMandate => "Revoke a mandate (UARevokeMandate)",
            Op::DelegateRevoke => "Give up a mandate (UADelegateRevoke)",
            Op::PayUnderMandate => "Pay under a mandate (UAPayUnderMandate)",
            Op::Execute => "A mandate wallet's call (UAExecute)",
            Op::SmartAddKey => "Smart account: add a key (AddKey)",
            Op::SmartRemoveKey => "Smart account: remove a key (RemoveKey)",
            Op::SmartRotateKey => "Smart account: rotate a key (RotateKey)",
            Op::SmartSetGuardian => "Smart account: set the guardian (SetGuardian)",
            Op::SmartCancelRecovery => "Smart account: cancel a recovery (CancelRecovery)",
            Op::SmartCancelNonce => "Smart account: cancel a lane (CancelNonce)",
            Op::SmartExecute => "Smart account: a call (Execute)",
            Op::InitiateRecovery => "Smart account: recover one it guards (Execute)",
        }
    }

    /// The form's fields, in order.
    pub fn fields(self) -> Vec<&'static str> {
        let (head, envelope): (&[&'static str], bool) = match self {
            Op::Register => (&[PQZ, KEM, PAYER], false),
            Op::NativeSend => (&[TO, VALUE], false),
            Op::Burn | Op::Wrap => (&[TOKEN, AMOUNT, LANE], true),
            Op::WrapLeg | Op::AddReserve => (&[TOKEN, UNDERLYING, AMOUNT, LANE], true),
            Op::Unwrap => (&[TOKEN, WRAPPED, RECEIVER, MIN_OUT, LANE], true),
            Op::UnwrapLeg => (&[TOKEN, UNDERLYING, WRAPPED, RECEIVER, MIN_OUT, LANE], true),
            Op::WrapToUa => (&[TOKEN, UNDERLYING, AMOUNT, TO, LANE], true),
            Op::UnwrapToUa => (&[TOKEN, UNDERLYING, WRAPPED, TO, MIN_OUT, LANE], true),
            Op::PayeeFee => (
                &[
                    TOKEN,
                    PAY_FROM,
                    TO,
                    VALUE,
                    PAY_UNTIL,
                    PAY_RELAYER,
                    PAY_NO,
                    SAVE,
                    NOTE,
                    PAYER_KEY,
                    PAYER_SIG,
                    FEE,
                    RECIPIENT,
                    FEE_UNTIL,
                    PATH,
                    PAYER,
                ],
                false,
            ),
            Op::PayWithTax => (&[TOKEN, TO, VALUE, PAY_NO, SAVE, NOTE, TAX_MODE, TAX], true),
            Op::RelayFee => (
                &[
                    TOKEN, CALL_OP, PAYEE, VALUE, LANE, VALID, RELAYER, PATH, PAYER,
                ],
                false,
            ),
            Op::SetMandate => (
                &[
                    WALLET, TOKEN, DELEGATE, MAX_PAY, MAX_PERIOD, PERIOD, EXPIRY, LANE,
                ],
                true,
            ),
            Op::SetPayee => (&[WALLET, TOKEN, PAYEE, ALLOWED, LANE], true),
            Op::RevokeMandate => (&[WALLET, TOKEN, LANE], true),
            Op::DelegateRevoke => (&[WALLET, TOKEN, EPOCH, LANE], true),
            Op::PayUnderMandate => (
                &[
                    WALLET, TOKEN, PAYEE, AMOUNT, EPOCH, LANE, PAY_NO, SAVE, NOTE,
                ],
                true,
            ),
            Op::Execute => (&[WALLET, CALL_TOKEN, CALL_TO, CALL_AMOUNT, LANE], true),
            Op::SmartAddKey => (&[ACCOUNT, KEY_INDEX, KEY_ADDR, LANE], true),
            Op::SmartRemoveKey => (&[ACCOUNT, KEY_INDEX, INDEX, LANE], true),
            Op::SmartRotateKey => (&[ACCOUNT, KEY_INDEX, INDEX, KEY_ADDR, LANE], true),
            Op::SmartSetGuardian => (&[ACCOUNT, KEY_INDEX, GUARDIAN, LANE], true),
            Op::SmartCancelRecovery => (&[ACCOUNT, KEY_INDEX, LANE], true),
            Op::SmartCancelNonce => (&[ACCOUNT, KEY_INDEX, send::CANCELLED, LANE], true),
            Op::SmartExecute => (
                &[ACCOUNT, KEY_INDEX, CALL_TOKEN, CALL_TO, CALL_AMOUNT, LANE],
                true,
            ),
            Op::InitiateRecovery => (&[ACCOUNT, KEY_INDEX, GUARDED, KEY_ADDR, LANE], true),
        };
        let mut v = head.to_vec();
        if envelope {
            v.extend(E);
        }
        v
    }

    /// Whether the account row `r` (a row that signs: `send::key_ref`) offers it: a registration of a UA key, a native send
    /// of a native EVM key, a `SmartKeyAccount`'s entries signed by an EVM key or a key row, the entries whose `from` is an
    /// address by an EVM key; the rest by any.
    pub fn offered_for(self, r: &AccountInfo) -> bool {
        let Some(k) = send::key_ref(r) else {
            return false;
        };
        let native = matches!(k, KeyRef::Native { .. });
        match self {
            Op::Register => matches!(k, KeyRef::Ua { .. }),
            Op::NativeSend | Op::Wrap | Op::WrapLeg | Op::AddReserve | Op::WrapToUa => native,
            Op::SmartAddKey
            | Op::SmartRemoveKey
            | Op::SmartRotateKey
            | Op::SmartSetGuardian
            | Op::SmartCancelRecovery
            | Op::SmartCancelNonce
            | Op::SmartExecute
            | Op::InitiateRecovery => native || matches!(k, KeyRef::Key { .. }),
            _ => true,
        }
    }
}

/// The operations the row `r` offers, in order.
pub fn offered(r: &AccountInfo) -> Vec<Op> {
    Op::ALL.into_iter().filter(|o| o.offered_for(r)).collect()
}

/// The form of `op` for the row `row` on `chain`; `rows`: every account row (the payers are the seed's native EVM rows).
pub fn form(op: Op, row: &AccountInfo, chain: &str, rows: &[AccountInfo]) -> Option<Form> {
    if !op.offered_for(row) {
        return None;
    }
    let mut f = send::form(Kind::Op(op), row, chain, rows)?;
    f.fields = op
        .fields()
        .iter()
        .map(|n| {
            // a payer's key and signature may be a post-quantum one's hex
            let cap = match *n {
                NOTE => 1024,
                PAYER_KEY | PAYER_SIG => 16 * 1024,
                _ => 128,
            };
            Field::text(n, cap)
        })
        .collect();
    if let (Op::NativeSend, Some(ctx)) = (op, f.op.as_deref_mut()) {
        ctx.path = SubmitPath::SelfRelay {
            payer: ctx.signer.clone(),
        };
    }
    Some(f)
}

fn number<T: std::str::FromStr>(f: &Form, name: &str) -> Result<T, &'static str> {
    needed(f, name)?.parse().map_err(|_| NUMBER)
}

/// The secp256k1 key of the EVM address typed (`SubjectKeyArgs::secp256k1`); refused here only when empty or not an address.
fn key(f: &Form) -> Result<SubjectKeyArgs, &'static str> {
    SubjectKeyArgs::secp256k1(&needed(f, KEY_ADDR)?).map_err(|_| KEY_NOTE)
}

/// The request and path of an `op` form, as typed; a note when a field is missing or not of its type.
pub fn request(op: Op, f: &Form) -> Result<(Req, SubmitPath), &'static str> {
    let ctx: &Ctx = f.op.as_deref().ok_or(EMPTY)?;
    let (signer, chain) = (ctx.signer.clone(), ctx.chain.clone());
    let s = |n: &str| needed(f, n);
    if op == Op::Register {
        let payer = send::payer(f, ctx)?.ok_or(REGISTER_PAYER)?;
        let req = Req::Register(Register {
            key: signer,
            chain,
            attrs: RegisterAttrs {
                pqz_key: yes_no(f, PQZ)?,
                kem: yes_no(f, KEM)?,
            },
            payer: payer.clone(),
        });
        return Ok((req, SubmitPath::SelfRelay { payer }));
    }
    if op == Op::NativeSend {
        let req = Req::Native(w::NativeSend {
            key: signer.clone(),
            chain,
            to: s(TO)?,
            value: s(VALUE)?,
            data: None,
            tx_type: None,
        });
        return Ok((req, SubmitPath::SelfRelay { payer: signer }));
    }
    let path = path(f, ctx)?;
    // a plain row's shared part: its contract, lane and envelope
    macro_rules! plain {
        ($v:ident, $t:ident, $contract:ident { $( $field:ident : $val:expr ),* $(,)? }) => {
            Req::$v(w::$t {
                signer,
                chain,
                contract: s($contract)?,
                batch: s(LANE)?,
                $( $field: $val, )*
                envelope: envelope(f)?,
            })
        };
    }
    let smart = |signer: KeyRef, chain: String| -> Result<SmartOp, &'static str> {
        Ok(SmartOp {
            signer,
            key_index: optional(f, KEY_INDEX),
            chain,
            account: needed(f, ACCOUNT)?,
            batch: needed(f, LANE)?,
            envelope: envelope(f)?,
        })
    };
    let req = match op {
        Op::Register | Op::NativeSend => return Err(EMPTY),
        Op::Burn => plain!(Burn, Burn, TOKEN { amount: s(AMOUNT)? }),
        Op::Wrap => plain!(Wrap, Wrap, TOKEN { amount: s(AMOUNT)? }),
        Op::WrapLeg => plain!(
            WrapLeg,
            WrapLeg,
            TOKEN {
                underlying: s(UNDERLYING)?,
                amount: s(AMOUNT)?
            }
        ),
        Op::Unwrap => plain!(
            Unwrap,
            Unwrap,
            TOKEN {
                wrapped: s(WRAPPED)?,
                recipient: s(RECEIVER)?,
                min_out: s(MIN_OUT)?
            }
        ),
        Op::UnwrapLeg => plain!(
            UnwrapLeg,
            UnwrapLeg,
            TOKEN {
                underlying: s(UNDERLYING)?,
                wrapped: s(WRAPPED)?,
                recipient: s(RECEIVER)?,
                min_out: s(MIN_OUT)?
            }
        ),
        Op::AddReserve => plain!(
            AddReserve,
            AddReserve,
            TOKEN {
                underlying: s(UNDERLYING)?,
                amount: s(AMOUNT)?
            }
        ),
        Op::WrapToUa => plain!(
            WrapToUa,
            WrapToUa,
            TOKEN {
                underlying: s(UNDERLYING)?,
                amount: s(AMOUNT)?,
                to: s(TO)?
            }
        ),
        Op::UnwrapToUa => plain!(
            UnwrapToUa,
            UnwrapToUa,
            TOKEN {
                underlying: s(UNDERLYING)?,
                wrapped: s(WRAPPED)?,
                to: s(TO)?,
                min_out: s(MIN_OUT)?
            }
        ),
        Op::SetMandate => plain!(
            SetMandate,
            SetMandate,
            WALLET {
                token: s(TOKEN)?,
                delegate: s(DELEGATE)?,
                max_per_payment: s(MAX_PAY)?,
                max_per_period: s(MAX_PERIOD)?,
                period_seconds: s(PERIOD)?,
                expiry: s(EXPIRY)?
            }
        ),
        Op::SetPayee => plain!(
            SetPayee,
            SetPayee,
            WALLET {
                token: s(TOKEN)?,
                payee: s(PAYEE)?,
                allowed: yes_no(f, ALLOWED)?
            }
        ),
        Op::RevokeMandate => plain!(RevokeMandate, RevokeMandate, WALLET { token: s(TOKEN)? }),
        Op::DelegateRevoke => plain!(
            DelegateRevoke,
            DelegateRevoke,
            WALLET {
                token: s(TOKEN)?,
                epoch: s(EPOCH)?
            }
        ),
        Op::PayeeFee => Req::PayeeFee(w::PayeeFee {
            signer,
            chain,
            token: s(TOKEN)?,
            payment: w::Payment {
                from: s(PAY_FROM)?,
                to: s(TO)?,
                value: s(VALUE)?,
                valid_until: number(f, PAY_UNTIL)?,
                relayer: s(PAY_RELAYER)?,
            },
            meta: meta(f)?,
            payer_auth: w::PayerAuth {
                key_data: s(PAYER_KEY)?,
                signature: s(PAYER_SIG)?,
            },
            // the fee as typed, 0 included (CLI-TUI-09)
            fee: s(FEE)?,
            fee_recipient: s(RECIPIENT)?,
            valid_until: number(f, FEE_UNTIL)?,
        }),
        Op::PayWithTax => Req::PayWithTax(w::PayWithTax {
            signer,
            chain,
            token: s(TOKEN)?,
            to: s(TO)?,
            value: s(VALUE)?,
            meta: meta(f)?,
            tax_mode: needed(f, TAX_MODE)?.parse().map_err(|_| TAX_NOTE)?,
            tax: s(TAX)?,
            envelope: envelope(f)?,
        }),
        Op::RelayFee => Req::RelayFee(w::RelayFee {
            signer,
            chain,
            token: s(TOKEN)?,
            call: s(CALL_OP)?,
            payee: s(PAYEE)?,
            value: s(VALUE)?,
            batch: s(LANE)?,
            valid_until: number(f, VALID)?,
            relayer: s(RELAYER)?,
        }),
        Op::PayUnderMandate => Req::PayUnderMandate(w::PayUnderMandate {
            signer,
            chain,
            wallet: s(WALLET)?,
            token: s(TOKEN)?,
            payee: s(PAYEE)?,
            amount: s(AMOUNT)?,
            epoch: s(EPOCH)?,
            batch: s(LANE)?,
            meta: meta(f)?,
            envelope: envelope(f)?,
        }),
        // CLI-TUI-08 (8): a named call only; `ExecuteCall::Opaque` is never built here
        Op::Execute => Req::Execute(w::Execute {
            signer,
            chain,
            wallet: s(WALLET)?,
            call: w::ExecuteCall::Transfer {
                token: s(CALL_TOKEN)?,
                to: s(CALL_TO)?,
                amount: s(CALL_AMOUNT)?,
            },
            batch: s(LANE)?,
            envelope: envelope(f)?,
        }),
        Op::SmartAddKey => Req::Smart(smart(signer, chain)?, Smart::AddKey(key(f)?)),
        Op::SmartRemoveKey => Req::Smart(smart(signer, chain)?, Smart::RemoveKey(s(INDEX)?)),
        Op::SmartRotateKey => {
            Req::Smart(smart(signer, chain)?, Smart::RotateKey(s(INDEX)?, key(f)?))
        }
        Op::SmartSetGuardian => Req::Smart(smart(signer, chain)?, Smart::SetGuardian(s(GUARDIAN)?)),
        Op::SmartCancelRecovery => Req::Smart(smart(signer, chain)?, Smart::CancelRecovery),
        Op::SmartCancelNonce => Req::Smart(
            smart(signer, chain)?,
            Smart::CancelNonce(s(send::CANCELLED)?),
        ),
        Op::SmartExecute => Req::Smart(
            smart(signer, chain)?,
            Smart::Execute(SmartCall::Transfer {
                token: s(CALL_TOKEN)?,
                to: s(CALL_TO)?,
                amount: s(CALL_AMOUNT)?,
            }),
        ),
        Op::InitiateRecovery => Req::Smart(
            smart(signer, chain)?,
            Smart::InitiateRecovery(s(GUARDED)?, key(f)?),
        ),
    };
    Ok((req, path))
}
