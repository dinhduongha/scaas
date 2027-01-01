// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The account operations of plan T7 (spec §5.4, §5.5; CLI-TUI-0002, CLI-TUI-0008 (8), CLI-TUI-0013): a UA key's registration (a
//! split one is two operations, `register` then `storePqzPop`, each reviewed and confirmed), the EVM native send of a value,
//! the mandate wallet's entries, the `SmartKeyAccount`'s, and the token kinds' entries no earlier task named (controller
//! ruling after T5a). Each is a form of one text field per named field of the SDK's request, read here into it as typed, then
//! the same review, gate and activity row as a send. No field takes calldata, a digest or raw bytes to sign: `Execute` takes a
//! named call (an ERC-20 transfer), a key is given by its EVM address. UNAUDITED.

use super::seeds::{Form, Kind};
use super::send::{
    self, envelope, meta, needed, optional, path, yes_no, Ctx, Req, Smart, EMPTY, FEE_ON_TOP, LANE,
    NOTE, NUMBER, PATH, PAYER, PAY_NO, RECIPIENT, RELAYER, SAVE, TO, TOKEN, VALID, VALUE,
};
use crate::input::secret::Field;
use scaas_sdk::account::{
    AccountInfo, PaymentKemAttrs, Register, RegisterAttrs, SmartCall, SmartOp, SubjectKeyArgs,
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
    // plan T8 (`super::confidential`): a family's view (an entry of the list), its operations and its balance read; never in
    // `ALL` (the accounts list's own)
    #[cfg(feature = "zether")]
    Zether,
    #[cfg(feature = "zether")]
    ZetherShield,
    #[cfg(feature = "zether")]
    ZetherTransfer,
    #[cfg(feature = "zether")]
    ZetherUnshield,
    #[cfg(feature = "zether")]
    ZetherRollOver,
    #[cfg(feature = "zether")]
    ZetherBalance,
    #[cfg(feature = "pqz")]
    Pqz,
    #[cfg(feature = "pqz")]
    PqzShield,
    #[cfg(feature = "pqz")]
    PqzTransfer,
    #[cfg(feature = "pqz")]
    PqzUnshield,
    #[cfg(feature = "pqz")]
    PqzRollOver,
    #[cfg(feature = "pqz")]
    PqzBalance,
    // plan T9 (`super::dex`): the DEX's view (an entry of the list) and its operations; never in `ALL`
    #[cfg(feature = "dex")]
    Dex,
    #[cfg(feature = "dex")]
    DexTrade,
    #[cfg(feature = "dex")]
    DexCancel,
    #[cfg(feature = "dex")]
    DexWrapOrder,
    #[cfg(feature = "dex")]
    DexCancelWrap,
    /// plan T10 (`super::admin`): the admin forms' entry of the list, offered only in a build with `admin`
    Admin,
    /// the form of `super::admin::ENTRIES[i]`
    #[cfg(feature = "admin")]
    AdminEntry(usize),
    /// plan T14 part A (`super::vault`): the vault view of a UA row (`View`), and the view's own forms
    #[cfg(feature = "pqvault")]
    Vault(super::vault::VaultOp),
    /// plan T14 part C (`super::topics`): the public topics view of a UA row (`View`), and the view's lists and writes
    #[cfg(feature = "pqchat")]
    Topics(super::topics::TopicOp),
    /// plan T14 part B1 (`super::chat`): the chat view of a UA row (`View`), and the view's own forms and actions
    #[cfg(feature = "pqchat")]
    Chat(super::chat::ChatOp),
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
// plan T8's
#[cfg(any(feature = "zether", feature = "pqz"))]
const VALID_BLOCK: &str = "until block";
#[cfg(feature = "pqz")]
const KEY_VERSION: &str = "key version";
#[cfg(any(feature = "zether", feature = "pqz"))]
const UA_ROLLED: &str = "ua";
#[cfg(any(feature = "zether", feature = "pqz"))]
const ENTRIES: &str = "n";
#[cfg(feature = "zether")]
const PENDING: &str = "pending";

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
            #[cfg(feature = "zether")]
            Op::Zether | Op::ZetherBalance => return None,
            #[cfg(feature = "pqz")]
            Op::Pqz | Op::PqzBalance => return None,
            #[cfg(feature = "dex")]
            Op::Dex | Op::DexTrade => return None,
            // the admin rows are named by struct (`super::admin::offered_names`)
            Op::Admin => return None,
            #[cfg(feature = "admin")]
            Op::AdminEntry(_) => return None,
            // a vault write is the app contract's call (`AppCore::prepare_app_call`), no entry row
            #[cfg(feature = "pqvault")]
            Op::Vault(_) => return None,
            // a topic write is the instance's call (`AppCore::prepare_app_call`) carrying a signed record, no entry row
            #[cfg(feature = "pqchat")]
            Op::Topics(_) => return None,
            #[cfg(feature = "pqchat")]
            Op::Chat(_) => return None,
            // the SDK's choice by the order's `from`: `CancelUAOrder` (a 32-byte id) or `CancelDexOrder` (an address)
            #[cfg(feature = "dex")]
            Op::DexCancel => ("CancelUAOrder", "mtxCancelOrder"),
            #[cfg(feature = "dex")]
            Op::DexWrapOrder => ("UAWrapOrder", "mtxWrapOrder"),
            #[cfg(feature = "dex")]
            Op::DexCancelWrap => ("CancelUAWrapOrder", "mtxCancelOrder"),
            #[cfg(feature = "zether")]
            Op::ZetherShield => ("UAShield", "mtxShield"),
            #[cfg(feature = "zether")]
            Op::ZetherTransfer => ("UAZetherTransferSingle", "mtxConfidentialTransferSingle"),
            #[cfg(feature = "zether")]
            Op::ZetherUnshield => ("UAZetherUnshield", "mtxUnshield"),
            #[cfg(feature = "zether")]
            Op::ZetherRollOver => ("UARollOver", "mtxRollOver"),
            #[cfg(feature = "pqz")]
            Op::PqzShield => ("UAShield", "mtxShield"),
            #[cfg(feature = "pqz")]
            Op::PqzTransfer => ("UAPqzTransferSingle", "mtxConfidentialTransferSingle"),
            #[cfg(feature = "pqz")]
            Op::PqzUnshield => ("UAPqzUnshield", "mtxUnshield"),
            #[cfg(feature = "pqz")]
            Op::PqzRollOver => ("UAPqzRollOver", "mtxRollOver"),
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
            #[cfg(feature = "zether")]
            Op::Zether => "Zether: balances and operations (confidential)",
            #[cfg(feature = "zether")]
            Op::ZetherShield => "Zether: shield (UAShield)",
            #[cfg(feature = "zether")]
            Op::ZetherTransfer => "Zether: transfer (UAZetherTransferSingle)",
            #[cfg(feature = "zether")]
            Op::ZetherUnshield => "Zether: unshield (UAZetherUnshield)",
            #[cfg(feature = "zether")]
            Op::ZetherRollOver => "Zether: roll over (UARollOver)",
            #[cfg(feature = "zether")]
            Op::ZetherBalance => "Zether: read the balance (decrypted for you only)",
            #[cfg(feature = "pqz")]
            Op::Pqz => "PQZ: balances and operations (confidential)",
            #[cfg(feature = "pqz")]
            Op::PqzShield => "PQZ: shield (UAShield)",
            #[cfg(feature = "pqz")]
            Op::PqzTransfer => "PQZ: transfer (UAPqzTransferSingle)",
            #[cfg(feature = "pqz")]
            Op::PqzUnshield => "PQZ: unshield (UAPqzUnshield)",
            #[cfg(feature = "pqz")]
            Op::PqzRollOver => "PQZ: roll over (UAPqzRollOver)",
            #[cfg(feature = "pqz")]
            Op::PqzBalance => "PQZ: read the balance (decrypted for you only)",
            #[cfg(feature = "dex")]
            Op::Dex => "DEX: markets, depth, trades and your orders",
            #[cfg(feature = "dex")]
            Op::DexTrade => "DEX: a trade order (UATradeOrder or DexOrder)",
            #[cfg(feature = "dex")]
            Op::DexCancel => "DEX: cancel one order (CancelUAOrder or CancelDexOrder)",
            #[cfg(feature = "dex")]
            Op::DexWrapOrder => "DEX: a wrap order (UAWrapOrder)",
            #[cfg(feature = "dex")]
            Op::DexCancelWrap => "DEX: cancel one wrap order (CancelUAWrapOrder)",
            Op::Admin => "Admin: the GovernanceRouter's entries",
            #[cfg(feature = "admin")]
            Op::AdminEntry(i) => super::admin::ENTRIES.get(i).map_or("", |e| e.name),
            #[cfg(feature = "pqvault")]
            Op::Vault(v) => v.title(),
            #[cfg(feature = "pqchat")]
            Op::Topics(t) => t.title(),
            #[cfg(feature = "pqchat")]
            Op::Chat(c) => c.title(),
        }
    }

    /// The form's fields, in order.
    pub fn fields(self) -> Vec<&'static str> {
        #[cfg(feature = "admin")]
        if let Op::AdminEntry(i) = self {
            return super::admin::fields(i);
        }
        let (head, envelope): (&[&'static str], bool) = match self {
            Op::Register => (&[PQZ, KEM, PAYER], false),
            Op::NativeSend => (&[TO, VALUE], false),
            Op::Burn => (&[TOKEN, AMOUNT, LANE], true),
            Op::Wrap => (&[TOKEN, AMOUNT, FEE_ON_TOP, LANE], true),
            Op::WrapLeg | Op::AddReserve => (&[TOKEN, UNDERLYING, AMOUNT, FEE_ON_TOP, LANE], true),
            Op::Unwrap => (&[TOKEN, WRAPPED, RECEIVER, MIN_OUT, LANE], true),
            Op::UnwrapLeg => (&[TOKEN, UNDERLYING, WRAPPED, RECEIVER, MIN_OUT, LANE], true),
            Op::WrapToUa => (&[TOKEN, UNDERLYING, AMOUNT, FEE_ON_TOP, TO, LANE], true),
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
            #[cfg(feature = "zether")]
            Op::Zether => (&[], false),
            #[cfg(feature = "zether")]
            Op::ZetherShield => (&[TOKEN, TO, AMOUNT, LANE], true),
            #[cfg(feature = "zether")]
            Op::ZetherTransfer => (&[TOKEN, TO, AMOUNT, LANE, VALID_BLOCK], true),
            #[cfg(feature = "zether")]
            Op::ZetherUnshield => (&[TOKEN, RECEIVER, AMOUNT, LANE, VALID_BLOCK], true),
            #[cfg(feature = "zether")]
            Op::ZetherRollOver => (&[TOKEN, UA_ROLLED, ENTRIES, LANE], true),
            #[cfg(feature = "zether")]
            Op::ZetherBalance => (&[TOKEN, PENDING], false),
            #[cfg(feature = "pqz")]
            Op::Pqz => (&[], false),
            #[cfg(feature = "pqz")]
            Op::PqzShield => (&[TOKEN, TO, AMOUNT, LANE], true),
            #[cfg(feature = "pqz")]
            Op::PqzTransfer => (&[TOKEN, KEY_VERSION, TO, AMOUNT, LANE, VALID_BLOCK], true),
            #[cfg(feature = "pqz")]
            Op::PqzUnshield => (
                &[TOKEN, KEY_VERSION, RECEIVER, AMOUNT, LANE, VALID_BLOCK],
                true,
            ),
            #[cfg(feature = "pqz")]
            Op::PqzRollOver => (&[TOKEN, UA_ROLLED, KEY_VERSION, ENTRIES, LANE], true),
            #[cfg(feature = "pqz")]
            Op::PqzBalance => (&[TOKEN, KEY_VERSION], false),
            #[cfg(feature = "dex")]
            Op::Dex => (&[], false),
            #[cfg(feature = "dex")]
            Op::DexTrade => (&super::dex::TRADE, false),
            #[cfg(feature = "dex")]
            Op::DexCancel => (&super::dex::CANCEL, false),
            #[cfg(feature = "dex")]
            Op::DexWrapOrder => (&super::dex::WRAP, false),
            #[cfg(feature = "dex")]
            Op::DexCancelWrap => (&super::dex::CANCEL_WRAP, false),
            Op::Admin => (&[], false),
            #[cfg(feature = "admin")]
            Op::AdminEntry(_) => (&[], false),
            // the vault view builds its forms (`super::vault::VaultOp::fields`: secret fields among them)
            #[cfg(feature = "pqvault")]
            Op::Vault(_) => (&[], false),
            // the topics view builds its forms (`super::topics::TopicOp::fields`)
            #[cfg(feature = "pqchat")]
            Op::Topics(_) => (&[], false),
            #[cfg(feature = "pqchat")]
            Op::Chat(_) => (&[], false),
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
            // plan T8: the confidential families' holder is a UA key (its seed and account give the Zether key)
            #[cfg(any(feature = "zether", feature = "pqz"))]
            _ if super::confidential::Family::of(self).is_some() => matches!(k, KeyRef::Ua { .. }),
            // plan T14 part A: the vaults of a UA row (P1, CLI-PQV-0006, is pqvault-core's: a classical-rooted seed set is
            // refused by code at the view's first read); the view's own forms are not on the row's list
            #[cfg(feature = "pqvault")]
            Op::Vault(v) => v == super::vault::VaultOp::View && matches!(k, KeyRef::Ua { .. }),
            // plan T14 part C: the topics of a UA row (the author of every record); the view's own forms are not on the list
            #[cfg(feature = "pqchat")]
            Op::Topics(t) => t == super::topics::TopicOp::View && matches!(k, KeyRef::Ua { .. }),
            // plan T14 part B1: the chat of a UA row (its PqChat sessions' author; the Matrix client's store key's seed)
            #[cfg(feature = "pqchat")]
            Op::Chat(c) => c == super::chat::ChatOp::View && matches!(k, KeyRef::Ua { .. }),
            _ => true,
        }
    }
}

/// The operations the row `r` offers, in order: the accounts list's, then each confidential family's view (plan T8).
pub fn offered(r: &AccountInfo) -> Vec<Op> {
    let all = Op::ALL.into_iter();
    #[cfg(any(feature = "zether", feature = "pqz"))]
    let all = all.chain(super::confidential::Family::ALL.iter().map(|f| f.entry()));
    #[cfg(feature = "dex")]
    let all = all.chain([Op::Dex]);
    #[cfg(feature = "admin")]
    let all = all.chain([Op::Admin]);
    #[cfg(feature = "pqvault")]
    let all = all.chain([Op::Vault(super::vault::VaultOp::View)]);
    #[cfg(feature = "pqchat")]
    let all = all.chain([Op::Topics(super::topics::TopicOp::View)]);
    #[cfg(feature = "pqchat")]
    let all = all.chain([Op::Chat(super::chat::ChatOp::View)]);
    all.filter(|o| o.offered_for(r)).collect()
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
                _ if wide(op, n) => 16 * 1024,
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

/// Whether `op`'s field `n` holds a struct, a list or an unsigned argument (an admin form's `j`, `xj`, `v`, `x` class: a
/// creation's whole config), held to 16 KiB as a payer key is.
fn wide(op: Op, n: &str) -> bool {
    #[cfg(feature = "admin")]
    if let Op::AdminEntry(i) = op {
        return super::admin::ENTRIES.get(i).is_some_and(|e| {
            e.fields
                .iter()
                .any(|(f, k)| super::admin::label(f) == n && matches!(*k, "j" | "xj" | "v" | "x"))
        });
    }
    let _ = (op, n);
    false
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
                // the SDK's default (each pool's payment KEM key published), for the pools this build has
                payment_kem: PaymentKemAttrs {
                    zether_pool: cfg!(feature = "zether-anon"),
                    pqz_pool: cfg!(feature = "pqz"),
                },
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
    #[cfg(any(feature = "zether", feature = "pqz"))]
    if let Some(r) = confidential(op, f, ctx) {
        return r;
    }
    #[cfg(feature = "dex")]
    if let Some(r) = super::dex::request(op, f, ctx) {
        return r;
    }
    #[cfg(feature = "admin")]
    if let Op::AdminEntry(i) = op {
        return super::admin::request(i, f, ctx);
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
        #[cfg(feature = "zether")]
        Op::Zether
        | Op::ZetherShield
        | Op::ZetherTransfer
        | Op::ZetherUnshield
        | Op::ZetherRollOver
        | Op::ZetherBalance => return Err(EMPTY),
        #[cfg(feature = "pqz")]
        Op::Pqz
        | Op::PqzShield
        | Op::PqzTransfer
        | Op::PqzUnshield
        | Op::PqzRollOver
        | Op::PqzBalance => return Err(EMPTY),
        #[cfg(feature = "dex")]
        Op::Dex | Op::DexTrade | Op::DexCancel | Op::DexWrapOrder | Op::DexCancelWrap => {
            return Err(EMPTY)
        }
        Op::Admin => return Err(EMPTY),
        #[cfg(feature = "admin")]
        Op::AdminEntry(_) => return Err(EMPTY),
        #[cfg(feature = "pqvault")]
        Op::Vault(_) => return Err(EMPTY),
        #[cfg(feature = "pqchat")]
        Op::Topics(_) => return Err(EMPTY),
        #[cfg(feature = "pqchat")]
        Op::Chat(_) => return Err(EMPTY),
        Op::Burn => plain!(Burn, Burn, TOKEN { amount: s(AMOUNT)? }),
        Op::Wrap => plain!(
            Wrap,
            Wrap,
            TOKEN {
                amount: s(AMOUNT)?,
                underlying_fee_on_top: yes_no(f, FEE_ON_TOP)?
            }
        ),
        Op::WrapLeg => plain!(
            WrapLeg,
            WrapLeg,
            TOKEN {
                underlying: s(UNDERLYING)?,
                amount: s(AMOUNT)?,
                underlying_fee_on_top: yes_no(f, FEE_ON_TOP)?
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
                amount: s(AMOUNT)?,
                underlying_fee_on_top: yes_no(f, FEE_ON_TOP)?
            }
        ),
        Op::WrapToUa => plain!(
            WrapToUa,
            WrapToUa,
            TOKEN {
                underlying: s(UNDERLYING)?,
                amount: s(AMOUNT)?,
                underlying_fee_on_top: yes_no(f, FEE_ON_TOP)?,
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
            // the fee as typed, 0 included (CLI-TUI-0009)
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
        // CLI-TUI-0008 (8): a named call only; `ExecuteCall::Opaque` is never built here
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

/// A confidential family's request (plan T8), as typed; `None`: not one. The plaintext amount and recipient go to the SDK as
/// named fields; the SDK reads the words, makes the proof and lists them on the review (`Source::Request` where the signed
/// struct holds them encrypted).
#[cfg(any(feature = "zether", feature = "pqz"))]
fn confidential(op: Op, f: &Form, ctx: &Ctx) -> Option<Result<(Req, SubmitPath), &'static str>> {
    use scaas_sdk::confidential as c;
    super::confidential::Family::of(op)?;
    let (signer, chain) = (ctx.signer.clone(), ctx.chain.clone());
    let s = |n: &str| needed(f, n);
    // the Zether key is the holder's seed and account (`m/12381/60/<account>/7`)
    #[cfg(feature = "zether")]
    let holder: Result<(String, u32), &'static str> = match &signer {
        KeyRef::Ua { seed, account, .. } => Ok((seed.clone(), *account)),
        _ => Err(EMPTY),
    };
    Some((|| {
        // a balance read is no operation: no path, nothing signed
        let read = SubmitPath::Gateway;
        let req = match op {
            #[cfg(feature = "zether")]
            Op::ZetherBalance => {
                let (seed, account) = holder.clone()?;
                return Ok((
                    Req::ZetherBalance(c::ZetherBalanceRequest {
                        seed,
                        account,
                        chain,
                        token: s(TOKEN)?,
                        pending: yes_no(f, PENDING)?,
                        table_bits: None,
                        bound_bits: None,
                    }),
                    read,
                ));
            }
            #[cfg(feature = "pqz")]
            Op::PqzBalance => {
                return Ok((
                    Req::PqzBalance(c::PqzBalanceRequest {
                        signer,
                        chain,
                        token: s(TOKEN)?,
                        key_version: number(f, KEY_VERSION)?,
                        // not asked for here: the SDK refuses by name where the holder's word is needed
                        accept_token_key_exposure: None,
                    }),
                    read,
                ));
            }
            #[cfg(feature = "zether")]
            Op::ZetherShield => Req::ZetherShield(c::ZetherShield {
                signer,
                chain,
                token: s(TOKEN)?,
                batch: s(LANE)?,
                to_ua: s(TO)?,
                amount: s(AMOUNT)?,
                envelope: envelope(f)?,
            }),
            #[cfg(feature = "zether")]
            Op::ZetherTransfer => {
                let (seed, account) = holder.clone()?;
                Req::ZetherTransfer(c::ZetherTransfer {
                    seed,
                    account,
                    chain,
                    token: s(TOKEN)?,
                    batch: s(LANE)?,
                    to_ua: s(TO)?,
                    amount: s(AMOUNT)?,
                    valid_until_block: number(f, VALID_BLOCK)?,
                    envelope: envelope(f)?,
                    table_bits: None,
                    bound_bits: None,
                    // the SDK's defaults: the token's mode decides, no check flag, a new payment (no form chooses one)
                    auditor: None,
                    auditor_of: None,
                    auditor_check: 0,
                    rebuilds: None,
                })
            }
            #[cfg(feature = "zether")]
            Op::ZetherUnshield => {
                let (seed, account) = holder.clone()?;
                Req::ZetherUnshield(c::ZetherUnshield {
                    seed,
                    account,
                    chain,
                    token: s(TOKEN)?,
                    batch: s(LANE)?,
                    recipient: s(RECEIVER)?,
                    amount: s(AMOUNT)?,
                    valid_until_block: number(f, VALID_BLOCK)?,
                    envelope: envelope(f)?,
                    table_bits: None,
                    bound_bits: None,
                    // no form of this call has one (SAU-0070)
                    second_auditor: None,
                })
            }
            #[cfg(feature = "zether")]
            Op::ZetherRollOver => Req::ZetherRollOver(c::ZetherRollOver {
                signer,
                chain,
                token: s(TOKEN)?,
                batch: s(LANE)?,
                ua: s(UA_ROLLED)?,
                n: s(ENTRIES)?,
                envelope: envelope(f)?,
            }),
            #[cfg(feature = "pqz")]
            Op::PqzShield => Req::PqzShield(c::PqzShield {
                signer,
                chain,
                token: s(TOKEN)?,
                batch: s(LANE)?,
                to_ua: s(TO)?,
                amount: s(AMOUNT)?,
                envelope: envelope(f)?,
            }),
            #[cfg(feature = "pqz")]
            Op::PqzTransfer => Req::PqzTransfer(c::PqzTransfer {
                signer,
                chain,
                token: s(TOKEN)?,
                batch: s(LANE)?,
                key_version: number(f, KEY_VERSION)?,
                to_ua: s(TO)?,
                amount: s(AMOUNT)?,
                valid_until_block: number(f, VALID_BLOCK)?,
                envelope: envelope(f)?,
                rebuilds: None,
                // not asked for here: the SDK refuses by name where the holder's word is needed
                accept_token_key_exposure: None,
            }),
            #[cfg(feature = "pqz")]
            Op::PqzUnshield => Req::PqzUnshield(c::PqzUnshield {
                signer,
                chain,
                token: s(TOKEN)?,
                batch: s(LANE)?,
                key_version: number(f, KEY_VERSION)?,
                recipient: s(RECEIVER)?,
                amount: s(AMOUNT)?,
                valid_until_block: number(f, VALID_BLOCK)?,
                envelope: envelope(f)?,
                // not asked for here: the SDK refuses by name where the holder's word is needed
                accept_token_key_exposure: None,
            }),
            #[cfg(feature = "pqz")]
            Op::PqzRollOver => Req::PqzRollOver(c::PqzAccountOp {
                signer,
                chain,
                token: s(TOKEN)?,
                batch: s(LANE)?,
                ua: s(UA_ROLLED)?,
                key_version: number(f, KEY_VERSION)?,
                value: s(ENTRIES)?,
                envelope: envelope(f)?,
            }),
            // a view's entry has no form
            _ => return Err(EMPTY),
        };
        Ok((req, path(f, ctx)?))
    })())
}
