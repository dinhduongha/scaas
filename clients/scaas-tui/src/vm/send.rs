// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The send and pay forms (spec §5.5; CLI-TUI-0002, CLI-TUI-0009): one text field per named field of the SDK's request, `Transfer`
//! (the transfer on ids, `mtxExecuteTransfer`) and `Pay` (`mtxPay` with its `PayMeta`), read here into the request as typed.
//! The signer is the account row the form opened on; a fee may be 0 and is never filled by the TUI; the path is `auto` (the
//! default), `gateway` or `self-relay` with a payer, a native EVM account of the same seed. UNAUDITED.

use super::seeds::{Form, Kind};
use crate::input::secret::Field;
use scaas_sdk::account::{AccountInfo, Register, SmartCall, SmartOp, SubjectKeyArgs};
use scaas_sdk::op::{KeyRef, SubmitPath};
use scaas_sdk::wallet::{self as w, CancelNonce, Envelope, Pay, PayBody, PayMeta, Transfer};
use std::collections::BTreeMap;

/// The operations the TUI offers, by entry (review_complete_both_ways holds them to the SDK's entry list): this module's
/// (plan T5), then `super::ops`'s (plan T7; each its `Op::row`).
pub const OFFERED: [(&str, &str); 27] = [
    ("UAMetaTransfer", "mtxExecuteTransfer"),
    ("UAMetaTransfer", "mtxPay"),
    ("UACancelNonce", "mtxCancelNonce"),
    ("UABurn", "mtxBurn"),
    ("Wrap", "mtxWrap"),
    ("WrapLeg", "mtxWrapLeg"),
    ("UAUnwrap", "mtxUnwrap"),
    ("UAUnwrapLeg", "mtxUnwrapLeg"),
    ("AddReserve", "mtxAddReserve"),
    ("WrapToUA", "mtxWrapToUA"),
    ("UAUnwrapToUA", "mtxUnwrapToUA"),
    ("UAPayeeFee", "mtxPayWithPayeeFee"),
    ("UAPayWithTax", "mtxPayWithTax"),
    ("UARelayFee", "mtxRelayFee"),
    ("UASetMandate", "mtxSetMandate"),
    ("UASetPayee", "mtxSetPayee"),
    ("UARevokeMandate", "mtxRevokeMandate"),
    ("UADelegateRevoke", "mtxDelegateRevoke"),
    ("UAPayUnderMandate", "mtxPayUnderMandate"),
    ("UAExecute", "mtxExecute"),
    ("AddKey", "mtxAddKey"),
    ("RemoveKey", "mtxRemoveKey"),
    ("RotateKey", "mtxRotateKey"),
    ("SetGuardian", "mtxSetGuardian"),
    ("CancelRecovery", "mtxCancelRecovery"),
    ("CancelNonce", "mtxCancelNonce"),
    ("Execute", "mtxExecute"),
];

/// What the form acts for: the signer, its account row, the chain; the path read at the last Enter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ctx {
    pub signer: KeyRef,
    /// the account row's id text (drawn on the form)
    pub account: String,
    pub chain: String,
    /// the seed's native EVM accounts that may pay a self-relay: (address, key); its EVM imports open in this session join
    /// them once read ([`imported`], owner 2026-11-30)
    pub payers: Vec<(String, KeyRef)>,
    /// the seed's key-locked EVM imports not open in this session, by index: listed, never chosen, until unlocked
    pub locked: Vec<u32>,
    pub path: SubmitPath,
    /// the payer picker (CLI-TUI-0013): each payer's native balance on `chain` as read (wei, or the code of a failed read;
    /// absent while it is read)
    pub balances: BTreeMap<String, Result<String, &'static str>>,
    /// the balances were asked (once per form)
    pub asked: bool,
    /// the user chose the payer (an arrow or a key on its field): the default no longer moves it
    pub picked: bool,
    /// the `max_cost` of the last quote this form was reviewed with (a form its review returned to)
    pub max_cost: Option<String>,
}

/// The request read from a form.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub enum Req {
    Transfer(Transfer),
    Pay(Pay),
    /// the lane's cancel (`UACancelNonce`): a new operation on its own lane, reviewed like any other (CLI-TUI-0003)
    Cancel(CancelNonce),
    /// plan T7 (`super::ops`): the token kinds' entries
    Burn(w::Burn),
    Wrap(w::Wrap),
    WrapLeg(w::WrapLeg),
    Unwrap(w::Unwrap),
    UnwrapLeg(w::UnwrapLeg),
    AddReserve(w::AddReserve),
    WrapToUa(w::WrapToUa),
    UnwrapToUa(w::UnwrapToUa),
    PayeeFee(w::PayeeFee),
    PayWithTax(w::PayWithTax),
    RelayFee(w::RelayFee),
    /// the mandate wallet's
    SetMandate(w::SetMandate),
    SetPayee(w::SetPayee),
    RevokeMandate(w::RevokeMandate),
    DelegateRevoke(w::DelegateRevoke),
    PayUnderMandate(w::PayUnderMandate),
    Execute(w::Execute),
    /// a `SmartKeyAccount`'s, signed by one of its keys
    Smart(SmartOp, Smart),
    /// a UA key's registration, its writes self-relayed by the payer (a split one gives two)
    Register(Register),
    /// the EVM native send of a value (no calldata: CLI-TUI-0008 (8))
    Native(w::NativeSend),
    /// plan T8 (`super::confidential`): Zether's and PQZ's operations and balance reads (a read prepares nothing)
    #[cfg(feature = "zether")]
    ZetherShield(scaas_sdk::confidential::ZetherShield),
    #[cfg(feature = "zether")]
    ZetherTransfer(scaas_sdk::confidential::ZetherTransfer),
    #[cfg(feature = "zether")]
    ZetherUnshield(scaas_sdk::confidential::ZetherUnshield),
    #[cfg(feature = "zether")]
    ZetherRollOver(scaas_sdk::confidential::ZetherRollOver),
    #[cfg(feature = "zether")]
    ZetherBalance(scaas_sdk::confidential::ZetherBalanceRequest),
    #[cfg(feature = "pqz")]
    PqzShield(scaas_sdk::confidential::PqzShield),
    #[cfg(feature = "pqz")]
    PqzTransfer(scaas_sdk::confidential::PqzTransfer),
    #[cfg(feature = "pqz")]
    PqzUnshield(scaas_sdk::confidential::PqzUnshield),
    #[cfg(feature = "pqz")]
    PqzRollOver(scaas_sdk::confidential::PqzAccountOp),
    #[cfg(feature = "pqz")]
    PqzBalance(scaas_sdk::confidential::PqzBalanceRequest),
    /// plan T9 (`super::dex`): a trade order (signed and placed at the venue after its review, no quote), the cancel of one
    /// order, a wrap order and its cancel (operations)
    #[cfg(feature = "dex")]
    Trade(scaas_sdk::dex::TradeOrder),
    #[cfg(feature = "dex")]
    CancelOrder(scaas_sdk::dex::CancelOrder),
    #[cfg(feature = "dex")]
    WrapOrder(scaas_sdk::dex::WrapOrder),
    #[cfg(feature = "dex")]
    CancelWrap(scaas_sdk::dex::CancelWrapOrder),
    /// plan T10 (`super::admin`): the router entry `ENTRIES[entry]`, its SDK struct as named-field JSON
    #[cfg(feature = "admin")]
    Admin {
        entry: usize,
        value: serde_json::Value,
    },
}

/// What a `SmartKeyAccount` entry takes beside its [`SmartOp`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub enum Smart {
    AddKey(SubjectKeyArgs),
    /// the index of the key removed
    RemoveKey(String),
    RotateKey(String, SubjectKeyArgs),
    SetGuardian(String),
    CancelRecovery,
    /// the lane whose nonce it spends
    CancelNonce(String),
    /// a decoded call only (spec §13.2)
    Execute(SmartCall),
    /// the guardian's `Execute` of `initiateRecovery(key)` on the account it guards
    InitiateRecovery(String, SubjectKeyArgs),
}

impl Req {
    /// The CLI-style name of its prepare command.
    pub fn cli(&self) -> &'static str {
        match self {
            Req::Transfer(_) => "wallet prepare-transfer",
            Req::Pay(_) => "wallet prepare-pay",
            Req::Cancel(_) => "wallet prepare-cancel-nonce",
            Req::Burn(_) => "wallet prepare-burn",
            Req::Wrap(_) => "wallet prepare-wrap",
            Req::WrapLeg(_) => "wallet prepare-wrap-leg",
            Req::Unwrap(_) => "wallet prepare-unwrap",
            Req::UnwrapLeg(_) => "wallet prepare-unwrap-leg",
            Req::AddReserve(_) => "wallet prepare-add-reserve",
            Req::WrapToUa(_) => "wallet prepare-wrap-to-ua",
            Req::UnwrapToUa(_) => "wallet prepare-unwrap-to-ua",
            Req::PayeeFee(_) => "wallet prepare-payee-fee",
            Req::PayWithTax(_) => "wallet prepare-pay-with-tax",
            Req::RelayFee(_) => "wallet prepare-relay-fee",
            Req::SetMandate(_) => "wallet prepare-set-mandate",
            Req::SetPayee(_) => "wallet prepare-set-payee",
            Req::RevokeMandate(_) => "wallet prepare-revoke-mandate",
            Req::DelegateRevoke(_) => "wallet prepare-delegate-revoke",
            Req::PayUnderMandate(_) => "wallet prepare-pay-under-mandate",
            Req::Execute(_) => "wallet prepare-execute",
            Req::Smart(_, s) => match s {
                Smart::AddKey(_) => "account prepare-smart-add-key",
                Smart::RemoveKey(_) => "account prepare-smart-remove-key",
                Smart::RotateKey(..) => "account prepare-smart-rotate-key",
                Smart::SetGuardian(_) => "account prepare-smart-set-guardian",
                Smart::CancelRecovery => "account prepare-smart-cancel-recovery",
                Smart::CancelNonce(_) => "account prepare-smart-cancel-nonce",
                Smart::Execute(_) => "account prepare-smart-execute",
                Smart::InitiateRecovery(..) => "account prepare-initiate-recovery",
            },
            Req::Register(_) => "account review-register",
            Req::Native(_) => "wallet prepare-native-send",
            #[cfg(feature = "zether")]
            Req::ZetherShield(_) => "confidential prepare-zether-shield",
            #[cfg(feature = "zether")]
            Req::ZetherTransfer(_) => "confidential prepare-zether-transfer",
            #[cfg(feature = "zether")]
            Req::ZetherUnshield(_) => "confidential prepare-zether-unshield",
            #[cfg(feature = "zether")]
            Req::ZetherRollOver(_) => "confidential prepare-zether-roll-over",
            #[cfg(feature = "zether")]
            Req::ZetherBalance(_) => "confidential zether-balance",
            #[cfg(feature = "pqz")]
            Req::PqzShield(_) => "confidential prepare-pqz-shield",
            #[cfg(feature = "pqz")]
            Req::PqzTransfer(_) => "confidential prepare-pqz-transfer",
            #[cfg(feature = "pqz")]
            Req::PqzUnshield(_) => "confidential prepare-pqz-unshield",
            #[cfg(feature = "pqz")]
            Req::PqzRollOver(_) => "confidential prepare-pqz-roll-over",
            #[cfg(feature = "pqz")]
            Req::PqzBalance(_) => "confidential pqz-balance",
            #[cfg(feature = "dex")]
            Req::Trade(_) => "dex prepare-trade-order",
            #[cfg(feature = "dex")]
            Req::CancelOrder(_) => "dex prepare-cancel-order",
            #[cfg(feature = "dex")]
            Req::WrapOrder(_) => "dex prepare-wrap-order",
            #[cfg(feature = "dex")]
            Req::CancelWrap(_) => "dex prepare-cancel-wrap-order",
            #[cfg(feature = "admin")]
            Req::Admin { entry, .. } => {
                super::admin::ENTRIES.get(*entry).map_or("admin", |e| e.cli)
            }
        }
    }

    /// A resend prepares the same request again for its new quote: an operation's only (a registry write's or a native
    /// send's row is not resent from here).
    pub fn resendable(&self) -> bool {
        #[cfg(feature = "dex")]
        if matches!(self, Req::Trade(_)) {
            return false;
        }
        !matches!(self, Req::Register(_) | Req::Native(_)) && !self.read()
    }

    /// A balance read (plan T8): no operation, nothing signed.
    pub fn read(&self) -> bool {
        match self {
            #[cfg(feature = "zether")]
            Req::ZetherBalance(_) => true,
            #[cfg(feature = "pqz")]
            Req::PqzBalance(_) => true,
            _ => false,
        }
    }
}

pub(crate) const TOKEN: &str = "token";
/// the cancel's fields: the token (or mandate wallet) and the lane whose nonce it spends
pub const CONTRACT: &str = "contract";
pub const CANCELLED: &str = "lane to cancel";
pub(crate) const TO: &str = "to";
pub(crate) const VALUE: &str = "value";
pub const LANE: &str = "lane";
pub(crate) const PAY_NO: &str = "pay number";
pub(crate) const SAVE: &str = "save";
pub(crate) const NOTE: &str = "note";
pub(crate) const VALID: &str = "valid until";
pub(crate) const MODE: &str = "fee mode";
pub(crate) const FEE: &str = "fee";
pub(crate) const RELAYER: &str = "relayer";
pub(crate) const RECIPIENT: &str = "fee recipient";
pub(crate) const PATH: &str = "path";
pub(crate) const PAYER: &str = "payer";

/// The form's notes.
pub const EMPTY: &str =
    "a needed field is empty or not of its kind (never needed: pay number, note; elsewhere the form says)";
pub const NUMBER: &str =
    "a number field is not a whole number (valid until is in unix seconds; fee mode a digit)";
pub const YES_NO: &str = "save: yes or no";
pub const PATH_WORDS: &str = "path: empty or auto (the default), gateway, or self-relay";
pub const PAYER_NOTE: &str = "payer: the address of a native EVM account of this seed";

/// The key an account row signs with; `None`: it signs nothing (a watch row, an unverified row, a network other than EVM).
pub fn key_ref(i: &AccountInfo) -> Option<KeyRef> {
    if !i.verified {
        return None;
    }
    match i.shape.as_str() {
        "ua" => Some(KeyRef::Ua {
            seed: i.seed.clone(),
            kind: i.kind?,
            account: i.account?,
            index: i.index?,
        }),
        "native" if i.network.as_deref() == Some("evm") => Some(KeyRef::Native {
            seed: i.seed.clone(),
            network: "evm".into(),
            index: i.index?,
        }),
        "key" => Some(KeyRef::Key {
            seed: i.seed.clone(),
            id: i.id.clone(),
        }),
        _ => None,
    }
}

/// The form of `kind` (`Transfer` or `Pay`) for the row `row` on `chain`; `rows`: every account row (the payers are the seed's
/// native EVM rows). `None`: the row signs nothing.
pub fn form(kind: Kind, row: &AccountInfo, chain: &str, rows: &[AccountInfo]) -> Option<Form> {
    let signer = key_ref(row)?;
    let payers = rows
        .iter()
        .filter(|r| r.seed == row.seed && r.shape == "native")
        .filter_map(|r| key_ref(r).map(|k| (r.id_text.clone(), k)))
        .filter(|(_, k)| matches!(k, KeyRef::Native { .. }))
        .collect();
    let names: &[&'static str] = match kind {
        Kind::Transfer => &[
            TOKEN, TO, VALUE, LANE, VALID, MODE, FEE, RELAYER, RECIPIENT, PATH, PAYER,
        ],
        Kind::Pay => &[
            TOKEN, TO, VALUE, PAY_NO, SAVE, NOTE, VALID, MODE, FEE, RELAYER, RECIPIENT, PATH, PAYER,
        ],
        Kind::Cancel => &[
            CONTRACT, CANCELLED, LANE, VALID, MODE, FEE, RELAYER, RECIPIENT, PATH, PAYER,
        ],
        // plan T7: `super::ops::form` sets its fields
        Kind::Op(_) => &[],
        _ => return None,
    };
    let fields: Vec<Field> = names
        .iter()
        .map(|n| Field::text(n, if *n == NOTE { 1024 } else { 128 }))
        .collect();
    let ctx = Ctx {
        signer,
        account: row.id_text.clone(),
        chain: chain.into(),
        payers,
        path: SubmitPath::Auto { payer: None },
        balances: BTreeMap::new(),
        asked: false,
        picked: false,
        locked: vec![],
        max_cost: None,
    };
    Some(Form::with_op(kind, &row.seed, fields, ctx))
}

/// Whether the form offers the payer picker: a payer field and payers of its seed.
pub fn picks(f: &Form) -> bool {
    f.op.as_ref().is_some_and(|c| !c.payers.is_empty()) && f.fields.iter().any(|x| x.name == PAYER)
}

/// Whether the focused field is the picker's payer field (`←` / `→` pick there).
pub fn on_payer(f: &Form) -> bool {
    picks(f) && f.fields.get(f.focus).is_some_and(|x| x.name == PAYER)
}

/// Whether the decimal `a` is below the decimal `b` (wei, any length); `false` when either is not a number.
pub fn below(a: &str, b: &str) -> bool {
    fn n(s: &str) -> Option<&str> {
        (!s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())).then(|| s.trim_start_matches('0'))
    }
    match (n(a), n(b)) {
        (Some(a), Some(b)) => (a.len(), a) < (b.len(), b),
        _ => false,
    }
}

/// A payer's native balance on `chain` read for the open form: kept; unless the user picked, the payer field set to the
/// first payer (in the list's order) whose balance is above 0.
pub fn payer_balance(f: &mut Form, id: &str, chain: &str, r: Result<String, &'static str>) {
    if !picks(f) {
        return;
    }
    let Some(c) = f.op.as_deref_mut() else {
        return;
    };
    if c.chain != chain || !c.payers.iter().any(|(a, _)| a == id) {
        return;
    }
    c.balances.insert(id.into(), r);
    if c.picked {
        return;
    }
    let first = c
        .payers
        .iter()
        .map(|(a, _)| a)
        .find(|a| matches!(c.balances.get(a.as_str()), Some(Ok(b)) if below("0", b)));
    if let Some(a) = first.cloned() {
        set(f, PAYER, &a);
    }
}

/// The seed's imports read for the open form `f` of `seed` (owner 2026-11-30, CLI-TUI-0013): each EVM import open in this
/// session joins the payers (after the derived ones, by its address), each key-locked one not open is listed by its index
/// and never chosen; another network's are not payers. The addresses whose balances are now to be read.
pub fn imported(f: &mut Form, seed: &str, rows: &[scaas_sdk::vault::ImportedRow]) -> Vec<String> {
    if f.seed.as_deref() != Some(seed) {
        return vec![];
    }
    let Some(c) = f.op.as_deref_mut() else {
        return vec![];
    };
    let mut new = vec![];
    for r in rows.iter().filter(|r| r.network == "evm") {
        match (&r.address, r.locked) {
            (Some(a), false) if !c.payers.iter().any(|(x, _)| x.eq_ignore_ascii_case(a)) => {
                c.payers.push((
                    a.clone(),
                    KeyRef::Imported {
                        seed: seed.into(),
                        network: r.network.clone(),
                        index: r.index,
                    },
                ));
                new.push(a.clone());
            }
            (_, true) if !c.locked.contains(&r.index) => c.locked.push(r.index),
            _ => {}
        }
    }
    new
}

/// `←` (`by` -1) or `→` (+1) on the payer field: the previous or next payer, the user's choice from then on.
pub fn pick(f: &mut Form, by: isize) {
    let Some(c) = f.op.as_deref() else {
        return;
    };
    let n = c.payers.len();
    if n == 0 {
        return;
    }
    let now = text(f, PAYER);
    let i = match c
        .payers
        .iter()
        .position(|(a, _)| a.eq_ignore_ascii_case(now))
    {
        Some(i) => (i + n).saturating_add_signed(by) % n,
        None if by < 0 => n - 1,
        None => 0,
    };
    let Some(a) = c.payers.get(i).map(|(a, _)| a.clone()) else {
        return;
    };
    set(f, PAYER, &a);
    touched(f);
}

/// A key on the focused field: on the payer field, the payer is the user's choice from then on.
pub fn touched(f: &mut Form) {
    if f.fields.get(f.focus).is_some_and(|x| x.name == PAYER) {
        if let Some(c) = f.op.as_deref_mut() {
            c.picked = true;
        }
    }
}

/// A form's field `name` set to `value` (a cancel's contract and lane, from the operation's row).
pub fn set(f: &mut Form, name: &str, value: &str) {
    fill(f, name, value.as_bytes());
}

/// A form's field `name` given a stored value, whole or not at all ([`crate::input::secret::Field::fill`]).
pub fn fill(f: &mut Form, name: &str, value: &[u8]) {
    if let Some(x) = f.fields.iter_mut().find(|x| x.name == name) {
        x.fill(value);
    }
}

/// A field's text: trimmed, but the note, which is signed as typed.
pub(crate) fn text<'a>(f: &'a Form, name: &str) -> &'a str {
    let t = f
        .fields
        .iter()
        .find(|x| x.name == name)
        .map_or("", |x| x.text_value());
    if name == NOTE {
        t
    } else {
        t.trim()
    }
}

pub(crate) fn needed(f: &Form, name: &str) -> Result<String, &'static str> {
    let t = text(f, name);
    if t.is_empty() {
        return Err(EMPTY);
    }
    Ok(t.to_string())
}

pub(crate) fn optional(f: &Form, name: &str) -> Option<String> {
    Some(text(f, name).to_string()).filter(|t| !t.is_empty())
}

/// The payer a form names (a native EVM account of its seed), if any.
pub(crate) fn payer(f: &Form, ctx: &Ctx) -> Result<Option<KeyRef>, &'static str> {
    Ok(match optional(f, PAYER) {
        None => None,
        Some(a) => Some(
            ctx.payers
                .iter()
                .find(|(addr, _)| addr.eq_ignore_ascii_case(&a))
                .map(|(_, k)| k.clone())
                .ok_or(PAYER_NOTE)?,
        ),
    })
}

/// The path a form names: empty or `auto` (the default; spec §5.5, the path is not signed), `gateway`, `self-relay`.
pub(crate) fn path(f: &Form, ctx: &Ctx) -> Result<SubmitPath, &'static str> {
    let payer = payer(f, ctx)?;
    Ok(match text(f, PATH) {
        // spec §5.5: `Auto` by default (the path is not signed)
        "" | "auto" => SubmitPath::Auto { payer },
        "gateway" => SubmitPath::Gateway,
        "self-relay" => SubmitPath::SelfRelay {
            payer: payer.ok_or(PAYER_NOTE)?,
        },
        _ => return Err(PATH_WORDS),
    })
}

/// The envelope's terms as typed.
pub(crate) fn envelope(f: &Form) -> Result<Envelope, &'static str> {
    Ok(Envelope {
        valid_until: needed(f, VALID)?.parse().map_err(|_| NUMBER)?,
        mode: needed(f, MODE)?.parse().map_err(|_| NUMBER)?,
        relayer: optional(f, RELAYER),
        // CLI-TUI-0009, spec §5.5: the fee as typed, 0 included; never a default
        fee: needed(f, FEE)?,
        fee_recipient: optional(f, RECIPIENT),
    })
}

/// A yes / no field.
/// The client's own record that the underlying charges the sender a fee on top of the amount (PWR-0015): `yes` is refused by
/// the SDK before anything is built. The user's answer, never a value of the TUI's.
pub(crate) const FEE_ON_TOP: &str = "fee on top";

pub(crate) fn yes_no(f: &Form, name: &str) -> Result<bool, &'static str> {
    match needed(f, name)?.as_str() {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err(YES_NO),
    }
}

/// A pay's `PayMeta` from its pay number, save and note fields.
pub(crate) fn meta(f: &Form) -> Result<PayMeta, &'static str> {
    Ok(PayMeta {
        salt: None,
        pay_no: optional(f, PAY_NO),
        save: yes_no(f, SAVE)?,
        body: match optional(f, NOTE) {
            Some(note) => PayBody::Note { note },
            None => PayBody::None,
        },
    })
}

/// The request and the path of a send or pay form, as typed; a note when a field is missing or not of its type. The
/// account operations of plan T7 read theirs in [`super::ops::request`].
pub fn request(f: &Form) -> Result<(Req, SubmitPath), &'static str> {
    if let Kind::Op(op) = f.kind {
        return super::ops::request(op, f);
    }
    let ctx = f.op.as_deref().ok_or(EMPTY)?;
    let path = path(f, ctx)?;
    let envelope = envelope(f)?;
    let (signer, chain) = (ctx.signer.clone(), ctx.chain.clone());
    if f.kind == Kind::Cancel {
        let req = Req::Cancel(CancelNonce {
            signer,
            chain,
            contract: needed(f, CONTRACT)?,
            batch: needed(f, LANE)?,
            lane: needed(f, CANCELLED)?,
            envelope,
        });
        return Ok((req, path));
    }
    let (token, to, value) = (needed(f, TOKEN)?, needed(f, TO)?, needed(f, VALUE)?);
    let req = match f.kind {
        Kind::Transfer => Req::Transfer(Transfer {
            signer,
            chain,
            token,
            to,
            value,
            batch: needed(f, LANE)?,
            envelope,
        }),
        Kind::Pay => Req::Pay(Pay {
            signer,
            chain,
            token,
            to,
            value,
            meta: meta(f)?,
            envelope,
        }),
        _ => return Err(EMPTY),
    };
    Ok((req, path))
}
