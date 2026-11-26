// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The send and pay forms (spec §5.5; CLI-TUI-02, CLI-TUI-09): one text field per named field of the SDK's request, `Transfer`
//! (the transfer on ids, `mtxExecuteTransfer`) and `Pay` (`mtxPay` with its `PayMeta`), read here into the request as typed.
//! The signer is the account row the form opened on; a fee may be 0 and is never filled by the TUI; the path is `auto` (the
//! default), `gateway` or `self-relay` with a payer, a native EVM account of the same seed. UNAUDITED.

use super::seeds::{Form, Kind};
use crate::input::secret::Field;
use scaas_sdk::account::AccountInfo;
use scaas_sdk::op::{KeyRef, SubmitPath};
use scaas_sdk::wallet::{CancelNonce, Envelope, Pay, PayBody, PayMeta, Transfer};

/// The operations the TUI offers by this module, by entry (review_complete_both_ways holds them to the SDK's entry list).
pub const OFFERED: [(&str, &str); 3] = [
    ("UAMetaTransfer", "mtxExecuteTransfer"),
    ("UAMetaTransfer", "mtxPay"),
    ("UACancelNonce", "mtxCancelNonce"),
];

/// What the form acts for: the signer, its account row, the chain; the path read at the last Enter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ctx {
    pub signer: KeyRef,
    /// the account row's id text (drawn on the form)
    pub account: String,
    pub chain: String,
    /// the seed's native EVM accounts that may pay a self-relay: (address, key)
    pub payers: Vec<(String, KeyRef)>,
    pub path: SubmitPath,
}

/// The request read from a form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Req {
    Transfer(Transfer),
    Pay(Pay),
    /// the lane's cancel (`UACancelNonce`): a new operation on its own lane, reviewed like any other (CLI-TUI-03)
    Cancel(CancelNonce),
}

const TOKEN: &str = "token";
/// the cancel's fields: the token (or mandate wallet) and the lane whose nonce it spends
pub const CONTRACT: &str = "contract";
pub const CANCELLED: &str = "lane to cancel";
const TO: &str = "to";
const VALUE: &str = "value";
pub const LANE: &str = "lane";
const PAY_NO: &str = "pay number";
const SAVE: &str = "save";
const NOTE: &str = "note";
const VALID: &str = "valid until";
const MODE: &str = "fee mode";
const FEE: &str = "fee";
const RELAYER: &str = "relayer";
const RECIPIENT: &str = "fee recipient";
const PATH: &str = "path";
const PAYER: &str = "payer";

/// The form's notes.
pub const EMPTY: &str =
    "every field is needed but the pay number, note, relayer, fee recipient and payer";
pub const NUMBER: &str = "valid until (unix seconds) and fee mode are whole numbers";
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
    };
    Some(Form::with_op(kind, &row.seed, fields, ctx))
}

/// A form's field `name` set to `value` (a cancel's contract and lane, from the operation's row).
pub fn set(f: &mut Form, name: &str, value: &str) {
    if let Some(x) = f.fields.iter_mut().find(|x| x.name == name) {
        x.clear();
        value.chars().for_each(|c| {
            x.push(c);
        });
    }
}

/// A field's text: trimmed, but the note, which is signed as typed.
fn text<'a>(f: &'a Form, name: &str) -> &'a str {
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

fn needed(f: &Form, name: &str) -> Result<String, &'static str> {
    let t = text(f, name);
    if t.is_empty() {
        return Err(EMPTY);
    }
    Ok(t.to_string())
}

fn optional(f: &Form, name: &str) -> Option<String> {
    Some(text(f, name).to_string()).filter(|t| !t.is_empty())
}

/// The request and the path of a send or pay form, as typed; a note when a field is missing or not of its type.
pub fn request(f: &Form) -> Result<(Req, SubmitPath), &'static str> {
    let ctx = f.op.as_deref().ok_or(EMPTY)?;
    let payer = match optional(f, PAYER) {
        None => None,
        Some(a) => Some(
            ctx.payers
                .iter()
                .find(|(addr, _)| addr.eq_ignore_ascii_case(&a))
                .map(|(_, k)| k.clone())
                .ok_or(PAYER_NOTE)?,
        ),
    };
    let path = match text(f, PATH) {
        // spec §5.5: `Auto` by default (the path is not signed)
        "" | "auto" => SubmitPath::Auto { payer },
        "gateway" => SubmitPath::Gateway,
        "self-relay" => SubmitPath::SelfRelay {
            payer: payer.ok_or(PAYER_NOTE)?,
        },
        _ => return Err(PATH_WORDS),
    };
    let envelope = Envelope {
        valid_until: needed(f, VALID)?.parse().map_err(|_| NUMBER)?,
        mode: needed(f, MODE)?.parse().map_err(|_| NUMBER)?,
        relayer: optional(f, RELAYER),
        // CLI-TUI-09, spec §5.5: the fee as typed, 0 included; never a default
        fee: needed(f, FEE)?,
        fee_recipient: optional(f, RECIPIENT),
    };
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
            meta: PayMeta {
                salt: None,
                pay_no: optional(f, PAY_NO),
                save: match needed(f, SAVE)?.as_str() {
                    "yes" => true,
                    "no" => false,
                    _ => return Err(YES_NO),
                },
                body: match optional(f, NOTE) {
                    Some(note) => PayBody::Note { note },
                    None => PayBody::None,
                },
            },
            envelope,
        }),
        _ => return Err(EMPTY),
    };
    Ok((req, path))
}
