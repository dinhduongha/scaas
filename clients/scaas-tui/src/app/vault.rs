// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The App's vault view (plan T14 part A, spec §5.10; feature `pqvault`): a UA row's vaults, opened from its operations list
//! as T9's DEX. Every read, unlock and write is a command the Runner runs over `pqvault-core`; a write's prepared call goes
//! through the review and gate of spec §6 like any operation (`Msg::Prepared`). A secret field is revealed by its key only,
//! hidden at the 30 s tick, at any other key of the view, at a screen change and at a lock, its cells overwritten
//! (`Cmd::Overwrite`, CLI-TUI-0016). No copy of an item's field (CLI-TUI-0014): the copy key takes the vault id only. UNAUDITED.

use super::{pages, App, Cmd, Msg};
use crate::input::secret::{Field as Input, Sec, WORD};
use crate::input::Action;
use crate::vault::VaultReq;
use crate::vm::accounts::View;
use crate::vm::ops::Op;
use crate::vm::seeds::{Dialog, Form, Kind};
use crate::vm::send;
use crate::vm::target::Target;
use crate::vm::vault::{
    Vault, VaultOp, AGAIN, AGAIN_DIFFERS, MEMBER, NEW_PASSPHRASE, NOT_HOME, UA_NOTE,
};
use crate::vm::Public;
use pqvault_core::{Field, Item, B32};
use scaas_sdk::account::AccountInfo;
use serde_json::{json, Value};
use std::time::Duration;

/// A text field's capacity on a vault form (a note's body, a public key).
const TEXT: usize = 4096;

impl App {
    fn vault(&self) -> Option<&Vault> {
        match &self.accounts.view {
            View::Vault(v) => Some(v),
            _ => None,
        }
    }

    fn vault_mut(&mut self) -> Option<&mut Vault> {
        match &mut self.accounts.view {
            View::Vault(v) => Some(v),
            _ => None,
        }
    }

    /// The vault view of the row `account` on `chain`: its instance asked first.
    pub(super) fn vault_view(&mut self, account: &str, chain: &str) -> Vec<Cmd> {
        let Some(row) = self.accounts.row(&self.seeds, account) else {
            return vec![];
        };
        let Some(key) = send::key_ref(&row.info) else {
            return vec![];
        };
        let v = Vault::new(account, &row.info.seed, key, chain);
        self.accounts.view = View::Vault(Box::new(v));
        let cfg = self.vault_chains.get(chain).cloned().unwrap_or_default();
        vec![Cmd::VaultInstance {
            chain: chain.into(),
            cfg,
        }]
    }

    /// Every revealed field hidden: the cells overwritten when one was shown.
    pub(super) fn vault_hide(&mut self) -> Vec<Cmd> {
        if self.vault_mut().is_some_and(|v| v.hide()) {
            vec![Cmd::Overwrite]
        } else {
            vec![]
        }
    }

    /// The 30 s clock of a revealed field.
    pub(super) fn vault_tick(&mut self, now: Duration) -> Vec<Cmd> {
        if self
            .vault_mut()
            .and_then(Vault::item_mut)
            .is_some_and(|it| it.tick(now))
        {
            vec![Cmd::Overwrite]
        } else {
            vec![]
        }
    }

    /// The copy key's value on the vault view: the selected vault's id, on the list only (never an item's field).
    pub(super) fn vault_public(&self) -> Option<Public> {
        let v = self.vault()?;
        if v.open.is_some() {
            return None;
        }
        v.row().map(Public::vault)
    }

    /// The view's keys (`None`: a shell action). Any key but the reveal hides a revealed field first.
    pub(super) fn act_vault(&mut self, a: Action) -> Option<Vec<Cmd>> {
        let page = self.last.as_ref().map_or(1, |(d, _)| d.lines.len().max(1)) as isize;
        let own = matches!(
            a,
            Action::Up
                | Action::Down
                | Action::PageUp
                | Action::PageDown
                | Action::Open
                | Action::Operations
                | Action::Back
                | Action::Reveal
        );
        if !own {
            return None;
        }
        let mut out = if a == Action::Reveal {
            vec![]
        } else {
            self.vault_hide()
        };
        let (seed, account, chain) = {
            let v = self.vault()?;
            (v.seed.clone(), v.account.clone(), v.chain.clone())
        };
        let v = self.vault_mut()?;
        if !pages(a) {
            v.note = None;
        }
        match a {
            Action::Up => v.step(-1),
            Action::Down => v.step(1),
            Action::PageUp => v.page(-page),
            Action::PageDown => v.page(page),
            Action::Reveal => {
                let f = v.open.as_ref().map_or(0, |o| o.field);
                if let Some(it) = v.item_mut() {
                    it.reveal(f);
                }
            }
            Action::Operations => {
                let ops = v.ops();
                if !ops.is_empty() {
                    self.dialog = Some(Dialog::Ops {
                        seed,
                        account,
                        chain,
                        ops,
                        sel: 0,
                    });
                }
            }
            Action::Back => {
                match &mut v.open {
                    Some(o) if o.item.is_some() => o.item = None,
                    Some(_) => v.open = None,
                    None => self.accounts.view = View::List,
                }
                if let Some(v) = self.vault_mut() {
                    v.reset_scroll();
                }
            }
            Action::Open => {
                if let Some(o) = &mut v.open {
                    if o.item.is_none() && o.sel < o.items.len() {
                        v.top = 0;
                        v.follow = true;
                        o.item = Some(o.sel);
                        o.field = o
                            .items
                            .get(o.sel)
                            .and_then(|it| it.drawn().next().map(|(i, _)| i))
                            .unwrap_or(0);
                    }
                    return Some(out);
                }
                match (&v.at, &v.rows) {
                    (Some(Err(_)), _) => {
                        v.at = None;
                        let cfg = self.vault_chains.get(&chain).cloned().unwrap_or_default();
                        out.push(Cmd::VaultInstance { chain, cfg });
                    }
                    (Some(Ok(at)), Some(Err(_))) => {
                        let (account, at) = (v.key.clone(), at.clone());
                        v.rows = None;
                        out.push(Cmd::VaultList { account, at });
                    }
                    _ => {
                        // a pending vault is never unlocked (CLI-PQV-0011): no Open is offered on it
                        let Some(r) = v.row().filter(|r| !r.pending) else {
                            return Some(out);
                        };
                        let vault = r.vault;
                        if r.pass && !v.unlocked.contains(&vault) {
                            let t = Target::Vault { vault, item: None };
                            out.extend(self.vault_form(VaultOp::Unlock, t));
                        } else {
                            // no passphrase, or unlocked already (its items read again)
                            out.push(Cmd::VaultOpen { vault, pass: None });
                        }
                    }
                }
            }
            _ => {}
        }
        Some(out)
    }

    /// The form of a vault operation on `t` (its payers: the seed's native EVM rows); an edit prefilled from its item.
    pub(super) fn vault_form(&mut self, op: VaultOp, t: Target) -> Vec<Cmd> {
        if let Some(n) = t.gone(&self.accounts.view) {
            if let Some(v) = self.vault_mut() {
                v.note = Some(n);
            }
            return vec![];
        }
        // a write of a vault read at a copy: refused before anything is typed (`pqvault-core` refuses it in any case); an
        // accept or a decline writes into the index vault, not into this one
        let writes = !matches!(op, VaultOp::Unlock | VaultOp::Accept | VaultOp::Decline);
        if let Some(v) = self
            .vault_mut()
            .filter(|v| writes && v.row_shown().is_some_and(|r| r.home.is_some()))
        {
            v.note = Some(NOT_HOME);
            return vec![];
        }
        let Some(v) = self.vault() else {
            return vec![];
        };
        let all: Vec<AccountInfo> = self
            .accounts
            .all(&self.seeds)
            .into_iter()
            .map(|r| r.info)
            .collect();
        let Some(row) = all.iter().find(|i| i.id == v.account) else {
            return vec![];
        };
        let Some(mut f) = send::form(Kind::Op(Op::Vault(op)), row, &v.chain, &all) else {
            return vec![];
        };
        let item = match &t {
            Target::Vault {
                vault,
                item: Some((i, _)),
            } => v.item_of(vault, i),
            _ => None,
        };
        f.fields = op
            .fields(item.and_then(|i| i.kind))
            .into_iter()
            .map(|(n, secret)| Input::new(n, None, secret, if secret { WORD } else { TEXT }))
            .collect();
        if let (VaultOp::Edit, Some(it)) = (op, item) {
            for x in &mut f.fields {
                if let Some(src) = it.fields.iter().find(|s| s.key == x.name) {
                    src.prefill(x);
                }
            }
        }
        if let Some((addr, _)) = f.op.as_ref().and_then(|c| c.payers.first()).cloned() {
            send::set(&mut f, "payer", &addr);
        }
        self.dialog = Some(Dialog::Form(f.on(Op::Vault(op), t)));
        vec![]
    }

    /// A vault result (`Err`: not one; the message given back).
    pub(super) fn vault_msg(&mut self, m: Msg) -> Result<Vec<Cmd>, Box<Msg>> {
        match m {
            Msg::VaultAt { chain, r } => {
                let Some(v) = self
                    .vault_mut()
                    .filter(|v| v.chain == chain && v.at.is_none())
                else {
                    return Ok(vec![]);
                };
                v.at = Some(r.clone());
                Ok(match r {
                    Ok(at) => vec![Cmd::VaultList {
                        account: v.key.clone(),
                        at,
                    }],
                    Err(_) => vec![],
                })
            }
            Msg::VaultRows { account, r } => {
                let Some(v) = self.vault_mut().filter(|v| v.key == account) else {
                    return Ok(vec![]);
                };
                v.set_rows(r);
                // each UA the rows name, its kind read once per view
                let mut uas: Vec<String> = v.rows().iter().flat_map(|r| r.people()).collect();
                uas.retain(|u| !v.kinds.contains_key(u));
                uas.sort();
                uas.dedup();
                Ok(if uas.is_empty() {
                    vec![]
                } else {
                    vec![Cmd::VaultKinds {
                        chain: v.chain.clone(),
                        uas,
                    }]
                })
            }
            Msg::VaultKinds { chain, r } => {
                if let Some(v) = self.vault_mut().filter(|v| v.chain == chain) {
                    v.kinds.extend(r);
                }
                Ok(vec![])
            }
            Msg::VaultItems { vault, r } => {
                let waiting = matches!(&self.dialog, Some(Dialog::Form(f))
                    if f.kind == Kind::Op(Op::Vault(VaultOp::Unlock)) && f.busy);
                if waiting {
                    if let Err(code) = r {
                        return Ok(self.refused(code));
                    }
                }
                let mut out = if waiting { self.close() } else { vec![] };
                if self.vault().is_none() {
                    // the view closed meanwhile (a lock): nothing kept
                    out.push(Cmd::VaultsLock);
                    return Ok(out);
                }
                match r {
                    Ok(items) => {
                        self.vaults_open = true;
                        if let Some(v) = self.vault_mut() {
                            v.unlocked.insert(vault);
                            v.set_items(vault, items);
                        }
                    }
                    Err(code) => {
                        if let Some(v) = self.vault_mut() {
                            v.note = Some(code);
                        }
                    }
                }
                Ok(out)
            }
            // CLI-PQV-0018: the confirmed write's next review (the fresh quote's, or a merge's), or signed and not sent
            Msg::VaultAgain { id, r } => {
                self.writes = self.writes.saturating_sub(1);
                let Some(rv) = self
                    .review_mut()
                    .filter(|rv| rv.busy && rv.prepared.id == id)
                else {
                    return Ok(vec![]);
                };
                match r {
                    Ok(shown) => {
                        let (seed, path, form) = (rv.seed.clone(), rv.path.clone(), rv.form.take());
                        self.close_review();
                        Ok(self.open_review(&seed, shown, path, form))
                    }
                    Err(code) => {
                        rv.busy = false;
                        rv.note = Some(crate::vm::review::Note::NothingSent(code));
                        Ok(vec![])
                    }
                }
            }
            m => Err(Box::new(m)),
        }
    }
}

/// The text of a plain field `name` (trimmed).
fn text(f: &Form, name: &str) -> Result<String, &'static str> {
    let x = f
        .fields
        .iter()
        .find(|x| x.name == name)
        .ok_or(send::EMPTY)?;
    Ok(x.text_value().trim().to_string())
}

/// A form field as `pqvault-core`'s value: a secret one's bytes moved into the crate's `Field::Secret` (no `String`), an
/// empty secret one `Plain(null)`, a plain one its text as typed.
fn field(x: &Input) -> Result<Field, &'static str> {
    if !x.secret {
        return Ok(Field::Plain(json!(x.text_value())));
    }
    if x.is_empty() {
        return Ok(Field::Plain(Value::Null));
    }
    Ok(Field::Secret(x.copy()?.0))
}

fn ua(f: &Form) -> Result<B32, &'static str> {
    let t = text(f, MEMBER)?;
    let b = pqvault_core::records::unhex(&t, 32).ok_or(UA_NOTE)?;
    Ok(B32(b.try_into().map_err(|_| UA_NOTE)?))
}

/// An item as the form typed it: the type, the title (needed), each other field of the kind `pqvault-core`'s table gives it
/// (empty ones left out).
fn item_value(f: &Form, ty: &str, extra: &[(&str, &str)]) -> Result<Item, &'static str> {
    let mut it = Item::new(ty);
    for (k, v) in extra {
        it.set(k, Field::Plain(json!(v)));
    }
    for x in &f.fields {
        if x.name == "payer" || x.is_empty() {
            continue;
        }
        it.set(x.name, field(x)?);
    }
    if text(f, "title")?.is_empty() {
        return Err(send::EMPTY);
    }
    Ok(it)
}

/// The command of a vault form: the unlock, or the write with its payer.
pub(super) fn vault_cmd(op: VaultOp, f: &mut Form) -> Result<Cmd, &'static str> {
    let seed = f.seed.clone().unwrap_or_default();
    let Target::Vault { vault, item } = &f.target else {
        return Err(send::EMPTY);
    };
    let (vault, item) = (*vault, item.as_ref().map(|(i, _)| *i));
    if op == VaultOp::Unlock {
        let field = f.fields.first_mut().ok_or(send::EMPTY)?;
        let pass = if field.is_empty() {
            None
        } else {
            Some(field.take()?)
        };
        return Ok(Cmd::VaultOpen { vault, pass });
    }
    let ctx = f.op.as_deref().ok_or(send::EMPTY)?;
    let payer = send::payer(f, ctx)?.ok_or(send::PAYER_NOTE)?;
    let item = || item.ok_or(send::EMPTY);
    let req = match op {
        VaultOp::View | VaultOp::Unlock => return Err(send::EMPTY),
        VaultOp::Accept => VaultReq::Accept {
            vault,
            accept: true,
        },
        VaultOp::Decline => VaultReq::Accept {
            vault,
            accept: false,
        },
        VaultOp::NewLogin => VaultReq::Item {
            vault,
            value: item_value(f, "login", &[])?,
        },
        VaultOp::NewNote => VaultReq::Item {
            vault,
            value: item_value(f, "note", &[("mediaType", "text/plain")])?,
        },
        VaultOp::Edit => {
            let mut changes = vec![];
            for x in &f.fields {
                // a stored secret not typed over, and one no field here holds, stay as they are
                if x.name != "payer" && !x.unchanged() {
                    changes.push((x.name.to_string(), field(x)?));
                }
            }
            VaultReq::Edit {
                vault,
                item: item()?,
                changes,
            }
        }
        VaultOp::Delete => VaultReq::Delete {
            vault,
            item: item()?,
        },
        VaultOp::Share => VaultReq::Share {
            vault,
            member: ua(f)?,
        },
        VaultOp::Remove => VaultReq::Remove {
            vault,
            member: ua(f)?,
        },
        VaultOp::Leave => VaultReq::Leave { vault },
        VaultOp::Passphrase => {
            let (a, b) = (
                f.fields.iter().find(|x| x.name == NEW_PASSPHRASE),
                f.fields.iter().find(|x| x.name == AGAIN),
            );
            if !a.zip(b).is_some_and(|(a, b)| a.same(b)) {
                return Err(AGAIN_DIFFERS);
            }
            let pass: Sec = f
                .fields
                .iter_mut()
                .find(|x| x.name == NEW_PASSPHRASE)
                .ok_or(send::EMPTY)?
                .take()?;
            f.fields
                .iter_mut()
                .filter(|x| x.secret)
                .for_each(Input::clear);
            VaultReq::Passphrase { vault, pass }
        }
    };
    Ok(Cmd::VaultWrite {
        serial: 0,
        seed,
        req: Box::new(req),
        payer,
    })
}
