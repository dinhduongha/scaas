// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The holder's calls under a key with the opening (CTR-PQZ-0037, PQP-0142), by named words as [`PqzKey::call`] takes a plain
//! key's: a transfer, a burn, a refresh, the balance and the check a signed roll-over needs, each over the account its caller
//! read ([`OpeningAccount`]). Every credit passes the holder check before anything is summed (CLI-SGN-0051), and the window of a
//! call here ends before the first credit that fails it unmarked: the cut `p` in the answer shows it, and nothing else tells such a
//! credit apart (ARCH-POS-0013). The signature is the caller's, over the answer's statement and proof.
//!
//! **What a reader's key rests on:** the registry keeps no signature of a scoped key's record, so the keys of a payment's receiver
//! and its auditor are those its caller's reads gave. UNAUDITED.
use super::holder::{object, OpeningAccount};
use super::*;
use crate::facade::pqz_pool::opening_fields;
use crate::pqz3k::{
    Checked, DebitTerms, PqzKeyHandle, ProvenDebit, ReaderKeys, Refused, RollEntry, RollOver,
    RollShown, Unwrap,
};

/// The most bytes of a call's JSON: an account that summed some hundred credits since its last debit, each with its blob.
const OPENING_CMD_MAX: usize = 32 << 20;
/// What a debit's words name beside those of its operation. `envelopeBinding` is the envelope's own: the token's mode and verifier
/// fee, or an unwrap's leg, are folded here.
const DEBIT: [&str; 7] = [
    "account",
    "chainId",
    "registry",
    "validUntilBlock",
    "shieldIn",
    "verifierFee",
    "envelopeBinding",
];

/// Of a roll-over's words.
const ROLL: [&str; 7] = [
    "account",
    "chainId",
    "tokenSlot0",
    "rollSeq",
    "rolled",
    "n",
    "validUntilBlock",
];

impl PqzKeyHandle {
    /// `cmd` on `request_json`, for this handle's holder, on a token with the opening:
    /// - `balance {account}` → `{value, p, sendCounter}`, of any key version;
    /// - `proveTransfer {…, to: {ua, version, pqzKey, openKem}, auditor?, amount, mode}`, `auditor` as `to`;
    /// - `proveBurn {…, amount, recipient, unwrap?: {underlying, minOut}}`;
    /// - `proveRefresh {…}`, of any key version;
    /// - `rollOver {account, chainId, tokenSlot0, rollSeq, rolled, n, validUntilBlock}` → `{message}`: the `PqzRollOver` of the first
    ///   `n` entries of the account's window, which starts at `rolled` here (0: the marks alone), its `skip` every credit of that
    ///   window which fails the holder check. A mark is for good.
    ///
    /// `…`: [`DEBIT`]'s names. A debit answers `{stmt, proof, p, ownTag, args}`, `args` the entry's fields the statement and the
    /// openings give. `Argument`: another command (an op 7 among them, which such a token refuses), another field, a balance below
    /// the amount and its fees, a credit's words that are not its blob's; `PqzKeyMismatch`, `PqzSetMismatch`: not this key's token;
    /// `PolicyRefused`: a mark without a strict majority of nodes at a final block.
    pub fn call(&self, cmd: &str, request_json: &[u8]) -> Result<String> {
        let Value::Object(v) = bounded::json(request_json, OPENING_CMD_MAX, CMD_DEPTH)? else {
            return Err(Error::Argument);
        };
        let of = |more: &[&str]| Fields::new(&v, &[&DEBIT[..], more].concat());
        let out = match cmd {
            "balance" => self.balance_of(&Fields::new(&v, &["account"])?)?,
            "rollOver" => self.roll_of(&Fields::new(&v, &ROLL)?)?,
            "proveTransfer" => self.transfer_of(&of(&["to", "auditor", "amount", "mode"])?)?,
            "proveBurn" => self.burn_of(&of(&["amount", "recipient", "unwrap"])?)?,
            "proveRefresh" => {
                let (a, t, shield_in) = self.debit_words(&of(&[])?, OpeningAccount::read)?;
                let b = a.debit(self, shield_in, true, |d| self.prove_refresh(d, &t));
                answer(&b.map_err(Refused::error)?)?
            }
            _ => return Err(Error::Argument),
        };
        Ok(out.to_string())
    }

    /// The account of `f`, once it is of a token this key reads.
    fn account_of(
        &self,
        f: &Fields<'_>,
        read: fn(&Value) -> Result<OpeningAccount>,
    ) -> Result<OpeningAccount> {
        let account = f.get("account")?;
        PqzHolderKey::from(self).of_account(account)?;
        read(account)
    }

    /// The account, the terms and the public amount of the debit `f`.
    fn debit_words(
        &self,
        f: &Fields<'_>,
        read: fn(&Value) -> Result<OpeningAccount>,
    ) -> Result<(OpeningAccount, DebitTerms, u64)> {
        let a = self.account_of(f, read)?;
        let t = DebitTerms {
            chain_id: f.u64("chainId")?,
            registry: f.arr("registry")?,
            send_counter: a.send_counter,
            p_last: a.p_last,
            beneficiary_ua: [0; 32],
            confidential_fee: 0,
            verifier_fee: f.u64("verifierFee")?,
            valid_until_block: f.u64("validUntilBlock")?,
            envelope_binding: f.word("envelopeBinding")?,
        };
        Ok((a, t, f.u64("shieldIn")?))
    }

    fn balance_of(&self, f: &Fields<'_>) -> Result<Value> {
        let a = self.account_of(f, OpeningAccount::read)?;
        let opened = a.debit(self, 0, true, |d| {
            Ok((self.open_debit(d)?.balance, Self::cut(d, a.p_last)?))
        });
        let (value, p) = match opened {
            // no debit yet and no credit to sum: nothing is there
            Err(Refused::EmptyDebit) => (0, a.p_last),
            r => r.map_err(Refused::error)?,
        };
        Ok(json!({"value": value, "p": p, "sendCounter": a.send_counter}))
    }

    /// The keys of `ua` at `version` on this handle's chain and scope, as its caller's reads gave them.
    pub(super) fn reader(
        &self,
        ua: Word,
        version: u64,
        pk: &[u8],
        kem: &[u8],
    ) -> Result<ReaderKeys> {
        crate::wallet::kem_pk_check(kem)?;
        let (uid, scope) = (self.chain_uid(), self.scope());
        ReaderKeys::unsigned(ua, &uid, &scope, version, pk, kem.to_vec())
    }

    fn reader_of(&self, v: &Value) -> Result<ReaderKeys> {
        let f = object(v, &["ua", "version", "pqzKey", "openKem"])?;
        let (pk, kem) = (f.bytes("pqzKey")?, f.bytes("openKem")?);
        self.reader(f.word("ua")?, f.u64("version")?, &pk, &kem)
    }

    fn transfer_of(&self, f: &Fields<'_>) -> Result<Value> {
        let (a, t, shield_in) = self.debit_words(f, OpeningAccount::of)?;
        let to = self.reader_of(f.get("to")?)?;
        let auditor = f.0.get("auditor").map(|x| self.reader_of(x)).transpose()?;
        // a payment to the pool is its deposit's alone (PQP-0005)
        if to.ua() == crate::pqz_pool_sink() {
            return Err(Error::Argument);
        }
        let (amount, mode) = (f.u64("amount")?, f.mode()?);
        let b = a.debit(self, shield_in, true, |d| {
            self.prove_transfer(d, &t, &to, auditor.as_ref(), amount, mode)
        });
        answer(&b.map_err(Refused::error)?)
    }

    fn burn_of(&self, f: &Fields<'_>) -> Result<Value> {
        let (a, t, shield_in) = self.debit_words(f, OpeningAccount::of)?;
        let unwrap = |v| -> Result<_> {
            let u = object(v, &["underlying", "minOut"])?;
            Ok(Unwrap {
                underlying: u.arr("underlying")?,
                min_out: u.u64("minOut")?,
            })
        };
        let unwrap = f.0.get("unwrap").map(unwrap).transpose()?;
        let (amount, recipient) = (f.u64("amount")?, f.word("recipient")?);
        let b = a.debit(self, shield_in, true, |d| {
            self.prove_burn(d, &t, amount, recipient, unwrap)
        });
        answer(&b.map_err(Refused::error)?)
    }

    fn roll_of(&self, f: &Fields<'_>) -> Result<Value> {
        let a = self.account_of(f, OpeningAccount::read)?;
        let n = f.u64("n")?;
        let (rolled, roll_seq) = (f.u64("rolled")?, f.u64("rollSeq")?);
        let (token_slot0, chain_id) = (f.word("tokenSlot0")?, f.u64("chainId")?);
        let valid_until_block = f.u64("validUntilBlock")?;
        a.outcomes(self, |entries, reads| {
            let failed = |e: &&RollEntry| matches!(e.outcome, Some(Checked::Skip(_)));
            let marks: Vec<u64> = entries.iter().filter(failed).map(|e| e.index).collect();
            let end = rolled.saturating_add(n);
            let of: Vec<RollEntry> = entries
                .iter()
                .filter(|e| e.index < end || failed(e))
                .copied()
                .collect();
            let r = RollOver {
                token: a.token,
                token_slot0,
                chain_id,
                roll_seq,
                rolled,
                n,
                marks: &marks,
                entries: &of,
                valid_until_block,
                reads,
            };
            let shown = RollShown {
                n,
                mark_count: marks.len() as u64,
                marks: &marks,
            };
            Ok(json!({"message": self.roll_message(&r, &shown)?}))
        })
        .map_err(|e| match e {
            Refused::Unconfirmed => Error::PolicyRefused,
            e => e.error(),
        })
    }

    /// [`PqzKeyHandle::prove_tax_payment`] over `debit`, a debit's words ([`Self::call`]).
    pub fn prove_tax_payment_of(
        &self,
        debit: &[u8],
        r: &BuildRead,
        pay: &TaxPayment,
        mode: Mode,
        cache: &mut KeyCache,
    ) -> core::result::Result<ProvenTax, TaxError> {
        let Value::Object(v) = bounded::json(debit, OPENING_CMD_MAX, CMD_DEPTH)? else {
            return Err(Error::Argument.into());
        };
        let f = Fields::new(&v, &DEBIT)?;
        let (a, t, shield_in) = self.debit_words(&f, OpeningAccount::of)?;
        a.debit(self, shield_in, true, |d| {
            self.prove_tax_payment(d, &t, r, pay, mode, cache)
        })
    }

    /// [`PqzKey::payment_tag`] of this key: it decrypts nothing.
    pub fn payment_tag(&self, data: &[u8]) -> Result<[u8; 48]> {
        self.reencrypting(|s| store_seal::payment_tag(s, PAYMENT_TAG, data))
    }

    /// [`PqzKey::is_payment_tag`] of this key: it decrypts nothing.
    pub fn is_payment_tag(&self, tag: &[u8], data: &[u8]) -> Result<bool> {
        self.reencrypting(|s| store_seal::is_payment_tag(s, PAYMENT_TAG, tag, data))
    }
}

/// The debit `b` as its caller sends it.
fn answer(b: &ProvenDebit) -> Result<Value> {
    let Ok(pqz_ffi::stmt::Stmt::Debit(d)) = pqz_ffi::stmt::parse(b.op(), b.stmt()) else {
        return Err(Error::InternalFault);
    };
    let hex = |x: Option<&[u8]>| to_hex(x.unwrap_or_default());
    let mut args = json!({"u": to_hex(d.u), "vFrom": to_hex(d.v_f)});
    if b.op() == 1 {
        let salt = d.header.get(H_SALT).and_then(|w| w.get(16..));
        let o = b.openings();
        let more = json!({
            "salt": hex(salt), "vTo": hex(d.v_t), "vAuditor": hex(d.v_a), "uFrom": hex(d.u_f),
            "sealedMemo": hex(b.memo().get(16..)),
            "openingTo": opening_fields(o.first().map(|o| &o[..]))?,
            "openingAuditor": opening_fields(o.get(1).map(|o| &o[..]))?,
        });
        if let (Some(a), Value::Object(m)) = (args.as_object_mut(), more) {
            a.extend(m);
        }
    }
    Ok(
        json!({"stmt": to_hex(b.stmt()), "proof": to_hex(b.proof()), "p": b.p(), "ownTag": to_hex(&b.own_tag()), "args": args}),
    )
}
