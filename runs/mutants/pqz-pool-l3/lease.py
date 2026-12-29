# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Codex P1-01 (CLI-UAL-0009): every use of a pool slot's secret under its store's lease. Per kind of use, the lease dropped at
# the use's last step (the field made takeable, taken there); per call of an outside signer, the lease kept over it. The
# cosigners' calls, sign_ragequit and sign_asp_root take no pool handle, so no edit of one line can hold a lease over them.
_K = f"{UA}/src/facade/pqz_pool/keys.rs"
_S = f"{UA}/src/facade/pqz_pool/slot.rs"
_F = f"{UA}/src/facade/pqz_pool"


def _lt(name):
    return ua_test(f"--features vectors --test pqz_pool_lease -- --exact {name}")


def _dt(name):
    return ua_test(f"--features vectors --test pqz_pool_deposit -- --exact {name}")


def _early(file, old, new):
    """The slot's lease dropped where `new` says `EARLY`."""
    return [
        (_S, "    slot: &'a Slot,\n    _own: Held<'a>,\n", "    slot: &'a Slot,\n    pub(super) _own: core::cell::Cell<Option<Held<'a>>>,\n"),
        (_S, "            _own: Held::new(self.secret.lease()),\n", "            _own: core::cell::Cell::new(Some(Held::new(self.secret.lease()))),\n"),
        (file, old, new),
    ]


def _at(file, who, point):
    at = f"{who}.at(PqzPoolUse::{point});"
    return _early(file, at, f"drop({who}._own.take());\n{at}")


_SIGNED = _dt("v::lock_waits_deposit_signed")
_PROVED = _dt("v::lock_waits_prove")
_SIGNER = _dt("a_signer_that_locks_the_wallet_does_not_deadlock")
_WAITED = "the signer's lock() waited on its caller's lease"

TASKS["lease"] = [
    # the uses
    (
        "lease-ends-at-the-copy",
        _early(
            _S,
            "        let r = self.slot.secret.with(f)??;\n",
            "        let r = self.slot.secret.with(f)??;\n        drop(self._own.take());\n",
        ),
        _lt("v::lock_waits_derive"),
        "lock() returned during the use: Copy",
    ),
    ("open-unleased", _at(f"{_F}/delivery.rs", "l", "Open"), _lt("v::lock_waits_open_delivery"), "lock() returned during the use: Open"),
    ("seal-unleased", _at(f"{_F}/delivery.rs", "self", "Seal"), _lt("v::lock_waits_seal_delivery"), "lock() returned during the use: Seal"),
    ("address-unleased", _at(_K, "self", "Derive"), _lt("v::lock_waits_derive"), "lock() returned during the use: Derive"),
    ("issue-unleased", _at(_K, "self", "Derive"), _lt("v::lock_waits_issue_request"), "lock() returned during the use: Derive"),
    ("attest-unleased", _early(_S, "        let r = self.slot.secret.with(f)??;\n", "        let r = self.slot.secret.with(f)??;\n        drop(self._own.take());\n"), _lt("v::lock_waits_custody_attest"), "lock() returned during the use: Copy"),
    ("payout-unleased", _at(f"{_F}/prove.rs", "self", "Payout"), _lt("v::lock_waits_payout"), "lock() returned during the use: Payout"),
    ("export-unleased", _at(f"{_F}/viewkey.rs", "l", "Export"), _lt("v::lock_waits_view_key"), "lock() returned during the use: Export"),
    (
        "import-unleased",
        [(f"{_F}/viewkey.rs", "    let _lease = Held::new(store.lease());\n", "    drop(Held::new(store.lease()));\n")],
        _lt("v::lock_waits_view_key"),
        "lock() returned during the use: Copy",
    ),
    ("own-deposit-unleased", _at(f"{_F}/custody.rs", "l", "Rebuild"), _SIGNED, "lock() returned during the use: Rebuild"),
    ("public-rebuild-unleased", _at(f"{_F}/typed.rs", "l", "Rebuild"), _dt("v::lock_waits_public_deposit_rebuilt"), "lock() returned during the use: Rebuild"),
    ("deposit-seal-unleased", _at(f"{_F}/delivery.rs", "self", "Seal"), _SIGNED, "lock() returned during the use: Seal"),
    ("prove-unleased", _at(f"{_F}/prove.rs", "self", "Prove"), _PROVED, "lock() returned during the use: Prove"),
    # the outside signers
    (
        "step1-signs-under-the-lease",
        [(f"{_F}/deposit.rs", "        let signature = by.map(|s| s.sign_auth(&digest)).transpose()?;\n", "        let signature = self.0.leased(|_| by.map(|s| s.sign_auth(&digest)).transpose())?;\n")],
        _SIGNER,
        f"step 1, lock() at Sign: {_WAITED}",
    ),
    (
        "step1-asks-the-signer-under-the-lease",
        [(f"{_F}/deposit.rs", "        self.depositor(a.token, &t.pool, by)?;\n", "        self.0.leased(|_| self.depositor(a.token, &t.pool, by))?;\n")],
        _SIGNER,
        f"step 1, lock() at KeyRef: {_WAITED}",
    ),
    (
        "public-asks-the-signer-under-the-lease",
        [(f"{_F}/deposit.rs", "        self.depositor(t, d, by)?;\n", "        self.0.leased(|_| self.depositor(t, d, by))?;\n")],
        _SIGNER,
        f"the public deposit, lock() at KeyRef: {_WAITED}",
    ),
    (
        "public-signs-under-the-lease",
        [(f"{_F}/typed.rs", "            return Err(Error::PolicyRefused);\n        }\n        by.sign(&digest)\n", "            return Err(Error::PolicyRefused);\n        }\n        self.0.leased(|_| by.sign(&digest))\n")],
        _SIGNER,
        f"the public deposit, lock() at Sign: {_WAITED}",
    ),
    (
        "attest-signs-under-the-lease",
        [(f"{_F}/custody.rs", "        attest(PoolFamily::Pqz, key, &who, digest, fields)\n", "        self.0.leased(|_| attest(PoolFamily::Pqz, key, &who, digest, fields))\n")],
        _SIGNER,
        f"the attestation, lock() at Sign: {_WAITED}",
    ),
    (
        "attest-asks-the-signer-under-the-lease",
        [(f"{_F}/custody.rs", "        let who = attesting(key, self.0.ua, &terms, role)?;\n", "        let who = self.0.leased(|_| attesting(key, self.0.ua, &terms, role))?;\n")],
        _SIGNER,
        f"the attestation, lock() at KeyRef: {_WAITED}",
    ),
    # the source's guard
    (
        "slot-method-without-the-helper",
        [(f"{_F}/delivery.rs", "impl Slot {\n    #[cfg_attr", "impl Slot {\n    pub(super) fn by_hand(&self) -> [u8; 32] {\n        self.ua\n    }\n    #[cfg_attr")],
        _lt("a_secret_is_reached_through_the_helper_alone"),
        "a method of Slot, which holds no lease",
    ),
    # the review of 698804658
    (
        "guard-secret-copied-out",
        [(_K, "impl PqzPoolSpend {\n", "impl PqzPoolSpend {\n    pub(crate) fn by_hand(&self) -> Result<Vec<u8>> {\n        self.0.leased(|l| l.with(|s| Ok(s.to_vec())))\n    }\n")],
        _lt("a_secret_is_reached_through_the_helper_alone"),
        "a leased call that gives back what the table does not name",
    ),
    (
        "guard-rho-after-the-lease",
        [(f"{_F}/typed.rs", "            let p = l.precommitment(set, m, t, salt, payee)?;\n            l.at(PqzPoolUse::Rebuild);\n", "            let p = l.deposit_rho(set, t, salt)?;\n            l.at(PqzPoolUse::Rebuild);\n")],
        _lt("a_secret_is_reached_through_the_helper_alone"),
        "a leased call that gives back what the table does not name",
    ),
    (
        "guard-lease-by-hand",
        [(f"{_F}/viewkey.rs", "    let _lease = Held::new(store.lease());\n", "    let _lease = store.lease();\n"), (f"{_F}/viewkey.rs", "use super::slot::{Held, Leased,", "use super::slot::{Leased,")],
        _lt("a_secret_is_reached_through_the_helper_alone"),
        "viewkey.rs: a lease taken by hand",
    ),
    (
        "a-panic-keeps-the-flag",
        [(_S, "        HELD.with(|h| h.set(false));\n", "        HELD.with(|h| h.set(std::thread::panicking()));\n")],
        _lt("v::a_panic_in_a_use_ends_its_lease"),
        "a lease inside a lease",
    ),
    (
        "view-slot-unleased",
        _early(_S, "        let (secret, _) = self.slot.secret.derive(id, from)?;\n", "        let (secret, _) = self.slot.secret.derive(id, from)?;\n        drop(self._own.take());\n"),
        _lt("v::lock_waits_derive"),
        "lock() returned during the use: Copy",
    ),
    (
        "public-asks-the-holder-under-the-lease",
        [(f"{_F}/typed.rs", "        if by.holder(&domain.chain_uid)? != self.0.ua\n", "        if self.0.leased(|_| by.holder(&domain.chain_uid))? != self.0.ua\n")],
        _SIGNER,
        f"the public deposit handed in, lock() at KeyRef: {_WAITED}",
    ),
    (
        "attest-asks-the-store-under-the-lease",
        [(f"{_F}/custody.rs", "        self.0.one_wallet(key.wallet_store())?;\n", "        self.0.leased(|_| self.0.one_wallet(key.wallet_store()))?;\n")],
        _SIGNER,
        f"the attestation, lock() at Store: {_WAITED}",
    ),
    # step 2 has two checks of the PQZ key's store, the call's and `sink_leg`'s: both off, and a key of the same seed in a second
    # open wallet is proved with. The call's alone off is list `store`'s
    (
        "sink-leg-covers-any-store",
        [(_S, "        s == self.slot.secret.store_id()\n", "        s == self.slot.secret.store_id() || s != self.slot.secret.store_id()\n"), (f"{_F}/deposit.rs", "        self.0.one_wallet(Some(a.key.store_id()))?;\n        let (t, d) = (a.token, a.domain);\n", "        let (t, d) = (a.token, a.domain);\n")],
        _dt("hidden_deposit_of_two_wallets_refused"),
        # B0 item 4: the named test's first assertion to fail is the handle's store (left None, right Some(Argument))
        "step 2: another store's handle",
    ),
]
