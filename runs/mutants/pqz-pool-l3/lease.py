# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Codex P1-01 (CLI-UAL-0009): every use of a pool slot's secret under its store's lease. Per kind of use, the lease dropped at
# the use's last step (the field made takeable, taken there); per call of an outside signer, the lease kept over it. The
# cosigners' calls, sign_ragequit and sign_asp_root take no pool handle, so no edit of one line can hold a lease over them.
_K = f"{UA}/src/facade/pqz_pool/keys.rs"
_F = f"{UA}/src/facade/pqz_pool"


def _lt(name):
    return ua_test(f"--features vectors --test pqz_pool_lease -- --exact {name}")


def _dt(name):
    return ua_test(f"--features vectors --test pqz_pool_deposit -- --exact {name}")


def _early(file, old, new):
    """The slot's lease dropped where `new` says `EARLY`."""
    return [
        (_K, "    _own: Lease<'a>,\n", "    pub(super) _own: core::cell::Cell<Option<Lease<'a>>>,\n"),
        (_K, "            _own: self.secret.lease(),\n", "            _own: core::cell::Cell::new(Some(self.secret.lease())),\n"),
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
            _K,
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
    ("attest-unleased", _early(_K, "        let r = self.slot.secret.with(f)??;\n", "        let r = self.slot.secret.with(f)??;\n        drop(self._own.take());\n"), _lt("v::lock_waits_custody_attest"), "lock() returned during the use: Copy"),
    ("payout-unleased", _at(f"{_F}/prove.rs", "self", "Payout"), _lt("v::lock_waits_payout"), "lock() returned during the use: Payout"),
    ("export-unleased", _at(f"{_F}/viewkey.rs", "l", "Export"), _lt("v::lock_waits_view_key"), "lock() returned during the use: Export"),
    (
        "import-unleased",
        [(f"{_F}/viewkey.rs", "    let _lease = store.lease();\n", "    drop(store.lease());\n")],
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
        f"step 1, lock() in key_ref: false: {_WAITED}",
    ),
    (
        "step1-asks-the-signer-under-the-lease",
        [(f"{_F}/deposit.rs", "        self.depositor(a.token, &t.pool, by)?;\n", "        self.0.leased(|_| self.depositor(a.token, &t.pool, by))?;\n")],
        _SIGNER,
        f"step 1, lock() in key_ref: true: {_WAITED}",
    ),
    (
        "public-asks-the-signer-under-the-lease",
        [(f"{_F}/deposit.rs", "        self.depositor(t, d, by)?;\n", "        self.0.leased(|_| self.depositor(t, d, by))?;\n")],
        _SIGNER,
        f"the public deposit, lock() in key_ref: true: {_WAITED}",
    ),
    (
        "public-signs-under-the-lease",
        [(f"{_F}/typed.rs", "            return Err(Error::PolicyRefused);\n        }\n        by.sign(&digest)\n", "            return Err(Error::PolicyRefused);\n        }\n        self.0.leased(|_| by.sign(&digest))\n")],
        _SIGNER,
        f"the public deposit, lock() in key_ref: false: {_WAITED}",
    ),
    (
        "attest-signs-under-the-lease",
        [(f"{_F}/custody.rs", "        attest(PoolFamily::Pqz, key, &who, digest, fields)\n", "        self.0.leased(|_| attest(PoolFamily::Pqz, key, &who, digest, fields))\n")],
        _SIGNER,
        f"the attestation, lock() in key_ref: false: {_WAITED}",
    ),
    (
        "attest-asks-the-signer-under-the-lease",
        [(f"{_F}/custody.rs", "        let who = attesting(key, self.0.ua, &terms, role)?;\n", "        let who = self.0.leased(|_| attesting(key, self.0.ua, &terms, role))?;\n")],
        _SIGNER,
        f"the attestation, lock() in key_ref: true: {_WAITED}",
    ),
    # the source's guard
    (
        "slot-method-without-the-helper",
        [(f"{_F}/delivery.rs", "impl Slot {\n    fn open_delivery", "impl Slot {\n    pub(super) fn by_hand(&self) -> [u8; 32] {\n        self.ua\n    }\n    fn open_delivery")],
        _lt("a_secret_is_reached_through_the_helper_alone"),
        "a method of Slot, which holds no lease",
    ),
]
