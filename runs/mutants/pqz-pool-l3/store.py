# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Codex P0 (P3-1, P4-1): a pool handle, its PQZ key and its signing key of one wallet store. One mutant per call that drops the
# shared check, killed by the call's own two-wallet test; the check itself; the source's guard.
_FS = f"{UA}/src/facade/pqz_pool"
_ISS = f"{UA}/src/wallet/pool/issue.rs"


def _ds(name):
    return ua_test(f"--features vectors --test pqz_pool_deposit -- --exact {name}")


_HID = _ds("hidden_deposit_of_two_wallets_refused")
_PUBS = _ds("public_deposit_of_two_wallets_refused")
_ZREQ = ua_test("--features vectors --test zether_pool_issue -- --exact published_request_of_two_wallets_refused")
_KEYLINE = "        self.0.one_wallet(Some(a.key.store_id()))?;\n"
_SIGNLINE = "        by.map_or(Ok(()), |s| self.signs_here(s))?;\n"
_NEXT = "        let (t, d) = (a.token, a.domain);\n"
_AGREE = "        agreed(a.modes.reads_agreed)?;\n"

TASKS["store"] = [
    (
        "store-check-accepts-any",
        [(f"{UA}/src/wallet/signer.rs", "        Some(s) if s != handle => Err(Error::Argument),\n", "        Some(s) if s != handle && s == handle => Err(Error::Argument),\n")],
        _PUBS,
        "another seed's handle, this UA's key",
    ),
    (
        "public-deposit-store-unchecked",
        [(f"{_FS}/deposit.rs", _SIGNLINE + _AGREE + _NEXT, _AGREE + _NEXT), (f"{_FS}/typed.rs", "        self.signs_here(by)?;\n", "")],
        _PUBS,
        "another seed's handle, this UA's key",
    ),
    (
        "public-deposit-store-checked-late",
        [(f"{_FS}/deposit.rs", _SIGNLINE + _AGREE + _NEXT, _AGREE + _NEXT)],
        _PUBS,
        "no key used, nothing signed",
    ),
    (
        "step1-signer-store-unchecked",
        [(f"{_FS}/deposit.rs", _SIGNLINE + "        // public checks", "        // public checks")],
        _HID,
        "step 1: another store's signer",
    ),
    ("step1-pqz-key-store-unchecked", [(f"{_FS}/deposit.rs", _KEYLINE + _SIGNLINE, _SIGNLINE)], _HID, "step 1: another store's PQZ key"),
    ("step2-pqz-key-store-unchecked", [(f"{_FS}/deposit.rs", _KEYLINE + _NEXT, _NEXT)], _HID, "step 2: no key used"),
    (
        "request-store-unchecked",
        [(_ISS, "        self.one_wallet(key)?;\n", "")],
        ua_test("--features vectors --test pqz_pool_request -- --exact published_request_of_two_wallets_refused"),
        "another store's handle",
    ),
    ("zether-request-store-unchecked", [(_ISS, "        self.one_wallet(key)?;\n", "")], _ZREQ, "another store's handle"),
    (
        "msig-slot-store-unchecked",
        [(f"{_FS}/typed.rs", "Slot::Member { key, .. } => vec![key.wallet_store()]", "Slot::Member { key, .. } => vec![key.wallet_store().filter(|_| false)]")],
        _ds("v::msig_slot_of_two_wallets_refused"),
        "another store's member",
    ),
    (
        "nested-slot-first-key-only",
        [(f"{_FS}/typed.rs", "members.iter().map(|m| m.1.wallet_store()).collect()", "members.iter().take(1).map(|m| m.1.wallet_store()).collect()")],
        _ds("v::msig_slot_of_two_wallets_refused"),
        "a nested slot's second key",
    ),
    (
        "store-guard-new-call",
        [(f"{_FS}/deposit.rs", "    pub fn prove_deposit_complete(\n", "    pub fn sign_it(&self, by: &PqzPoolSigner<'_>) -> Result<PqzPoolSignature> {\n        by.sign(&[0; 32])\n    }\n    pub fn prove_deposit_complete(\n")],
        _ds("every_call_of_a_handle_and_a_key_checks_the_store"),
        "a public call of a handle and a key not in the table, or gone",
    ),
    (
        "zether-group-store-unchecked",
        [(f"{UA}/src/wallet/pool/deposit.rs", "                self.same_wallet(*key)?;\n                group_shown(", "                let _ = key;\n                group_shown(")],
        ua_test("--features vectors --test zether_pool_deposit -- --exact group_participant_of_another_wallet_refused"),
        "another wallet's handle",
    ),
    (
        "store-guard-any-signer",
        [(f"{_FS}/deposit.rs", "/// What a cosigner signs over: the verified attestation", "/// A new call.\npub fn sign_any<S: crate::wallet::Signer>(by: &S) -> bool {\n    by.wallet_store().is_some()\n}\n\n/// What a cosigner signs over: the verified attestation")],
        _ds("every_call_of_a_handle_and_a_key_checks_the_store"),
        "a public call of a handle and a key not in the table, or gone",
    ),
]
