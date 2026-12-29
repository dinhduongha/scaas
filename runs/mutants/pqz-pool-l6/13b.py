# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 13, a released view key leaves nothing (CLI-UAL-0009, CLI-UAL-0010, CLI-SDK-0002): the stack cleared after a use of a secret, an
# export that keeps no slot, an imported key wiped with its handle. The browser's row is 13js.py's.
_STORE = "clients/ua-rs/src/wallet/store.rs"
_SLOT = "clients/ua-rs/src/facade/pqz_pool/slot.rs"
_VAULT = "clients/ua-rs/src/wallet/vault.rs"
_KEYS = "clients/ua-rs/src/facade/pqz_pool/keys.rs"
_F = "wallet,zether,pqz,pqz-set-n2304-kmax4096,mlock,fam-evm,vectors"


def _ua(args):
    return cargo_test("clients/ua-rs", f"--no-default-features {args}", _F)


_KEEPS = _ua("--test pqz_pool_viewkey an_export_keeps_no_slot")
_DROPPED = _ua("--test pqz_pool_viewkey a_dropped_import_is_wiped")
_FORGET = _ua("--lib a_forgotten_secret_is_zero_dead")
_RACE = _ua("--lib forget_and_lock_wait_for_neither")
_FITS = _ua("--lib a_clear_that_would_not_fit_takes_less")
# release: a debug build keeps a write nothing reads
_PLACES = _ua("--release --lib the_dead_stack_is_cleared_at_a_use")
_WAYS = _ua("--release --lib the_dead_stack_is_cleared_after_each_way_into_a_wallet")
_DEEP = _ua("--release --test pqz_pool_scan a_scan_and_a_kem_key_leave_nothing_on_the_stack")
_OWNER = _ua("--test pqz_pool_lease a_secret_is_reached_through_the_helper_alone")

TASKS["13b"] = [
    # 1. what outlives lock(): the dead frames of the crates below
    ("use-not-cleared", [(_STORE, "    clear_stack(false);\n    r\n", "    r\n")], _PLACES, "after a use: with"),
    (
        "lease-end-not-cleared",
        [(_STORE, "        clear_stack(false);\n        let mut n", "        let mut n")],
        _PLACES,
        "after a use: take_with",  # clears by its own lease's end, before the test reaches a lease alone
    ),
    ("lock-not-cleared", [(_STORE, "        clear_stack(true);\n", "")], _PLACES, "after lock"),
    (
        "wrong-passphrase-not-cleared",
        [
            (
                _VAULT,
                "    pub(crate) fn open_dek(&self, unlock: Unlock) -> Result<(Zeroizing<Vec<u8>>, Dek)> {\n        super::store::cleared(|| {",
                "    pub(crate) fn open_dek(&self, unlock: Unlock) -> Result<(Zeroizing<Vec<u8>>, Dek)> {\n        super::store::below(|| {",
            )
        ],
        _WAYS,
        "after a wrong passphrase",
    ),
    (
        "clear-the-compiler-may-drop",
        [(_STORE, "AT_USE => zeroize_stack::<AT_USE>(),", "AT_USE => drop([0u8; AT_USE]),")],
        _PLACES,
        "after a use: with",
    ),
    (
        "clear-of-32-kib",
        [(_STORE, "const AT_USE: usize = 64 * 1024;", "const AT_USE: usize = 32 * 1024;")],
        _DEEP,
        "after a scan",
    ),
    (
        "clear-that-does-not-fit",
        [(_STORE, "    } else if room >= AT_USE + SPARE {", "    } else if room >= AT_USE {")],
        _FITS,
        "false 69631",
    ),
    # 2. the export through a view slot, as it was
    (
        "export-keeps-a-slot",
        [
            (
                _KEYS,
                "        self.with_wallet_seed(|seed| view_secret(seed, &self.ua(), held))",
                "        self.view_of(held)?;\n        self.with_wallet_seed(|seed| view_secret(seed, &self.ua(), held))",
            )
        ],
        _KEEPS,
        "tier 2",
    ),
    # 3. the import's entry
    ("import-not-wiped", [(_SLOT, "        if self.chain.is_some() {", "        if false {")], _DROPPED, "dropped"),
    (
        "every-slot-wiped",
        [
            (
                _SLOT,
                "        if self.chain.is_some() {",
                "        if self.chain.is_some() || self.held != Branch::Pool {",
            )
        ],
        _KEEPS,
        "its seed is there",
    ),
    (
        "forgotten-kem-keys-kept",
        [
            (
                _STORE,
                "KeyId::PaymentKemIn(s, ..) if *s == self.slot);",
                "KeyId::PaymentKemIn(s, ..) if *s != self.slot);",
            )
        ],
        _FORGET,
        "wiped",
    ),
    (
        "forgotten-not-zeroed",
        [
            (
                _STORE,
                "                b.zeroize();\n            }\n            self.revoked",
                "                let _ = b;\n            }\n            self.revoked",
            )
        ],
        _FORGET,
        "wiped",
    ),
    (
        "forgotten-not-dead",
        [(_STORE, "            self.revoked.insert(s);", "            let _ = s;")],
        _FORGET,
        "KeyRevoked",
    ),
    # its KEM keys would answer from zero bytes
    (
        "released-kem-key-answers",
        [(_STORE, "            self.revoked.insert(s);", "            let _ = s;")],
        _DROPPED,
        "the KEM key of a dropped import",
    ),
    (
        "forget-of-another-generation",
        [
            (
                _STORE,
                "        if g.generation != self.generation {\n            return;\n        }\n        if let Some(a) = g.arena.as_mut() {\n            let from",
                "        if let Some(a) = g.arena.as_mut() {\n            let from",
            )
        ],
        _FORGET,
        "KeyRevoked",
    ),
    (
        "forget-waits-for-leases",
        [
            (
                _STORE,
                "    pub(crate) fn forget(&self) {\n",
                '    pub(crate) fn forget(&self) {\n        assert!(self.store.leases.try_lock().is_ok_and(|n| *n == 0), "a lease is held");\n',
            )
        ],
        _RACE,
        "a lease is held",
    ),
    (
        "imported-key-doubled",
        [(_SLOT, "        let secret = store.put(secret)?;\n", "        let secret = store.put(secret)?.dup();\n")],
        _OWNER,
        "a second owner of an imported key",
    ),
]
