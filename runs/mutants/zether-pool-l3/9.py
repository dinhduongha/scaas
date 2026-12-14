# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 9 (the payment KEM key of each family, its record's signature, the registration entries): each mutant killed by
# its row of tests/zether_pool_payment_kem.rs (feature vectors).
_KEM = f"{UA}/src/wallet/kem.rs"
_T9 = ua_test("--features vectors --test zether_pool_payment_kem")
TASKS["9"] = [
    (
        "pkem-family-byte-dropped",
        [(_KEM, "&[PAY_LABEL, &[family], ua].concat()", "&[PAY_LABEL, ua].concat()")],
        _T9,
        "payment_kem_rows",
    ),
    (
        "pkem-chat-salt",
        [(_KEM, "super::aead::hkdf_sha256(seed, PAY_SALT,", "super::aead::hkdf_sha256(seed, SALT,")],
        _T9,
        "payment_kem_rows",
    ),
    (
        "pkem-holder-lift-for-chat",
        [(_KEM, "Some(ua) if is_kem_holder(self.kind) => ua,", "Some(ua) => ua,")],
        _T9,
        "payment_kem_holder_lift_for_payment_only",
    ),
]
