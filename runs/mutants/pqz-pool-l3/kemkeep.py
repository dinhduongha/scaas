# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Codex P1-03 = P3-3: no KEM key is kept for a version another party names (an open, a proposed record, a request).
_FK = f"{UA}/src/facade/pqz_pool"
_OPENS = ua_test("--features vectors --test pqz_pool_delivery -- --exact an_open_keeps_no_key")
_PROPOSED = ua_test("--features vectors --test pqz_pool_lease -- --exact v::a_proposed_version_keeps_no_key")

TASKS["kemkeep"] = [
    ("open-keeps-the-key", [(f"{_FK}/delivery.rs", "self.payment_kem_open(at.kem_version)", "self.payment_kem(at.kem_version)")], _OPENS, "kept a key"),
    (
        "open-stores-in-the-arena",
        [(f"{UA}/src/wallet/kem.rs", "    if h.holds(KeyId::PaymentKemIn(h.origin(), family, version))? {\n", "    if h.holds(KeyId::PaymentKemIn(h.origin(), family, version))? || version != 1 {\n")],
        _OPENS,
        "a refused open of version 2 kept a key",
    ),
    ("role2-keeps-the-key", [(f"{_FK}/custody.rs", "crate::keccak256(&l.payment_kem_pk(k.version)?)", "l.payment_kem(k.version)?.kem_pk_hash()")], _PROPOSED, "role 2, version 2: a key kept"),
    ("request-keeps-the-key", [(f"{_FK}/request.rs", "|l| l.payment_kem_pk(version)", "|l| Ok(l.payment_kem(version)?.kem_pk())")], _PROPOSED, "a request, version 2: a key kept"),
]
