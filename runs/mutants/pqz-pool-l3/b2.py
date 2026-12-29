# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Part B's B2 (form checks; Codex rows 7, 10, 17, 18, 20 of the first STATUS.md): the new refusals, each mutant killed by its
# named test, run alone, with that test's own failure text.
_EIP = f"{UA}/src/wallet/eip712.rs"
_ISS = f"{UA}/src/wallet/pool/issue.rs"
_CUS = f"{UA}/src/facade/pqz_pool/custody.rs"
_KEM = f"{UA}/src/wallet/kem.rs"
_WIRE = f"{UA}/src/facade/pqz_pool/wire.rs"


def _t(target, test, features="vectors"):
    return ua_test(f"--features {features} --test {target} -- --exact {test}")


TASKS["b2"] = [
    # review MD-3: the refusal moved into the shared request_shown, which every signer of a record calls
    ("cosign-k-zero", [(_ISS, "    if r.k == 0 {\n        return Err(Error::Argument);\n    }\n    if s.chain_uid", "    if s.chain_uid")], _t("zether_pool_issue", "cosigner_kem_pk_hash_word"), "k = 0"),
    ("custody-role3-k-zero", [(_CUS, "|| record.k == 0 {", "{")], _t("pqz_pool_custody", "role3_k_zero_refused"), "the cosigner: k = 0"),
    ("from-hex-sign", [(_EIP, " || !h.bytes().all(|c| c.is_ascii_hexdigit())", "")], _t("zether_pool_wire", "request_fields_exact"), "a sign"),
    ("registration-any-version", [(_KEM, "                if r.version != 1 {\n                    return Err(Error::Argument);\n                }\n", "")], _t("pqz_pool_payment_kem", "family_2_built_then_signed"), "a genuine version 2"),
    ("digest-lanes-unchecked", [(_EIP, "    if !digests_canonical(&td.types, primary, &td.message)? {", "    if !digests_canonical(&td.types, primary, &td.message)? && false {")], _t("pqz_pool_typed", "digest_lanes_below_q"), "w0 = q"),
]
