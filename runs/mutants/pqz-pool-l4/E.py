# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The PQZ pool's entries without a typed row, as named entries of ua-rs (PQP-0124; the node's `PLAIN` rows).
_P = "clients/ua-rs/src/wallet/entries/unsigned.rs"
_UA = "cd clients/ua-rs && ../../scripts/capped cargo test --locked --features zether,pqz,vectors,signers --test {}"


def _m(name, old, new, file, test):
    return (name, [(_P, old, new)], _UA.format(f"{file} {test}"), test)


TASKS["E"] = [
    _m(
        "link-argument-dropped",
        "PqzPoolLinkOpen l,PqzPoolLink link,bytes proof",
        "PqzPoolLinkOpen l,bytes proof",
        "entries",
        "unsigned_rows_equal_the_node",
    ),
    _m(
        "asp-root-row-missing",
        '    ("PqzPoolAspRoot", "mtxPoolPostAspRoot", "PqzPoolAspRoot a,UASig auth"),\n',
        "",
        "entries",
        "unsigned_rows_equal_the_node",
    ),
    _m(
        "job-of-the-zether-kind",
        '"contract": r.kind,',
        '"contract": "zether",',
        "pqz_pool_verify_request",
        "a_request_has_its_direct_call",
    ),
]
