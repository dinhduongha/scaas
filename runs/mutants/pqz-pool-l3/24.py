# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 24 (PQP-0115, P-25): the PQZ pool's rows under Node at one pool set, one row's expected value changed at a time (the
# vectors file restored byte for byte; the rows are compiled in), and the CI selection's named readers.
_V24 = "smartcontracts/vectors/pqz-pool"
_S24 = f"{_V24}/n2304-kmax4096"
_W24 = (
    "cd clients/ua-rs/tests/fndsa/wasm && ../../../../../scripts/capped cargo build --locked --offline -j2 --release"
    " --target wasm32-unknown-unknown --features pqz-set-n2304-kmax4096 && rm -rf pkg && wasm-bindgen --target nodejs"
    " --out-dir pkg target/wasm32-unknown-unknown/release/scaas_ua_fndsa_wasm.wasm"
    " && ../../../../../scripts/capped node pqz_pool.cjs n2304-kmax4096"
)
_TAIL24 = '"error":"Argument","twin":"genuine"}\n  ]\n}\n'
_VK24 = '"error":"Argument","twin":"known/2048"}'

TASKS["24"] = [
    (
        "wasm-resend-refusal-replaced",
        [(f"{_S24}/requests.json", _TAIL24, _TAIL24.replace("Argument", "Aead"))],
        _W24,
        "FAIL pqz_pool: ",
    ),
    (
        "wasm-viewkey-refusal-replaced",
        [(f"{_V24}/viewkeys.json", _VK24, _VK24.replace("Argument", "Aead"))],
        _W24,
        "FAIL pqz_pool: ",
    ),
    (
        "ci-selection-drops-ua-dart",
        [(".github/ci_changes.py", '"ua-rs-fndsa-wasm", "ua-dart"] + ZPOOL_WRAPPERS', '"ua-rs-fndsa-wasm"] + ZPOOL_WRAPPERS')],
        "python3 .github/ci_changes.py",
        "AssertionError",
    ),
]
