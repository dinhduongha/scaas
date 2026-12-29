# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Tasks 13 and 13b, the rows over clients/scaas-sdk/bindings/js (CLI-SDK-0002), apart because each builds both wasm packages and needs
# the wasm-bindgen CLI, which the runner's PREPARE installs. The browser's custody is one code for both pools, so its other rows are
# the Zether round's (runs/mutants/zether-pool-l6/13.py), whose tests run once per pool.
_Z = {"TASKS": {}, "SDK": SDK, "sdk_test": sdk_test}
_ROWS = DEFS.parent / "zether-pool-l6" / "13.py"
exec(compile(_ROWS.read_text(), str(_ROWS), "exec"), _Z)  # noqa: S102 (our own definition file)
_CUSTODY = _Z["_CUSTODY"]
_STORE = "clients/ua-rs/src/wallet/store.rs"
_APART = _Z["_js"]("one pool.s session, key and view")
_BOUND = _Z["_js"]("each session has its own pool")
_PQZ_LONGEST = _Z["_js"]("pqz: the watcher: one attempt")
_LEFT = f"cd {SDK}/bindings/js && CARGO_INCREMENTAL=0 bash run.sh --test-name-pattern='pqz: a released handle leaves no view key'"

TASKS["13js"] = [
    # --- the browser: one pool's handle, purpose and bound never the other's
    (
        "pool-key-of-any-family",
        [
            (
                _CUSTODY,
                "Held::Received(b))) if *f == family =>",
                "Held::Received(b))) if *f == family || !f.name().is_empty() =>",
            )
        ],
        _APART,
        "a received key",
    ),
    (
        "pool-one-purpose",
        [(_CUSTODY, 'Family::Pqz => "scaas/pqz/view-key/v1"', 'Family::Pqz => "scaas/zether/view-key/v1"')],
        _APART,
        "a seal",
    ),
    (
        "pool-one-larger-bound",
        [
            (
                _CUSTODY,
                "Family::Zether => scaas_ua::wallet::POOL_VIEW_KEY_MAX,",
                "Family::Zether => scaas_ua::facade::pqz_pool::POOL_VIEW_KEY_MAX,",
            )
        ],
        _BOUND,
        "zether",
    ),
    (
        "pool-one-smaller-bound",
        [
            (
                _CUSTODY,
                "Family::Pqz => scaas_ua::facade::pqz_pool::POOL_VIEW_KEY_MAX,",
                "Family::Pqz => scaas_ua::wallet::POOL_VIEW_KEY_MAX,",
            )
        ],
        _PQZ_LONGEST,
        "the bound is its seal",
    ),
    (
        "stack-left",
        [(_STORE, "    match clear_size(lock, room()) {", "    match clear_size(lock, 0) {")],
        _LEFT,
        "a released handle leaves no view key",
    ),
    *(row for row in _Z["TASKS"]["13"] if row[0].startswith("pool-")),
]
