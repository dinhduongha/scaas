# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 13 (the pool's calls in the bindings: PQP-0116, PQP-0126, CLI-SDK-0002): the list and its twins, a view key's bytes. What keeps
# the two pools apart in the browser is 13js.py's.
_Z = {"TASKS": {}, "SDK": SDK, "sdk_test": sdk_test}
_ROWS = DEFS.parent / "zether-pool-l6" / "13.py"
exec(compile(_ROWS.read_text(), str(_ROWS), "exec"), _Z)  # noqa: S102 (our own definition file)
_LIST, _JS, _U = _Z["_LIST"], _Z["_JS"], _Z["_U"]
_VIEWKEY = f"{SDK}/src/confidential/pqz_pool/viewkey.rs"
_BOTH_WAYS = sdk_test("--test binding every_async_call_has_a_blocking_twin", _U)
_EXPORTS = sdk_test("--test binding wasm_exports_every_binding_call", _U)
_P = '                #[cfg(feature = "pqz")] async '
_SCAN = "pqz_anon_scan / pqz_anon_scan_blocking (req: PqzAnonScanRequest) -> PqzAnonNotes;\n"

TASKS["13"] = [
    ("list-pool-call-dropped", [(_LIST, _P + _SCAN, "")], _BOTH_WAYS, "async calls without a twin"),
    (
        "list-twin-dropped",
        [(_LIST, _SCAN, _SCAN.replace("_blocking", "_sync"))],
        _BOTH_WAYS,
        "the twin's name",
    ),
    (
        "wasm-pool-export-dropped",
        [(_JS, "    fn pqz_anon_tax_review_one_deposit(", "    fn pqz_anon_tax_review_one_deposit_(")],
        _EXPORTS,
        "without a JS export",
    ),
    (
        "viewkey-as-bytes",
        [
            (_LIST, "check: String) -> PqzPoolKeyBytes;", "check: String) -> Vec<u8>;"),
            (
                _VIEWKEY,
                "    ) -> Result<Arc<SecretBytes>, SdkError> {",
                "    ) -> Result<Vec<u8>, SdkError> {",
            ),
            (
                _VIEWKEY,
                "e.1.map(Arc::new).ok_or(SdkError::Internal)",
                "e.1.map(|b| b.with(<[u8]>::to_vec)).ok_or(SdkError::Internal)",
            ),
        ],
        sdk_test("--test binding a_view_keys_bytes_are_a_secret_handle", _U),
        "left",
    ),
]
