# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 13 (the pool's calls in the bindings: ZAP-0086, CLI-SDK-0002): the list and its twins, the load check's bit, and the view
# key's custody in the browser. A row over bindings/js builds both wasm packages and runs one test of them.
_LIST = "clients/scaas-sdk/src/binding_list.rs"
_VIEW = "clients/scaas-sdk/src/confidential/pool_view.rs"
_DART = "clients/scaas-sdk/bindings/dart/lib/scaas_sdk.dart"
_JS = "clients/scaas-sdk/src/wasm/js.rs"
_CUSTODY = "clients/scaas-sdk/src/wasm/custody.rs"
_ENTRY = "clients/scaas-sdk/bindings/js/web/index.js"
_U = "vault,account,wallet,zether,pqz,pqz-set-n2304-kmax4096,dex,admin,classical-roots,uniffi,user-profile,zether-anon"
_BOTH_WAYS = sdk_test("--test binding every_async_call_has_a_blocking_twin", _U)
_ENTRIES = sdk_test("--test binding every_typed_entry_point_is_listed", _U)
_NAMED = sdk_test("--test binding the_named_calls_are_rows", _U)


def _js(name):
    return f"cd {SDK}/bindings/js && CARGO_INCREMENTAL=0 bash run.sh --test-name-pattern='{name}'"


_TRANSFER = _js("a view key crosses")
_EXPORTER = _js("the exporter: one approval")
_WATCHER = _js("the watcher: one attempt")
_COPIES = _js("a receive copies no field")
_GLUE = _js("each field crosses as a slice")
_HANDLES = _js("no copy call reaches a pool handle")
_WIPED = _js("a released handle leaves no view key")
_ALIAS = _js("the browser package gives no way")
_P = '                #[cfg(feature = "zether-anon")] async '
_OPENED = "    let bytes = SecretBytes::from_zeroizing(key.open(family.purpose(), &[], &sealed)?)?;"
_KEEP = "TABLE.with(|t| t.borrow_mut().held.insert(session.to_owned(), (family, Held::Session(key))));"
_OVER = "bytes(ciphertext) && ciphertext.length > sdk.pool_ciphertext_max(session)"
_END = "    sdk.pool_receive_end(session);\n"


def _kept_when(outcome):
    """The session put back after an attempt of that outcome."""
    return [(_CUSTODY, _OPENED, f"    let opened = key.open(family.purpose(), &[], &sealed);\n    if opened.{outcome}() {{\n        {_KEEP}\n    }}\n    let bytes = SecretBytes::from_zeroizing(opened?)?;")]


def _copy_call(name, args, act):
    """The copy call `name` taking a session's handle too."""
    at = f"pub fn {name}(handle: u32, {args}"
    return [
        (_JS, at, at.replace("handle: u32", "handle: JsValue")),
        (_JS, f"{{\n    let s = super::get::<SecretBytes>(handle).ok_or_else(|| err(SdkError::Argument)){act[0]}", f"{{\n    if handle.as_string().is_some_and(|h| h.contains(\"/session/\")) {{\n        {act[1]}\n    }}\n    let handle = from_js::<u32>(handle).map_err(err)?;\n    let s = super::get::<SecretBytes>(handle).ok_or_else(|| err(SdkError::Argument)){act[0]}"),
    ]


TASKS["13"] = [
    ("ffi-bit-not-asked", [(_DART, " | 1 << 33 | 1 << 35;", " | 1 << 33;")], sdk_test("--test binding the_load_check_asks_the_pools_bit", _U), "the_load_check_asks_the_pools_bit"),
    ("list-pool-call-dropped", [(_LIST, _P + "zether_anon_scan / zether_anon_scan_blocking (req: ZetherAnonScanRequest) -> ZetherAnonNotes;\n", "")], _BOTH_WAYS, "async calls without a twin"),
    ("list-twin-dropped", [(_LIST, "zether_anon_scan / zether_anon_scan_blocking (", "zether_anon_scan / zether_anon_scan_sync (")], _BOTH_WAYS, "the twin's name"),
    ("list-review-register-dropped", [(_LIST, '                #[cfg(feature = "evm")] async review_register / review_register_blocking (req: Register) -> Arc<UnsignedRegistration>;\n', "")], _BOTH_WAYS, "async calls without a twin"),
    ("list-taxed-pool-call-dropped", [(_LIST, _P + "zether_anon_tax_review / zether_anon_tax_review_blocking (r: ZetherAnonTaxPay, reported: Option<String>) -> ZetherTaxReview;\n", "")], _BOTH_WAYS, "async calls without a twin"),
    ("list-auditor-list-call-dropped", [(_LIST, "                async sign_zether_auditor_list_consent / sign_zether_auditor_list_consent_blocking (req: AuditorListConsent) -> String;\n", "")], _BOTH_WAYS, "async calls without a twin"),
    ("list-typed-entry-dropped", [(_LIST, _P + "zether_anon_ragequit / ", _P.replace('"zether-anon"', 'any()') + "zether_anon_ragequit / ")], _ENTRIES, "typed entry points not in the binding list"),
    ("wasm-pool-export-dropped", [(_JS, "    fn anon_receive_terms(p: Arc<AnonReceive>) -> Vec<AnonReceiveTerm> = Ok(p.terms());\n", "    fn zether_anon_receive_terms_(p: Arc<AnonReceive>) -> Vec<AnonReceiveTerm> = Ok(p.terms());\n")], sdk_test("--test binding wasm_exports_every_binding_call", _U), "without a JS export"),
    # the export's bytes as plain bytes in every language
    ("viewkey-as-bytes", [
        (_LIST, "check: String) -> PoolKeyBytes;", "check: String) -> Vec<u8>;"),
        (_VIEW, "    ) -> Result<Arc<SecretBytes>, SdkError> {", "    ) -> Result<Vec<u8>, SdkError> {"),
        (_VIEW, "e.1.map(Arc::new).ok_or(SdkError::Internal)", "e.1.map(|b| b.with(<[u8]>::to_vec)).ok_or(SdkError::Internal)"),
    ], sdk_test("--test binding a_view_keys_bytes_are_a_secret_handle", _U), "left"),
    # --- the browser's custody
    ("pool-export-copyable", [(_JS, "        Ok(custody::put_export(K::FAMILY, v).map_err(err)?.into())", "        Ok(super::put(v).into())")], _HANDLES, "the export: read"),
    ("pool-import-generic", [(_JS, "        custody::key_bytes(K::FAMILY, &from_js::<String>(v)?)", "        if let Some(s) = v.as_f64().and_then(|n| super::get::<SecretBytes>(n as u32)) {\n            return Ok(s);\n        }\n        custody::key_bytes(K::FAMILY, &from_js::<String>(v)?)")], _HANDLES, "an ordinary handle"),
    ("pool-transfer-local", [(_JS, '        ("ciphertext", bytes(&s.ciphertext)),', '        ("ciphertext", bytes(key.as_bytes())),')], _TRANSFER, "SealOpen"),
    ("pool-recipient-unchecked", [(_CUSTODY, "if e == id && k == kem_pk)", "if e == id && k.len() == kem_pk.len())")], _EXPORTER, "another recipient"),
    ("pool-approval-reuse", [(_CUSTODY, "    let (family, bytes) = export(id)?;\n", "    let (family, bytes) = export(id)?;\n    TABLE.with(|t| {\n        let (export, kem_pk) = (id.to_owned(), kem_pk.to_vec());\n        t.borrow_mut().held.insert(approval.to_owned(), (family, Held::Approval { export, kem_pk }))\n    });\n")], _EXPORTER, "a second seal"),
    ("pool-session-copyable-read", _copy_call("secret_read", "into: &Uint8Array)", ("?;", "into.fill(0, 0, 32);\n        return Ok(32);")), _HANDLES, "a live session: read"),
    ("pool-session-copyable-write", _copy_call("secret_write", "bytes: &mut [u8])", (";", "return Ok(());")), _HANDLES, "a live session: write"),
    ("pool-session-reuse-success", _kept_when("is_ok"), _WATCHER, "a spent session opens nothing"),
    ("pool-session-reuse-failure", _kept_when("is_err"), _WATCHER, "a changed tag: the valid seal after it"),
    ("pool-session-reuse-oversize", [(_ENTRY, _END, f"    if (!({_OVER})) sdk.pool_receive_end(session);\n")], _WATCHER, "one byte over the bound: the valid seal after it"),
    ("pool-session-reuse-length", [(_ENTRY, _END, f"    if ({_OVER}) sdk.pool_receive_end(session);\n")], _WATCHER, "mlkemCt one byte short: the valid seal after it"),
    # the lengths checked by the Rust body alone, after the glue copied every field
    ("pool-copy-before-length-check", [(_ENTRY, "  if (!ok) {\n", "  if (!ok && !bytes(ciphertext)) {\n")], _COPIES, "the ended session's text alone"),
    ("pool-glue-copies-before-check", [(_ENTRY, "  const ok =\n", '  try {\n    sdk.pool_export_approve("", x25519Eph, false);\n  } catch {}\n  const ok =\n')], _COPIES, "the session's text and every field"),
    ("pool-field-as-js-value", [
        (_JS, "    x25519_eph: &[u8],\n    ciphertext: &[u8],\n) -> Result<String, JsValue> {", "    x25519_eph: &Uint8Array,\n    ciphertext: &[u8],\n) -> Result<String, JsValue> {"),
        (_JS, "custody::open(session, version, scheme, mlkem_ct, x25519_eph, ciphertext)", "custody::open(session, version, scheme, mlkem_ct, &x25519_eph.to_vec(), ciphertext)"),
    ], _GLUE, "x25519_eph is not copied by the glue"),
    ("pool-loader-gives-the-exports", [(_ENTRY, "  await load(input);\n", "  return load(input);\n")], _ALIAS, "the loader gives nothing"),
    # a copy of the opened key that nothing wipes (`black_box`: the compiler drops one nothing reads), and a release that drops the handle's name alone
    ("pool-opened-copy-kept", [(_CUSTODY, _OPENED, "    let opened = key.open(family.purpose(), &[], &sealed)?;\n    core::mem::forget(core::hint::black_box(opened.to_vec()));\n    let bytes = SecretBytes::from_zeroizing(opened)?;")], _WIPED, "the released key and view"),
    ("pool-export-kept", [(_CUSTODY, "TABLE.with(|t| t.borrow_mut().held.remove(id).is_some())", "TABLE.with(|t| {\n        let v = t.borrow_mut().held.remove(id);\n        let held = v.is_some();\n        core::mem::forget(v);\n        held\n    })")], _WIPED, "the released export"),
    # the incoming key `o`, a hash's output, left where its word was written out
    ("pool-hash-word-left-on-the-heap", [("clients/zether-prover/pool/src/tree.rs", "&zeroize::Zeroizing::new(f.into_bigint().to_bytes_be())", "&f.into_bigint().to_bytes_be()")], _WIPED, "the released export"),
    ("pool-memory-alias", [(_JS, "/// A JS object of `fields`; bytes are a", "#[wasm_bindgen]\npub fn wasm_memory() -> JsValue {\n    wasm_bindgen::memory()\n}\n\n/// A JS object of `fields`; bytes are a")], _ALIAS, "wasm_memory()"),
]
