# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 21: the payer's resend.
_S = "clients/scaas-sdk/src/confidential/pqz_pool/resend.rs"
_U = "clients/ua-rs/src/facade/pqz_pool/resend.rs"
_V = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"


def _t(name):
    return sdk_test(f"--lib pqz_pool::resend::tests::{name}", _V)


_KEPT_KEY = _t("pqz_anon_resend_uses_the_kept_key")

TASKS["21"] = [
    (
        # the registry holds a key's hash alone: the read and the version it answers are the whole of the fault
        "resend-key-read-again",
        [
            (
                _S,
                "    let of = of.ok_or(SdkError::Argument)?;\n",
                "    let mut of = of.ok_or(SdkError::Argument)?;\n"
                "    let to = of.request.get(\"recipient\").and_then(Value::as_str).unwrap_or_default();\n"
                "    let to = super::scan::word32(to)?;\n"
                "    let now = crate::confidential::receive::facts::<super::records::Pqz>(on.who.sdk, on.chain, to, on.token);\n"
                "    if let Some(h) = now.await?.versions.get(&1) {\n"
                "        super::door::set(&mut of.request, \"kemPkHash\", crate::text::hex(h).into())?;\n"
                "    }\n",
            )
        ],
        _KEPT_KEY,
        "left: [",
    ),
    (
        "resend-latest-version",
        [(_U, "kem_version: request.kem_version,", "kem_version: request.kem_version + 1,")],
        _KEPT_KEY,
        "0x0000000000000002",
    ),
    (
        "resend-foreign-opening",
        [
            (
                _U,
                "            let Match::At(at) = w.placed(l, &h, &e, id)? else {\n"
                "                return Err(Error::Argument);\n"
                "            };\n",
                "            let at = match w.placed(l, &h, &e, id)? {\n"
                "                Match::At(at) => at,\n"
                "                _ => d.leaf(),\n"
                "            };\n",
            )
        ],
        _t("pqz_anon_resend_only_an_own_payment"),
        "other terms",
    ),
    (
        "resend-sent-by-sdk",
        [
            (
                _S,
                "    let r = r.get(\"resend\").filter(|r| r.is_object());\n",
                "    let _ = crate::confidential::receive::msig_read(on.who.sdk, on.chain, on.who.ua, None).await;\n"
                "    let r = r.get(\"resend\").filter(|r| r.is_object());\n",
            )
        ],
        _KEPT_KEY,
        "left: [",
    ),
]
