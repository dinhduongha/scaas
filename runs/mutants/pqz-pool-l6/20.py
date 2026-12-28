# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 20: an `msig` as a depositor and as the ASP.
_D = "clients/scaas-sdk/src/confidential/pqz_pool"
_V = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"


def _t(name):
    return sdk_test(f"--lib pqz_pool::public::tests::cosign::{name}", _V)


_CHECKS_FIRST = _t("pqz_anon_deposit_by_msig_cosigner_checks_first")

TASKS["20"] = [
    (
        # the slot signs with no custody of its own to refuse it: `scaas-ua`'s cosigner call takes none unchecked, so the
        # refusal is not the attestation's any more
        "msig-deposit-cosigner-unchecked",
        [
            (f"{_D}/cosign.rs", "            checked(&c)?;\n", ""),
            (
                f"{_D}/cosign.rs",
                "    checked(&custody(c.clone(), &json!(hex(&r.first)), &now)?)?;\n",
                "    let _ = (custody(c.clone(), &json!(hex(&r.first)), &now)?, checked);\n",
            ),
        ],
        _CHECKS_FIRST,
        "no member any more",
    ),
    (
        "msig-custody-payee-not-compared",
        [
            (
                "clients/ua-rs/src/facade/pqz_pool/custody.rs",
                "    let f = PoolFamily::Pqz;\n    match payee {",
                "    let f = PoolFamily::Pqz;\n    match payee.filter(|_| false) {",
            )
        ],
        _CHECKS_FIRST,
        "another payee: checked",
    ),
    (
        "msig-structure-from-an-earlier-read",
        [
            (
                "clients/scaas-sdk/src/account/msig.rs",
                "        if signed != now {\n",
                "        if false && signed != now {\n",
            )
        ],
        _t("pqz_anon_deposit_by_msig_structure_changed"),
        "PreparedStale",
    ),
    (
        "pool-signer-holder-check-dropped",
        [
            (
                "clients/scaas-sdk/src/account/msig.rs",
                "    if !scaas_ua::wallet::msig_holds_pqz(",
                "    if false && !scaas_ua::wallet::msig_holds_pqz(",
            )
        ],
        _t("pqz_anon_pool_signer_not_a_holder"),
        "an msig of P-256 keys: a root",
    ),
    (
        "asp-root-row-not-shown",
        [(f"{_D}/public.rs", 'review: vec![line("sequence", &next)],', 'review: vec![line("batch", &next)],')],
        _t("pqz_anon_asp_root_by_msig_lands"),
        "no line sequence",
    ),
    (
        "msig-ragequit-still-argument",
        [
            (
                f"{_D}/ragequit.rs",
                "async fn ragequit(sdk: &Arc<Sdk>, r: PqzAnonRagequit) -> Result<Arc<Prepared>, SdkError> {\n",
                "async fn ragequit(sdk: &Arc<Sdk>, r: PqzAnonRagequit) -> Result<Arc<Prepared>, SdkError> {\n"
                "    if matches!(r.key, crate::op::KeyRef::Msig { .. }) {\n        return Err(SdkError::Argument);\n    }\n",
            )
        ],
        _t("pqz_anon_ragequit_by_msig_lands"),
        "Argument",
    ),
]
