# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 24: the pool's scan by an msig auditor and by the auditor of a token with its own key and no opening.
_P = "clients/scaas-sdk/src/confidential/pqz_pool/audit.rs"
_V = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"


def _t(name):
    return sdk_test(f"--lib pqz_pool::audit::world_tests::{name}", _V)


TASKS["24"] = [
    (
        # the key is derived as a single holder's, for the msig's UA
        "audit-scan-msig-derived-handle",
        [(_P, "        if let Some(open) = &self.group {", "        if let Some(open) = self.group.as_ref().filter(|_| version == 0) {")],
        _t("pqz_anon_audit_scan_msig_auditor"),
        "Argument",
    ),
    (
        "audit-scan-accepts-the-exposure-itself",
        [
            (_P, "!r.accept_token_key_exposure", "false"),
            (_P, "if !self.r.accept_token_key_exposure {", "if !self.r.accept_token_key_exposure && version == 0 {"),
        ],
        _t("pqz_anon_audit_scan_own_key_token"),
        "TokenKeyExposureNotAccepted",
    ),
    (
        # a reader that is refused gets the rows it could read
        "audit-scan-refusal-as-partial-rows",
        [(_P, "|_| group_refused(&f, &st)", "|_| group_refused(&f, &st).filter(|_| false)")],
        _t("pqz_anon_audit_scan_msig_auditor"),
        "on one node's word",
    ),
]
