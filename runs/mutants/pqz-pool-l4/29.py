# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Tasks 26 and 29 over the machine: the signed direct entries, their paths and ends, the exclusion.
_P = "clients/scaas-sdk/src/confidential/pqz_pool/"
_O = "clients/scaas-sdk/src/op/"
_V = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"
def _t(name):  # noqa: E302
    return sdk_test(f"--lib pqz_pool::public::tests::{name}", _V)
TASKS["29"] = [
    (
        "public-deposit-skips-the-request-check",
        [(_P + "public.rs", "if terms_of(&t.token, &v, published)? != *confirmed {", "if false {")],
        _t("public_deposit_for_another_owner"),
        "assertion `left == right` failed",
    ),
    (
        "outgoing-record-not-kept",
        [(_P + "public.rs", "put(&shelf, &name, &seal(&h, *kind, &scope, of)?).await?;", "let _ = (&name, seal(&h, *kind, &scope, of)?);")],
        _t("public_deposit_for_another_owner"),
        "the outgoing record is kept",
    ),
    (
        "asp-of-another-ua-accepted",
        [(_P + "public.rs", "t.association != NAMED_ASP || t.asp != ua", "t.association != NAMED_ASP")],
        _t("asp_root_posted"),
        "another UA's pool",
    ),
    (
        "asp-sequence-of-the-prepare-dropped",
        [(_P + "public.rs", "        seq: t.asp_seq,\n", "        seq: 0,\n")],
        _t("asp_root_posted"),
        "assertion `left == right` failed",
    ),
    (
        "asp-signed-at-the-prepare",
        [(_P + "public.rs", "    let body = super::door::bytes(&post.body(&post.shown())?)?;\n", "    let body = super::door::bytes(&post.body(&post.shown())?)?;\n    #[cfg(test)]\n    sdk.signs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);\n")],
        _t("asp_root_posted"),
        "signed at the submit",
    ),
    (
        "pool-row-not-on-the-lane",
        [(_O + "submit.rs", 'row.kind == "pqz" && PQZ_POOL.contains', 'row.kind == "none" && PQZ_POOL.contains')],
        _t("asp_root_posted"),
        "LaneCommitted",
    ),
    (
        "unlisted-gateway-is-a-path",
        [(_O + "pool_door.rs", '"pqz" => pqz_pool_token(c, token).ok()??.fee0_entries,', '"pqz" => vec![entry.to_owned()],')],
        _t("a_signed_direct_entry_has_three_paths_or_none"),
        "SubmitPathNone",
    ),
    (
        "expired-shown-live",
        [(_O + "follow.rs", "        ops::End::Expired => OpState::Expired { basis },\n", "        ops::End::Expired => OpState::InFlight { detail: tx_detail(pool, row, choice).await },\n")],
        _t("a_direct_entry_expires_by_its_block"),
        "InFlight",
    ),
    (
        "consumed-without-its-reason",
        [(_O + "follow.rs", "            row.refusal = Some(why.said().into());\n", "            let _ = why.said();\n")],
        _t("asp_root_posted"),
        "Option::unwrap()",
    ),
    (
        "exclusion-path-of-any-root",
        [(_P + "pages.rs", 'if last.get("root") != Some(&json!(hex(root.as_slice()))) {', 'if last.get("root").is_none() {')],
        _t("exclusion_direct_and_through_the_router"),
        "assertion `left != right` failed",
    ),
    (
        "exclusion-path-in-another-form",
        [("clients/scaas-sdk/src/admin/pqz_anon.rs", '"w0": d.w0.to_string()', '"w0": hex(&d.w0.to_be_bytes::<32>())')],
        _t("exclusion_direct_and_through_the_router"),
        "PreparedStale",
    ),
    (
        "stale-exclusion-quoted",
        [(_O + "submit.rs", "    crate::admin::exclusion::fresh(sdk, p).await?;\n", "")],
        _t("exclusion_direct_and_through_the_router"),
        "PreparedStale",
    ),
    (
        "excluded-deposit-again",
        [(_P + "pages.rs", ".is_none_or(|d| d.excluded)", ".is_none()")],
        _t("exclusion_direct_and_through_the_router"),
        "assertion `left == right` failed",
    ),
    (
        "msig-exclusion-by-the-generic-route",
        [("clients/scaas-sdk/src/admin/exclusion.rs", "super::pqz_anon::EXCLUDE => super::pqz_anon::checked(sdk, p)?,", "super::pqz_anon::EXCLUDE if p.t.ids => super::pqz_anon::checked(sdk, p)?,")],
        _t("exclusion_by_an_msig_holder"),
        "called `Result::unwrap()`",
    ),
    (
        "stale-path-is-signed-by-a-member",
        [("clients/scaas-sdk/src/account/msig.rs", "                crate::admin::exclusion::fresh(&sdk, &prepared).await?;\n", "")],
        _t("exclusion_by_an_msig_holder"),
        "a deposit since",
    ),
    (
        "kind-without-a-pool-signature-prepares",
        [(_P + "public.rs", "Key::Ua(_, k) if scaas_ua::is_pqz_holder(k.kind()) => {", "Key::Ua(_, k) => {")],
        _t("asp_root_posted"),
        "a kind with no pool signature",
    ),
]
