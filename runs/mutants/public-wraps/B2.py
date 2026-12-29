# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task B2's mutants (plan 2026-12-04-public-wraps: what Part S leaves of `mode` in the SDK, and the wrap's refusal of
PWR-0015), loaded by runs/2026-12-04-public-wraps-mutants.py: the spec's M37 in its AUDITOR_BLIND_TO_POOL form and its
wrap forms (the refusal turned into a pass, the refusal dropped from one deposit entry, once per entry, a new entry left
unclassified). M37's "decided by a chain read" form has no source edit: `admin::pool::apply` takes the request alone
(kind, pool word, config), so no read can reach it. M40's `mode` form is PQZ L2 Task 3's `node-mode-defaults-to-zero`,
not re-run here. Each runs scaas-sdk's tests on the fake chain with CI's feature set; its expected text is the killing
test's failure header. UNAUDITED tooling."""

POOL = "clients/scaas-sdk/src/admin/pool.rs"
ADMIN = "clients/scaas-sdk/src/admin.rs"
OPS = "clients/scaas-sdk/src/wallet/ops.rs"
ZE = "clients/scaas-sdk/src/confidential/zether.rs"
PQ = "clients/scaas-sdk/src/confidential/pqz.rs"
DEX = "clients/scaas-sdk/src/dex.rs"
PREP = "clients/scaas-sdk/src/op/prepared.rs"
PW = "clients/scaas-sdk/src/wallet/public_wraps.rs"

FEATURES = (
    "vault,account,wallet,zether,pqz,pqz-set-n2304-kmax4096,dex,admin,classical-roots,app-core,pqchat-records,near,"
    "algorand,cosmos,aptos,solana,soroban,sui,ton"
)


def cargo(target):
    return f'"$CAPPED" cargo test --locked --manifest-path clients/scaas-sdk/Cargo.toml --features {FEATURES} {target}'


def dies(test):
    return f"---- {test} stdout ----"


BLIND = "    Ok(mode == 0 && (2..=5).contains(&kind) && auditor != 0)\n"
DEP_CHECK = "                    $( if req.$dep {\n"
SHIELD = "        if r.underlying_fee_on_top {\n"
ORDER = "        if req.underlying_fee_on_top {\n"
LIB_POOL = cargo("--lib -- admin::pool")
LIB_ADMIN = cargo("--lib -- admin::tests::create_token_pool_and_auditor_warning")
OPS_T = cargo("--test wallet_ops -- deposit_rows_refuse_a_fee_on_top_underlying")


def per_entry(name):
    return (
        f"M37-refusal-dropped-{name}",
        [(OPS, DEP_CHECK, f'                    $( if req.$dep && $name != "{name}" {{\n')],
        OPS_T,
        dies("deposit_rows_refuse_a_fee_on_top_underlying"),
    )


MUTANTS = [
    ("M37-blind-on-custom-and-off", [(POOL, BLIND, BLIND.replace("mode == 0 && ", ""))],
     LIB_POOL, dies("admin::pool::tests::auditor_blind_to_pool_on_the_request_alone")),
    ("M37-blind-on-every-kind", [(POOL, BLIND, BLIND.replace("(2..=5)", "(0..=13)"))],
     LIB_POOL, dies("admin::pool::tests::auditor_blind_to_pool_on_the_request_alone")),
    ("M37-blind-without-auditor", [(POOL, BLIND, BLIND.replace(" && auditor != 0", ""))],
     LIB_POOL, dies("admin::pool::tests::auditor_blind_to_pool_on_the_request_alone")),
    ("M37-omitted-pool-not-zero",
     [(POOL, '        None | Some("default") => Ok(0),\n', '        None => Ok(2),\n        Some("default") => Ok(0),\n')],
     LIB_POOL, dies("admin::pool::tests::omitted_pool_builds_mode_zero")),
    ("M37-warning-not-in-prepared", [(ADMIN, "                if blind {\n", "                if false {\n")],
     LIB_ADMIN, dies("admin::tests::create_token_pool_and_auditor_warning")),
    ("M37-refusal-a-pass",
     [(OPS, "                        return Err(SdkError::UnderlyingFeeOnTop);\n",
       "                        let _ = SdkError::UnderlyingFeeOnTop;\n")],
     OPS_T, dies("deposit_rows_refuse_a_fee_on_top_underlying")),
    per_entry("Wrap"),
    per_entry("WrapLeg"),
    per_entry("AddReserve"),
    per_entry("WrapToUA"),
    ("M37-refusal-dropped-ZetherWrapShield", [(ZE, SHIELD, "        if false && r.underlying_fee_on_top {\n")],
     cargo("--test confidential"), "test result: FAILED"),
    ("M37-refusal-dropped-PqzWrapShield", [(PQ, SHIELD, "        if false && r.underlying_fee_on_top {\n")],
     cargo("--test confidential_pqz"), "test result: FAILED"),
    ("M37-refusal-dropped-WrapOrder", [(DEX, ORDER, "        if false && req.underlying_fee_on_top {\n")],
     cargo("--test dex"), "test result: FAILED"),
    ("M37-new-entry-unclassified",
     [(PREP, '    ("mtxExecuteTransfer", TOKEN_KINDS),\n',
       '    ("mtxExecuteTransfer", TOKEN_KINDS),\n    ("mtxNewEntry", TOKEN_KINDS),\n')],
     cargo("--lib -- deposit_tests"), dies("op::prepared::deposit_tests::every_entry_is_classified_deposit_or_not")),
    # PWR-0002's read (owner 2026-12-20: always on a pool kind): a failed read as "off", kind 5 not asked
    ("PR-failed-read-off", [(PW, 'let b = view(pool, &at, t.into(), selector("poolOn()")).await?;',
                             'let b = view(pool, &at, t.into(), selector("poolOn()")).await.unwrap_or(vec![0; 32]);')],
     cargo("--test public_wraps -- pool_read_always_on_a_pool_kind"), dies("pool_read_always_on_a_pool_kind")),
    ("PR-kind5-not-asked", [(PW, "if !(2..=5).contains(&kind) {", "if !(2..=4).contains(&kind) {")],
     cargo("--test public_wraps -- pool_read_always_on_a_pool_kind"), dies("pool_read_always_on_a_pool_kind")),
]
