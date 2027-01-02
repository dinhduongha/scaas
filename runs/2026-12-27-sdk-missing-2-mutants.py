# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of the second set of the SDK's open items: MSIGDEX (CLI-SDK-0041: an `msig` signs a DEX order), SETTERS (the six calls
that set a token's tax: their gas rows), ROOM (CLI-SDK-0030: a plain debit whose row has no room is refused before its proof),
SENT (ZTX-0033, PTX-0045: the lists of what was paid ask together, a shared key once), RESEND (a send or a poll that was on its way
when the user sent the operation again takes neither its path nor its signed transaction from the row).
One list per task, chosen by SM2_TASK=<id>; record runs/2026-12-27-sdk-missing-2-<id>-mutants.txt (full output in the
git-ignored .log beside it). runs/mutants_lib.py on scripts/mutant_guard.py. Each mutant names its killing test and that test's
failure text. Usage: SM2_TASK=<id> python3 runs/2026-12-27-sdk-missing-2-mutants.py check | run [name ...]. UNAUDITED
tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

FEATURES = (
    "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,dex,admin,classical-roots,app-core,"
    "pqchat-records,near,algorand,cosmos,aptos,solana,soroban,sui,ton"
)
SRC = "clients/scaas-sdk/src/"
DEX, MSIG, STATE = SRC + "dex.rs", SRC + "account/msig.rs", SRC + "op/state.rs"
CONF = SRC + "confidential/"


def sdk(target, name):
    """One test of the SDK, by its name in one target."""
    run = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline"
    return f"cd clients/scaas-sdk && {run} --features {FEATURES} {target} -- --exact {name}"


def order(name):
    return sdk("--lib", f"account::msig::tests::dex::{name}")


TWO = order("msig_signs_an_order_on_two_devices")
CANCEL = order("msig_cancels_what_it_signed")
NONCE = order("msig_member_signs_no_nonce_its_device_read")
FORMS = order("msig_forms_the_dex_checks_are_refused")
WINDOW = order("msig_order_past_its_window_asks_no_member")
MINIMAL = order("msig_order_needs_an_active_minimal_set")
PQZ = sdk("--test confidential_pqz", "a_full_store_refuses_a_debit_before_its_proof")
ZETHER = sdk("--test confidential", "zether_full_store_refuses_a_debit_before_its_proof")
_REFUSED = "    if by_dex {\n        return Err(SdkError::MsigDexFormRefused);"
_ENDED = "self.ops.iter_mut().filter(|r| r.end().is_some())"

TASKS = {}
TASKS["MSIGDEX"] = [
    (
        "the-check-after-the-members",
        [
            (
                MSIG,
                "    check_first(sdk, slots, check).await?;\n    uasig(sdk, chain, &ua, slots, check).await",
                "    let s = uasig(sdk, chain, &ua, slots, check).await?;\n    check_first(sdk, slots, check).await?;\n    Ok(s)",
            )
        ],
        WINDOW,
        "panicked",
    ),
    (
        "a-member-signs-unchecked",
        [
            (
                MSIG,
                "    for check in checks {\n        check_first(sdk, slots, check).await?;\n    }\n",
                "",
            )
        ],
        WINDOW,
        "panicked",
    ),
    ("the-prepares-clock", [(DEX, "        *now = at;", "        let _ = (now, at);")], WINDOW, "PolicyRefused"),
    ("the-dexs-form-taken", [(DEX, _REFUSED, _REFUSED.replace("by_dex", "false"))], FORMS, "MsigDexFormRefused"),
    (
        "the-general-name",
        [(DEX, _REFUSED, _REFUSED.replace("MsigDexFormRefused", "Argument"))],
        FORMS,
        "MsigDexFormRefused",
    ),
    ("a-position-given", [(DEX, "outside || !position.is_zero()", "outside")], FORMS, "MsigDexFormRefused"),
    ("an-outside-input", [(DEX, "outside || !position.is_zero()", "!position.is_zero()")], FORMS, "MsigDexFormRefused"),
    (
        "one-outside-orders-cancel",
        [(DEX, "if !ua && matches!(req.signer, KeyRef::Msig { .. }) {", "if false {")],
        FORMS,
        "MsigDexFormRefused",
    ),
    (
        "below-its-weight",
        [(DEX, "authorizes(sdk, chain, ua).await;", "authorizes(sdk, chain, ua).await.or(Ok(()));")],
        MINIMAL,
        "MsigSlotInactive",
    ),
    ("a-set-not-minimal", [(MSIG, "        slots_minimal(&views, v, &slots)?;", "")], MINIMAL, "UAPoP"),
    (
        "a-member-not-accepted",
        [(MSIG, "    slots_active(&views, v, slots)?;\n    let d = match has_native", "    let d = match has_native")],
        MINIMAL,
        "MsigSlotInactive",
    ),
    (
        "a-single-keys-form",
        [(DEX, "scaas_ua::json::uasig_json(&s)", "signature_json(true, &s).to_string()")],
        TWO,
        "panicked",
    ),
    ("a-member-reads-the-floor", [(DEX, "if req.min_nonce.is_none() {", "if false {")], CANCEL, "Argument"),
    (
        "a-liquidity-order-under-metatx",
        [("clients/ua-rs/src/wallet/policy.rs", ' | "LiquidityOrder" | "CancelUAOrder"\n', ' | "CancelUAOrder"\n')],
        TWO,
        "g.verified(&auth",
    ),
    (
        "a-lanes-cancel-under-metatx",
        [("clients/ua-rs/src/wallet/policy.rs", ' | "UAInvalidateNonces" => "trade"', ' => "trade"')],
        CANCEL,
        "the lane's cancel",
    ),
    ("a-member-signs-a-nonce-it-read", [(DEX, "if !order.nonce_named {", "if false {")], NONCE, "a nonce read"),
    ("the-sold-token-unnamed", [(DEX, '("sellToken".into(), sell)', '("token".into(), sell)')], TWO, "sellToken"),
]
TASKS["SETTERS"] = [
    (
        f"{entry}-without-its-row",
        [(SRC + "op/prepared.rs", f'    ("{entry}", &["gov_router"]),\n', "")],
        sdk("--lib", "admin::tests::tax_setters_are_shown_and_quoted"),
        "panicked",
    )
    for entry in ("mtxSetTaxRate", "mtxSetConfTaxClass")
]
TASKS["ROOM"] = [
    (
        "no-room-asked-for-pqz",
        [(CONF + "pqz_debit.rs", "state::room(&sdk, state::row_room(proof + BESIDE)).await?;", "")],
        PQZ,
        "StateFull",
    ),
    (
        "no-room-asked-for-zether",
        [(CONF + "zether.rs", "state::room(&sdk, state::row_room(calldata)).await?;", "")],
        ZETHER,
        "StateFull",
    ),
    ("a-decided-one-kept-whole", [(STATE, "r.calldata = String::new();", "")], PQZ, "decided ones hold no room"),
    ("a-reverted-one-cut", [(STATE, _ENDED, _ENDED.replace("r.end().is_some()", "r.terminal()"))], PQZ, "reverted"),
    (
        "the-room-of-four-copies",
        [(STATE, "    12 * calldata + 65_536", "    8 * calldata + 65_536")],
        sdk("--lib", "op::state::tests::the_room_asked_holds_a_row_with_its_verdict"),
        "no room for",
    ),
    ("one-under-way-cut", [(STATE, _ENDED, "self.ops.iter_mut()")], PQZ, "sent"),
]
_PQZ_SENT = sdk("--test confidential_tax_sent", "tax_sent_requests_by_payments")
_ZETHER_SENT = "confidential::zether_tax::tests::sent::"
TASKS["SENT"] = [
    (
        "one-at-a-time",
        [(SRC + "line.rs", "pub(crate) const AHEAD: usize = 32;", "pub(crate) const AHEAD: usize = 1;")],
        sdk("--test confidential_tax_sent", "tax_sent_asks_counters_together"),
        "left",
    ),
    (
        "one-at-a-time-zether",
        [(SRC + "line.rs", "pub(crate) const AHEAD: usize = 32;", "pub(crate) const AHEAD: usize = 1;")],
        sdk("--lib", _ZETHER_SENT + "ztax_sent_asks_counters_together"),
        "left",
    ),
    (
        "a-shared-key-again",
        [(CONF + "pqz_tax_sent.rs", "let distinct: BTreeSet<_> = named", "let distinct: Vec<_> = named")],
        _PQZ_SENT,
        "none twice",
    ),
    (
        "a-shared-key-again-zether",
        [(CONF + "zether_tax_sent.rs", "let distinct: BTreeSet<_> = named", "let distinct: Vec<_> = named")],
        sdk("--lib", _ZETHER_SENT + "ztax_sent_requests_by_payments"),
        "panicked",
    ),
]

_OPS = "op::tests::"
_SOROBAN = sdk("--test soroban_ops", "a_submit_that_another_overtook_sends_nothing")
_POSTS = "// it ended meanwhile, or another call sends it another way\n"
_SENDS = "// as above: a transaction no row holds is not sent\n"
_OVER = "                        if !state::put_over(&sdk, &row, &read).await?"
TASKS["RESEND"] = [
    (
        "a-late-send-over-the-resend",
        [(STATE, "            Some(r) if !read.same_send(r) => return r.keep_facts(row),\n", "")],
        sdk("--lib", _OPS + "a_send_cut_across_by_a_resend_leaves_its_transaction"),
        "left",
    ),
    (
        "a-resend-over-another",
        [
            (
                SRC + "op/submit.rs",
                "if !state::put_over(&sdk, &row, &read)",
                "if !state::put_over(&sdk, &row, &state::row(&sdk, &op).await?)",
            )
        ],
        sdk("--lib", _OPS + "a_resend_that_another_overtook_sends_nothing"),
        "panicked",
    ),
    (
        "the-path-not-compared",
        [(STATE, "(&self.path, &self.raw) == (&now.path, &now.raw)", "self.raw == now.raw")],
        sdk("--lib", _OPS + "a_held_copy_is_written_over_an_unmoved_row_alone"),
        "another way",
    ),
    (
        "a-dead-job-forgotten-with-its-copy",
        [(STATE, "let dead = self.keep_dead(&mut late.clone());", "let dead = false;")],
        sdk("--lib", "confidential::pool_withdraw::tests::no_attempt_while_a_relayer_holds_the_job"),
        "left",
    ),
    (
        "a-landing-dropped-with-its-copy",
        [(STATE, 'let landed = late.state == "landed" && self.state != "landed";', "let landed = false;")],
        sdk("--lib", _OPS + "a_send_cut_across_by_a_resend_leaves_its_transaction"),
        "a landing",
    ),
    (
        "soroban-gateway-post-though-overtaken",
        [(SRC + "wallet/families/soroban_ops.rs", _POSTS + _OVER, _POSTS + _OVER + " && false")],
        _SOROBAN,
        "by the gateways",
    ),
    (
        "soroban-transaction-though-overtaken",
        [(SRC + "wallet/families/soroban_ops.rs", _SENDS + _OVER, _SENDS + _OVER + " && false")],
        _SOROBAN,
        "by an own account",
    ),
]

if __name__ == "__main__":
    task = os.environ.get("SM2_TASK", "")
    if task not in TASKS:
        sys.exit(f"SM2_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-27-sdk-missing-2")
