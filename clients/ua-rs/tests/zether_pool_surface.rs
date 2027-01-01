// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 24 (ZAP-0076: "nothing else that touches a secret"; plan review U-6, fix rounds 2-5, controller
//! call 13): the closed surface. `pool_surface_is_closed` reads every public item of the pool's modules
//! (`src/facade/zether_pool/`, `src/wallet/pool.rs`, `src/wallet/pool/`) from the source and compares them with
//! [`SURFACE`]: an item added (a secret getter) or removed fails. `pool_signing_routes_are_closed` reads every public
//! function of the library whose name says it signs (`sign`, `sig`, `attest`, `challenge`; `seal`: a
//! sealed container carries its sender's signature) and the Zether facade's
//! command list, and compares them with [`ROUTES`] / [`ZETHER_COMMANDS`], each route with its class of controller call
//! 13: (a) takes a struct or a record and checks it or refuses the pool's; (b) takes a purpose and refuses
//! `zether-pool`; (b′) its purpose fixed inside it and not the pool's; (c) "sees no struct"; (d) "opt-in,
//! uninterpreted"; `-` not a route. A signing route absent from the table fails; the pool structs refused by the
//! generic route and the pool purpose by a class (b) route are run, beside their controls. The pool's own commands are
//! `pool_surface_is_closed`'s (the checked calls, class (a)). UNAUDITED.
use scaas_ua::purpose_tag;
use scaas_ua::wallet::{
    scaas_typed_data, sign_scaas, Error, Expect, Network, Signer, TypedData, Wallet,
};
use serde_json::Value;

#[path = "support/signing_routes.rs"]
mod signing_routes;
use signing_routes::{class_says, items_of, rel, routes_are_the_tree, rs_files, src};

/// Controller call 13's claim, in full: the routes' table says no more than this.
const CLAIM: &str = "No route that is told it signs a pool struct, is handed a pool's record, or is told the pool's \
purpose, signs without the check; ZAP-0075's check is not claimed for classes (c) and (d), where the route is handed \
a digest or a message the caller built and nothing to check it against.";

/// ZAP-0076's surface: every public item of the pool's modules, per file (the `vectors_*` items and the `vectors`
/// modules' types exist only under feature `vectors`, the test-only build).
/// The taxed payment's two (ZPX-0003): `cmd.rs` `pool_pay_with_tax` is the withdraw's checked call for `mtxPoolPayWithTax`: it
/// opens this handle's own note alone, takes what it encrypts to from the checked build read of the same token, and returns the
/// entry's public arguments, the amounts its own caller gave and the note's change, never an opening or a key;
/// `typed.rs` `pay_with_tax` hashes public fields into the statement and its `ctx`, with no handle.
/// The `…second_auditor` names (SAU-0013, SAU-0014) are their twins' with a copy for C: they return C's copy and its commitment beside
/// what the twin returns, both public in the entry. No key signs one: the payment's proof is over the `ctx` of the statement
/// `ZetherPoolPayWithTaxSecondAuditorCtx` (`cmd.rs` `pool_pay_with_tax_second_auditor`: the twin's fields, C's UA as the struct's last
/// member and C's copy in the credit's hash) or `ZetherPoolWithdrawHiddenSecondAuditorCtx` (`poolWithdraw` with
/// `payout.hidden.secondAuditor`: C's UA, the reference and the copy, the same); the copy's commitment is in no digest, and the proof's
/// link absorbs it. That member of `poolWithdraw`'s arguments is no command and no name of its own.
const SURFACE: &[(&str, &str)] = &[
    ("facade/zether_pool/cmd.rs", "FREE FULL INCOMING pool_call pool_call pool_call pool_call pool_call pool_commands_json PoolCommand POOL_COMMANDS PoolHandles pool_keys_load pool_pay_with_tax pool_pay_with_tax_second_auditor POOL_RUN_PAGES POOL_RUN_RECORDS POOL_RUN_WORDS pool_view_import pool_view_key_export pool_view_key_export SPEND vectors_pool_count_refusals vectors_pool_dispatched vectors_pool_keys_test_string"),
    ("facade/zether_pool/cmd/vectors.rs", "vectors_pool_call"),
    ("facade/zether_pool/keys.rs", "build CIRCUIT_LEGO from_transcript key_digest PoolKeys POOL_TRANSCRIPT_LEN vectors_key_builds vectors_test_string vectors_transcript_hashes"),
    ("facade/zether_pool/link.rs", "LinkCredit LinkLabel LinkRead pool_deposit_read pool_link_read pool_taxed_copies TaxedCopies"),
    ("facade/zether_pool/mod.rs", "cmd keys link pool_crate_version published ragequit tree typed wire"),
    ("facade/zether_pool/published.rs", "PUB_CODE_LEN_MAX PUB_CODE_MAX published_request_check published_request_step PublishedRequestStep PUB_WORDS_MAX"),
    ("facade/zether_pool/ragequit.rs", "pool_verify_ragequit"),
    ("facade/zether_pool/tree.rs", "AspEntry AspPath asp_tree association_leaf association_tree DepositPosition DEPTH empty new note_leaf note_tree PAGE_MAX path PathFollow path_root RUN_MAX_PAGES TreeRun TreeState Word"),
    ("facade/zether_pool/typed.rs", "asp_root ctx_of custody_deposit deposit_hidden deposit_public exclude pay_with_tax pay_with_tax_second_auditor PayeeTerms PoolDomain PoolTyped ragequit type_string withdraw withdraw_hidden withdraw_hidden_second_auditor"),
    ("facade/zether_pool/wire.rs", "a_k k KEM_CT KEM_PK kem_pk_hash kem_version kem_version leaf_index PaymentRequest recipient request_check Resend resend_check SEALED_NOTE vectors_decodes"),
    ("wallet/pool.rs", "address chain_uid PoolChain token ua vectors_chain vectors_creator_memo_key vectors_diversifier vectors_fresh_rho vectors_ivk_seed_v vectors_pool_fs vectors_pool_key_uses vectors_rho vectors_rho_change Word ZetherPoolSpend"),
    ("wallet/pool/custody.rs", "CustodyAsked custody_attest custody_check custody_decode CustodyRecord"),
    ("wallet/pool/custody_rule.rs", "CustodyAttestation CustodyAttested CustodyMember CustodyShown CustodyVerdict RecordCustody"),
    ("wallet/pool/delivery.rs", "Delivery dummy_delivery open_delivery Opened POOL_DUMMY_DRAWS seal_delivery SealedDelivery vectors_creator_memo_open vectors_creator_memo_seal vectors_delivery_aad vectors_delivery_key vectors_dummy vectors_open_with vectors_seal_delivery vectors_seal_to"),
    ("wallet/pool/deposit.rs", "cosign_deposit_public deposit_public DepositShown DepositSigner OutgoingEntry PublicDeposit PublicDepositArgs vectors_deposit_public"),
    ("wallet/pool/exclusion.rs", "CheckedExclusion digest sign_slot typed_data"),
    ("wallet/pool/group_record.rs", "DepositSignature RecordSigner sign_group_kem_record sign_group_request"),
    ("wallet/pool/hidden.rs", "deposit_hidden HiddenDeposit HiddenDepositArgs vectors_deposit_hidden vectors_deposit_hidden_row"),
    ("wallet/pool/issue.rs", "cosign_payment_request issue_request NotOwnSeed RequestShown sign_payment_request"),
    ("wallet/pool/pay_tax.rs", "entry_args entry_args pay_with_tax pay_with_tax_second_auditor PoolTaxArgs PoolTaxPayment PoolTaxSecondPayment"),
    ("wallet/pool/published.rs", "PublishedCarry"),
    ("wallet/pool/kept.rs", "KeptNote kept_read KeptRead open_index open_record outgoing_name POOL_ENTRY_LEN POOL_ENTRY_PLAIN POOL_KEPT_MAX POOL_MARK_HEAD POOL_MARK_HEAD_UNKNOWN POOL_MARK_IMPORTED POOL_MARK_OUTGOING POOL_MARK_REOPENABLE POOL_POSITION_UNKNOWN POOL_RECORD_TYPES seal_index seal_record store_name vectors_box_key_aad vectors_box_key_aad vectors_keep vectors_pool_entry_parses vectors_record_key_aad vectors_record_key_aad"),
    ("wallet/pool/ragequit.rs", "LabelRecord ragequit Ragequit RagequitArgs RagequitShown sign_ragequit vectors_opening_rho vectors_ragequit_row"),
    ("wallet/pool/recover.rs", "KeptEntry LineEnd LineRoot open_pool_envelope PoolAmount PoolDepositRecord pool_recover PoolSpendRecord PoolTaxCredit PoolTaxPaid ReceivedCredit RecoveredLine RecoveredSpend RecoverInput RecoverOut vectors_pool_word_reads"),
    ("wallet/pool/scan.rs", "DeliveryRecord ImportOut kem_pk_hash pool_import PoolPages pool_resend pool_scan ResendFrom Resent ScanNote ScanOut vectors_pool_resend"),
    ("wallet/pool/signed.rs", "AspRootShown check_exclude ExcludeShown sign_asp_root sign_exclude"),
    ("wallet/pool/view.rs", "address chain_uid Dedication issue_request kem_pk_hash KemRecordPair kept_read open_delivery open_record POOL_DEDICATIONS_MAX pool_import POOL_KNOWN_VERSIONS_MAX pool_recover pool_scan POOL_VIEW_KEY_MAX scope seal_record sign_payment_request tier token ua vectors_box_key_aad vectors_pool_views vectors_view_key_parse version ViewFull ViewIncoming view_key_export view_key_export view_key_export ViewKeyExport ViewKeyImported ViewKeyNamed ViewKeyTerms ZetherPoolView ZetherPoolViewHandle zether_pool_view_import"),
    ("wallet/pool/withdraw.rs", "entry_args entry_args NoteOpening RowProver SecondWithdrawal TransferShown vectors_withdraw vectors_withdraw_row withdraw withdraw_second_auditor Withdrawal WithdrawArgs WithdrawAuditor WithdrawPayout WithdrawRow WithdrawSecondAuditor"),
];

/// The Zether facade's commands (`facade::zether::COMMANDS`), each with its class.
const ZETHER_COMMANDS: &[(&str, &str, &str)] = &[
    ("encrypt", "-", "no signature"),
    ("decrypt", "-", "no signature (vectors)"),
    ("decryptPending", "-", "no signature (vectors)"),
    ("rawCheckBalance", "-", "no signature (vectors)"),
    ("rawProveTransfer", "-", "a proof (vectors)"),
    ("rawProveTransferMulti", "-", "a proof (vectors)"),
    ("rawProveBurn", "-", "a proof (vectors)"),
    ("rawOpenMemo", "-", "no signature (vectors)"),
    ("rawRecoverTransfer", "-", "no signature (vectors)"),
    ("rawOpenDisclosure", "-", "no signature (vectors)"),
    ("pop", "b'", "pop v2"),
    (
        "auditorPop",
        "b'",
        "its own Schnorr challenge over AuditorConsent",
    ),
    ("ownerAuth", "b'", "zether-owner"),
    (
        "uaSig",
        "b",
        "refuses zether-pool, pqz-pool and pqz-verify-request (zether-prover's PURPOSES)",
    ),
    ("shieldCalldata", "-", "no signature"),
    ("envelope", "-", "no signature"),
    ("uaEnvelope", "-", "no signature"),
    ("typedDigest", "-", "a digest"),
    ("namedCall", "-", "calldata"),
    ("balance", "-", "no signature"),
    ("pendingBalance", "-", "no signature"),
    ("checkBalance", "-", "no signature"),
    ("proveTransfer", "-", "a proof"),
    ("proveTransferMulti", "-", "a proof"),
    ("proveBurn", "-", "a proof"),
    ("openMemo", "-", "no signature"),
    ("recoverTransfer", "-", "no signature"),
    ("openDisclosure", "-", "no signature"),
    ("pickDecoys", "-", "no signature"),
    (
        "auditorListPop",
        "b'",
        "its own Schnorr challenge over AuditorListConsent",
    ),
    ("auditorRead", "-", "no signature"),
];

#[test]
fn pool_surface_is_closed() {
    // positive control: the reader finds a public item and skips a crate-private one
    assert_eq!(
        items_of("pub fn pool_seed(&self) -> Word {\npub(crate) fn hidden() {}\n    pub struct X;"),
        ["pool_seed", "X"]
    );
    let mut files = vec![src().join("wallet/pool.rs")];
    rs_files(&src().join("facade/zether_pool"), &mut files);
    rs_files(&src().join("wallet/pool"), &mut files);
    let mut found: Vec<(String, String)> = files
        .iter()
        .flat_map(|p| {
            let f = rel(p);
            items_of(&std::fs::read_to_string(p).unwrap())
                .into_iter()
                .map(move |n| (f.clone(), n))
        })
        .collect();
    let mut table: Vec<(String, String)> = SURFACE
        .iter()
        .flat_map(|(f, names)| names.split(' ').map(|n| (f.to_string(), n.to_string())))
        .collect();
    found.sort();
    table.sort();
    let extra: Vec<_> = found.iter().filter(|x| !table.contains(x)).collect();
    let missing: Vec<_> = table.iter().filter(|x| !found.contains(x)).collect();
    assert!(
        extra.is_empty() && missing.is_empty() && found == table,
        "public items not in the surface table: {extra:?}; in the table, not in the tree: {missing:?}"
    );
}

fn typed_ops() -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/typed/typed_ops.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

/// `typed_ops.json`'s op `name` in its domain `dk` and the check of its own fields.
fn op(ops: &Value, name: &str, dk: &str, dn: &str) -> (TypedData, Expect) {
    let hexb = |v: &Value| hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap();
    let o = &ops["ops"][name];
    let d = &o["domains"][dk];
    let contract: [u8; 20] = hexb(&d["domain"]["verifyingContract"]).try_into().unwrap();
    let chain_id: u64 = d["domain"]["chainId"].as_str().unwrap().parse().unwrap();
    let uid: [u8; 32] = hexb(&d["domain"]["salt"]).try_into().unwrap();
    let td = scaas_typed_data(name, Some(dn), &contract, chain_id, &uid, &o["message"]).unwrap();
    let ex = Expect::Op {
        op: name.into(),
        contract,
        chain_id,
        chain_uid: uid,
        message: o["message"].clone(),
        max_fee: "1000000000000000000000".into(),
        fee_recipient: None,
        relayer: None,
        now: 1,
        max_window: u64::MAX / 2,
    };
    (td, ex)
}

#[test]
fn pool_signing_routes_are_closed() {
    routes_are_the_tree();
    let commands: Vec<&str> = scaas_ua::facade::zether::COMMANDS.to_vec();
    let listed: Vec<&str> = ZETHER_COMMANDS
        .iter()
        .map(|c| c.0)
        .filter(|c| commands.contains(c))
        .collect();
    assert_eq!(
        listed, commands,
        "the Zether facade's commands against the table"
    );

    // each row's text says what its class says, no more
    for (n, class, what) in ZETHER_COMMANDS {
        class_says("facade/zether.rs", n, class, what);
    }
    assert!(CLAIM.contains("(c) and (d)") && CLAIM.contains("the pool's purpose"));

    // the generic route refuses a pool struct (class (a)), and signs the control
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let ops = typed_ops();
    let w = Wallet::from_mnemonic(
        "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better",
        "",
    )
    .unwrap();
    let ua = w.ua_key(0x0108, 0, 0).unwrap();
    // a UA key and a native key (which signs the checked struct itself, no purpose behind it to refuse; a build without
    // the EVM family has none)
    let nat = w.native_key(Network::Evm, 0, None).ok();
    let mut keys = vec![("UA key", &ua as &dyn Signer)];
    if let Some(n) = &nat {
        keys.push(("native key", n as &dyn Signer));
    }
    for (who, key) in keys {
        for (name, dk, dn) in [
            ("ZetherPoolDepositPublic", "zether", "SCaaS ZetherToken"),
            ("ZetherPoolDepositHidden", "zether", "SCaaS ZetherToken"),
            ("ZetherPoolRagequit", "zether", "SCaaS ZetherToken"),
            ("ZetherPoolAspRoot", "zether", "SCaaS ZetherToken"),
            (
                "UAZetherPoolExclude",
                "gov_router",
                "SCaaS GovernanceRouter",
            ),
        ] {
            let (td, ex) = op(&ops, name, dk, dn);
            assert_eq!(
                sign_scaas(key, &td, ex).err(),
                Some(Error::Argument),
                "{name}: the generic route, {who}"
            );
        }
        let (td, ex) = op(&ops, "UACancelNonce", "token", "SCaaS MetaToken");
        assert!(
            sign_scaas(key, &td, ex).is_ok(),
            "the generic route's control, {who}"
        );
    }

    // a class (b) route refuses the pool's purpose, and signs another
    let digest = [7u8; 32];
    let pool = purpose_tag("zether-pool").unwrap();
    assert_eq!(ua.sign_ua(&pool, &digest).err(), Some(Error::Argument));
    assert!(ua.sign_ua(&purpose_tag("metatx").unwrap(), &digest).is_ok());
}
