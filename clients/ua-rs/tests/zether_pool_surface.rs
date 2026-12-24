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
use std::path::Path;

/// Controller call 13's claim, in full: the routes' table says no more than this.
const CLAIM: &str = "No route that is told it signs a pool struct, is handed a pool's record, or is told the pool's \
purpose, signs without the check; ZAP-0075's check is not claimed for classes (c) and (d), where the route is handed \
a digest or a message the caller built and nothing to check it against.";

/// ZAP-0076's surface: every public item of the pool's modules, per file (the `vectors_*` items and the `vectors`
/// modules' types exist only under feature `vectors`, the test-only build).
const SURFACE: &[(&str, &str)] = &[
    ("facade/zether_pool/cmd.rs", "FREE FULL INCOMING pool_call pool_call pool_call pool_call pool_call pool_commands_json PoolCommand POOL_COMMANDS PoolHandles pool_keys_load POOL_RUN_PAGES POOL_RUN_RECORDS POOL_RUN_WORDS pool_view_import pool_view_key_export pool_view_key_export SPEND vectors_pool_count_refusals vectors_pool_dispatched vectors_pool_keys_test_string"),
    ("facade/zether_pool/cmd/vectors.rs", "vectors_pool_call"),
    ("facade/zether_pool/keys.rs", "build CIRCUIT_LEGO from_transcript key_digest PoolKeys POOL_TRANSCRIPT_LEN vectors_key_builds vectors_test_string vectors_transcript_hashes"),
    ("facade/zether_pool/link.rs", "LinkCredit LinkLabel LinkRead pool_link_read"),
    ("facade/zether_pool/mod.rs", "cmd keys link pool_crate_version published ragequit tree typed wire"),
    ("facade/zether_pool/published.rs", "PUB_CODE_LEN_MAX PUB_CODE_MAX published_request_check published_request_step PublishedRequestStep PUB_WORDS_MAX"),
    ("facade/zether_pool/ragequit.rs", "pool_verify_ragequit"),
    ("facade/zether_pool/tree.rs", "AspEntry AspPath asp_tree association_leaf association_tree DepositPosition DEPTH empty new note_tree PAGE_MAX path PathFollow path_root RUN_MAX_PAGES TreeRun TreeState Word"),
    ("facade/zether_pool/typed.rs", "asp_root ctx_of custody_deposit deposit_hidden deposit_public exclude PayeeTerms PoolDomain PoolTyped ragequit type_string withdraw withdraw_hidden"),
    ("facade/zether_pool/wire.rs", "a_k k KEM_CT KEM_PK kem_pk_hash kem_version kem_version leaf_index PaymentRequest recipient request_check Resend resend_check SEALED_NOTE vectors_decodes"),
    ("wallet/pool.rs", "address chain_uid PoolChain token ua vectors_chain vectors_creator_memo_key vectors_diversifier vectors_fresh_rho vectors_ivk_seed_v vectors_pool_fs vectors_pool_key_uses vectors_rho vectors_rho_change Word ZetherPoolSpend"),
    ("wallet/pool/custody.rs", "CustodyAsked custody_attest custody_check custody_decode CustodyRecord"),
    ("wallet/pool/custody_rule.rs", "CustodyAttestation CustodyAttested CustodyMember CustodyShown CustodyVerdict"),
    ("wallet/pool/delivery.rs", "Delivery dummy_delivery open_delivery Opened POOL_DUMMY_DRAWS seal_delivery SealedDelivery vectors_creator_memo_open vectors_creator_memo_seal vectors_delivery_aad vectors_delivery_key vectors_dummy vectors_open_with vectors_seal_delivery vectors_seal_to"),
    ("wallet/pool/deposit.rs", "cosign_deposit_public deposit_public DepositShown DepositSignature DepositSigner OutgoingEntry PublicDeposit PublicDepositArgs vectors_deposit_public"),
    ("wallet/pool/hidden.rs", "deposit_hidden HiddenDeposit HiddenDepositArgs vectors_deposit_hidden vectors_deposit_hidden_row"),
    ("wallet/pool/issue.rs", "cosign_payment_request issue_request NotOwnSeed RequestShown sign_payment_request"),
    ("wallet/pool/published.rs", "PublishedCarry"),
    ("wallet/pool/kept.rs", "KeptNote kept_read KeptRead open_record outgoing_name POOL_ENTRY_LEN POOL_ENTRY_PLAIN POOL_KEPT_MAX POOL_MARK_HEAD POOL_MARK_HEAD_UNKNOWN POOL_MARK_IMPORTED POOL_MARK_OUTGOING POOL_MARK_REOPENABLE POOL_POSITION_UNKNOWN POOL_RECORD_TYPES seal_record vectors_box_key_aad vectors_box_key_aad vectors_keep vectors_pool_entry_parses vectors_record_key_aad vectors_record_key_aad"),
    ("wallet/pool/ragequit.rs", "LabelRecord ragequit Ragequit RagequitArgs RagequitShown sign_ragequit vectors_opening_rho vectors_ragequit_row"),
    ("wallet/pool/recover.rs", "KeptEntry LineEnd LineRoot PoolAmount PoolDepositRecord pool_recover PoolSpendRecord ReceivedCredit RecoveredLine RecoveredSpend RecoverInput RecoverOut"),
    ("wallet/pool/scan.rs", "DeliveryRecord ImportOut pool_import PoolPages pool_resend pool_scan ResendFrom Resent ScanNote ScanOut vectors_pool_resend"),
    ("wallet/pool/signed.rs", "AspRootShown ExcludeShown RecordSigner sign_asp_root sign_exclude sign_group_kem_record sign_group_request"),
    ("wallet/pool/view.rs", "address chain_uid Dedication issue_request KemRecordPair kept_read open_delivery open_record POOL_DEDICATIONS_MAX pool_import POOL_KNOWN_VERSIONS_MAX pool_recover pool_scan POOL_VIEW_KEY_MAX scope seal_record sign_payment_request tier token ua vectors_box_key_aad vectors_pool_views vectors_view_key_parse version ViewFull ViewIncoming view_key_export view_key_export view_key_export ViewKeyExport ViewKeyImported ViewKeyNamed ViewKeyTerms ZetherPoolView ZetherPoolViewHandle zether_pool_view_import"),
    ("wallet/pool/withdraw.rs", "NoteOpening RowProver TransferShown vectors_withdraw vectors_withdraw_row withdraw Withdrawal WithdrawArgs WithdrawAuditor WithdrawPayout WithdrawRow"),
];

/// Every public function of the library whose name says it signs: `(file, name, class, what it sees)`.
const ROUTES: &[(&str, &str, &str, &str)] = &[
    ("arweave.rs", "sig_len", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("arweave.rs", "signed_message", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("arweave.rs", "sig_type", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("bls_multi.rs", "verify_sig", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("bls_multi.rs", "member_sign", "c", "sees no struct: the bls12381-multi primitive over a finished uaMessage, the caller's secret"),
    ("facade/pqz/cosign.rs", "cosign", "a", "checked call (CLI-SGN-0089, CosignTerms): op 1's or op 7's PqzAuth it built itself; refuses both families' pool structs and POOL_SINK (pool_struct)"),
    ("facade/pqz/tax.rs", "sign_member", "a", "checked call (PTX-0042, TaxTerms): PqzTaxAuth alone, against Expect::PqzTaxPayment, the body and the proof hashed itself"),
    ("facade/pqz/tax_build.rs", "sign", "a", "checked call (PTX-0032, PTX-0042, TaxShown): the PqzTaxAuth of its own built payment; refuses POOL_SINK"),
    ("facade/pqz/tax_build.rs", "sealed_ref", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("facade/pqz_pool/custody.rs", "custody_attest", "a", "checked call (pqz-pool L3 Task 9, PqzPoolCustodyShown): takes the record, signs only one this seed made"),
    ("facade/pqz_pool/request.rs", "sign_payment_request", "a", "checked call (pqz-pool L3 Task 6, RequestShown; issue.rs's check with family 2)"),
    ("facade/pqz_pool/deposit.rs", "prove_and_sign_hidden_deposit", "a", "checked call (pqz-pool L3 Task 13, PqzPoolStep1Shown): op 1's PqzAuth to POOL_SINK, after its own proof"),
    ("facade/pqz_pool/deposit.rs", "seal_and_sign_public_deposit", "a", "checked call (pqz-pool L3 Task 13, Expect::PqzPoolPublicDeposit and the lines): seals the delivery itself"),
    ("facade/pqz_pool/deposit.rs", "cosign_hidden_deposit", "a", "checked call (pqz-pool L3 Task 13, PqzPoolStep1Shown), over a PqzPoolCustodyVerified of role 1 only"),
    ("facade/pqz_pool/deposit.rs", "cosign_public_deposit", "a", "checked call (pqz-pool L3 Task 13, Expect::PqzPoolPublicDeposit), over a PqzPoolCustodyVerified of role 1 only"),
    ("facade/pqz_pool/deposit.rs", "vectors_sign_hidden_deposit", "a", "the checked call prove_and_sign_hidden_deposit at a given salt (vectors)"),
    ("facade/pqz_pool/deposit.rs", "vectors_sign_public_deposit_at", "a", "the checked call seal_and_sign_public_deposit at a given salt (vectors)"),
    ("facade/pqz_pool/typed.rs", "vectors_sign_public_deposit", "a", "the public deposit's check over a delivery handed in (vectors; pqz-pool L3 Task 11, Expect::PqzPoolPublicDeposit)"),
    ("facade/pqz_pool/typed.rs", "sign_ragequit", "a", "checked call (pqz-pool L3 Task 11, Expect::PqzPoolRagequit)"),
    ("facade/pqz_pool/typed.rs", "sign_asp_root", "a", "checked call (pqz-pool L3 Task 11, Expect::PqzPoolAspRoot)"),
    ("falcon/soft.rs", "sign", "c", "sees no struct: the FN-DSA primitive, the caller's key"),
    ("families/soroban.rs", "signed_op", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("frost.rs", "sign", "c", "sees no struct: the FROST primitive over a given message"),
    ("json.rs", "replayed_member_sig_json", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("json.rs", "uasig_json", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("json.rs", "msig_update_json", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("lib.rs", "is_signing", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("lib.rs", "msig_pqz_eligible", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("lib.rs", "msig_pqz_eligible_with", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("musig2.rs", "bn_schnorr_challenge", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("musig2.rs", "partial_sig_verify_internal", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("musig2.rs", "partial_sig_verify", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("musig2.rs", "partial_sig_agg", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("musig2.rs", "sign_all", "c", "sees no struct: the MuSig2 primitive over a given message, the caller's secrets"),
    ("pq.rs", "signed_message", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("pqz3k/handle/propose.rs", "sign", "a", "checked call (MOK-0007, RollProposalShown): PqzRollOver it built itself from the cosigner's own reads"),
    ("pqz3k/handle/propose_debit.rs", "sign", "a", "checked call (MOK-0010, DebitProposalShown): the PqzAuth it built itself from the cosigner's own reads; refuses POOL_SINK (pool_struct)"),
    ("pqz3k/handle/propose_record.rs", "sign", "a", "checked call (MOK-0013, RecordShown): the scoped key record it built itself, its registration proof verified; no pool struct is of this purpose"),
    ("pqz3k/handle/roll.rs", "sign_roll_over", "a", "checked call (CTR-PQZ-0041, RollShown): PqzRollOver it built itself"),
    ("pqz3k/handle/sign.rs", "sign_debit", "a", "checked call (CLI-SGN-0051, DebitShown): the PqzAuth of its own proven debit; refuses POOL_SINK (pool_struct)"),
    ("ua_portable.rs", "msig_update_digest", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("ua_portable.rs", "msig_update_message", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("ua_portable.rs", "plan_msig_update", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("ua_portable.rs", "msig_slots_minimal", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("ua_portable.rs", "msig_sig_minimal", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("ua_portable.rs", "encode_member_sigs", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("ua_portable.rs", "encode_inner_sigs", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("ua_portable.rs", "replayed_member_sig", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("ua_portable.rs", "decode_member_sigs", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/arweave.rs", "vectors_sign_count", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/eip712.rs", "erc7739_signature", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/kem.rs", "sign_payment_kem_record", "a", "checked call (Task 9, KemVersionShown)"),
    ("wallet/kem.rs", "registration_sign", "a", "checked call (Task 9)"),
    ("wallet/mod.rs", "challenge", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/pairing.rs", "sign", "c", "sees no struct: a MuSig2 / FROST session over the message given at its start"),
    ("wallet/pairing.rs", "sign", "c", "sees no struct: a MuSig2 / FROST session over the message given at its start"),
    ("wallet/pairing.rs", "vectors_sign_paused", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/policy.rs", "sign_typed", "a", "a checked expectation refuses the pool structs of both families; under Expect::Any: class (d)"),
    ("wallet/policy.rs", "sign_typed_by", "a", "as sign_typed: a checked expectation refuses the pool structs of both families"),
    ("wallet/policy.rs", "sign_scaas", "a", "refuses the structs and custody records of both pool families (policy.rs pool_struct)"),
    ("wallet/policy.rs", "sign_auditor_consent_native", "a", "AuditorConsent, its own check"),
    ("wallet/policy.rs", "sign_scaas_bls_multi", "a", "refuses the structs and custody records of both pool families"),
    ("wallet/policy.rs", "sign_scaas_member", "a", "checked member call (CLI-SGN-0088): refuses the structs and custody records of both pool families, PqzTaxAuth and an opening token's PqzAuth"),
    ("wallet/pool/custody.rs", "custody_attest", "a", "checked call (Task 13, CustodyShown)"),
    ("wallet/pool/deposit.rs", "cosign_deposit_public", "a", "checked call (Task 16, DepositShown)"),
    ("wallet/pool/issue.rs", "sign_payment_request", "a", "checked call (Task 12, RequestShown)"),
    ("wallet/pool/issue.rs", "cosign_payment_request", "a", "checked call (Task 12, RequestShown)"),
    ("wallet/pool/ragequit.rs", "sign_ragequit", "a", "checked call (Task 18, RagequitShown)"),
    ("wallet/pool/signed.rs", "sign_asp_root", "a", "checked call (Task 19, AspRootShown)"),
    ("wallet/pool/signed.rs", "sign_exclude", "a", "checked call (Task 19, ExcludeShown)"),
    ("wallet/pool/signed.rs", "sign_group_kem_record", "a", "checked call (Task 19, KemVersionShown)"),
    ("wallet/pool/signed.rs", "sign_group_request", "a", "checked call (Task 19, RequestShown)"),
    ("wallet/pool/view.rs", "sign_payment_request", "a", "checked call (Task 12, RequestShown)"),
    ("wallet/pqchat_keys.rs", "sig_hash", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/pqchat.rs", "sign", "b'", "PqChat record: its app purpose"),
    ("wallet/pqchat.rs", "vectors_sign_tree", "b'", "PqChat tree scope (vectors)"),
    ("wallet/pqchat.rs", "sign_card", "b'", "PqChat card: its app purpose"),
    ("wallet/pqsign.rs", "sign_internal", "c", "sees no struct: the FIPS primitive over a given message, the caller's key (vectors)"),
    ("wallet/pqvault.rs", "sign", "b", "PqVault record: path A appPurpose (b'), path B an explicit purpose, every SCaaS purpose refused"),
    ("wallet/pqvault.rs", "sign_msig", "b", "PqVault chain-bound path takes an explicit purpose with its record: every SCaaS purpose refused"),
    ("wallet/roots.rs", "signature_from_compact", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/roots.rs", "root_from_eoa_signature", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/roots.rs", "from_eoa_signature", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/mldsa_signer.rs", "sign_ua", "b", "refuses zether-pool, pqz-pool and pqz-verify-request (UaKey::sign_ua, check_told_purpose)"),
    ("wallet/sign.rs", "sign_ua", "b", "refuses zether-pool, pqz-pool and pqz-verify-request (check_told_purpose)"),
    ("wallet/sign.rs", "sign_ua_app", "b'", "appPurpose(appId)"),
    ("wallet/sign.rs", "sign_bls_multi", "c", "sees no struct: a finished uaMessage"),
    ("wallet/sign.rs", "sign_bls_multi_pop", "b'", "the group's PoP message"),
    ("wallet/sign.rs", "sign_member", "c", "sees no struct: a finished uaMessage"),
    ("wallet/sign.rs", "sign_key_proof", "d", "opt-in, uninterpreted: the native key's proof"),
    ("wallet/sign.rs", "sign_digest", "d", "opt-in, uninterpreted: AllowRawDigest"),
    ("wallet/sign.rs", "sign_message", "d", "opt-in, uninterpreted: AllowRawDigest"),
    ("wallet/sign.rs", "sign_near_transaction", "d", "opt-in, uninterpreted: a native transaction"),
    ("wallet/sign.rs", "sign_sui_transaction", "d", "opt-in, uninterpreted: a native transaction"),
    ("wallet/sign.rs", "sign_stellar_transaction", "d", "opt-in, uninterpreted: a native transaction"),
    ("wallet/sign.rs", "sign_hedera_transaction", "d", "opt-in, uninterpreted: a native transaction"),
    ("wallet/sign.rs", "sign_key_proof_by", "d", "opt-in, uninterpreted: the native key's proof"),
    ("wallet/sign.rs", "sign_digest_by", "d", "opt-in, uninterpreted: AllowRawDigest"),
    ("wallet/sign.rs", "sign_message_by", "d", "opt-in, uninterpreted: AllowRawDigest"),
    ("wallet/sign.rs", "vectors_ua_signatures", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/sign.rs", "vectors_sign_digest_fixed", "d", "opt-in, uninterpreted (vectors)"),
    ("wallet/sign.rs", "vectors_sign_message_fixed", "d", "opt-in, uninterpreted (vectors)"),
    ("wallet/sign.rs", "vectors_sr25519_sign_check", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/sign.rs", "vectors_taproot_sign", "d", "opt-in, uninterpreted: a native transaction (vectors)"),
    ("wallet/sign.rs", "vectors_taproot_sign_check", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/sign.rs", "vectors_sign_ua_fixed", "b", "sign_ua at fixed randomness (vectors): refuses zether-pool, pqz-pool and pqz-verify-request"),
    ("wallet/sign.rs", "vectors_sign_ua_msg", "c", "sees no struct: a finished uaMessage (vectors)"),
    ("wallet/sign.rs", "sign_raw", "c", "sees no struct: the scheme primitive, the caller's secret (vectors)"),
    ("wallet/soroban_tx.rs", "unsigned_envelope", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/soroban_tx.rs", "sign_soroban_auth", "d", "opt-in, uninterpreted: a native transaction"),
    ("wallet/soroban_tx.rs", "sign_soroban_tx", "d", "opt-in, uninterpreted: a native transaction"),
    ("wallet/tree.rs", "sign", "b'", "the tree scope's app purpose"),
    ("wallet/tree.rs", "sign", "b'", "the tree scope's app purpose"),
    ("wallet/tx.rs", "unsigned", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/tx.rs", "sign_transaction", "d", "opt-in, uninterpreted: a native transaction"),
    ("wallet/tx.rs", "sign_transaction_by", "d", "opt-in, uninterpreted: a native transaction"),
    ("wallet/tx.rs", "vectors_sign_with_secret", "d", "opt-in, uninterpreted: a native transaction (vectors)"),
    ("wallet/uasig.rs", "ua_sig", "b", "refuses zether-pool, pqz-pool and pqz-verify-request (a UA key; a native key's registry UAAuth)"),
    ("wallet/uasig.rs", "ua_sig_app", "b'", "appPurpose(appId)"),
    ("wallet/uasig.rs", "msig_sig_app", "a", "the app-domain rule refuses a portable record; its purpose the app id: class (b')"),
    ("wallet/uasig.rs", "msig_sig", "a", "handed a record: the two payment records and both families' custody records refused by type (no_payment_record); told a purpose: class (b), refuses payment-kem, zether-pool, pqz-pool and pqz-verify-request (review E-3)"),
    ("wallet/uasig.rs", "msig_sig_current", "a", "as msig_sig: the two payment records and both families' custody records refused by type; told a purpose, refuses payment-kem, zether-pool, pqz-pool and pqz-verify-request"),
    ("wallet/uasig.rs", "msig_update_typed_data", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/uasig.rs", "msig_slot_sig_current", "a", "as msig_sig: the two payment records and both families' custody records refused by type; told a purpose, refuses payment-kem, zether-pool, pqz-pool and pqz-verify-request"),
    ("wallet/uasig.rs", "msig_combine", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/uasig.rs", "membership_sig", "b'", "membership"),
    ("wallet/uasig.rs", "membership_sig_current", "b'", "membership"),
    ("wallet/uasig.rs", "sign", "b", "UaSigRequest (the JSON request): refuses zether-pool, pqz-pool and pqz-verify-request"),
    ("wallet/uasig.rs", "sign_app_record", "b", "path B takes an explicit purpose: every SCaaS purpose refused; path A: appPurpose(appId), class (b')"),
    ("wallet/webauthn.rs", "webauthn_challenge", "b", "refuses zether-pool, pqz-pool and pqz-verify-request (ua_request)"),
    // `seal`: a container or a message carries its sender's signature; the others encrypt
    ("facade/pqz.rs", "seal_balance_cache", "-", "not a route: it encrypts, no key signs"),
    ("facade/pqz.rs", "vectors_seal_balance_cache", "-", "not a route: it encrypts, no key signs"),
    ("wallet/pqz_group.rs", "reseal_pqz_share", "b'", "a sealed container's sender: the seal purpose"),
    ("facade/pqz_backup.rs", "seal_seed_backup", "b'", "a sealed container's sender: the seal purpose"),
    ("facade/pqz_backup.rs", "vectors_seal_seed_backup", "b'", "a sealed container's sender: the seal purpose"),
    ("facade/pqz_pool/delivery.rs", "vectors_seal", "-", "not a route: it encrypts, no key signs"),
    ("facade/pqz_pool/delivery.rs", "vectors_seal_os", "-", "not a route: it encrypts, no key signs"),
    ("facade/pqz_sealer.rs", "vectors_seals", "-", "not a route: a counter (vectors)"),
    ("facade/pqz_sealer.rs", "vectors_seal_leg", "-", "not a route: it encrypts, no key signs"),
    ("facade/zether.rs", "seal_balance_cache", "-", "not a route: it encrypts, no key signs"),
    ("facade/zether.rs", "vectors_seal_balance_cache", "-", "not a route: it encrypts, no key signs"),
    ("lib.rs", "seal_purpose_tag", "-", "not a route: it encrypts, no key signs"),
    ("wallet/aead.rs", "aead_seal", "-", "not a route: it encrypts, no key signs"),
    ("wallet/appkey.rs", "seal", "-", "not a route: it encrypts, no key signs"),
    ("wallet/appkey.rs", "seal_key", "-", "not a route: it encrypts, no key signs"),
    ("wallet/appkey.rs", "vectors_seal", "-", "not a route: it encrypts, no key signs"),
    ("wallet/appkey.rs", "vectors_seal_key", "-", "not a route: it encrypts, no key signs"),
    ("wallet/arweave.rs", "seal_for_arweave", "b'", "an upload item, by its one-time upload key: never a UA's or a native id's"),
    ("wallet/arweave.rs", "vectors_seal_for_arweave", "b'", "an upload item, by its one-time upload key: never a UA's or a native id's"),
    ("wallet/file.rs", "seal_file", "-", "not a route: it encrypts, no key signs"),
    ("wallet/file.rs", "vectors_seal_file", "-", "not a route: it encrypts, no key signs"),
    ("wallet/manifest.rs", "backup_seal", "b'", "a sealed container's sender: the seal purpose"),
    ("wallet/manifest.rs", "link_seal", "b'", "a sealed container's sender: the seal purpose"),
    ("wallet/manifest.rs", "reseal_label_vault", "-", "not a route: it encrypts, no key signs"),
    ("wallet/manifest.rs", "seal_label_vault", "-", "not a route: it encrypts, no key signs"),
    ("wallet/manifest.rs", "vectors_link_seal", "b'", "a sealed container's sender: the seal purpose"),
    ("wallet/mod.rs", "seal_pq_key", "-", "not a route: it encrypts, no key signs"),
    ("wallet/pool/delivery.rs", "seal_delivery", "-", "not a route: it encrypts, no key signs"),
    ("wallet/pool/delivery.rs", "vectors_creator_memo_seal", "-", "not a route: it encrypts, no key signs"),
    ("wallet/pool/delivery.rs", "vectors_seal_delivery", "-", "not a route: it encrypts, no key signs"),
    ("wallet/pool/delivery.rs", "vectors_seal_to", "-", "not a route: it encrypts, no key signs"),
    ("wallet/pool/kept.rs", "seal_record", "-", "not a route: it encrypts, no key signs"),
    ("wallet/pool/view.rs", "seal_record", "-", "not a route: it encrypts, no key signs"),
    ("wallet/pqchat_file.rs", "pqchat_seal_file_message", "b'", "PqChat message record: its app purpose"),
    ("wallet/pqchat_file.rs", "pqchat_vectors_seal_file_message", "b'", "PqChat message record: its app purpose"),
    ("wallet/pqchat_keys.rs", "pqchat_seal_info", "-", "not a route: it encrypts, no key signs"),
    ("wallet/pqchat_keys.rs", "pqchat_seal_message", "b'", "PqChat message record: its app purpose"),
    ("wallet/pqchat_keys.rs", "pqchat_vectors_seal_info", "-", "not a route: it encrypts, no key signs"),
    ("wallet/pqchat_keys.rs", "pqchat_vectors_seal_info_raw", "-", "not a route: it encrypts, no key signs"),
    ("wallet/pqchat_keys.rs", "pqchat_vectors_seal_message", "b'", "PqChat message record: its app purpose"),
    ("wallet/pqchat_keys.rs", "pqchat_vectors_seal_padded", "b'", "PqChat message record: its app purpose"),
    ("wallet/profile.rs", "seal_chunk", "-", "not a route: it encrypts, no key signs"),
    ("wallet/profile.rs", "seal_item", "-", "not a route: it encrypts, no key signs"),
    ("wallet/profile.rs", "seal_label", "-", "not a route: it encrypts, no key signs"),
    ("wallet/profile.rs", "vectors_seal_item", "-", "not a route: it encrypts, no key signs"),
    ("wallet/profile.rs", "vectors_seal_label", "-", "not a route: it encrypts, no key signs"),
    ("wallet/seal.rs", "seal", "-", "not a route: it encrypts, no key signs"),
    ("wallet/seal.rs", "seal_container", "b'", "a sealed container's sender: the seal purpose"),
    ("wallet/seal.rs", "vectors_seal", "-", "not a route: it encrypts, no key signs"),
    ("wallet/seal.rs", "vectors_seal_container", "b'", "a sealed container's sender: the seal purpose"),
    ("wallet/tree.rs", "info_to_seal", "-", "not a route: it encrypts, no key signs"),
    ("wallet/tree.rs", "vectors_tree_seal_path_secret", "-", "not a route: it encrypts, no key signs"),
    ("wallet/vault.rs", "reseal_data", "-", "not a route: it encrypts, no key signs"),
    ("wallet/vault.rs", "seal_vault", "-", "not a route: it encrypts, no key signs"),
    ("wallet/vault.rs", "vectors_seal", "-", "not a route: it encrypts, no key signs"),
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
];

fn src() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// The name after `pub <kind> ` on a line (not `pub(crate)`, `pub(super)`), when the kind is one of `kinds`.
fn public(line: &str, kinds: &[&str]) -> Option<String> {
    let mut l = line.trim_start().strip_prefix("pub ")?;
    for q in ["const fn ", "async fn ", "unsafe fn "] {
        if let Some(r) = l.strip_prefix(q) {
            l = r;
            return kinds.contains(&"fn").then(|| name(l)).flatten();
        }
    }
    let (kind, rest) = l.split_once(' ')?;
    kinds.contains(&kind).then(|| name(rest)).flatten()
}

fn name(s: &str) -> Option<String> {
    let n: String = s
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    (!n.is_empty()).then_some(n)
}

const ITEMS: &[&str] = &[
    "fn", "struct", "enum", "const", "type", "trait", "mod", "static",
];

fn items_of(text: &str) -> Vec<String> {
    text.lines().filter_map(|l| public(l, ITEMS)).collect()
}

fn rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            if p.file_name().unwrap() != "legacy" {
                rs_files(&p, out);
            }
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

fn rel(p: &Path) -> String {
    p.strip_prefix(src())
        .unwrap()
        .to_string_lossy()
        .replace('\\', "/")
}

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

fn signing(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["sign", "_sig", "sig_", "attest", "challenge", "seal"]
        .iter()
        .any(|w| n.contains(w))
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
    // the library's signing items against the table, both ways
    let mut files = vec![];
    rs_files(&src(), &mut files);
    let mut found: Vec<(String, String)> = files
        .iter()
        .flat_map(|p| {
            let f = rel(p);
            std::fs::read_to_string(p)
                .unwrap()
                .lines()
                .filter_map(|l| public(l, &["fn"]))
                .filter(|n| signing(n))
                .map(|n| (f.clone(), n))
                .collect::<Vec<_>>()
        })
        .collect();
    let mut table: Vec<(String, String)> = ROUTES
        .iter()
        .map(|(f, n, _, _)| (f.to_string(), n.to_string()))
        .collect();
    found.sort();
    table.sort();
    let unlisted: Vec<_> = found.iter().filter(|x| !table.contains(x)).collect();
    let gone: Vec<_> = table.iter().filter(|x| !found.contains(x)).collect();
    assert!(
        unlisted.is_empty() && gone.is_empty() && found == table,
        "signing routes not in the table: {unlisted:?}; in the table, not in the tree: {gone:?}"
    );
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
    for (f, n, class, what) in ROUTES.iter().copied().chain(
        ZETHER_COMMANDS
            .iter()
            .map(|(n, c, w)| ("facade/zether.rs", *n, *c, *w)),
    ) {
        let ok = match class {
            "a" => what.contains("check") || what.contains("refuse"),
            "b" => what.contains("refuse"),
            "b'" => !what.is_empty() && !what.contains("zether-pool"),
            "c" => what.contains("sees no struct"),
            "d" => what.contains("opt-in, uninterpreted"),
            "-" => true,
            _ => false,
        };
        assert!(ok, "{f} {n}: class {class}: {what}");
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
