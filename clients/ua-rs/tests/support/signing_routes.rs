// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The signing routes' one table (Zether L3 controller call 13, PQZ L3 controller call 12; `#[path]` module of the two pools'
// surface tests): every public function of the library whose name says it signs, with its class. Class (a) takes a struct
// or a record and checks it or refuses the pools'; (b) takes a purpose and refuses the pools'; (b') its purpose fixed
// inside it and not a pool's; (c) "sees no struct"; (d) "opt-in, uninterpreted"; `-` not a route. UNAUDITED.
#![allow(dead_code)]
use std::path::Path;

/// Every public function of the library whose name says it signs: `(file, name, class, what it sees)`.
pub const ROUTES: &[(&str, &str, &str, &str)] = &[
    ("arweave.rs", "sig_len", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("arweave.rs", "signed_message", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("arweave.rs", "sig_type", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("bls_multi.rs", "verify_sig", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("bls_multi.rs", "member_sign", "c", "sees no struct: the bls12381-multi primitive over a finished uaMessage, the caller's secret"),
    ("facade/zether.rs", "sign_payment_kem_record", "a", "checked call (KemVersionShown), the Zether UA's Schnorr"),
    ("facade/pay_request.rs", "sign_pay_request", "a", "checked call (CLI-QR-0002): the PaymentRequest it built itself of the invoice's fields, the Zether UA's Schnorr"),
    ("facade/pay_request.rs", "sign_by_payee", "a", "checked call (CLI-QR-0002, PTX-0015): the PaymentRequest it built itself of the invoice's fields, the payee's single UA key"),
    ("facade/pqz/cosign.rs", "cosign", "a", "checked call (CLI-SGN-0089, CosignTerms): op 1's or op 7's PqzAuth it built itself; refuses both families' pool structs and POOL_SINK (pool_struct)"),
    ("facade/pqz/tax.rs", "sign_member", "a", "checked call (PTX-0042, TaxTerms): PqzTaxAuth alone, against Expect::PqzTaxPayment, the body and the proof hashed itself"),
    ("facade/pqz/tax_build.rs", "sign", "a", "checked call (PTX-0032, PTX-0042, TaxShown): the PqzTaxAuth of its own built payment; refuses POOL_SINK"),
    ("facade/pqz/tax_build.rs", "sealed_ref", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("facade/pqz/second_build.rs", "sign", "a", "checked call (SAU-0031, SecondShown): the PqzSecondAuditorAuth of its own built payment; refuses POOL_SINK"),
    ("facade/pqz/second_tax.rs", "sign", "a", "checked call (SAU-0031, SecondTaxShown): the PqzTaxSecondAuditorAuth of its own built payment; refuses POOL_SINK"),
    ("facade/pqz/second_tax.rs", "sealed_ref", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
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
    ("facade/pqz_pool/exit.rs", "sign_ragequit_handoff", "a", "checked call (pqz-pool L3 Task 15, Expect::PqzPoolRagequit): a cosigner's, over the handoff's rebuilt statement, the proof verified"),
    ("facade/pqz_pool/relayed.rs", "sign_envelope", "a", "checked call (pqz-pool L3 Task 20, Expect::Op): the envelope that rebuilds the step 1 its signer was shown"),
    ("facade/pqz_pool/relayed.rs", "sign_exclude", "a", "checked call (pqz-pool L3 Task 20, Expect::Op): the ASP's exclusion"),
    ("facade/pqz_pool/verdict.rs", "sign_verify_request", "a", "checked call (pqz-pool L3 Task 21, PqzPoolVerifyShown): the statement rebuilt, the proof verified"),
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
    ("verify.rs", "signature_len", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/arweave.rs", "vectors_sign_count", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/entries/unsigned.rs", "signature", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/entries/unsigned.rs", "unsigned_entry", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/entries/unsigned.rs", "unsigned_id", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/entries/unsigned.rs", "unsigned_rows", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
    ("wallet/entries/unsigned.rs", "unsigned_second_auditor_rows", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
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
    ("wallet/pool/exclusion.rs", "sign_slot", "a", "a member's of an msig, of an exclusion its family's check_exclude checked"),
    ("wallet/pool/signed.rs", "sign_exclude", "a", "checked call (Task 19, ExcludeShown)"),
    ("wallet/pool/group_record.rs", "sign_group_kem_record", "a", "checked call (Task 19, KemVersionShown)"),
    ("wallet/pool/group_record.rs", "sign_group_request", "a", "checked call (Task 19, RequestShown)"),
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
    ("wallet/uasig.rs", "msig_holds_pqz", "-", "not a route: no key signs (a digest, encoder, verifier, parser or counter)"),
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
    ("facade/pqz_pool/delivery.rs", "vectors_seal_k", "-", "not a route: it encrypts, no key signs"),
    ("facade/pqz_pool/read.rs", "pool_index_seal", "-", "not a route: it encrypts, no key signs"),
    ("facade/pqz_pool/read.rs", "pool_record_seal", "-", "not a route: it encrypts, no key signs"),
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
    ("wallet/pool/kept.rs", "seal_index", "-", "not a route: it encrypts, no key signs"),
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

pub fn src() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// The name after `pub <kind> ` on a line (not `pub(crate)`, `pub(super)`), when the kind is one of `kinds`.
pub fn public(line: &str, kinds: &[&str]) -> Option<String> {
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

pub fn name(s: &str) -> Option<String> {
    let n: String = s
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    (!n.is_empty()).then_some(n)
}

const ITEMS: &[&str] = &[
    "fn", "struct", "enum", "const", "type", "trait", "mod", "static",
];

pub fn items_of(text: &str) -> Vec<String> {
    text.lines().filter_map(|l| public(l, ITEMS)).collect()
}

pub fn rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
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

pub fn rel(p: &Path) -> String {
    p.strip_prefix(src())
        .unwrap()
        .to_string_lossy()
        .replace('\\', "/")
}

pub fn signing(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["sign", "_sig", "sig_", "attest", "challenge", "seal"]
        .iter()
        .any(|w| n.contains(w))
}

/// The library's signing items against [`ROUTES`], both ways, and each row's text against its class.
pub fn routes_are_the_tree() {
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
    for (f, n, class, what) in ROUTES {
        class_says(f, n, class, what);
    }
}

/// A row's text says what its class says, no more.
pub fn class_says(f: &str, n: &str, class: &str, what: &str) {
    let ok = match class {
        "a" => what.contains("check") || what.contains("refuse"),
        "b" => what.contains("refuse"),
        "b'" => !what.is_empty() && !what.contains("zether-pool") && !what.contains("pqz-pool"),
        "c" => what.contains("sees no struct"),
        "d" => what.contains("opt-in, uninterpreted"),
        "-" => true,
        _ => false,
    };
    assert!(ok, "{f} {n}: class {class}: {what}");
}
