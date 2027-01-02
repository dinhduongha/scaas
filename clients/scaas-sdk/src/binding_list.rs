// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The module objects and their calls, listed once (spec §16.1): `binding_list!(m)` invokes the macro `m` with the list, so every
//! binding reads the same one: `binding::surface!` (UniFFI: the async calls, or their `*_blocking` twins under `sync-api`) and
//! `wasm::wasm_surface!` (wasm-bindgen, plan T20g). A list entry is `async <call> / <call>_blocking (args) -> T;` on an object
//! `object <Name> = <the SDK's module type>`. The types resolve where the macro is invoked: each binding module imports them.
//! `tests/binding.rs` holds the list equal to the SDK's exported async calls both ways.

macro_rules! binding_list {
    ($m:ident) => {
        $m! {
            /// The SDK (spec §4): the module accessors, events, watching.
            object Sdk = crate::Sdk {
                #[cfg(feature = "evm")] async watch / watch_blocking (account: String, chains: Vec<String>) -> ();
                #[cfg(feature = "evm")] async state_rev / state_rev_blocking () -> u64;
            }
            /// Seeds (spec §6).
            object Vault = crate::vault::Vault {
                async enable_passkey_unlock / enable_passkey_unlock_blocking (seed: String, vault_passphrase: Arc<SecretBytes>) -> ();
                async enable_platform_unlock / enable_platform_unlock_blocking (seed: String, vault_passphrase: Arc<SecretBytes>, policy: KeyPolicy) -> ();
                async disable_prf_unlock / disable_prf_unlock_blocking (seed: String) -> ();
                async change_passphrase / change_passphrase_blocking (seed: String, old: Arc<SecretBytes>, new: Arc<SecretBytes>) -> ();
                #[cfg(feature = "classical-roots")] async derive_from_signature / derive_from_signature_blocking (req: DeriveFromSignature) -> NewSeed;
                #[cfg(feature = "classical-roots")] async derive_from_key / derive_from_key_blocking (req: DeriveFromKey) -> NewSeed;
                async keystore_rollback / keystore_rollback_blocking () -> bool;
                async accept_rollback / accept_rollback_blocking () -> ();
                async seeds / seeds_blocking () -> Vec<SeedInfo>;
                async generate / generate_blocking (req: Generate) -> NewSeed;
                async derive_child / derive_child_blocking (req: DeriveChild) -> NewSeed;
                async import_words / import_words_blocking (req: ImportWords) -> SeedInfo;
                async import_key / import_key_blocking (req: ImportKey) -> ImportedKey;
                async confirm_backup / confirm_backup_blocking (seed: String) -> ();
                async rename / rename_blocking (seed: String, label: String) -> ();
                async remove / remove_blocking (req: Remove) -> ();
                async unlock / unlock_blocking (seed: String, unlock: Unlock) -> ();
                async open_hidden / open_hidden_blocking (seed: String, unlock: Unlock, bip39_passphrase: Arc<SecretBytes>) -> SessionSet;
                async seed / seed_blocking (seed: String) -> SeedInfo;
                // user-profiles plan W3 / W7: the key lock (`import_key` takes it by `ImportKey.key_passphrase`)
                async unlock_key / unlock_key_blocking (seed: String, key: ImportedKey, unlock: Unlock) -> ();
                async lock_key / lock_key_blocking (seed: String, key: ImportedKey) -> ();
                async lock_key_separately / lock_key_separately_blocking (seed: String, key: ImportedKey, key_passphrase: Arc<SecretBytes>) -> ();
            }
            /// Accounts (spec §7).
            #[cfg(feature = "account")]
            object Account = crate::account::Account {
                async accounts / accounts_blocking (seed: String) -> Vec<AccountInfo>;
                async next_account / next_account_blocking (seed: String) -> u32;
                async add_ua / add_ua_blocking (req: AddUa) -> AccountInfo;
                async add_native / add_native_blocking (req: AddNative) -> AccountInfo;
                #[cfg(feature = "evm")] async create_passkey_key / create_passkey_key_blocking (req: CreatePasskeyKey) -> KeyRef;
                #[cfg(feature = "evm")] async create_se_key / create_se_key_blocking (req: CreateSeKey) -> KeyRef;
                async add_watch / add_watch_blocking (req: AddWatch) -> AccountInfo;
                async signs / signs_blocking (seed: String, id: String) -> bool;
                #[cfg(feature = "evm")] async msig_state / msig_state_blocking (chain: String, ua: String) -> MsigState;
                #[cfg(feature = "evm")] async prepare_msig_register / prepare_msig_register_blocking (req: MsigRegister) -> Vec<Arc<RegistryWrite>>;
                #[cfg(feature = "evm")] async prepare_accept_membership / prepare_accept_membership_blocking (req: AcceptMembership) -> Option<Arc<RegistryWrite>>;
                #[cfg(feature = "evm")] async prepare_update_msig / prepare_update_msig_blocking (req: UpdateMsig) -> MsigUpdatePlan;
                #[cfg(feature = "evm")] async review_register / review_register_blocking (req: Register) -> Arc<UnsignedRegistration>;
                #[cfg(feature = "evm")] async prepare_register / prepare_register_blocking (reviewed: Arc<UnsignedRegistration>) -> Vec<Arc<RegistryWrite>>;
                #[cfg(feature = "evm")] async quote_registry_write / quote_registry_write_blocking (write: Arc<RegistryWrite>) -> Option<SubmitQuote>;
                #[cfg(feature = "evm")] async submit_registry_write / submit_registry_write_blocking (write: Arc<RegistryWrite>, quote: SubmitQuote) -> String;
                #[cfg(feature = "evm")] async registration_of / registration_of_blocking (chain: String, ua: String) -> RegistrationState;
                #[cfg(feature = "pqz")] async review_pqz_scoped_key / review_pqz_scoped_key_blocking (req: RegisterPqzScopedKey) -> PqzScopedKeyReview;
                #[cfg(feature = "pqz")] async sign_pqz_scoped_key / sign_pqz_scoped_key_blocking (req: RegisterPqzScopedKey, review: PqzScopedKeyReview) -> PqzScopedKeyRegistration;
                #[cfg(feature = "pqz")] async pqz_scoped_key_registration / pqz_scoped_key_registration_blocking (id: String) -> PqzScopedKeyRegistration;
                #[cfg(feature = "evm")] async ua_line / ua_line_blocking (chain: String, ua: String) -> UaLine;
                #[cfg(feature = "evm")] async register_target / register_target_blocking (chain: String, kind: u16) -> String;
                #[cfg(feature = "evm")] async pqz_decoy_candidates / pqz_decoy_candidates_blocking (chain: String) -> Vec<String>;
                #[cfg(feature = "evm")] async prepare_kem_repair / prepare_kem_repair_blocking (key: KeyRef, chain: String, payer: KeyRef) -> Option<Arc<RegistryWrite>>;
                #[cfg(feature = "evm")] async prepare_set_kem_key / prepare_set_kem_key_blocking (key: KeyRef, chain: String, version: u64, payer: KeyRef) -> Option<Arc<RegistryWrite>>;
                #[cfg(feature = "evm")] async marks / marks_blocking (seed: String, chain: String) -> Vec<AccountInfo>;
                #[cfg(feature = "evm")] async restore / restore_blocking (req: Restore) -> Vec<AccountInfo>;
                #[cfg(feature = "evm")] async prepare_smart_add_key / prepare_smart_add_key_blocking (op: SmartOp, key: SubjectKeyArgs) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_smart_remove_key / prepare_smart_remove_key_blocking (op: SmartOp, index: String) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_smart_rotate_key / prepare_smart_rotate_key_blocking (op: SmartOp, index: String, key: SubjectKeyArgs) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_smart_set_guardian / prepare_smart_set_guardian_blocking (op: SmartOp, guardian: String) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_smart_cancel_recovery / prepare_smart_cancel_recovery_blocking (op: SmartOp) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_smart_cancel_nonce / prepare_smart_cancel_nonce_blocking (op: SmartOp, lane: String) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_smart_execute / prepare_smart_execute_blocking (op: SmartOp, call: SmartCall) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_smart_deploy / prepare_smart_deploy_blocking (key: KeyRef, chain: String, factory: String, first_key: SubjectKeyArgs, guardian: String) -> NativeQuote;
                #[cfg(feature = "evm")] async prepare_complete_recovery / prepare_complete_recovery_blocking (key: KeyRef, chain: String, account: String, new_key: SubjectKeyArgs) -> NativeQuote;
                #[cfg(feature = "evm")] async prepare_initiate_recovery / prepare_initiate_recovery_blocking (op: SmartOp, account: String, new_key: SubjectKeyArgs) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async registration_blob / registration_blob_blocking (key: KeyRef, attrs: RegisterAttrs) -> RegistrationBlob;
                #[cfg(feature = "evm")] async prepare_submit_registration / prepare_submit_registration_blocking (blob: RegistrationBlob, chain: String, expected_ua: String, payer: KeyRef) -> Vec<Arc<RegistryWrite>>;
            }
            /// Tokens, balances, payments (spec §8).
            #[cfg(feature = "wallet")]
            object Wallet = crate::wallet::Wallet {
                async balances / balances_blocking (id: String, chain: String) -> Balances;
                #[cfg(feature = "evm")] async history / history_blocking (account: String, chain: String, before: Option<Cursor>, limit: u32) -> HistoryPage;
                async native_address / native_address_blocking (key: NativeKeyRef, ss58_prefix: Option<u16>) -> NativeAddress;
                #[cfg(feature = "evm")] async prepare_native_send / prepare_native_send_blocking (req: NativeSend) -> NativeQuote;
                #[cfg(feature = "evm")] async submit_native_send / submit_native_send_blocking (q: NativeQuote) -> String;
                #[cfg(feature = "evm")] async prepare_transfer / prepare_transfer_blocking (req: Transfer) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_pay / prepare_pay_blocking (req: Pay) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_pay_with_tax / prepare_pay_with_tax_blocking (req: PayWithTax) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_payee_fee / prepare_payee_fee_blocking (req: PayeeFee) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_pay_under_mandate / prepare_pay_under_mandate_blocking (req: PayUnderMandate) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_relay_fee / prepare_relay_fee_blocking (req: RelayFee) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_execute / prepare_execute_blocking (req: Execute) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async tokens / tokens_blocking (chain: String, with_index: bool) -> Vec<TokenInfo>;
                #[cfg(feature = "evm")] async public_wraps / public_wraps_blocking (chain: String, underlying: String) -> PublicWraps;
                #[cfg(feature = "evm")] async create_public_wraps / create_public_wraps_blocking (req: CreatePublicWraps) -> PublicWrapsCreated;
                #[cfg(feature = "evm")] async pool_on / pool_on_blocking (chain: String, token: String) -> Option<bool>;
                #[cfg(feature = "evm")] async prepare_cancel_nonce / prepare_cancel_nonce_blocking (req: CancelNonce) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_burn / prepare_burn_blocking (req: Burn) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_wrap / prepare_wrap_blocking (req: Wrap) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_wrap_leg / prepare_wrap_leg_blocking (req: WrapLeg) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_unwrap / prepare_unwrap_blocking (req: Unwrap) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_unwrap_leg / prepare_unwrap_leg_blocking (req: UnwrapLeg) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_add_reserve / prepare_add_reserve_blocking (req: AddReserve) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_wrap_to_ua / prepare_wrap_to_ua_blocking (req: WrapToUa) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_unwrap_to_ua / prepare_unwrap_to_ua_blocking (req: UnwrapToUa) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_set_mandate / prepare_set_mandate_blocking (req: SetMandate) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_set_payee / prepare_set_payee_blocking (req: SetPayee) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_revoke_mandate / prepare_revoke_mandate_blocking (req: RevokeMandate) -> Arc<Prepared>;
                #[cfg(feature = "evm")] async prepare_delegate_revoke / prepare_delegate_revoke_blocking (req: DelegateRevoke) -> Arc<Prepared>;
            }
            /// Operations: quote, submit, follow (spec §13).
            #[cfg(feature = "evm")]
            object Op = crate::op::Op {
                #[cfg(feature = "account")] async member_sign / member_sign_blocking (prepared: Arc<Prepared>) -> String;
                async state / state_blocking (op: String) -> OpState;
                async refusal / refusal_blocking (op: String) -> Option<String>;
                async raised_quote / raised_quote_blocking (op: String) -> Option<SubmitQuote>;
                async deadline / deadline_blocking (op: String) -> Option<u64>;
                async quote / quote_blocking (prepared: Arc<Prepared>, path: SubmitPath) -> SubmitQuote;
                async quote_with_gas / quote_with_gas_blocking (prepared: Arc<Prepared>, path: SubmitPath, gas: u64) -> SubmitQuote;
                async submit / submit_blocking (prepared: Arc<Prepared>, quote: SubmitQuote) -> String;
                #[cfg(any(feature = "zether-anon", feature = "pqz"))] async submit_linked / submit_linked_blocking (prepared: Arc<Prepared>, quote: SubmitQuote, link: ConfirmPayerLink) -> String;
                async bls_multi_part / bls_multi_part_blocking (prepared: Arc<Prepared>, member: KeyRef) -> BlsMultiPart;
                async submit_bls_multi / submit_bls_multi_blocking (prepared: Arc<Prepared>, quote: SubmitQuote, parts: Vec<BlsMultiPart>, surplus: bool) -> String;
                #[cfg(feature = "zether-anon")] async submit_bls_multi_linked / submit_bls_multi_linked_blocking (prepared: Arc<Prepared>, quote: SubmitQuote, parts: Vec<BlsMultiPart>, surplus: bool, link: ConfirmPayerLink) -> String;
                async quote_register_bls_multi / quote_register_bls_multi_blocking (chain: String, key_data: String, payer: KeyRef) -> SubmitQuote;
                async register_bls_multi / register_bls_multi_blocking (chain: String, key_data: String, parts: Vec<BlsMultiPart>, quote: SubmitQuote) -> String;
                async resume / resume_blocking () -> u32;
                async resend / resend_blocking (op: String, quote: SubmitQuote) -> ();
                #[cfg(any(feature = "zether-anon", feature = "pqz"))] async resend_linked / resend_linked_blocking (op: String, quote: SubmitQuote, link: ConfirmPayerLink, imported: Option<ConfirmImportedResign>) -> ();
                #[cfg(any(feature = "zether-anon", feature = "pqz"))] async revise / revise_blocking (op: String, change: Option<String>, payout: Option<String>, own_account: Option<String>, own_link: Option<ConfirmPayerLink>) -> Arc<Prepared>;
                async hand_off / hand_off_blocking (prepared: Arc<Prepared>) -> SignedOpBlob;
                async import_signed / import_signed_blocking (blob: SignedOpBlob, expect: ImportExpect) -> Arc<Prepared>;
                // user-profiles plan W4 and review B-2 (bound at W7): an operation marked `imported` by a profile import
                async follow_imported / follow_imported_blocking (op: String) -> ();
                async resend_imported / resend_imported_blocking (op: String, quote: SubmitQuote, confirm: ConfirmImportedResign) -> ();
                // core-l0 G-1: an OFFCHAIN debit written ahead whose verdict was never attached
                async drop_unsent / drop_unsent_blocking (op: String) -> ();
            }
            /// Zether and PQZ (spec §9).
            #[cfg(any(feature = "zether", feature = "pqz"))]
            object Confidential = crate::confidential::Confidential {
                #[cfg(feature = "zether")] async zether_key / zether_key_blocking (seed: String, account: u32) -> ZetherKeyInfo;
                #[cfg(feature = "zether")] async zether_balance / zether_balance_blocking (req: ZetherBalanceRequest) -> ZetherBalance;
                #[cfg(feature = "pqz")] async pqz_balance / pqz_balance_blocking (r: PqzBalanceRequest) -> PqzBalance;
                #[cfg(feature = "pqz")] async pqz_balance_all / pqz_balance_all_blocking (r: PqzBalanceRequest) -> PqzBalanceAll;
                #[cfg(feature = "pqz")] async prepare_pqz_shield / prepare_pqz_shield_blocking (r: PqzShield) -> Arc<Prepared>;
                #[cfg(feature = "pqz")] async prepare_pqz_wrap_shield / prepare_pqz_wrap_shield_blocking (r: PqzWrapShield) -> Arc<Prepared>;
                #[cfg(feature = "pqz")] async prepare_pqz_prepare_acc / prepare_pqz_prepare_acc_blocking (r: PqzAccountOp) -> Arc<Prepared>;
                #[cfg(feature = "pqz")] async prepare_pqz_roll_over / prepare_pqz_roll_over_blocking (r: PqzAccountOp) -> Arc<Prepared>;
                #[cfg(feature = "pqz")] async prepare_pqz_owner_roll_over / prepare_pqz_owner_roll_over_blocking (r: PqzOwnerRollOver) -> Arc<Prepared>;
                #[cfg(feature = "pqz")] async prepare_pqz_transfer / prepare_pqz_transfer_blocking (r: PqzTransfer) -> Arc<Prepared>;
                #[cfg(feature = "pqz")] async prepare_pqz_transfer_compact / prepare_pqz_transfer_compact_blocking (r: PqzTransfer) -> Arc<Prepared>;
                #[cfg(feature = "pqz")] async prepare_pqz_transfer_multi / prepare_pqz_transfer_multi_blocking (r: PqzTransferMulti) -> Arc<Prepared>;
                #[cfg(feature = "pqz")] async prepare_pqz_transfer_multi_compact / prepare_pqz_transfer_multi_compact_blocking (r: PqzTransferMulti) -> Arc<Prepared>;
                #[cfg(feature = "pqz")] async prepare_pqz_unshield / prepare_pqz_unshield_blocking (r: PqzUnshield) -> Arc<Prepared>;
                #[cfg(feature = "pqz")] async prepare_pqz_unshield_unwrap / prepare_pqz_unshield_unwrap_blocking (r: PqzUnshieldUnwrap) -> Arc<Prepared>;
                #[cfg(feature = "pqz")] async prepare_pqz_tax_payment / prepare_pqz_tax_payment_blocking (r: PqzTaxPayment) -> Arc<Prepared>;
                #[cfg(feature = "pqz")] async pqz_tax_fit / pqz_tax_fit_blocking (r: PqzTaxPayment) -> PqzTaxReview;
                #[cfg(feature = "pqz")] async pqz_invoice_offer / pqz_invoice_offer_blocking (chain: String, buyer: String, invoice: IssuedInvoice) -> InvoiceOffer;
                #[cfg(feature = "pqz")] async pqz_tax_invoice / pqz_tax_invoice_blocking (r: PqzTaxInvoiceRequest) -> IssuedInvoice;
                #[cfg(feature = "pqz")] async pqz_tax_invoice_check / pqz_tax_invoice_check_blocking (chain: String, buyer: String, invoice: IssuedInvoice) -> CheckedInvoice;
                #[cfg(feature = "pqz")] async pqz_tax_reread / pqz_tax_reread_blocking (signer: KeyRef, payment: String, payee: String, fee_payee: Option<String>) -> PqzTaxReread;
                #[cfg(feature = "pqz")] async pqz_tax_confirm / pqz_tax_confirm_blocking (signer: KeyRef, payment: String, payee: String, confirm: String) -> ();
                #[cfg(feature = "pqz")] async pqz_tax_sent / pqz_tax_sent_blocking (r: PqzTaxSentRequest) -> PqzTaxSent;
                #[cfg(feature = "pqz")] async pqz_tax_received / pqz_tax_received_blocking (r: PqzReceivedRequest) -> PqzTaxReceivedPage;
                #[cfg(feature = "pqz")] async pqz_received / pqz_received_blocking (r: PqzReceivedRequest) -> PqzReceivedPage;
                #[cfg(feature = "pqz")] async pqz_tax_seller_match / pqz_tax_seller_match_blocking (received: TaxReceived, invoice: TaxInvoice, opened: Option<TaxOpened>) -> TaxSellerMatch;
                #[cfg(feature = "pqz")] async request_verdict / request_verdict_blocking (r: PqzVerdictRequest) -> Value;
                #[cfg(feature = "zether")] async zether_tax_review / zether_tax_review_blocking (r: ZetherTaxPayment, reported: Option<String>) -> ZetherTaxReview;
                #[cfg(feature = "zether")] async prepare_zether_tax_payment / prepare_zether_tax_payment_blocking (r: ZetherTaxPayment, confirm: String) -> Arc<Prepared>;
                #[cfg(feature = "zether")] async zether_tax_credits / zether_tax_credits_blocking (r: ZetherTaxCreditsRequest) -> ZetherTaxCredits;
                #[cfg(feature = "zether")] async zether_received / zether_received_blocking (r: ZetherTaxCreditsRequest) -> ZetherReceivedPage;
                #[cfg(feature = "zether")] async zether_tax_sent / zether_tax_sent_blocking (r: ZetherTaxSentRequest) -> ZetherTaxSent;
                #[cfg(feature = "zether")] async zether_tax_match / zether_tax_match_blocking (credit: ZetherTaxReceived, meant: ZetherTaxMeant) -> ZetherTaxMatch;
                #[cfg(any(feature = "zether", feature = "pqz"))] async tax_invoice_sign / tax_invoice_sign_blocking (chain: String, signer: InvoiceSigner, invoice: TaxInvoice) -> IssuedInvoice;
                #[cfg(feature = "zether")] async zether_tax_invoice / zether_tax_invoice_blocking (r: ZetherTaxInvoiceRequest) -> IssuedInvoice;
                #[cfg(feature = "zether")] async zether_tax_invoice_check / zether_tax_invoice_check_blocking (chain: String, buyer: String, i: IssuedInvoice) -> CheckedInvoice;
                #[cfg(feature = "zether")] async zether_invoice_offer / zether_invoice_offer_blocking (chain: String, buyer: String, invoice: IssuedInvoice) -> InvoiceOffer;
                #[cfg(feature = "zether")] async prepare_zether_shield / prepare_zether_shield_blocking (r: ZetherShield) -> Arc<Prepared>;
                #[cfg(feature = "zether")] async prepare_zether_wrap_shield / prepare_zether_wrap_shield_blocking (r: ZetherWrapShield) -> Arc<Prepared>;
                #[cfg(feature = "zether")] async prepare_zether_roll_over / prepare_zether_roll_over_blocking (r: ZetherRollOver) -> Arc<Prepared>;
                #[cfg(feature = "zether")] async prepare_zether_roll_over_batch / prepare_zether_roll_over_batch_blocking (r: ZetherRollOverBatch) -> Arc<Prepared>;
                #[cfg(feature = "zether")] async prepare_zether_transfer / prepare_zether_transfer_blocking (r: ZetherTransfer) -> Arc<Prepared>;
                #[cfg(feature = "zether")] async prepare_zether_unshield / prepare_zether_unshield_blocking (r: ZetherUnshield) -> Arc<Prepared>;
                #[cfg(feature = "zether")] async prepare_zether_unshield_unwrap / prepare_zether_unshield_unwrap_blocking (r: ZetherUnshieldUnwrap) -> Arc<Prepared>;
                #[cfg(feature = "zether")] async prepare_zether_transfer_multi / prepare_zether_transfer_multi_blocking (r: ZetherTransferMulti) -> Arc<Prepared>;
                #[cfg(feature = "zether")] async prepare_zether_transfer_compact / prepare_zether_transfer_compact_blocking (r: ZetherTransferMulti) -> Arc<Prepared>;
                #[cfg(feature = "zether")] async prepare_zether_owner_roll_over / prepare_zether_owner_roll_over_blocking (r: ZetherOwnerRollOver) -> Arc<Prepared>;
                #[cfg(feature = "zether")] async prepare_zether_roll_over_signed / prepare_zether_roll_over_signed_blocking (r: ZetherOwnerRollOver, relay: OwnerRelay) -> Arc<Prepared>;
                #[cfg(feature = "zether")] async prepare_zether_owner_set_mode / prepare_zether_owner_set_mode_blocking (r: ZetherOwnerSetMode) -> Arc<Prepared>;
                #[cfg(feature = "zether")] async prepare_zether_set_roll_over_mode / prepare_zether_set_roll_over_mode_blocking (r: ZetherOwnerSetMode, relay: OwnerRelay) -> Arc<Prepared>;
                #[cfg(feature = "zether")] async zether_audit_read / zether_audit_read_blocking (r: ZetherAuditReadRequest) -> ZetherAuditRead;
                #[cfg(feature = "zether")] async zether_second_auditor_check / zether_second_auditor_check_blocking (r: ZetherSecondAuditorCheckRequest) -> ZetherSecondAuditorChecked;
                #[cfg(feature = "zether")] async zether_second_auditor_disclose / zether_second_auditor_disclose_blocking (r: ZetherSecondAuditorDisclosureRequest) -> ZetherSecondAuditorDisclosure;
                #[cfg(feature = "zether")] async zether_second_auditor_list / zether_second_auditor_list_blocking (r: ZetherSecondAuditorListRequest) -> ZetherSecondAuditorList;
                #[cfg(feature = "zether")] async zether_second_auditor_read / zether_second_auditor_read_blocking (r: ZetherSecondAuditorReadRequest) -> ZetherSecondAuditorRead;
                #[cfg(feature = "zether")] async zether_transfer_second_auditor_review / zether_transfer_second_auditor_review_blocking (r: ZetherTransferMulti, compact: bool) -> ZetherSecondReview;
                #[cfg(feature = "zether")] async zether_payment_auditors / zether_payment_auditors_blocking (r: ZetherPaymentAuditors) -> Vec<ZetherPaymentAuditor>;
                // the Zether pool (ZAP-0077, ZAP-0086; L6 T13); a view key's bytes are `PoolKeyBytes`, each binding's own
                // secret handle (CLI-SDK-0002)
                #[cfg(feature = "zether-anon")] async zether_anon_audit_scan / zether_anon_audit_scan_blocking (r: ZetherAnonAuditRequest) -> ZetherAnonAudit;
                #[cfg(feature = "zether-anon")] async zether_anon_custody_attest / zether_anon_custody_attest_blocking (req: ZetherAnonCustodyAttest, from: Option<Arc<ZetherAnonViewKey>>) -> ZetherAnonCustodyAttested;
                #[cfg(feature = "zether-anon")] async zether_anon_custody_check / zether_anon_custody_check_blocking (req: ZetherAnonCustodyCheck, from: Option<Arc<ZetherAnonViewKey>>) -> ZetherAnonCustody;
                #[cfg(feature = "zether-anon")] async zether_anon_dedications_confirm / zether_anon_dedications_confirm_blocking (req: AnonReceiveRequest, entries: Vec<AnonDedication>) -> ZetherAnonVersions;
                #[cfg(feature = "zether-anon")] async zether_anon_deposit_hidden / zether_anon_deposit_hidden_blocking (req: ZetherAnonDepositHidden) -> Arc<Prepared>;
                #[cfg(feature = "zether-anon")] async zether_anon_deposit_propose / zether_anon_deposit_propose_blocking (req: ZetherAnonDepositPublic, builder: Option<String>, told: bool, from: Option<Arc<ZetherAnonViewKey>>) -> ZetherAnonGroupDeposit;
                #[cfg(feature = "zether-anon")] async zether_anon_deposit_public / zether_anon_deposit_public_blocking (req: ZetherAnonDepositPublic) -> Arc<Prepared>;
                #[cfg(feature = "zether-anon")] async zether_anon_import_opening / zether_anon_import_opening_blocking (req: ZetherAnonScanRequest, opening: String) -> ZetherAnonNote;
                #[cfg(feature = "zether-anon")] async zether_anon_load_reference / zether_anon_load_reference_blocking (chain: String) -> ();
                #[cfg(feature = "zether-anon")] async zether_anon_notes / zether_anon_notes_blocking (req: ZetherAnonScanRequest) -> ZetherAnonNotes;
                #[cfg(feature = "zether-anon")] async zether_anon_payee_terms / zether_anon_payee_terms_blocking (chain: String, token: String, payee: AnonPayee) -> AnonPayeeTerms;
                #[cfg(feature = "zether-anon")] async zether_anon_publish_kem / zether_anon_publish_kem_blocking (req: AnonReceiveRequest) -> Arc<AnonReceive>;
                #[cfg(feature = "zether-anon")] async zether_anon_publish_request / zether_anon_publish_request_blocking (req: AnonReceiveRequest) -> Arc<AnonReceive>;
                #[cfg(feature = "zether-anon")] async zether_anon_published_request / zether_anon_published_request_blocking (chain: String, payee: String, token: String) -> String;
                #[cfg(feature = "zether-anon")] async zether_anon_ragequit / zether_anon_ragequit_blocking (req: ZetherAnonRagequit) -> Arc<Prepared>;
                #[cfg(feature = "zether-anon")] async zether_anon_ragequit_prove / zether_anon_ragequit_prove_blocking (req: ZetherAnonRagequitProve) -> ZetherAnonRagequitHandoff;
                #[cfg(feature = "zether-anon")] async zether_anon_ragequit_sign / zether_anon_ragequit_sign_blocking (req: ZetherAnonRagequitSign) -> Arc<Prepared>;
                #[cfg(feature = "zether-anon")] async zether_anon_receive_next / zether_anon_receive_next_blocking (req: AnonReceiveRequest, group: String) -> Option<Arc<AnonReceive>>;
                #[cfg(feature = "zether-anon")] async zether_anon_receive_owed / zether_anon_receive_owed_blocking (req: AnonReceiveRequest) -> Vec<AnonOwed>;
                #[cfg(feature = "zether-anon")] async zether_anon_receive_quote / zether_anon_receive_quote_blocking (plan: Arc<AnonReceive>) -> Option<SubmitQuote>;
                #[cfg(feature = "zether-anon")] async zether_anon_receive_resume / zether_anon_receive_resume_blocking (req: AnonReceiveRequest, group: String) -> Option<AnonReceived>;
                #[cfg(feature = "zether-anon")] async zether_anon_receive_submit / zether_anon_receive_submit_blocking (plan: Arc<AnonReceive>, quote: Option<SubmitQuote>, terms: Vec<AnonReceiveTerm>) -> AnonReceived;
                #[cfg(feature = "zether-anon")] async zether_anon_relayers / zether_anon_relayers_blocking (chain: String, token: String) -> Vec<ZetherAnonRelayer>;
                #[cfg(feature = "zether-anon")] async zether_anon_replay / zether_anon_replay_blocking (req: ZetherAnonScanRequest) -> ZetherAnonNotes;
                #[cfg(feature = "zether-anon")] async zether_anon_request / zether_anon_request_blocking (req: AnonReceiveRequest) -> Arc<AnonReceive>;
                #[cfg(feature = "zether-anon")] async zether_anon_resend_opening / zether_anon_resend_opening_blocking (req: ZetherAnonScanRequest, position: u64) -> String;
                #[cfg(feature = "zether-anon")] async zether_anon_scan / zether_anon_scan_blocking (req: ZetherAnonScanRequest) -> ZetherAnonNotes;
                #[cfg(feature = "zether-anon")] async zether_anon_tax_pay / zether_anon_tax_pay_blocking (r: ZetherAnonTaxPay, confirm: String) -> Arc<Prepared>;
                #[cfg(feature = "zether-anon")] async zether_anon_tax_review / zether_anon_tax_review_blocking (r: ZetherAnonTaxPay, reported: Option<String>) -> ZetherTaxReview;
                #[cfg(feature = "zether-anon")] async zether_anon_versions / zether_anon_versions_blocking (req: AnonReceiveRequest) -> ZetherAnonVersions;
                #[cfg(feature = "zether-anon")] async zether_anon_view_dedications_confirm / zether_anon_view_dedications_confirm_blocking (view: Arc<ZetherAnonViewKey>, entries: Vec<AnonDedication>) -> ();
                #[cfg(feature = "zether-anon")] async zether_anon_view_import_opening / zether_anon_view_import_opening_blocking (view: Arc<ZetherAnonViewKey>, opening: String) -> ZetherAnonNote;
                #[cfg(feature = "zether-anon")] async zether_anon_view_key_export / zether_anon_view_key_export_blocking (scope: ZetherAnonViewScope, from: Option<Arc<ZetherAnonViewKey>>, check: String) -> PoolKeyBytes;
                #[cfg(feature = "zether-anon")] async zether_anon_view_key_import / zether_anon_view_key_import_blocking (bytes: PoolKeyBytes, scope: ZetherAnonViewScope, told: bool) -> Arc<ZetherAnonViewKey>;
                #[cfg(feature = "zether-anon")] async zether_anon_view_key_terms / zether_anon_view_key_terms_blocking (scope: ZetherAnonViewScope, from: Option<Arc<ZetherAnonViewKey>>) -> ZetherAnonViewExport;
                #[cfg(feature = "zether-anon")] async zether_anon_view_notes / zether_anon_view_notes_blocking (view: Arc<ZetherAnonViewKey>) -> ZetherAnonNotes;
                #[cfg(feature = "zether-anon")] async zether_anon_view_request / zether_anon_view_request_blocking (view: Arc<ZetherAnonViewKey>, version: u64, k: Option<u32>, not_own_seed: bool) -> String;
                #[cfg(feature = "zether-anon")] async zether_anon_view_scan / zether_anon_view_scan_blocking (view: Arc<ZetherAnonViewKey>) -> ZetherAnonNotes;
                #[cfg(feature = "zether-anon")] async zether_anon_withdraw / zether_anon_withdraw_blocking (req: ZetherAnonWithdraw) -> Arc<Prepared>;
                #[cfg(feature = "zether-anon")] async zether_anon_withdraw_hidden / zether_anon_withdraw_hidden_blocking (req: ZetherAnonWithdrawHidden) -> Arc<Prepared>;
                #[cfg(feature = "zether-anon")] async zether_anon_withdraw_hidden_second_auditor_review / zether_anon_withdraw_hidden_second_auditor_review_blocking (req: ZetherAnonWithdrawHidden) -> ZetherSecondReview;
                #[cfg(feature = "zether-anon")] async zether_anon_withdraw_next / zether_anon_withdraw_next_blocking (op: String, own_account: Option<String>, own_link: Option<ConfirmPayerLink>) -> Arc<Prepared>;
                #[cfg(feature = "zether-anon")] async zether_anon_withdraw_relayers / zether_anon_withdraw_relayers_blocking (chain: String, token: String, hidden: bool) -> Vec<ZetherAnonRelayer>;
                #[cfg(feature = "zether-anon")] async zether_anon_withdraw_state / zether_anon_withdraw_state_blocking (op: String) -> ZetherAnonWithdrawState;
                // the PQZ pool (PQP-0112 to PQP-0117, PPX-0060; L6 T13); a view key's bytes are `PqzPoolKeyBytes`, as the Zether pool's
                // and never one of them
                #[cfg(feature = "pqz")] async pqz_anon_audit_export / pqz_anon_audit_export_blocking (req: PqzAnonAuditRequest) -> Vec<u8>;
                #[cfg(feature = "pqz")] async pqz_anon_audit_import / pqz_anon_audit_import_blocking (req: PqzAnonAuditRequest, exported: Vec<u8>) -> PqzAnonAudit;
                #[cfg(feature = "pqz")] async pqz_anon_audit_scan / pqz_anon_audit_scan_blocking (req: PqzAnonAuditRequest) -> PqzAnonAudit;
                #[cfg(feature = "pqz")] async pqz_anon_availability / pqz_anon_availability_blocking (chain: String, token: String) -> PqzAnonAvailability;
                #[cfg(feature = "pqz")] async pqz_anon_custody_attest / pqz_anon_custody_attest_blocking (req: PqzAnonCustodyAttest, from: Option<Arc<PqzAnonViewKey>>) -> PqzAnonCustodyAttested;
                #[cfg(feature = "pqz")] async pqz_anon_custody_check / pqz_anon_custody_check_blocking (req: PqzAnonCustodyCheck, from: Option<Arc<PqzAnonViewKey>>) -> PqzAnonCustody;
                #[cfg(feature = "pqz")] async pqz_anon_dedications_confirm / pqz_anon_dedications_confirm_blocking (req: AnonReceiveRequest, entries: Vec<AnonDedication>) -> PqzAnonVersions;
                #[cfg(feature = "pqz")] async pqz_anon_deposit_complete / pqz_anon_deposit_complete_blocking (req: PqzAnonScanRequest, deposit_no: u64, valid_until_block: u64, own_account: Option<String>, own_link: Option<ConfirmPayerLink>) -> PqzAnonStepTwo;
                #[cfg(feature = "pqz")] async pqz_anon_deposit_hidden / pqz_anon_deposit_hidden_blocking (req: PqzAnonDepositHidden) -> Arc<Prepared>;
                #[cfg(feature = "pqz")] async pqz_anon_deposit_hidden_propose / pqz_anon_deposit_hidden_propose_blocking (req: PqzAnonDepositHidden, told: bool, from: Option<Arc<PqzAnonViewKey>>) -> PqzAnonGroupDepositHidden;
                #[cfg(feature = "pqz")] async pqz_anon_deposit_public / pqz_anon_deposit_public_blocking (req: PqzAnonDepositPublic) -> Arc<Prepared>;
                #[cfg(feature = "pqz")] async pqz_anon_deposit_public_propose / pqz_anon_deposit_public_propose_blocking (req: PqzAnonDepositPublic, told: bool, from: Option<Arc<PqzAnonViewKey>>) -> PqzAnonGroupDepositPublic;
                #[cfg(feature = "pqz")] async pqz_anon_import_opening / pqz_anon_import_opening_blocking (req: PqzAnonScanRequest, opening: String) -> PqzAnonNote;
                #[cfg(feature = "pqz")] async pqz_anon_link_proof / pqz_anon_link_proof_blocking (req: PqzAnonScanRequest, nullifier: String) -> PqzAnonLinkAgain;
                #[cfg(feature = "pqz")] async pqz_anon_notes / pqz_anon_notes_blocking (req: PqzAnonScanRequest) -> PqzAnonNotes;
                #[cfg(feature = "pqz")] async pqz_anon_payee_terms / pqz_anon_payee_terms_blocking (chain: String, token: String, payee: AnonPayee) -> AnonPayeeTerms;
                #[cfg(feature = "pqz")] async pqz_anon_payout_attach / pqz_anon_payout_attach_blocking (op: String, auth: PqzAnonRequestAuth) -> ();
                #[cfg(feature = "pqz")] async pqz_anon_payout_auth / pqz_anon_payout_auth_blocking (req: PqzAnonScanRequest, handoff: PqzAnonPayoutHandoff, review: PqzAnonRequestReview) -> PqzAnonRequestAuth;
                #[cfg(feature = "pqz")] async pqz_anon_payout_review / pqz_anon_payout_review_blocking (req: PqzAnonScanRequest, handoff: PqzAnonPayoutHandoff) -> PqzAnonRequestReview;
                #[cfg(feature = "pqz")] async pqz_anon_payout_handoff / pqz_anon_payout_handoff_blocking (op: String) -> PqzAnonPayoutHandoff;
                #[cfg(feature = "pqz")] async pqz_anon_publish_kem / pqz_anon_publish_kem_blocking (req: AnonReceiveRequest) -> Arc<AnonReceive>;
                #[cfg(feature = "pqz")] async pqz_anon_publish_request / pqz_anon_publish_request_blocking (req: AnonReceiveRequest) -> Arc<AnonReceive>;
                #[cfg(feature = "pqz")] async pqz_anon_published_request / pqz_anon_published_request_blocking (chain: String, payee: String, token: String) -> String;
                #[cfg(feature = "pqz")] async pqz_anon_ragequit / pqz_anon_ragequit_blocking (req: PqzAnonRagequit) -> Arc<Prepared>;
                #[cfg(feature = "pqz")] async pqz_anon_ragequit_prove / pqz_anon_ragequit_prove_blocking (req: PqzAnonRagequitProve) -> PqzAnonRagequitHandoff;
                #[cfg(feature = "pqz")] async pqz_anon_ragequit_sign / pqz_anon_ragequit_sign_blocking (req: PqzAnonRagequitSign) -> Arc<Prepared>;
                #[cfg(feature = "pqz")] async pqz_anon_receive_next / pqz_anon_receive_next_blocking (req: AnonReceiveRequest, group: String) -> Option<Arc<AnonReceive>>;
                #[cfg(feature = "pqz")] async pqz_anon_receive_owed / pqz_anon_receive_owed_blocking (req: AnonReceiveRequest) -> Vec<AnonOwed>;
                #[cfg(feature = "pqz")] async pqz_anon_receive_quote / pqz_anon_receive_quote_blocking (plan: Arc<AnonReceive>) -> Option<SubmitQuote>;
                #[cfg(feature = "pqz")] async pqz_anon_receive_resume / pqz_anon_receive_resume_blocking (req: AnonReceiveRequest, group: String) -> Option<AnonReceived>;
                #[cfg(feature = "pqz")] async pqz_anon_receive_submit / pqz_anon_receive_submit_blocking (plan: Arc<AnonReceive>, quote: Option<SubmitQuote>, terms: Vec<AnonReceiveTerm>) -> AnonReceived;
                #[cfg(feature = "pqz")] async pqz_anon_replay / pqz_anon_replay_blocking (req: PqzAnonScanRequest) -> PqzAnonNotes;
                #[cfg(feature = "pqz")] async pqz_anon_request / pqz_anon_request_blocking (req: AnonReceiveRequest) -> Arc<AnonReceive>;
                #[cfg(feature = "pqz")] async pqz_anon_request_auth / pqz_anon_request_auth_blocking (req: PqzAnonScanRequest, handoff: PqzAnonHandoff, review: PqzAnonRequestReview) -> PqzAnonRequestAuth;
                #[cfg(feature = "pqz")] async pqz_anon_request_review / pqz_anon_request_review_blocking (req: PqzAnonScanRequest, handoff: PqzAnonHandoff) -> PqzAnonRequestReview;
                #[cfg(feature = "pqz")] async pqz_anon_resend_opening / pqz_anon_resend_opening_blocking (req: PqzAnonScanRequest, at: PqzAnonNoteId) -> String;
                #[cfg(feature = "pqz")] async pqz_anon_scan / pqz_anon_scan_blocking (req: PqzAnonScanRequest) -> PqzAnonNotes;
                #[cfg(feature = "pqz")] async pqz_anon_tax_confirm / pqz_anon_tax_confirm_blocking (scan: PqzAnonScanRequest, payment: String, payee: String, confirm: String) -> ();
                #[cfg(feature = "pqz")] async pqz_anon_tax_continue / pqz_anon_tax_continue_blocking (req: PqzAnonTaxContinue) -> PqzAnonTaxNext;
                #[cfg(feature = "pqz")] async pqz_anon_tax_pay / pqz_anon_tax_pay_blocking (review: Arc<PqzAnonTaxReview>, one_deposit: bool) -> Arc<Prepared>;
                #[cfg(feature = "pqz")] async pqz_anon_tax_reread / pqz_anon_tax_reread_blocking (scan: PqzAnonScanRequest, payment: String, payee: String, fee_payee: Option<String>) -> PqzTaxReread;
                #[cfg(feature = "pqz")] async pqz_anon_tax_review / pqz_anon_tax_review_blocking (req: PqzAnonTaxPay) -> Arc<PqzAnonTaxReview>;
                #[cfg(feature = "pqz")] async pqz_anon_versions / pqz_anon_versions_blocking (req: AnonReceiveRequest) -> PqzAnonVersions;
                #[cfg(feature = "pqz")] async pqz_anon_view_dedications_confirm / pqz_anon_view_dedications_confirm_blocking (view: Arc<PqzAnonViewKey>, entries: Vec<AnonDedication>) -> ();
                #[cfg(feature = "pqz")] async pqz_anon_view_import_opening / pqz_anon_view_import_opening_blocking (view: Arc<PqzAnonViewKey>, token: String, opening: String) -> PqzAnonNote;
                #[cfg(feature = "pqz")] async pqz_anon_view_key_check_confirm / pqz_anon_view_key_check_confirm_blocking (view: Arc<PqzAnonViewKey>, check: String) -> ();
                #[cfg(feature = "pqz")] async pqz_anon_view_key_export / pqz_anon_view_key_export_blocking (scope: PqzAnonViewScope, from: Option<Arc<PqzAnonViewKey>>, check: String) -> PqzPoolKeyBytes;
                #[cfg(feature = "pqz")] async pqz_anon_view_key_import / pqz_anon_view_key_import_blocking (bytes: PqzPoolKeyBytes, scope: PqzAnonViewScope, told: bool) -> Arc<PqzAnonViewKey>;
                #[cfg(feature = "pqz")] async pqz_anon_view_key_terms / pqz_anon_view_key_terms_blocking (scope: PqzAnonViewScope, from: Option<Arc<PqzAnonViewKey>>) -> PqzAnonViewExport;
                #[cfg(feature = "pqz")] async pqz_anon_view_notes / pqz_anon_view_notes_blocking (view: Arc<PqzAnonViewKey>, token: String) -> PqzAnonNotes;
                #[cfg(feature = "pqz")] async pqz_anon_view_request / pqz_anon_view_request_blocking (view: Arc<PqzAnonViewKey>, token: String, version: u64, k: Option<u32>, hidden_payout: bool) -> String;
                #[cfg(feature = "pqz")] async pqz_anon_view_scan / pqz_anon_view_scan_blocking (view: Arc<PqzAnonViewKey>, token: String, asp: Option<PqzAnonAspLists>) -> PqzAnonNotes;
                #[cfg(feature = "pqz")] async pqz_anon_withdraw / pqz_anon_withdraw_blocking (req: PqzAnonWithdraw) -> Arc<Prepared>;
                #[cfg(feature = "pqz")] async pqz_anon_withdraw_next / pqz_anon_withdraw_next_blocking (op: String, by: Option<PqzAnonCarrier>) -> Arc<Prepared>;
                #[cfg(feature = "pqz")] async pqz_anon_withdraw_owed / pqz_anon_withdraw_owed_blocking (req: PqzAnonScanRequest, nullifier: String, by: PqzAnonOwedBy, valid_blocks: u64) -> PqzAnonOwed;
                #[cfg(feature = "pqz")] async pqz_anon_withdraw_relayers / pqz_anon_withdraw_relayers_blocking (req: PqzAnonScanRequest, hidden: bool) -> Vec<PqzAnonRelayer>;
                #[cfg(feature = "pqz")] async pqz_anon_withdraw_state / pqz_anon_withdraw_state_blocking (op: String) -> PqzAnonWithdrawState;
                #[cfg(feature = "pqz")] async pqz_audit_read / pqz_audit_read_blocking (r: PqzAuditReadRequest) -> PqzAuditRead;
                #[cfg(feature = "pqz")] async pqz_pool_withdraw_second_auditor_review / pqz_pool_withdraw_second_auditor_review_blocking (req: PqzAnonWithdraw) -> PqzSecondReview;
                #[cfg(feature = "pqz")] async pqz_second_auditor_disclose / pqz_second_auditor_disclose_blocking (r: PqzSecondAuditorDisclosureRequest) -> PqzSecondAuditorDisclosure;
                #[cfg(feature = "pqz")] async pqz_second_auditor_list / pqz_second_auditor_list_blocking (r: PqzSecondAuditorListRequest) -> PqzSecondAuditorList;
                #[cfg(feature = "pqz")] async pqz_second_auditor_read / pqz_second_auditor_read_blocking (r: PqzSecondAuditorReadRequest) -> PqzSecondAuditorRead;
                #[cfg(feature = "pqz")] async pqz_transfer_second_auditor_review / pqz_transfer_second_auditor_review_blocking (r: PqzTransferMulti, compact: bool) -> PqzSecondReview;
            }
            /// The DEX (spec §10).
            #[cfg(feature = "dex")]
            object Dex = crate::dex::Dex {
                async markets / markets_blocking (chain: String) -> String;
                async depth / depth_blocking (chain: String, market: i64, levels: Option<u32>) -> String;
                async trades / trades_blocking (chain: String, market: i64) -> String;
                async ticker / ticker_blocking (chain: String, market: i64) -> String;
                async orders / orders_blocking (chain: String, maker: String) -> String;
                async prepare_trade_order / prepare_trade_order_blocking (req: TradeOrder) -> Arc<PreparedOrder>;
                async sign_order / sign_order_blocking (order: Arc<PreparedOrder>) -> SignedOrder;
                async member_sign_order / member_sign_order_blocking (order: Arc<PreparedOrder>) -> String;
                async place / place_blocking (order: Arc<PreparedOrder>) -> String;
                async cancel_all / cancel_all_blocking (req: CancelAll) -> String;
                async member_sign_cancel_all / member_sign_cancel_all_blocking (req: CancelAll) -> String;
                async prepare_cancel_order / prepare_cancel_order_blocking (req: CancelOrder) -> Arc<Prepared>;
                async prepare_cancel_wrap_order / prepare_cancel_wrap_order_blocking (req: CancelWrapOrder) -> Arc<Prepared>;
                async prepare_wrap_order / prepare_wrap_order_blocking (req: WrapOrder) -> Arc<Prepared>;
                async prepare_liquidity_order / prepare_liquidity_order_blocking (req: LiquidityOrder) -> Arc<PreparedOrder>;
            }
            /// Governance and admin rows (spec §11).
            #[cfg(feature = "admin")]
            object Admin = crate::admin::Admin {
                async sign_rescue_vault / sign_rescue_vault_blocking (req: RescueVault) -> SignedRescue;
                async sign_pqz_auditor_consent / sign_pqz_auditor_consent_blocking (req: AuditorConsent) -> String;
                async sign_zether_auditor_consent / sign_zether_auditor_consent_blocking (req: AuditorConsent) -> String;
                async sign_zether_auditor_list_consent / sign_zether_auditor_list_consent_blocking (req: AuditorListConsent) -> String;
                #[cfg(feature = "zether-anon")] async zether_anon_exclude / zether_anon_exclude_blocking (req: ZetherAnonExclude) -> AnonExclusion;
                #[cfg(feature = "zether-anon")] async zether_anon_set_asp_root / zether_anon_set_asp_root_blocking (req: ZetherAnonSetAspRoot) -> Arc<Prepared>;
                #[cfg(feature = "pqz")] async pqz_anon_exclude / pqz_anon_exclude_blocking (req: PqzAnonExclude) -> AnonExclusion;
                #[cfg(feature = "pqz")] async pqz_anon_post_asp_root / pqz_anon_post_asp_root_blocking (req: PqzAnonPostAspRoot) -> Arc<Prepared>;
                async governance_delay / governance_delay_blocking (chain: String, token: String, bit: u16, holder: Option<HolderKind>) -> Vec<DelaySentence>;
                async order_record / order_record_blocking (chain: String, token: String, record_id: String) -> Option<OrderRecord>;
                async freeze_record / freeze_record_blocking (chain: String, token: String, account: String) -> FreezeRecord;
                async pause_record / pause_record_blocking (chain: String, token: String) -> PauseRecord;
                async operator_ref / operator_ref_blocking (chain: String, token: String, account: String) -> Option<String>;
                async wrap_leg / wrap_leg_blocking (chain: String, token: String, underlying: String) -> LegRecord;
                async power_sentences / power_sentences_blocking (bit: u16) -> Vec<String>;
                async admin_ua_grant_role / admin_ua_grant_role_blocking (req: UaGrantRole) -> Arc<Prepared>;
                async admin_ua_revoke_role / admin_ua_revoke_role_blocking (req: UaRevokeRole) -> Arc<Prepared>;
                async admin_ua_set_grant / admin_ua_set_grant_blocking (req: UaSetGrant) -> Arc<Prepared>;
                async admin_ua_cancel_grant / admin_ua_cancel_grant_blocking (req: UaCancelGrant) -> Arc<Prepared>;
                async admin_ua_disable_feature / admin_ua_disable_feature_blocking (req: UaDisableFeature) -> Arc<Prepared>;
                async admin_ua_transfer_admin / admin_ua_transfer_admin_blocking (req: UaTransferAdmin) -> Arc<Prepared>;
                async admin_ua_accept_admin / admin_ua_accept_admin_blocking (req: UaAcceptAdmin) -> Arc<Prepared>;
                async admin_ua_renounce_admin / admin_ua_renounce_admin_blocking (req: UaRenounceAdmin) -> Arc<Prepared>;
                async admin_ua_renounce_role / admin_ua_renounce_role_blocking (req: UaRenounceRole) -> Arc<Prepared>;
                async admin_ua_mint / admin_ua_mint_blocking (req: UaMint) -> Arc<Prepared>;
                async admin_ua_mint_to_ua / admin_ua_mint_to_ua_blocking (req: UaMintToUA) -> Arc<Prepared>;
                async admin_ua_disable_wrap / admin_ua_disable_wrap_blocking (req: UaDisableWrap) -> Arc<Prepared>;
                async admin_ua_propose_rate / admin_ua_propose_rate_blocking (req: UaProposeRate) -> Arc<Prepared>;
                async admin_ua_cancel_rate / admin_ua_cancel_rate_blocking (req: UaCancelRate) -> Arc<Prepared>;
                async admin_ua_execute_rate / admin_ua_execute_rate_blocking (req: UaExecuteRate) -> Arc<Prepared>;
                async admin_ua_set_market / admin_ua_set_market_blocking (req: UaSetMarket) -> Arc<Prepared>;
                async admin_ua_set_exchange_target / admin_ua_set_exchange_target_blocking (req: UaSetExchangeTarget) -> Arc<Prepared>;
                async admin_ua_set_listed_only / admin_ua_set_listed_only_blocking (req: UaSetListedOnly) -> Arc<Prepared>;
                async admin_ua_set_fee_split / admin_ua_set_fee_split_blocking (req: UaSetFeeSplit) -> Arc<Prepared>;
                async admin_ua_freeze / admin_ua_freeze_blocking (req: UaFreeze) -> Arc<Prepared>;
                async admin_ua_unfreeze / admin_ua_unfreeze_blocking (req: UaUnfreeze) -> Arc<Prepared>;
                async admin_ua_force_transfer / admin_ua_force_transfer_blocking (req: UaForceTransfer) -> Arc<Prepared>;
                async admin_ua_pause / admin_ua_pause_blocking (req: UaPause) -> Arc<Prepared>;
                async admin_ua_unpause / admin_ua_unpause_blocking (req: UaUnpause) -> Arc<Prepared>;
                async admin_ua_record_order / admin_ua_record_order_blocking (req: UaRecordOrder) -> Arc<Prepared>;
                async admin_ua_revoke_order / admin_ua_revoke_order_blocking (req: UaRevokeOrder) -> Arc<Prepared>;
                async admin_ua_operator_transfer / admin_ua_operator_transfer_blocking (req: UaOperatorTransfer) -> Arc<Prepared>;
                async admin_ua_set_tax_rate / admin_ua_set_tax_rate_blocking (req: UaSetTaxRate) -> Arc<Prepared>;
                async admin_ua_set_tax_recipient / admin_ua_set_tax_recipient_blocking (req: UaSetTaxRecipient) -> Arc<Prepared>;
                async admin_ua_set_conf_tax_class / admin_ua_set_conf_tax_class_blocking (req: UaSetConfTaxClass) -> Arc<Prepared>;
                async admin_ua_retire_conf_tax_class / admin_ua_retire_conf_tax_class_blocking (req: UaRetireConfTaxClass) -> Arc<Prepared>;
                async admin_ua_set_conf_min_amt / admin_ua_set_conf_min_amt_blocking (req: UaSetConfMinAmt) -> Arc<Prepared>;
                async admin_ua_set_conf_fee_floors / admin_ua_set_conf_fee_floors_blocking (req: UaSetConfFeeFloors) -> Arc<Prepared>;
                async admin_ua_set_conf_tax_account / admin_ua_set_conf_tax_account_blocking (req: UaSetConfTaxAccount) -> Arc<Prepared>;
                async admin_ua_set_tax_account_of / admin_ua_set_tax_account_of_blocking (req: UaSetTaxAccountOf) -> Arc<Prepared>;
                async admin_ua_pqz_set_verifier / admin_ua_pqz_set_verifier_blocking (req: UaPqzSetVerifier) -> Arc<Prepared>;
                async admin_ua_pqz_cancel_verifier / admin_ua_pqz_cancel_verifier_blocking (req: UaPqzCancelVerifier) -> Arc<Prepared>;
                async admin_ua_pqz_revoke_verifier / admin_ua_pqz_revoke_verifier_blocking (req: UaPqzRevokeVerifier) -> Arc<Prepared>;
                async admin_ua_set_proof_store / admin_ua_set_proof_store_blocking (req: UaSetProofStore) -> Arc<Prepared>;
                async admin_ua_set_auditor_key / admin_ua_set_auditor_key_blocking (req: UaSetAuditorKey) -> Arc<Prepared>;
                async admin_ua_set_auditor_ua / admin_ua_set_auditor_ua_blocking (req: UaSetAuditorUA) -> Arc<Prepared>;
                async admin_ua_enrol_auditor_key / admin_ua_enrol_auditor_key_blocking (req: UaEnrolAuditorKey) -> Arc<Prepared>;
                async admin_ua_enable_auditor / admin_ua_enable_auditor_blocking (req: UaEnableAuditor) -> Arc<Prepared>;
                async admin_ua_disable_auditor / admin_ua_disable_auditor_blocking (req: UaDisableAuditor) -> Arc<Prepared>;
                async admin_ua_set_ua_auditor / admin_ua_set_ua_auditor_blocking (req: UaSetUaAuditor) -> Arc<Prepared>;
                async admin_ua_set_ua_auditor_group / admin_ua_set_ua_auditor_group_blocking (req: UaSetUaAuditorGroup) -> Arc<Prepared>;
                async admin_ua_set_group_auditor / admin_ua_set_group_auditor_blocking (req: UaSetGroupAuditor) -> Arc<Prepared>;
                async admin_ua_set_verifier_fee / admin_ua_set_verifier_fee_blocking (req: UaSetVerifierFee) -> Arc<Prepared>;
                async admin_ua_set_wrap_limits / admin_ua_set_wrap_limits_blocking (req: UaSetWrapLimits) -> Arc<Prepared>;
                async admin_ua_set_wrap_member / admin_ua_set_wrap_member_blocking (req: UaSetWrapMember) -> Arc<Prepared>;
                async admin_ua_set_max_supply / admin_ua_set_max_supply_blocking (req: UaSetMaxSupply) -> Arc<Prepared>;
                async admin_ua_set_max_wrap_supply / admin_ua_set_max_wrap_supply_blocking (req: UaSetMaxWrapSupply) -> Arc<Prepared>;
                async admin_ua_set_allowed / admin_ua_set_allowed_blocking (req: UaSetAllowed) -> Arc<Prepared>;
                async admin_ua_set_denied / admin_ua_set_denied_blocking (req: UaSetDenied) -> Arc<Prepared>;
                async admin_ua_enable_feature / admin_ua_enable_feature_blocking (req: UaEnableFeature) -> Arc<Prepared>;
                async admin_ua_publish_token_env / admin_ua_publish_token_env_blocking (req: UaPublishTokenEnv) -> Arc<Prepared>;
                async admin_ua_publish_dex_env / admin_ua_publish_dex_env_blocking (req: UaPublishDexEnv) -> Arc<Prepared>;
                async admin_ua_publish_class_env / admin_ua_publish_class_env_blocking (req: UaPublishClassEnv) -> Arc<Prepared>;
                async admin_ua_deprecate_token / admin_ua_deprecate_token_blocking (req: UaDeprecateToken) -> Arc<Prepared>;
                async admin_ua_deprecate_dex / admin_ua_deprecate_dex_blocking (req: UaDeprecateDex) -> Arc<Prepared>;
                async admin_ua_deprecate_release / admin_ua_deprecate_release_blocking (req: UaDeprecateRelease) -> Arc<Prepared>;
                async admin_ua_set_token_kind_enabled / admin_ua_set_token_kind_enabled_blocking (req: UaSetTokenKindEnabled) -> Arc<Prepared>;
                async admin_ua_set_class_kind_enabled / admin_ua_set_class_kind_enabled_blocking (req: UaSetClassKindEnabled) -> Arc<Prepared>;
                async admin_ua_set_kyc_provider / admin_ua_set_kyc_provider_blocking (req: UaSetKycProvider) -> Arc<Prepared>;
                async admin_ua_set_compliance / admin_ua_set_compliance_blocking (req: UaSetCompliance) -> Arc<Prepared>;
                async admin_ua_create_token / admin_ua_create_token_blocking (req: UaCreateToken) -> Arc<Prepared>;
                async admin_ua_create_dex / admin_ua_create_dex_blocking (req: UaCreateDex) -> Arc<Prepared>;
                async admin_ua_create_instance / admin_ua_create_instance_blocking (req: UaCreateInstance) -> Arc<Prepared>;
                async admin_ua_set_chain_entries / admin_ua_set_chain_entries_blocking (req: UaSetChainEntries) -> Arc<Prepared>;
                async admin_ua_approve_token_release / admin_ua_approve_token_release_blocking (req: UaApproveTokenRelease) -> Arc<Prepared>;
                async admin_ua_approve_dex_release / admin_ua_approve_dex_release_blocking (req: UaApproveDexRelease) -> Arc<Prepared>;
                async admin_ua_approve_release / admin_ua_approve_release_blocking (req: UaApproveRelease) -> Arc<Prepared>;
                async admin_ua_revoke_approval / admin_ua_revoke_approval_blocking (req: UaRevokeApproval) -> Arc<Prepared>;
                async admin_ua_cancel_nonce / admin_ua_cancel_nonce_blocking (req: UaCancelNonce) -> Arc<Prepared>;
                async admin_ua_cancel_nonce_for / admin_ua_cancel_nonce_for_blocking (req: UaCancelNonceFor) -> Arc<Prepared>;
            }
        }
    };
}
pub(crate) use binding_list;
