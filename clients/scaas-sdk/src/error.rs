// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `SdkError` (spec §15, CLI-SDK-0013): `code()` is the variant's name, stable and appended only. The SDK's own variants carry
//! nothing but what a comment beside one names; the layers below pass through by their own codes (`Ua`, `Rpc`). `BroadcastRejected` is not an error (an outcome of
//! `scaas-rpc`'s send, shown in an operation's state), so no variant has that name.

/// The code of an own variant: its name, or the one it was given where the chain's other sides name it otherwise.
macro_rules! own_code {
    ($v:ident) => {
        stringify!($v)
    };
    ($v:ident $c:literal) => {
        $c
    };
}

/// A second auditor without the key the token reads (SAU-0027).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecondAuditorNoKey {
    /// `0x` hex
    pub ua: String,
    /// the registration that is missing, in words
    pub registration: String,
}

macro_rules! own_codes {
    ($($(#[$m:meta])* $v:ident $(($t:ty))? $(= $c:literal)?,)*) => {
        /// An SDK error. `Display` is the code; no variant carries an input, a URL, a body, a key or a ciphertext.
        #[non_exhaustive]
        // a binding sees each variant by name, its message the code (`Ua` / `Rpc`: the layer's own code)
        #[cfg_attr(feature = "uniffi", derive(uniffi::Error), uniffi(flat_error))]
        pub enum SdkError {
            $($(#[$m])* $v $(($t))?,)*
            /// A taxed payment that is not built, by the names of its rule (PTX-0012).
            Tax(scaas_ua::tax::TaxRefusal),
            /// A `scaas-ua` wallet error, by its own code.
            Ua(scaas_ua::wallet::Error),
            /// A `scaas-rpc` error, by its own code (its text redacted by `scaas-rpc`, CLI-RPC-0011).
            Rpc(scaas_rpc::RpcError),
            /// A refusal of the QR format, by its own name (CLI-SDK-0043). A name the SDK has already is its own variant.
            #[cfg(any(feature = "zether", feature = "pqz"))]
            Qr(scaas_qr::QrError),
            /// `PAY_ENVELOPE_NO_KEY`: the UA (`0x` hex) an envelope of the payment is for has published no payment key.
            PayEnvelopeNoKey { ua: String },
        }

        /// An own code is its bare name, whatever it carries: a value is read from the variant, never from a text.
        impl std::fmt::Debug for SdkError {
            #[allow(unused_doc_comments)]
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let (name, of): (_, &dyn std::fmt::Debug) = match self {
                    $($(#[$m])* SdkError::$v { .. } => return f.write_str(own_code!($v $($c)?)),)*
                    SdkError::Tax(e) => ("Tax", e),
                    SdkError::Ua(e) => ("Ua", e),
                    SdkError::Rpc(e) => ("Rpc", e),
                    #[cfg(any(feature = "zether", feature = "pqz"))]
                    SdkError::Qr(e) => ("Qr", e),
                    SdkError::PayEnvelopeNoKey { ua } => ("PayEnvelopeNoKey", ua),
                };
                f.debug_tuple(name).field(of).finish()
            }
        }

        /// The SDK's own codes, in declaration order.
        // a row's `cfg` is its code's too; its text is the variant's alone
        #[allow(unused_doc_comments)]
        pub const OWN_CODES: &[&str] = &[$($(#[$m])* own_code!($v $($c)?),)*];

        #[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
        impl SdkError {
            /// The stable code: the variant's name, or the lower layer's code.
            #[allow(unused_doc_comments)]
            pub fn code(&self) -> &'static str {
                match self {
                    $($(#[$m])* SdkError::$v { .. } => own_code!($v $($c)?),)*
                    SdkError::Tax(e) => e.name(),
                    SdkError::Ua(e) => e.code(),
                    SdkError::Rpc(e) => e.code(),
                    #[cfg(any(feature = "zether", feature = "pqz"))]
                    SdkError::Qr(e) => e.name(),
                    SdkError::PayEnvelopeNoKey { .. } => {
                        scaas_ua::tax::TaxRefusal::PayEnvelopeNoKey.name()
                    }
                }
            }
            /// Every own variant, for the tests of the names.
            #[allow(unused_doc_comments)]
            pub fn own_variants() -> Vec<SdkError> {
                Vec::from([$($(#[$m])* SdkError::$v $((<$t>::default()))?,)*])
            }
        }
    };
}

own_codes! {
    /// A malformed input or configuration (the meaning `scaas-ua` and `scaas-rpc` give the same name).
    Argument,
    /// The keystore's `format` or `v` is not `scaas.keystore` / 1 (the meaning of `scaas-ua`'s vault `VaultVersion`).
    VaultVersion,
    VaultFormat,
    VaultIo,
    StoreConflict,
    KeystoreMismatch,
    KeystoreRollback,
    AccountUnverified,
    SeedUnknown,
    SeedExists,
    LabelTaken,
    ConfirmationMissing,
    MnemonicInvalid,
    VaultPassphraseWeak,
    DerivationPassphraseShort,
    OriginSignature,
    AuthenticatorRefused,
    ChainUnknown,
    ChainProfileMismatch,
    FeatureMissing,
    PreparedStale,
    PreparedUnknown,
    OpaqueCallRefused,
    FeeAboveCap,
    /// a transaction above one of the chain's caps. A link, a step B or a step 2 of a pool refused so stays owed: the same call answers it
    /// once the chain takes it
    GasAboveTxCap,
    PayerDelegated,
    /// No path takes the operation. A Zether pool entry has two (ZAP-0059 "The own account"): a gateway that lists it, or the user's own
    /// account, chosen in its request or by `SubmitPath::SelfRelay`; the SDK takes neither in place of the other.
    SubmitPathNone,
    VerdictRefused,
    TxTypeRefused,
    KindDisabled,
    RawDigestRefused,
    AppDomainRefused,
    AppPurposeRefused,
    AppSaltMismatch,
    AppHandleForeign,
    AppLabelRefused,
    AppKeyUsage,
    AppArenaFull,
    KemKeyGone,
    ReceiverUnregistered,
    RegistrationUaMismatch,
    RegistrationKindDisabled,
    RegistrationPopInvalid,
    RegistrationKemMissing,
    AbiMismatch,
    /// No better name (a failed task included); carries nothing.
    Internal,
    /// An account row whose key (the same UA, native key or watched id) the seed lists already (owner 2026-11-18, Q1).
    AccountExists,
    /// A relayed operation's quote found no row of the gas table for its key (entry, domain kind, signer kind, fresh lane;
    /// owner 2026-11-18, ruling 1; owner 2026-11-19, ruling B).
    GasUnquoted,
    /// An operation's `validUntil` already past on the chain's latest block time, or further ahead than the chain's window from
    /// the earlier of that time and the SDK's clock (owner 2026-11-19, T13b ruling 1; its Change of 2026-11-30).
    ValidUntilRefused,
    /// A confidential token the chain profile's factory does not catalogue as a token of the family, or whose code is not the
    /// factory's clone (spec §9.4 R5; owner 2026-11-19, C4).
    TokenUncatalogued,
    /// A UA whose registry record does not hold the key the read expects: the holder's leg not the handle's key, or a recipient's
    /// record not its UA's key (spec §9.4 R6; owner 2026-11-19, C4).
    LegKeyMismatch,
    /// A `SmartKeyAccount` entry's signer that is not a key of the account (owner 2026-11-19, P2).
    SignerNotAccountKey,
    /// A PQZ token with the sealed opening (`proofSystemId` `PQZL_SPLIT_ID`, CTR-PQZ-0038): its keys and debits are the `pqz3k`
    /// handles', not built in the SDK yet (P-T16-4, controller call 2026-11-19). A taxed payment, and the list of those made, answers
    /// it too for a token with its own key and no opening: no call takes the holder's acceptance of that key yet.
    PqzOpeningUnsupported,
    /// An `msig` slot (or an inner leaf) that is not both enabled and accepted: it cannot sign (spec §15; M2, owner 2026-11-19).
    MsigSlotInactive,
    /// A gas table's verify row without `sig_bytes` (owner 2026-11-19, A4): every verify row states its signature's length.
    GasSigBytesMissing,
    /// A self-relay whose gas, recomputed after signing from the signed calldata (the real signature's length; owner
    /// 2026-11-19, G3), exceeds `Limits::max_gas`: nothing written or sent.
    SignedGasAboveCap,
    /// A gas table's row with `per_item` but no `item`, or the reverse (owner 2026-11-19, I1).
    GasItemUnpaired,
    /// A gas table's row whose `item` names no count the SDK reads (owner 2026-11-19, I1).
    GasItemUnknown,
    /// An operation whose gas row grows with a count (`per_item`) that the SDK cannot read from the operation, or above
    /// 65,536 (owner 2026-11-19, I1): refused, never quoted without it.
    GasCountUnknown,
    /// bls12381-multi (plan Task 17): the valid partials' weight is below the group's threshold
    BlsMultiBelowThreshold,
    /// A gas table with a key outside the format, at the top, on a row or inside a row's part (PR A review, finding 1): an
    /// unknown part is refused, never dropped from a quote.
    GasFieldUnknown,
    /// A registration of a kind whose home (`kindHome(kind)`) is another generation than the bound registry: that registry
    /// carries it verify-only, or not at all (spec 2026-11-19-registry-verify-only-kinds §12, CTR-UA-0065); nothing is sent.
    RegistrationVerifyOnly,
    /// A UA no generation of the bound registry's line holds (`holderOf(ua)` answers no holder, §11.1).
    UaUnregistered,
    /// A PQZ write or read of a UA whose record has no PQZ home on the bound registry's walk (`pqzHomeOf(ua)` 0, §11.2).
    PqzHomeNone,
    /// An order, a cancel or a liquidity order naming a DEX that is not on the chain profile's list, or a wrap order whose
    /// wrapped token is not on its wrapper list (CLI-SGN-0035): refused before anything is signed (plan T17).
    DexNotListed,
    /// A PQZ auditor consent whose auditor is a native (address) key (controller call, owner auto-run 2026-11-19): a native id
    /// holds no PQZ key (CTR-UA-0032), so the token refuses it on chain anyway; refused before anything is read or signed.
    PqzAuditorNative,
    /// A registration step whose gas (regular + state) is above 66 % of the chain's block gas limit (owner 2026-11-20,
    /// 2026-12-02): a registration carrying its PQZ key's proof above it goes in two steps, and a step above it alone is
    /// refused, nothing sent.
    GasAboveBlockShare,
    /// An imported operation (spec §27.5 (c), owner 2026-11-22, Q-R3) of a kind the importer's family cannot show and check
    /// before sending, a confidential one (Zether, PQZ), or a struct or entry the family's rows do not hold.
    ImportKindRefused,
    /// An imported pay or transfer whose `to` is none of the importer's ids.
    ImportNotPayee,
    /// An imported operation whose signed `relayer` is bound to another address than the importer's payer (Soroban binds none).
    ImportRelayerBound,
    /// An imported operation with a fee to anyone: a hand-off is fee 0 (spec §27.5 (b)).
    ImportFeeRefused,
    /// An imported operation valid for less than the node's 120 s: its `validUntil` on the chain's clock (EVM, a Soroban
    /// pay), or its auth entry's expiry ledger (Soroban, a ledger at most each second).
    ImportExpired,
    /// An imported operation already spent at the final height: its lane nonce (EVM), its host nonce or `pay_ref` entry
    /// (Soroban); it landed, or another operation took the nonce.
    ImportConsumed,
    /// An imported operation the simulation from the payer refused: the chain's judgement of the signature and the effect.
    ImportedOpRefused,
    /// An Arweave upload above the free tier, or refused there, with no payer: none configured, or the operator's node payer
    /// off (NODE-SPN-0005; CLI-SDK-0021).
    PayerUnavailable,
    /// An Arweave upload the bundler refused for payment (HTTP 402): the user's own credits, or a payer's approval, are missing.
    PaymentRequired,
    /// An Arweave upload no bundler accepted, for a reason other than payment.
    UploadRejected,
    /// A kept Arweave upload still unsettled after its last re-post (C20): shown; the bytes stay kept.
    UploadUnsettled,
    /// A data item that is not one `scaas-ua` built: its verifying parser refused it, or it carries a target, an anchor or a
    /// tag, or its object is no bucket's (CLI-UAL-0064): `scaas-ua`'s code for an item it built.
    ArweaveItem,
    /// A file or object above the platform's cap or the store's largest object (CLI-UAL-0065): `scaas-ua`'s code.
    FileTooLarge,
    /// A file object or plaintext whose SHA-256 is not the signed one (CLI-UAL-0065): `scaas-ua`'s code.
    FileHashMismatch,
    /// a `*_blocking` call whose cancel token fired (spec §16.1, feature `sync-api`); the work goes on as a dropped future
    Cancelled,
    // user-profiles spec §11 "New codes" (CLI-UPR-0022); none carries an id, a name, a passphrase or a path
    ProfileInUse,
    ProfileOpen,
    /// a `--profile` name or id with no visible profile
    ProfileUnknown,
    ProfileNameTaken,
    ProfileNameInvalid,
    ProfileLimit,
    ProfileHiddenLimit,
    ProfilePartFull,
    ProfileRootUnsafe,
    ProfilePassphraseRequired,
    ProfilePassphraseWeak,
    ProfileFormat,
    ProfileVersion,
    ProfileKdfTooLarge,
    ProfileKdfOutOfMemory,
    ProfileSearchTooLarge,
    ProfileImportOpen,
    ProfileExportTooLarge,
    ProfileLocked,
    /// a writer that waited 120 s on a re-seal
    ProfileBusy,
    KeyLocked,
    /// user-profiles spec §7.2 "Errors": the store codes `StoreError::ProfileRollback` and `ProfileDamaged`, by name
    ProfileRollback,
    ProfileDamaged,
    /// a hidden name and passphrase that open two or more hidden profiles (owner 2026-11-28): `hidden_matches` lists them
    ProfileHiddenAmbiguous,
    /// a user profile setting's credential names an environment variable that is not set (review B-3, plan W7)
    CredentialMissing,
    /// a user profile setting's credential file is not a regular file, cannot be read, is above 64 KiB or is group- or
    /// world-readable (review B-3, plan W7)
    CredentialFileReadable,
    /// public wraps (PWR-0015): the request records that the underlying charges the sender a fee on top of the amount; nothing
    /// is built
    UnderlyingFeeOnTop,
    /// public wraps (PWR-0005): a send reverted and the next simulation is not complete, three sends left something to make, or a
    /// receipt did not come; the next call reads what landed
    PublicWrapsUnfinished,
    /// a confidential operation past its commitment point (its signed bytes left the SDK, or may have; OPL-0005) keeps this one
    /// back until a chain fact ends it: one on the same lane and nonce, or one of the same account that would make this one's
    /// proof or signature stale, or this one its, in any `batch`. A cancel of its nonce ends it. An imported one holds until the
    /// final block passed its nonce or its deadline, or `Op::follow_imported` and then `Op::state` read its end
    LaneCommitted,
    // the taxed confidential payment (PTX-0015; the names of the QR format's `pay-request`)
    /// a payment request whose fields contradict each other: both tax fields, a tax amount without a price, a present zero
    /// expiry or reference salt
    QrMalformed,
    /// a payment request whose signature is wrong, or by another than its payee: nothing is built
    QrSignatureInvalid,
    /// a payment request past its expiry
    QrExpired,
    /// a payment request that names another payer
    QrPayerMismatch,
    /// a payment request that names another token or chain than the payment's
    QrTokenNotAllowed,
    /// a tax field or a reference on a token that has no live tax class
    QrFieldUnknown,
    /// another price than the one a request with a tax amount fixes
    QrAmountNotAllowed,
    /// a price that is no whole number of the token's shielded units
    QrAmountNotScaled,
    /// a payment request without a signature this wallet could check: built only once the person has confirmed it
    InvoiceUnsigned,
    /// the terms, the accounts or the keys of a kept taxed payment changed: shown, and nothing is encrypted anew until confirmed
    TaxReadUnconfirmed,
    /// a pool's spend log holds an event this build does not know: the page stops, nothing of it is read as another event
    PoolSpendEventUnknown,
    /// PQZ anonymity L4 (PQP-0116's last column), nothing sent: a hidden deposit whose step 2 fits no path at its bound, or whose fit
    /// was not read
    AnonDepositUnavailable,
    /// a hidden deposit for another owner whose own transaction does not fit; a deposit for oneself carries no delivery
    AnonPayeeDepositUnfit,
    /// a pool transaction whose regular and state gas together are above the chain's block gas limit
    AnonBlockTooSmall,
    /// a mandatory continuation of a withdraw that fits no path at its bound: nothing of the withdraw is sent
    AnonContinuationUnfit,
    /// a ragequit of an `OFFCHAIN` token that does not fit for the depositor's key class; a public one is a call of its own
    AnonExitUnfit,
    /// no list of the verifier's signers this configuration reaches is one the token accepts and the chain takes: nothing asked
    NoFittingPath,
    /// the token's verifier could not be read from the chain: nothing asked
    RecipientUnverified,
    /// a proof handed to this wallet that does not verify, or is longer than its relation's longest: nothing signed
    ProofNotValid,
    HandoffMismatch,
    /// The auditor a payment names is not on the token's list now (ABS-0003): never enrolled, disabled, or before its `eta`.
    AuditorNotListed,
    /// The auditor a payment names is not the one its check flag asks for (ABS-0015), or the recipients of one multi-recipient
    /// transfer resolve to several: refused before anything is proven.
    AuditorNotAssigned,
    /// The nonce of a payment that is built again is spent and one of its attempts landed (ABS-0007). Never built on a fresh
    /// nonce; `Op::state` of its attempts gives the landing.
    PaymentLanded,
    /// Zether anonymity L4 Task 1: the refusals of ZAP-0077's last column the SDK owns, spelled as the spec spells them
    /// (each refused with nothing sent; their conditions are ZAP-0077's; `HandoffMismatch` is above); `AnonRequestForeign`,
    /// `AnonRequestUnverified` and `KemHashMismatch` are also `scaas-ua`'s (the payer's checks), shared;
    /// `ViewKeyCheckUnconfirmed` and `AnonRecipientKeyMismatch` are round 2's (verdict Z-1, review Z-13)
    KemKeyNotOwn,
    KemVersionDedicated,
    KemDedicationsUnconfirmed,
    AnonRequestForeign,
    AnonRequestNone,
    AnonRequestUnverified,
    KemHashMismatch,
    AspListRefused,
    OpeningRefused,
    CustodyAttestationRefused,
    AnonTierRefused,
    RegistryReleaseUnsupported,
    ViewKeyCheckUnconfirmed,
    AnonRecipientKeyMismatch,
    /// every gateway of the list holds a live job of the withdraw (ZAP-0060): nothing is built; its attempts are followed on
    // PQP-0093: the first block at which one is free again, once it is final; none where the pool does not say it
    NoFreeRelayer(Option<u64>),
    /// the token refused a taxed payment for a value that a whole new read shows unchanged: the same values are not proven again
    TaxRefusalStands,
    /// the balance does not cover a payment and what was received and not rolled over does: roll over, then prepare it again
    RollOverNeeded,
    /// a pool token of a release this SDK does not list: it may hold spends the SDK would leave out of a balance, so none of its
    /// pages is read and nothing is shown of it (ZPX-0012)
    PoolReleaseUnsupported,
    /// ZAP-0078 (owner 2026-12-25): the index of a Zether pool's kept records is not the last one this wallet wrote in this
    /// store (changed, lost, older, another wallet's or store's): never used; a scan writes a pool's again from the chain, a
    /// confirmation of the dedications the UA's
    PoolIndexRefused,
    /// The nonce of a payment that is built again is spent and none of its attempts landed: another operation, a cancel for one,
    /// took it. The payment is not built on a fresh nonce; one that names no earlier attempt is a new payment.
    PaymentNonceSpent,
    /// `sdk.state` has no room for another operation's row: nothing was proven or sent. Terminal rows leave it by themselves after
    /// `limits.state_retention_secs`.
    StateFull,
    /// PQZ anonymity L4 (PQP-0116's last column, beside the names both pools share above): a payout-key bundle that is not the
    /// UA's own current record at the token's scope
    PayoutBundleNotCurrent,
    /// a hidden payout asked on a note-only request
    PayoutBundleRequired,
    /// a payout-key bundle whose key is not the one the wallet holds from the pages for its UA and version
    PayoutBundleMismatch,
    /// PQP-0097 (`pqz_signers`): an `OFFCHAIN` token none of whose verifier's signers the chain profile names an endpoint for: no
    /// verdict of it can be asked, so nothing was built or sent. A setting of the chain profile, never a word on the operation's fit.
    SignerPathUnconfigured,
    /// an export of an auditor's link evidence in another form than this SDK writes (PFS-0030): none of it is read
    AuditExportVersion,
    /// An order form an `msig` cannot sign on this DEX (CLI-SDK-0041 (2)): one the DEX itself checks, by an address's signature or
    /// ERC-1271 (an outside sell token's order, a cancel in the DEX's domain, a liquidity order with an outside input or an
    /// input position), and an `msig` has no address. Refused before a slot is asked.
    MsigDexFormRefused,
    /// A registered derived UA whose kind the entry's receiver rule does not take (spec §7.1; CTR-UA-0027).
    ReceiverKindNotAccepted,
    /// ABS-0017: an auditor's read on a PQZ token with its own key and no opening, asked without `accept_token_key_exposure`. That key
    /// exists only once its holder accepts that the token's verifier can recover it: it was not derived.
    TokenKeyExposureNotAccepted,
    /// PQP-0143 point 4: the operation waits for its payout recipient's signature of the verifier request
    /// (`pqz_anon_payout_handoff`): none was attached yet, or the one attached expired with no verdict. Nothing was asked
    RequestAuthDue,
    /// PQP-0143 point 4: the recipient's signature handed for the verifier request is not one this device sends: its times passed or are
    /// beyond the signers' caps, the operation's last block is not ahead, or it is not the recipient's over this statement and proof.
    /// Nothing was asked and nothing sent: the recipient signs again, no proof is made again
    RequestAuthRefused,
    /// a payment request whose signature is stated over another digest than its own fields' (QR spec §13)
    QrDigestMismatch,
    /// SAU-0004: a payment asked for with a second auditor that names the zero UA.
    SecondAuditorRequired,
    /// SAU-0070: a call that has no form with a second auditor (a pool deposit, a burn, an unshield, a public withdraw).
    SecondAuditorFormUnsupported,
    /// A taxed payment above a limit of the connected chain, a Zether multi transfer whose compact entry is not, or a payment with a
    /// second auditor above one, refused before its proof is made; the figures, the limits and what fits instead (PTX-0041,
    /// CLI-SDK-0042, SAU-0070).
    TxExceedsChainLimit(Box<crate::tax::fit::TaxFit>) = "TX_EXCEEDS_CHAIN_LIMIT",
    /// A payment, or its reference, that this wallet has already paid or is paying: built only once the person has confirmed it. The
    /// operations that say so, all of which are handed back (OPL-0010, 8).
    PayIdPaid(Vec<String>),
    /// The PQZ key a registration carries belongs to another UA, this one (`0x` hex): another kind of the same seed, account and index
    /// among them. The way out is another account index (spec §7; CTR-UA-0016).
    RegistrationPqzKeyInUse(String),
    /// The token's own name (SAU-0004): the second auditor has no key where the token reads one, and which one is missing (SAU-0027).
    SecondAuditorKeyMissing(SecondAuditorNoKey),
    /// The token's own name (SAU-0004): the second auditor, this UA (`0x` hex), is a party of the payment.
    SecondAuditorAsParty(String),
    /// A payment with a hidden fee above a limit of the connected chain that the same payment with a public fee is under: refused,
    /// never replaced, before anything is drawn or signed (SAU-0070).
    HiddenFeeUnfit(Box<crate::tax::fit::HiddenFeeFit>),
    /// The token's own name (SAU-0022): more payees than it takes in one payment with both auditors, by its view and no other list. A
    /// larger payment is several payments, each with a signature, a proof and a landing of its own; the SDK splits none.
    SecondAuditorPayeesOverCap(crate::tax::fit::PayeesOverCap),
    /// The token's own name: a form of a payment with a second auditor that this token does not take (SAU-0030, SAU-0070): several payees
    /// on a token with the sealed opening, a number of payees no proof is made for, a token of the other proof system.
    OpUnsupported,
    /// What the operation costs is above the cost the person confirmed, on a chain whose fees follow the signed call
    /// (`L1Fee::Linea`): nothing was sent. The new quote, to confirm in its turn; an operation's is also
    /// [`crate::op::Op::raised_quote`]'s.
    #[cfg(feature = "evm")]
    QuoteRaised(Box<crate::op::SubmitQuote>),
}

/// Own codes that are also a lower layer's code, with the same meaning (the test holds every other own code apart from theirs).
pub const SHARED_CODES: &[&str] = &[
    "Argument",
    "VaultVersion",
    // the app-core refusals (spec §12, T21): `scaas-ua` raises them for its checks, the SDK for the chain profile's
    "AppDomainRefused",
    "AppPurposeRefused",
    "AppSaltMismatch",
    "AppHandleForeign",
    "AppKeyUsage",
    "AppArenaFull",
    // plan T42 (CLI-SDK-0033 (37) (a)): a family this build leaves out, `scaas-ua`'s refusal mapped one to one
    "FeatureMissing",
    // T41.arweave (CLI-UAL-0065): the file seal's refusals, raised by `scaas-ua`'s `open_file` and the SDK's reads alike
    "FileTooLarge",
    "FileHashMismatch",
    // an Arweave data item its verifying parser refused (CLI-UAL-0064): `scaas-ua` for an item it built, the SDK for a kept one
    "ArweaveItem",
    // Zether anonymity L4 Task 1 (ZAP-0077): the payer's checks `scaas-ua` raises and the SDK raises over its own reads
    "AnonRequestForeign",
    "AnonRequestUnverified",
    "KemHashMismatch",
    // the opening token refusal, raised by `scaas-ua` (pool, debits) and by the SDK's reads alike
    "PqzOpeningUnsupported",
    // PQP-0104: a proof and a handoff refused before a verifier request is signed, by `scaas-ua`'s signer and by the SDK's own checks
    "ProofNotValid",
    "HandoffMismatch",
    // CTR-PQZ-0037: a call that decrypts under a token's own key without the opening, without the holder's or the auditor's acceptance of
    // that key's exposure: `scaas-ua` for its handle, the SDK before it reads a word of the holder
    "TokenKeyExposureNotAccepted",
];

impl std::fmt::Display for SdkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for SdkError {}

impl From<scaas_ua::wallet::Error> for SdkError {
    fn from(e: scaas_ua::wallet::Error) -> Self {
        match e {
            // plan T42: a family this build leaves out is the SDK's own `FeatureMissing` (one list of names)
            scaas_ua::wallet::Error::FeatureMissing => SdkError::FeatureMissing,
            scaas_ua::wallet::Error::FileTooLarge => SdkError::FileTooLarge,
            scaas_ua::wallet::Error::FileHashMismatch => SdkError::FileHashMismatch,
            scaas_ua::wallet::Error::ArweaveItem => SdkError::ArweaveItem,
            scaas_ua::wallet::Error::AnonRequestForeign => SdkError::AnonRequestForeign,
            scaas_ua::wallet::Error::AnonRequestUnverified => SdkError::AnonRequestUnverified,
            scaas_ua::wallet::Error::KemHashMismatch => SdkError::KemHashMismatch,
            // the opening token refusal: `scaas-ua` raises it for a pool or debit call it does not build yet, the SDK for its reads
            scaas_ua::wallet::Error::PqzOpeningUnsupported => SdkError::PqzOpeningUnsupported,
            scaas_ua::wallet::Error::TokenKeyExposureNotAccepted => {
                SdkError::TokenKeyExposureNotAccepted
            }
            // PQP-0104: one name whichever of the two checked the handed proof or handoff
            scaas_ua::wallet::Error::ProofNotValid => SdkError::ProofNotValid,
            scaas_ua::wallet::Error::HandoffMismatch => SdkError::HandoffMismatch,
            e => SdkError::Ua(e),
        }
    }
}

impl From<scaas_ua::tax::TaxRefusal> for SdkError {
    fn from(e: scaas_ua::tax::TaxRefusal) -> Self {
        SdkError::Tax(e)
    }
}

#[cfg(any(feature = "zether", feature = "pqz"))]
impl From<scaas_qr::QrError> for SdkError {
    fn from(e: scaas_qr::QrError) -> Self {
        match e {
            scaas_qr::QrError::Malformed => SdkError::QrMalformed,
            scaas_qr::QrError::FieldUnknown => SdkError::QrFieldUnknown,
            scaas_qr::QrError::ChainUnknown => SdkError::ChainProfileMismatch,
            e => SdkError::Qr(e),
        }
    }
}

impl From<scaas_rpc::RpcError> for SdkError {
    fn from(e: scaas_rpc::RpcError) -> Self {
        SdkError::Rpc(e)
    }
}
