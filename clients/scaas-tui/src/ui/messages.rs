// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The TUI's own message per error code (spec §11, CLI-TUI-0005, CLI-SDK-0013): one English line per code it knows, appended
//! only, as the codes are. An error is drawn by its code and this line; a code the table does not know is drawn as itself.
//! The codes keep their layer's names (`scaas-sdk`, `scaas-rpc`, `ua-rs`, the TUI's start-up refusals). A node's own
//! `code` never comes here: it is drawn by its pattern (`text::node_code`), its `detail` only on request. UNAUDITED.

use super::layout::wrapped;
use super::Look;
use crate::vm::NodeRefusal;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph};
use ratatui::Frame;

/// (code, message): at most 72 bytes of printable ASCII each (tests/errors.rs). Appended only.
pub const MESSAGES: &[(&str, &str)] = &[
    // scaas-sdk's own codes (`SdkError`, `OWN_CODES`), in its order
    ("Argument", "an input or a setting the call does not take"),
    ("VaultVersion", "a keystore or vault of another version"),
    ("VaultFormat", "the keystore is not in the SDK's format"),
    ("VaultIo", "the keystore could not be read or written"),
    (
        "StoreConflict",
        "another process changed the store: read it again",
    ),
    (
        "KeystoreMismatch",
        "the keystore differs from the one this seed opened",
    ),
    (
        "KeystoreRollback",
        "the keystore went back to an older version",
    ),
    (
        "AccountUnverified",
        "the account is not verified against its seed",
    ),
    ("SeedUnknown", "no such seed in this data directory"),
    ("SeedExists", "this seed is already in the keystore"),
    ("LabelTaken", "another seed has this label"),
    (
        "ConfirmationMissing",
        "the call needs its typed confirmation",
    ),
    ("MnemonicInvalid", "the words are not a valid BIP-39 phrase"),
    ("VaultPassphraseWeak", "the vault passphrase is too weak"),
    (
        "DerivationPassphraseShort",
        "the BIP-39 passphrase is too short",
    ),
    ("OriginSignature", "the origin's signature does not verify"),
    ("AuthenticatorRefused", "the authenticator refused"),
    ("ChainUnknown", "no chain profile of that key in this build"),
    (
        "ChainProfileMismatch",
        "an endpoint answers for another chain than the chain profile",
    ),
    ("FeatureMissing", "this build leaves that feature out"),
    (
        "PreparedStale",
        "the prepared value is stale: prepare it again",
    ),
    (
        "PreparedUnknown",
        "the prepared value is not known (gone or never made)",
    ),
    (
        "OpaqueCallRefused",
        "an undecoded call: this build never signs it",
    ),
    ("FeeAboveCap", "the fee is above the caps in force"),
    (
        "GasAboveTxCap",
        "the gas is above the chain's per-transaction cap",
    ),
    (
        "PayerDelegated",
        "the payer address carries an EIP-7702 delegation",
    ),
    (
        "SubmitPathNone",
        "no submission path: no gateway takes it, no payer",
    ),
    (
        "VerdictRefused",
        "the chain's verdict refused the operation",
    ),
    (
        "TxTypeRefused",
        "a transaction type this chain does not take",
    ),
    (
        "KindDisabled",
        "this kind is disabled on this chain profile",
    ),
    ("RawDigestRefused", "signing a raw digest is refused"),
    ("AppDomainRefused", "an app record under a SCaaS domain"),
    ("AppPurposeRefused", "an app record under a SCaaS purpose"),
    ("AppSaltMismatch", "the app domain's salt is not its app id"),
    (
        "AppHandleForeign",
        "a key handle of another app scope or store",
    ),
    ("AppLabelRefused", "an app key label the SDK refuses"),
    ("AppKeyUsage", "an app key used for another usage"),
    ("AppArenaFull", "too many app key handles are open"),
    ("KemKeyGone", "the KEM key is no longer held"),
    (
        "ReceiverUnregistered",
        "the receiver is not registered on this chain",
    ),
    (
        "RegistrationUaMismatch",
        "the registration names another UA",
    ),
    (
        "RegistrationKindDisabled",
        "registering this kind is disabled here",
    ),
    (
        "RegistrationPopInvalid",
        "the registration's proof of possession fails",
    ),
    (
        "RegistrationKemMissing",
        "the registration lacks its KEM key",
    ),
    (
        "AbiMismatch",
        "the contract does not answer the expected ABI",
    ),
    (
        "Internal",
        "an internal error: the TUI locks every seed and exits",
    ),
    ("AccountExists", "the seed lists this account already"),
    ("GasUnquoted", "no gas table row quotes this operation"),
    (
        "ValidUntilRefused",
        "the validity is past or beyond the chain's window",
    ),
    (
        "TokenUncatalogued",
        "the factory does not catalogue this token",
    ),
    ("LegKeyMismatch", "the registry record holds another key"),
    (
        "SignerNotAccountKey",
        "the signer is not a key of this account",
    ),
    (
        "PqzOpeningUnsupported",
        "a PQZ token with the sealed opening: not built",
    ),
    (
        "MsigSlotInactive",
        "an msig slot that is not enabled and accepted",
    ),
    (
        "GasSigBytesMissing",
        "a gas table verify row without its signature length",
    ),
    (
        "SignedGasAboveCap",
        "the signed call's gas is above the cap: not sent",
    ),
    (
        "GasItemUnpaired",
        "a gas table row with per_item and item unpaired",
    ),
    (
        "GasItemUnknown",
        "a gas table row names a count the SDK cannot read",
    ),
    (
        "GasCountUnknown",
        "the operation's count cannot be read for its gas",
    ),
    (
        "BlsMultiBelowThreshold",
        "the valid partial signatures are below threshold",
    ),
    ("GasFieldUnknown", "a gas table key outside the format"),
    (
        "RegistrationVerifyOnly",
        "this registry carries the kind verify-only",
    ),
    ("UaUnregistered", "no registry generation holds this UA"),
    (
        "PqzHomeNone",
        "the UA has no PQZ home on the registry's walk",
    ),
    (
        "DexNotListed",
        "the DEX or wrapped token is not on the chain profile's list",
    ),
    (
        "PqzAuditorNative",
        "a PQZ auditor must be a UA, not a native key",
    ),
    (
        "GasAboveBlockShare",
        "a step above half the block gas limit: not sent",
    ),
    (
        "ImportKindRefused",
        "an imported operation of a kind not checkable here",
    ),
    (
        "ImportNotPayee",
        "the imported operation pays none of your ids",
    ),
    (
        "ImportRelayerBound",
        "the imported operation is bound to another relayer",
    ),
    ("ImportFeeRefused", "an imported operation carries a fee"),
    ("ImportExpired", "the imported operation expires too soon"),
    ("ImportConsumed", "the imported operation is already spent"),
    (
        "ImportedOpRefused",
        "the payer's simulation refused the import",
    ),
    (
        "PayerUnavailable",
        "no payer for an upload above the free tier",
    ),
    ("PaymentRequired", "the bundler asks for payment"),
    ("UploadRejected", "no bundler accepted the upload"),
    (
        "UploadUnsettled",
        "the upload is still unsettled; its bytes stay kept",
    ),
    ("ArweaveItem", "an Arweave data item its parser refused"),
    (
        "FileTooLarge",
        "a file above its bound (a TUI file: 64 KiB)",
    ),
    (
        "FileHashMismatch",
        "the file's SHA-256 is not the signed one",
    ),
    ("Cancelled", "the call was cancelled"),
    // scaas-rpc (`RpcError::code`)
    (
        "EndpointScheme",
        "an endpoint URL that is not http or https",
    ),
    ("EndpointListEmpty", "an endpoint list with no endpoint"),
    (
        "EndpointAllFailed",
        "no endpoint answered: see the endpoints screen",
    ),
    (
        "EndpointNoMajority",
        "no strict majority agreed: see the endpoints screen",
    ),
    (
        "NoTrustedEndpoint",
        "no named or default endpoint for this read",
    ),
    (
        "AgreementNeedsThree",
        "this agreed read needs three endpoints or more",
    ),
    (
        "PinnedReadsUntrusted",
        "pinned reads are not trusted on this chain",
    ),
    (
        "HeadMoving",
        "the endpoint's head kept moving during the read",
    ),
    ("Revert", "the contract reverted"),
    (
        "NodeRefused",
        "the node refused: its own code is shown beside",
    ),
    (
        "NodeApiVersion",
        "the node speaks an API version this client does not",
    ),
    (
        "BodyTooLarge",
        "the request is above the route's body cap: not sent",
    ),
    // ua-rs (`wallet::Error::code`), the codes the SDK passes through
    ("KeyRevoked", "the key's wallet was locked or freed"),
    ("WalletLocked", "the seed is locked: unlock it first"),
    ("KindUnavailable", "this build lacks that kind"),
    ("Rng", "the system's random number generator failed"),
    ("FalconKeygenCap", "Falcon key generation gave up"),
    ("FalconSelfCheck", "a Falcon signature failed its own check"),
    ("PolicyRefused", "the signing policy refused what was asked"),
    (
        "WebAuthnAssertion",
        "the WebAuthn assertion does not verify",
    ),
    ("WebAuthnTooLong", "the WebAuthn assertion is too long"),
    ("KemHolder", "this kind holds no KEM key"),
    ("KemCheck", "a KEM input failed its checks"),
    ("Aead", "an authentication tag does not verify"),
    ("SealOpen", "the seal does not open with this key"),
    ("SealVersion", "a seal of another version or scheme"),
    (
        "ContainerSender",
        "the container's sender or purpose is not expected",
    ),
    (
        "ContainerReplay",
        "the container was made outside its window",
    ),
    (
        "VaultOpen",
        "the passphrase is wrong, or the vault was altered",
    ),
    ("VaultParams", "the vault's scrypt parameters are refused"),
    ("BackupRollback", "the backup is older than the wallet's"),
    (
        "WalletMismatch",
        "another wallet's vault or BIP-39 passphrase",
    ),
    (
        "PqzSetMismatch",
        "a PQZ parameter set other than this build's",
    ),
    (
        "ExternalSignature",
        "the external key's signature does not verify",
    ),
    ("AppKeyRooted", "the app root key cannot be sealed"),
    (
        "PqChatContent",
        "a PqChat content not as a sealer writes it",
    ),
    ("PqChatTooFar", "a PqChat chain walk too far"),
    ("FileLength", "a file object of the wrong length"),
    ("FileFrame", "a file object's frame is wrong"),
    // the TUI's start-up refusals (`Refused`): the start stops with the code and this line
    ("ArgumentMissing", "an option without its value"),
    ("ArgumentUnknown", "an argument this build does not take"),
    ("CapInvalid", "a cap that is not a decimal number"),
    (
        "CapRaised",
        "a cap above the build's: caps may only be lowered",
    ),
    (
        "ConfigRefused",
        "tui.toml holds a field or value the TUI refuses",
    ),
    (
        "CredentialFileReadable",
        "a credential file readable by group or others",
    ),
    (
        "CredentialForm",
        "a credential names one file or one environment name",
    ),
    (
        "CredentialMissing",
        "the credential's environment variable is not set",
    ),
    ("CredentialUnreadable", "the credential file cannot be read"),
    (
        "DataDirMissing",
        "no data directory: set XDG_DATA_HOME or HOME",
    ),
    ("DataDirUnusable", "the data directory cannot be used"),
    (
        "FeatureRefused",
        "the SDK was built with a feature the TUI refuses",
    ),
    ("FileUnreadable", "a file that cannot be read"),
    ("HardenFailed", "the process could not be hardened"),
    (
        "IdleZero",
        "idle_secs 0: the idle lock cannot be turned off",
    ),
    (
        "OverlayProfileUnknown",
        "endpoints.toml names a chain profile the build has not",
    ),
    (
        "OverlayRefused",
        "endpoints.toml holds what an overlay may not",
    ),
    (
        "PolicyWeakened",
        "endpoints.toml weakens a chain profile's policy",
    ),
    (
        "ChainProfilesDigest",
        "the chain profiles differ from the build's digest",
    ),
    ("ChainProfilesRefused", "the chain profile file is refused"),
    (
        "ChainProfileUnknown",
        "tui.toml names a chain profile the build has not",
    ),
    ("RuntimeFailed", "the async runtime could not start"),
    ("SignalSetup", "the signal handlers could not be set"),
    ("TerminalIo", "the terminal could not be written"),
    ("TerminalSetup", "the terminal could not be set up"),
    (
        "PqVaultInstanceInvalid",
        "tui.toml: a pqvault contract is not an address",
    ),
    // pqvault-core (`Error`, the vault screens' codes: `crate::vault::code`; feature `pqvault`)
    (
        "SeedNotPqRooted",
        "the seed set is not a verified 24-word PQ-rooted set",
    ),
    ("UaKindNotPq", "the account's UA is not of a PQ kind"),
    ("PassphraseWrong", "the vault passphrase is wrong"),
    ("PassphraseRequired", "this vault needs its passphrase"),
    ("PassphraseTooShort", "a new passphrase needs 16 characters"),
    (
        "PassphraseReused",
        "a shared vault may not reuse a personal vault's passphrase",
    ),
    (
        "PassphraseInvalid",
        "the passphrase is empty or holds a control",
    ),
    (
        "PassKdfUnknown",
        "the vault's passphrase function is unknown",
    ),
    (
        "EpochUnopenable",
        "the vault's newest epoch cannot be opened",
    ),
    ("ChainUnverified", "the vault's records did not verify"),
    ("Pending", "a pending vault: accept it first"),
    ("Unreadable", "this cannot be read on this device"),
    ("Rollback", "a node answered fewer records than seen before"),
    ("Shape", "the item is out of its bounds"),
    ("NotAdmin", "only an admin of the vault may do this"),
    ("NotMember", "this account is not a member of the vault"),
    (
        "OtherEpoch",
        "the vault has a newer epoch: open it again, then repeat this",
    ),
    (
        "MemberRemoved",
        "removed in this epoch: add it again after the next passphrase change",
    ),
    ("Conflict", "the item changed meanwhile: review the merge"),
    (
        "FileNotRead",
        "a file item not yet read and checked by a gateway: nothing signed",
    ),
    (
        "NotHome",
        "this is a copy of the vault: changes are made at its home only",
    ),
    (
        "PqVaultNoInstance",
        "no PqVault instance: none in the catalogue, none in tui.toml",
    ),
    (
        "PqVaultNoIndex",
        "no index vault: accept and decline write into it",
    ),
    // the user profiles' store (user-profiles spec §11, CLI-UPR-0022): the SDK's codes
    (
        "ProfileInUse",
        "the user profile is in use by another process",
    ),
    (
        "ProfileOpen",
        "that name and passphrase open no user profile",
    ),
    ("ProfileUnknown", "no user profile of that name or id"),
    ("ProfileNameTaken", "another user profile has this name"),
    ("ProfileNameInvalid", "the user profile name is not valid"),
    (
        "ProfileLimit",
        "the root holds the most user profiles it may",
    ),
    (
        "ProfileHiddenLimit",
        "the root holds the most hidden user profiles it may",
    ),
    ("ProfilePartFull", "this part of the user profile is full"),
    (
        "ProfileRootUnsafe",
        "the user profiles' root is readable or writable by others",
    ),
    (
        "ProfilePassphraseRequired",
        "set its passphrase first: it keeps no secret without one",
    ),
    (
        "ProfilePassphraseWeak",
        "the user profile passphrase is too weak",
    ),
    (
        "ProfileFormat",
        "the user profile's files are not in a known format",
    ),
    (
        "ProfileVersion",
        "the user profile is of a version this build does not read",
    ),
    (
        "ProfileKdfTooLarge",
        "the user profile's KDF needs more than this device allows",
    ),
    (
        "ProfileKdfOutOfMemory",
        "the user profile's KDF ran out of memory",
    ),
    (
        "ProfileSearchTooLarge",
        "too many directories to search for a hidden user profile",
    ),
    (
        "ProfileImportOpen",
        "the export file does not open with that passphrase",
    ),
    (
        "ProfileExportTooLarge",
        "the user profile is too large to export",
    ),
    (
        "ProfileLocked",
        "the user profile is locked: unlock it first",
    ),
    (
        "ProfileBusy",
        "the user profile stayed busy re-sealing: try again",
    ),
    ("KeyLocked", "the key is locked: unlock it first"),
    (
        "ProfileRollback",
        "the user profile's files are older than it last saw",
    ),
    (
        "ProfileDamaged",
        "the user profile's files are damaged or missing",
    ),
    (
        "ProfileHiddenAmbiguous",
        "several match: `scaas profile hidden-matches` lists them",
    ),
    // pqchat-core (`PqChatError`, the public topics' codes; feature `pqchat`)
    (
        "InstanceUnlisted",
        "the chain's factory lists no such PqChat instance",
    ),
    (
        "MsigAuthorPlanned",
        "an msig author is planned, not built: sign with a UA",
    ),
    (
        "RelayUnavailable",
        "no gateway relays topic records here: p uses your payer's transaction",
    ),
    (
        "StoreListChanged",
        "the stores that wait have changed: nothing confirmed, read them again",
    ),
    // the TUI's own (`topics.rs`): an incomplete epoch holds no slot, so another from the same parent goes through
    (
        "NoWrapsLeft",
        "all went, or a restart lost them: then rekey again or create it again",
    ),
    // scaas-sdk's codes since 2026-11-30, in its order
    (
        "UnderlyingFeeOnTop",
        "the underlying charges you a fee on top: nothing is built",
    ),
    (
        "PublicWrapsUnfinished",
        "not every public wrap was made: the next call reads what landed",
    ),
    (
        "LaneCommitted",
        "a confidential operation in flight keeps this one back",
    ),
    (
        "QrMalformed",
        "a payment request whose fields contradict each other",
    ),
    (
        "QrSignatureInvalid",
        "the payment request's signature is wrong: nothing is built",
    ),
    (
        "QrDigestMismatch",
        "the payment request is signed over other fields than it carries",
    ),
    ("QrExpired", "the payment request is past its expiry"),
    ("QrPayerMismatch", "the payment request names another payer"),
    (
        "QrTokenNotAllowed",
        "the payment request names another token or chain",
    ),
    (
        "QrFieldUnknown",
        "a tax field or reference on a token with no live tax class",
    ),
    (
        "QrAmountNotAllowed",
        "the payment request fixes another price",
    ),
    (
        "QrAmountNotScaled",
        "the price is no whole number of the token's shielded units",
    ),
    (
        "InvoiceUnsigned",
        "an unsigned payment request: it needs your confirmation",
    ),
    (
        "TaxReadUnconfirmed",
        "what this taxed payment was built on changed: confirm it again",
    ),
    (
        "PoolSpendEventUnknown",
        "a pool's log holds an event this build does not know",
    ),
    (
        "AnonDepositUnavailable",
        "the hidden deposit fits no path, or its fit was not read",
    ),
    (
        "AnonPayeeDepositUnfit",
        "a hidden deposit for another owner does not fit here",
    ),
    (
        "AnonBlockTooSmall",
        "the pool transaction is above the chain's block gas limit",
    ),
    (
        "AnonContinuationUnfit",
        "the withdraw's next step fits no path: nothing is sent",
    ),
    (
        "AnonExitUnfit",
        "this exit does not fit for the depositor's kind of key",
    ),
    (
        "NoFittingPath",
        "no signers of the verifier fit this chain: nothing asked",
    ),
    (
        "RecipientUnverified",
        "the token's verifier could not be read: nothing asked",
    ),
    ("ProofNotValid", "the proof does not verify: nothing signed"),
    (
        "HandoffMismatch",
        "the handoff is not this deposit's: nothing signed",
    ),
    (
        "AuditorNotListed",
        "the auditor is not on the token's list now",
    ),
    (
        "AuditorNotAssigned",
        "the auditor is not the one the payment's check asks for",
    ),
    (
        "RequestAuthDue",
        "the payout's recipient has to sign the verifier request first",
    ),
    (
        "RequestAuthRefused",
        "the recipient's signature is not valid here: it has to sign again",
    ),
    (
        "SessionEnded",
        "this account left or was removed from the session: read only",
    ),
    (
        "ExitUnread",
        "the session's history is still being read: ask again",
    ),
    (
        "SecondAuditorRequired",
        "a second auditor was asked for and none is named",
    ),
    (
        "SecondAuditorFormUnsupported",
        "this call has no form with a second auditor",
    ),
    (
        "SecondAuditorKeyMissing",
        "the second auditor has no key that this token reads",
    ),
    (
        "SecondAuditorAsParty",
        "the second auditor is a party of this payment",
    ),
    (
        "QuoteRaised",
        "it costs more than you confirmed: not sent, a new quote waits for you",
    ),
    (
        "HiddenFeeUnfit",
        "over the chain's limit with a hidden fee; a public fee would fit",
    ),
    (
        "TX_EXCEEDS_CHAIN_LIMIT",
        "this payment is over a limit of the connected chain",
    ),
    (
        "PayIdPaid",
        "this payment or its reference is already paid, or is on its way",
    ),
    (
        "RegistrationPqzKeyInUse",
        "this PQZ key belongs to another account: use another account index",
    ),
    (
        "SecondAuditorPayeesOverCap",
        "too many payees with both auditors: pay them in several payments",
    ),
    (
        "OpUnsupported",
        "this token has no such form of a payment with a second auditor",
    ),
    (
        "PaymentLanded",
        "an attempt of this payment landed: it is not built again",
    ),
    (
        "KemKeyNotOwn",
        "the KEM key on chain is not the one this wallet derives",
    ),
    (
        "KemVersionDedicated",
        "this KEM key version is dedicated to another use",
    ),
    (
        "KemDedicationsUnconfirmed",
        "the KEM key's dedications wait for your confirmation",
    ),
    (
        "AnonRequestForeign",
        "the payment request is not for this token or chain",
    ),
    (
        "AnonRequestNone",
        "the payee has no published payment request for this token",
    ),
    (
        "AnonRequestUnverified",
        "the payment request could not be verified: nothing is sent",
    ),
    (
        "KemHashMismatch",
        "the KEM key does not match its hash on chain",
    ),
    (
        "AspListRefused",
        "an association list that does not match its posted root",
    ),
    (
        "OpeningRefused",
        "the opening does not match its commitment",
    ),
    (
        "CustodyAttestationRefused",
        "the custody attestation does not verify",
    ),
    (
        "AnonTierRefused",
        "this view key cannot do that: it only reads",
    ),
    (
        "RegistryReleaseUnsupported",
        "a registry release this build does not support",
    ),
    (
        "ViewKeyCheckUnconfirmed",
        "the view key's check is not confirmed",
    ),
    (
        "AnonRecipientKeyMismatch",
        "the recipient's key is not the one the payment names",
    ),
    (
        "NoFreeRelayer",
        "every relayer of the list holds a live attempt: wait",
    ),
    (
        "TaxRefusalStands",
        "the token refused this taxed payment and nothing changed since",
    ),
    (
        "RollOverNeeded",
        "received amounts cover it: roll over, then prepare it again",
    ),
    (
        "PoolReleaseUnsupported",
        "a pool of a release this build does not know: nothing is read",
    ),
    (
        "PoolIndexRefused",
        "the pool records' index is not this wallet's last: scan again",
    ),
    (
        "PaymentNonceSpent",
        "another operation took this payment's nonce: start a new payment",
    ),
    (
        "StateFull",
        "no room for another operation: ended ones leave by themselves",
    ),
    (
        "PayoutBundleNotCurrent",
        "the payout keys are not the UA's current ones",
    ),
    (
        "PayoutBundleRequired",
        "a hidden payout needs the payee's payout keys",
    ),
    (
        "PayoutBundleMismatch",
        "the payout key is not the one this wallet holds",
    ),
    (
        "SignerPathUnconfigured",
        "the chain profile names no endpoint of the token's verifier",
    ),
    ("AuditExportVersion", "an audit export of another version"),
    (
        "MsigDexFormRefused",
        "an msig cannot sign this form of order on this DEX",
    ),
    (
        "ReceiverKindNotAccepted",
        "the receiver's kind of UA is not taken by this operation",
    ),
    (
        "TokenKeyExposureNotAccepted",
        "the token's verifier may recover its own key: not accepted",
    ),
];

/// The TUI's line for `code`, if it knows the code.
pub fn message(code: &str) -> Option<&'static str> {
    MESSAGES.iter().find(|(c, _)| *c == code).map(|(_, m)| *m)
}

/// The PQZ parameter set this build carries, by its name (the SDK's feature bits), or `none`.
pub fn build_set() -> &'static str {
    use scaas_sdk::bits::*;
    let f = scaas_sdk::Sdk::features();
    [
        (PQZ_SET_N2048_KMAX1024, "n2048-kmax1024"),
        (PQZ_SET_N2304_KMAX4096, "n2304-kmax4096"),
        (PQZ_SET_N2560_KMAX16384, "n2560-kmax16384"),
        (PQZ_SET_N2816_KMAX65536, "n2816-kmax65536"),
    ]
    .into_iter()
    .find(|(b, _)| f & b != 0)
    .map_or("none", |(_, n)| n)
}

/// `code` as drawn: `Code: message`, or the code alone when the table does not know it (an own note passes unchanged).
pub fn said(code: &str) -> String {
    match message(code) {
        // spec §5.6: the set this build carries, by name
        Some(m) if code == "PqzSetMismatch" => format!("{code}: {m}: {}", build_set()),
        Some(m) => format!("{code}: {m}"),
        None => code.to_string(),
    }
}

/// The node refusal's line under the screen: its code (pattern rule), and the key for its detail.
pub fn refusal_line(f: &mut Frame, area: Rect, r: &NodeRefusal, look: Look) {
    let warn = look.style(Style::new().fg(Color::Yellow));
    let line = Line::from(vec![
        Span::styled("the node refused: ", warn),
        Span::styled(r.code.text(look.ascii).to_string(), warn),
        Span::raw(if r.detail.is_some() {
            "  (e: its detail)"
        } else {
            "  (e: no detail sent)"
        }),
    ]);
    f.render_widget(Paragraph::new(line), area);
}

/// The lead above a node's detail: what follows is the node's, not the TUI's.
pub const RAW: &str = "Raw text from the node, not written or checked by the TUI:";

/// The node's detail over `area`, framed as raw text from the node (inert: printable ASCII, 256 bytes).
pub fn detail(f: &mut Frame, area: Rect, r: &NodeRefusal, look: Look) {
    let w = 70.min(area.width);
    let room = usize::from(w.saturating_sub(2));
    let mut lines = vec![Line::from(RAW), Line::from("")];
    match &r.detail {
        Some(d) => lines.extend(wrapped(vec![], 0, d.text(look.ascii), room)),
        None => lines.push(Line::from("(the node sent no detail)")),
    }
    let h = (lines.len() as u16 + 2).min(area.height);
    let at = Rect::new(
        area.x + (area.width - w) / 2,
        area.y + (area.height - h) / 2,
        w,
        h,
    );
    let block = Block::bordered()
        .border_set(look.border())
        .title(" node detail ");
    f.render_widget(Clear, at);
    f.render_widget(Paragraph::new(lines).block(block), at);
}
