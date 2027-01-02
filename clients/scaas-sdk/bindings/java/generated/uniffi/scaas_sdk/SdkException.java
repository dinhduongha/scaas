package uniffi.scaas_sdk;



/**
 * An SDK error. `Display` is the code; no variant carries an input, a URL, a body, a key or a ciphertext.
 */
public class SdkException extends java.lang.Exception {
    private SdkException(java.lang.String message) {
      super(message);
    }

    
    /**
     * A malformed input or configuration (the meaning `scaas-ua` and `scaas-rpc` give the same name).
     */
    public static class Argument extends SdkException {
      public Argument(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * The keystore's `format` or `v` is not `scaas.keystore` / 1 (the meaning of `scaas-ua`'s vault `VaultVersion`).
     */
    public static class VaultVersion extends SdkException {
      public VaultVersion(java.lang.String message) {
        super(message);
      }
    }
    
    public static class VaultFormat extends SdkException {
      public VaultFormat(java.lang.String message) {
        super(message);
      }
    }
    
    public static class VaultIo extends SdkException {
      public VaultIo(java.lang.String message) {
        super(message);
      }
    }
    
    public static class StoreConflict extends SdkException {
      public StoreConflict(java.lang.String message) {
        super(message);
      }
    }
    
    public static class KeystoreMismatch extends SdkException {
      public KeystoreMismatch(java.lang.String message) {
        super(message);
      }
    }
    
    public static class KeystoreRollback extends SdkException {
      public KeystoreRollback(java.lang.String message) {
        super(message);
      }
    }
    
    public static class AccountUnverified extends SdkException {
      public AccountUnverified(java.lang.String message) {
        super(message);
      }
    }
    
    public static class SeedUnknown extends SdkException {
      public SeedUnknown(java.lang.String message) {
        super(message);
      }
    }
    
    public static class SeedExists extends SdkException {
      public SeedExists(java.lang.String message) {
        super(message);
      }
    }
    
    public static class LabelTaken extends SdkException {
      public LabelTaken(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ConfirmationMissing extends SdkException {
      public ConfirmationMissing(java.lang.String message) {
        super(message);
      }
    }
    
    public static class MnemonicInvalid extends SdkException {
      public MnemonicInvalid(java.lang.String message) {
        super(message);
      }
    }
    
    public static class VaultPassphraseWeak extends SdkException {
      public VaultPassphraseWeak(java.lang.String message) {
        super(message);
      }
    }
    
    public static class DerivationPassphraseShort extends SdkException {
      public DerivationPassphraseShort(java.lang.String message) {
        super(message);
      }
    }
    
    public static class OriginSignature extends SdkException {
      public OriginSignature(java.lang.String message) {
        super(message);
      }
    }
    
    public static class AuthenticatorRefused extends SdkException {
      public AuthenticatorRefused(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ChainUnknown extends SdkException {
      public ChainUnknown(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ChainProfileMismatch extends SdkException {
      public ChainProfileMismatch(java.lang.String message) {
        super(message);
      }
    }
    
    public static class FeatureMissing extends SdkException {
      public FeatureMissing(java.lang.String message) {
        super(message);
      }
    }
    
    public static class PreparedStale extends SdkException {
      public PreparedStale(java.lang.String message) {
        super(message);
      }
    }
    
    public static class PreparedUnknown extends SdkException {
      public PreparedUnknown(java.lang.String message) {
        super(message);
      }
    }
    
    public static class OpaqueCallRefused extends SdkException {
      public OpaqueCallRefused(java.lang.String message) {
        super(message);
      }
    }
    
    public static class FeeAboveCap extends SdkException {
      public FeeAboveCap(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a transaction above one of the chain's caps. A link, a step B or a step 2 of a pool refused so stays owed: the same call answers it
     * once the chain takes it
     */
    public static class GasAboveTxCap extends SdkException {
      public GasAboveTxCap(java.lang.String message) {
        super(message);
      }
    }
    
    public static class PayerDelegated extends SdkException {
      public PayerDelegated(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * No path takes the operation. A Zether pool entry has two (ZAP-0059 "The own account"): a gateway that lists it, or the user's own
     * account, chosen in its request or by `SubmitPath::SelfRelay`; the SDK takes neither in place of the other.
     */
    public static class SubmitPathNone extends SdkException {
      public SubmitPathNone(java.lang.String message) {
        super(message);
      }
    }
    
    public static class VerdictRefused extends SdkException {
      public VerdictRefused(java.lang.String message) {
        super(message);
      }
    }
    
    public static class TxTypeRefused extends SdkException {
      public TxTypeRefused(java.lang.String message) {
        super(message);
      }
    }
    
    public static class KindDisabled extends SdkException {
      public KindDisabled(java.lang.String message) {
        super(message);
      }
    }
    
    public static class RawDigestRefused extends SdkException {
      public RawDigestRefused(java.lang.String message) {
        super(message);
      }
    }
    
    public static class AppDomainRefused extends SdkException {
      public AppDomainRefused(java.lang.String message) {
        super(message);
      }
    }
    
    public static class AppPurposeRefused extends SdkException {
      public AppPurposeRefused(java.lang.String message) {
        super(message);
      }
    }
    
    public static class AppSaltMismatch extends SdkException {
      public AppSaltMismatch(java.lang.String message) {
        super(message);
      }
    }
    
    public static class AppHandleForeign extends SdkException {
      public AppHandleForeign(java.lang.String message) {
        super(message);
      }
    }
    
    public static class AppLabelRefused extends SdkException {
      public AppLabelRefused(java.lang.String message) {
        super(message);
      }
    }
    
    public static class AppKeyUsage extends SdkException {
      public AppKeyUsage(java.lang.String message) {
        super(message);
      }
    }
    
    public static class AppArenaFull extends SdkException {
      public AppArenaFull(java.lang.String message) {
        super(message);
      }
    }
    
    public static class KemKeyGone extends SdkException {
      public KemKeyGone(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ReceiverUnregistered extends SdkException {
      public ReceiverUnregistered(java.lang.String message) {
        super(message);
      }
    }
    
    public static class RegistrationUaMismatch extends SdkException {
      public RegistrationUaMismatch(java.lang.String message) {
        super(message);
      }
    }
    
    public static class RegistrationKindDisabled extends SdkException {
      public RegistrationKindDisabled(java.lang.String message) {
        super(message);
      }
    }
    
    public static class RegistrationPopInvalid extends SdkException {
      public RegistrationPopInvalid(java.lang.String message) {
        super(message);
      }
    }
    
    public static class RegistrationKemMissing extends SdkException {
      public RegistrationKemMissing(java.lang.String message) {
        super(message);
      }
    }
    
    public static class AbiMismatch extends SdkException {
      public AbiMismatch(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * No better name (a failed task included); carries nothing.
     */
    public static class Internal extends SdkException {
      public Internal(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * An account row whose key (the same UA, native key or watched id) the seed lists already (owner 2026-11-18, Q1).
     */
    public static class AccountExists extends SdkException {
      public AccountExists(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A relayed operation's quote found no row of the gas table for its key (entry, domain kind, signer kind, fresh lane;
     * owner 2026-11-18, ruling 1; owner 2026-11-19, ruling B).
     */
    public static class GasUnquoted extends SdkException {
      public GasUnquoted(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * An operation's `validUntil` already past on the chain's latest block time, or further ahead than the chain's window from
     * the earlier of that time and the SDK's clock (owner 2026-11-19, T13b ruling 1; its Change of 2026-11-30).
     */
    public static class ValidUntilRefused extends SdkException {
      public ValidUntilRefused(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A confidential token the chain profile's factory does not catalogue as a token of the family, or whose code is not the
     * factory's clone (spec §9.4 R5; owner 2026-11-19, C4).
     */
    public static class TokenUncatalogued extends SdkException {
      public TokenUncatalogued(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A UA whose registry record does not hold the key the read expects: the holder's leg not the handle's key, or a recipient's
     * record not its UA's key (spec §9.4 R6; owner 2026-11-19, C4).
     */
    public static class LegKeyMismatch extends SdkException {
      public LegKeyMismatch(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A `SmartKeyAccount` entry's signer that is not a key of the account (owner 2026-11-19, P2).
     */
    public static class SignerNotAccountKey extends SdkException {
      public SignerNotAccountKey(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A PQZ token with the sealed opening (`proofSystemId` `PQZL_SPLIT_ID`, CTR-PQZ-0038): its keys and debits are the `pqz3k`
     * handles', not built in the SDK yet (P-T16-4, controller call 2026-11-19). A taxed payment, and the list of those made, answers
     * it too for a token with its own key and no opening: no call takes the holder's acceptance of that key yet.
     */
    public static class PqzOpeningUnsupported extends SdkException {
      public PqzOpeningUnsupported(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * An `msig` slot (or an inner leaf) that is not both enabled and accepted: it cannot sign (spec §15; M2, owner 2026-11-19).
     */
    public static class MsigSlotInactive extends SdkException {
      public MsigSlotInactive(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A gas table's verify row without `sig_bytes` (owner 2026-11-19, A4): every verify row states its signature's length.
     */
    public static class GasSigBytesMissing extends SdkException {
      public GasSigBytesMissing(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A self-relay whose gas, recomputed after signing from the signed calldata (the real signature's length; owner
     * 2026-11-19, G3), exceeds `Limits::max_gas`: nothing written or sent.
     */
    public static class SignedGasAboveCap extends SdkException {
      public SignedGasAboveCap(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A gas table's row with `per_item` but no `item`, or the reverse (owner 2026-11-19, I1).
     */
    public static class GasItemUnpaired extends SdkException {
      public GasItemUnpaired(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A gas table's row whose `item` names no count the SDK reads (owner 2026-11-19, I1).
     */
    public static class GasItemUnknown extends SdkException {
      public GasItemUnknown(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * An operation whose gas row grows with a count (`per_item`) that the SDK cannot read from the operation, or above
     * 65,536 (owner 2026-11-19, I1): refused, never quoted without it.
     */
    public static class GasCountUnknown extends SdkException {
      public GasCountUnknown(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * bls12381-multi (plan Task 17): the valid partials' weight is below the group's threshold
     */
    public static class BlsMultiBelowThreshold extends SdkException {
      public BlsMultiBelowThreshold(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A gas table with a key outside the format, at the top, on a row or inside a row's part (PR A review, finding 1): an
     * unknown part is refused, never dropped from a quote.
     */
    public static class GasFieldUnknown extends SdkException {
      public GasFieldUnknown(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A registration of a kind whose home (`kindHome(kind)`) is another generation than the bound registry: that registry
     * carries it verify-only, or not at all (spec 2026-11-19-registry-verify-only-kinds §12, CTR-UA-0065); nothing is sent.
     */
    public static class RegistrationVerifyOnly extends SdkException {
      public RegistrationVerifyOnly(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A UA no generation of the bound registry's line holds (`holderOf(ua)` answers no holder, §11.1).
     */
    public static class UaUnregistered extends SdkException {
      public UaUnregistered(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A PQZ write or read of a UA whose record has no PQZ home on the bound registry's walk (`pqzHomeOf(ua)` 0, §11.2).
     */
    public static class PqzHomeNone extends SdkException {
      public PqzHomeNone(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * An order, a cancel or a liquidity order naming a DEX that is not on the chain profile's list, or a wrap order whose
     * wrapped token is not on its wrapper list (CLI-SGN-0035): refused before anything is signed (plan T17).
     */
    public static class DexNotListed extends SdkException {
      public DexNotListed(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A PQZ auditor consent whose auditor is a native (address) key (controller call, owner auto-run 2026-11-19): a native id
     * holds no PQZ key (CTR-UA-0032), so the token refuses it on chain anyway; refused before anything is read or signed.
     */
    public static class PqzAuditorNative extends SdkException {
      public PqzAuditorNative(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A registration step whose gas (regular + state) is above 66 % of the chain's block gas limit (owner 2026-11-20,
     * 2026-12-02): a registration carrying its PQZ key's proof above it goes in two steps, and a step above it alone is
     * refused, nothing sent.
     */
    public static class GasAboveBlockShare extends SdkException {
      public GasAboveBlockShare(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * An imported operation (spec §27.5 (c), owner 2026-11-22, Q-R3) of a kind the importer's family cannot show and check
     * before sending, a confidential one (Zether, PQZ), or a struct or entry the family's rows do not hold.
     */
    public static class ImportKindRefused extends SdkException {
      public ImportKindRefused(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * An imported pay or transfer whose `to` is none of the importer's ids.
     */
    public static class ImportNotPayee extends SdkException {
      public ImportNotPayee(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * An imported operation whose signed `relayer` is bound to another address than the importer's payer (Soroban binds none).
     */
    public static class ImportRelayerBound extends SdkException {
      public ImportRelayerBound(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * An imported operation with a fee to anyone: a hand-off is fee 0 (spec §27.5 (b)).
     */
    public static class ImportFeeRefused extends SdkException {
      public ImportFeeRefused(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * An imported operation valid for less than the node's 120 s: its `validUntil` on the chain's clock (EVM, a Soroban
     * pay), or its auth entry's expiry ledger (Soroban, a ledger at most each second).
     */
    public static class ImportExpired extends SdkException {
      public ImportExpired(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * An imported operation already spent at the final height: its lane nonce (EVM), its host nonce or `pay_ref` entry
     * (Soroban); it landed, or another operation took the nonce.
     */
    public static class ImportConsumed extends SdkException {
      public ImportConsumed(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * An imported operation the simulation from the payer refused: the chain's judgement of the signature and the effect.
     */
    public static class ImportedOpRefused extends SdkException {
      public ImportedOpRefused(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * An Arweave upload above the free tier, or refused there, with no payer: none configured, or the operator's node payer
     * off (NODE-SPN-0005; CLI-SDK-0021).
     */
    public static class PayerUnavailable extends SdkException {
      public PayerUnavailable(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * An Arweave upload the bundler refused for payment (HTTP 402): the user's own credits, or a payer's approval, are missing.
     */
    public static class PaymentRequired extends SdkException {
      public PaymentRequired(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * An Arweave upload no bundler accepted, for a reason other than payment.
     */
    public static class UploadRejected extends SdkException {
      public UploadRejected(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A kept Arweave upload still unsettled after its last re-post (C20): shown; the bytes stay kept.
     */
    public static class UploadUnsettled extends SdkException {
      public UploadUnsettled(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A data item that is not one `scaas-ua` built: its verifying parser refused it, or it carries a target, an anchor or a
     * tag, or its object is no bucket's (CLI-UAL-0064): `scaas-ua`'s code for an item it built.
     */
    public static class ArweaveItem extends SdkException {
      public ArweaveItem(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A file or object above the platform's cap or the store's largest object (CLI-UAL-0065): `scaas-ua`'s code.
     */
    public static class FileTooLarge extends SdkException {
      public FileTooLarge(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A file object or plaintext whose SHA-256 is not the signed one (CLI-UAL-0065): `scaas-ua`'s code.
     */
    public static class FileHashMismatch extends SdkException {
      public FileHashMismatch(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a `*_blocking` call whose cancel token fired (spec §16.1, feature `sync-api`); the work goes on as a dropped future
     */
    public static class Cancelled extends SdkException {
      public Cancelled(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ProfileInUse extends SdkException {
      public ProfileInUse(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ProfileOpen extends SdkException {
      public ProfileOpen(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a `--profile` name or id with no visible profile
     */
    public static class ProfileUnknown extends SdkException {
      public ProfileUnknown(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ProfileNameTaken extends SdkException {
      public ProfileNameTaken(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ProfileNameInvalid extends SdkException {
      public ProfileNameInvalid(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ProfileLimit extends SdkException {
      public ProfileLimit(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ProfileHiddenLimit extends SdkException {
      public ProfileHiddenLimit(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ProfilePartFull extends SdkException {
      public ProfilePartFull(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ProfileRootUnsafe extends SdkException {
      public ProfileRootUnsafe(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ProfilePassphraseRequired extends SdkException {
      public ProfilePassphraseRequired(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ProfilePassphraseWeak extends SdkException {
      public ProfilePassphraseWeak(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ProfileFormat extends SdkException {
      public ProfileFormat(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ProfileVersion extends SdkException {
      public ProfileVersion(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ProfileKdfTooLarge extends SdkException {
      public ProfileKdfTooLarge(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ProfileKdfOutOfMemory extends SdkException {
      public ProfileKdfOutOfMemory(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ProfileSearchTooLarge extends SdkException {
      public ProfileSearchTooLarge(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ProfileImportOpen extends SdkException {
      public ProfileImportOpen(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ProfileExportTooLarge extends SdkException {
      public ProfileExportTooLarge(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ProfileLocked extends SdkException {
      public ProfileLocked(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a writer that waited 120 s on a re-seal
     */
    public static class ProfileBusy extends SdkException {
      public ProfileBusy(java.lang.String message) {
        super(message);
      }
    }
    
    public static class KeyLocked extends SdkException {
      public KeyLocked(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * user-profiles spec §7.2 "Errors": the store codes `StoreError::ProfileRollback` and `ProfileDamaged`, by name
     */
    public static class ProfileRollback extends SdkException {
      public ProfileRollback(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ProfileDamaged extends SdkException {
      public ProfileDamaged(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a hidden name and passphrase that open two or more hidden profiles (owner 2026-11-28): `hidden_matches` lists them
     */
    public static class ProfileHiddenAmbiguous extends SdkException {
      public ProfileHiddenAmbiguous(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a user profile setting's credential names an environment variable that is not set (review B-3, plan W7)
     */
    public static class CredentialMissing extends SdkException {
      public CredentialMissing(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a user profile setting's credential file is not a regular file, cannot be read, is above 64 KiB or is group- or
     * world-readable (review B-3, plan W7)
     */
    public static class CredentialFileReadable extends SdkException {
      public CredentialFileReadable(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * public wraps (PWR-0015): the request records that the underlying charges the sender a fee on top of the amount; nothing
     * is built
     */
    public static class UnderlyingFeeOnTop extends SdkException {
      public UnderlyingFeeOnTop(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * public wraps (PWR-0005): a send reverted and the next simulation is not complete, three sends left something to make, or a
     * receipt did not come; the next call reads what landed
     */
    public static class PublicWrapsUnfinished extends SdkException {
      public PublicWrapsUnfinished(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a confidential operation past its commitment point (its signed bytes left the SDK, or may have; OPL-0005) keeps this one
     * back until a chain fact ends it: one on the same lane and nonce, or one of the same account that would make this one's
     * proof or signature stale, or this one its, in any `batch`. A cancel of its nonce ends it. An imported one holds until the
     * final block passed its nonce or its deadline, or `Op::follow_imported` and then `Op::state` read its end
     */
    public static class LaneCommitted extends SdkException {
      public LaneCommitted(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a payment request whose fields contradict each other: both tax fields, a tax amount without a price, a present zero
     * expiry or reference salt
     */
    public static class QrMalformed extends SdkException {
      public QrMalformed(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a payment request whose signature is wrong, or by another than its payee: nothing is built
     */
    public static class QrSignatureInvalid extends SdkException {
      public QrSignatureInvalid(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a payment request past its expiry
     */
    public static class QrExpired extends SdkException {
      public QrExpired(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a payment request that names another payer
     */
    public static class QrPayerMismatch extends SdkException {
      public QrPayerMismatch(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a payment request that names another token or chain than the payment's
     */
    public static class QrTokenNotAllowed extends SdkException {
      public QrTokenNotAllowed(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a tax field or a reference on a token that has no live tax class
     */
    public static class QrFieldUnknown extends SdkException {
      public QrFieldUnknown(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * another price than the one a request with a tax amount fixes
     */
    public static class QrAmountNotAllowed extends SdkException {
      public QrAmountNotAllowed(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a price that is no whole number of the token's shielded units
     */
    public static class QrAmountNotScaled extends SdkException {
      public QrAmountNotScaled(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a payment request without a signature this wallet could check: built only once the person has confirmed it
     */
    public static class InvoiceUnsigned extends SdkException {
      public InvoiceUnsigned(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * the terms, the accounts or the keys of a kept taxed payment changed: shown, and nothing is encrypted anew until confirmed
     */
    public static class TaxReadUnconfirmed extends SdkException {
      public TaxReadUnconfirmed(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a pool's spend log holds an event this build does not know: the page stops, nothing of it is read as another event
     */
    public static class PoolSpendEventUnknown extends SdkException {
      public PoolSpendEventUnknown(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * PQZ anonymity L4 (PQP-0116's last column), nothing sent: a hidden deposit whose step 2 fits no path at its bound, or whose fit
     * was not read
     */
    public static class AnonDepositUnavailable extends SdkException {
      public AnonDepositUnavailable(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a hidden deposit for another owner whose own transaction does not fit; a deposit for oneself carries no delivery
     */
    public static class AnonPayeeDepositUnfit extends SdkException {
      public AnonPayeeDepositUnfit(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a pool transaction whose regular and state gas together are above the chain's block gas limit
     */
    public static class AnonBlockTooSmall extends SdkException {
      public AnonBlockTooSmall(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a mandatory continuation of a withdraw that fits no path at its bound: nothing of the withdraw is sent
     */
    public static class AnonContinuationUnfit extends SdkException {
      public AnonContinuationUnfit(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a ragequit of an `OFFCHAIN` token that does not fit for the depositor's key class; a public one is a call of its own
     */
    public static class AnonExitUnfit extends SdkException {
      public AnonExitUnfit(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * no list of the verifier's signers this configuration reaches is one the token accepts and the chain takes: nothing asked
     */
    public static class NoFittingPath extends SdkException {
      public NoFittingPath(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * the token's verifier could not be read from the chain: nothing asked
     */
    public static class RecipientUnverified extends SdkException {
      public RecipientUnverified(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a proof handed to this wallet that does not verify, or is longer than its relation's longest: nothing signed
     */
    public static class ProofNotValid extends SdkException {
      public ProofNotValid(java.lang.String message) {
        super(message);
      }
    }
    
    public static class HandoffMismatch extends SdkException {
      public HandoffMismatch(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * The auditor a payment names is not on the token's list now (ABS-0003): never enrolled, disabled, or before its `eta`.
     */
    public static class AuditorNotListed extends SdkException {
      public AuditorNotListed(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * The auditor a payment names is not the one its check flag asks for (ABS-0015), or the recipients of one multi-recipient
     * transfer resolve to several: refused before anything is proven.
     */
    public static class AuditorNotAssigned extends SdkException {
      public AuditorNotAssigned(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * The nonce of a payment that is built again is spent and one of its attempts landed (ABS-0007). Never built on a fresh
     * nonce; `Op::state` of its attempts gives the landing.
     */
    public static class PaymentLanded extends SdkException {
      public PaymentLanded(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * Zether anonymity L4 Task 1: the refusals of ZAP-0077's last column the SDK owns, spelled as the spec spells them
     * (each refused with nothing sent; their conditions are ZAP-0077's; `HandoffMismatch` is above); `AnonRequestForeign`,
     * `AnonRequestUnverified` and `KemHashMismatch` are also `scaas-ua`'s (the payer's checks), shared;
     * `ViewKeyCheckUnconfirmed` and `AnonRecipientKeyMismatch` are round 2's (verdict Z-1, review Z-13)
     */
    public static class KemKeyNotOwn extends SdkException {
      public KemKeyNotOwn(java.lang.String message) {
        super(message);
      }
    }
    
    public static class KemVersionDedicated extends SdkException {
      public KemVersionDedicated(java.lang.String message) {
        super(message);
      }
    }
    
    public static class KemDedicationsUnconfirmed extends SdkException {
      public KemDedicationsUnconfirmed(java.lang.String message) {
        super(message);
      }
    }
    
    public static class AnonRequestForeign extends SdkException {
      public AnonRequestForeign(java.lang.String message) {
        super(message);
      }
    }
    
    public static class AnonRequestNone extends SdkException {
      public AnonRequestNone(java.lang.String message) {
        super(message);
      }
    }
    
    public static class AnonRequestUnverified extends SdkException {
      public AnonRequestUnverified(java.lang.String message) {
        super(message);
      }
    }
    
    public static class KemHashMismatch extends SdkException {
      public KemHashMismatch(java.lang.String message) {
        super(message);
      }
    }
    
    public static class AspListRefused extends SdkException {
      public AspListRefused(java.lang.String message) {
        super(message);
      }
    }
    
    public static class OpeningRefused extends SdkException {
      public OpeningRefused(java.lang.String message) {
        super(message);
      }
    }
    
    public static class CustodyAttestationRefused extends SdkException {
      public CustodyAttestationRefused(java.lang.String message) {
        super(message);
      }
    }
    
    public static class AnonTierRefused extends SdkException {
      public AnonTierRefused(java.lang.String message) {
        super(message);
      }
    }
    
    public static class RegistryReleaseUnsupported extends SdkException {
      public RegistryReleaseUnsupported(java.lang.String message) {
        super(message);
      }
    }
    
    public static class ViewKeyCheckUnconfirmed extends SdkException {
      public ViewKeyCheckUnconfirmed(java.lang.String message) {
        super(message);
      }
    }
    
    public static class AnonRecipientKeyMismatch extends SdkException {
      public AnonRecipientKeyMismatch(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * every gateway of the list holds a live job of the withdraw (ZAP-0060): nothing is built; its attempts are followed on
     */
    public static class NoFreeRelayer extends SdkException {
      public NoFreeRelayer(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * the token refused a taxed payment for a value that a whole new read shows unchanged: the same values are not proven again
     */
    public static class TaxRefusalStands extends SdkException {
      public TaxRefusalStands(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * the balance does not cover a payment and what was received and not rolled over does: roll over, then prepare it again
     */
    public static class RollOverNeeded extends SdkException {
      public RollOverNeeded(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a pool token of a release this SDK does not list: it may hold spends the SDK would leave out of a balance, so none of its
     * pages is read and nothing is shown of it (ZPX-0012)
     */
    public static class PoolReleaseUnsupported extends SdkException {
      public PoolReleaseUnsupported(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * ZAP-0078 (owner 2026-12-25): the index of a Zether pool's kept records is not the last one this wallet wrote in this
     * store (changed, lost, older, another wallet's or store's): never used; a scan writes a pool's again from the chain, a
     * confirmation of the dedications the UA's
     */
    public static class PoolIndexRefused extends SdkException {
      public PoolIndexRefused(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * The nonce of a payment that is built again is spent and none of its attempts landed: another operation, a cancel for one,
     * took it. The payment is not built on a fresh nonce; one that names no earlier attempt is a new payment.
     */
    public static class PaymentNonceSpent extends SdkException {
      public PaymentNonceSpent(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * `sdk.state` has no room for another operation's row: nothing was proven or sent. Terminal rows leave it by themselves after
     * `limits.state_retention_secs`.
     */
    public static class StateFull extends SdkException {
      public StateFull(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * PQZ anonymity L4 (PQP-0116's last column, beside the names both pools share above): a payout-key bundle that is not the
     * UA's own current record at the token's scope
     */
    public static class PayoutBundleNotCurrent extends SdkException {
      public PayoutBundleNotCurrent(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a hidden payout asked on a note-only request
     */
    public static class PayoutBundleRequired extends SdkException {
      public PayoutBundleRequired(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a payout-key bundle whose key is not the one the wallet holds from the pages for its UA and version
     */
    public static class PayoutBundleMismatch extends SdkException {
      public PayoutBundleMismatch(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * PQP-0097 (`pqz_signers`): an `OFFCHAIN` token none of whose verifier's signers the chain profile names an endpoint for: no
     * verdict of it can be asked, so nothing was built or sent. A setting of the chain profile, never a word on the operation's fit.
     */
    public static class SignerPathUnconfigured extends SdkException {
      public SignerPathUnconfigured(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * an export of an auditor's link evidence in another form than this SDK writes (PFS-0030): none of it is read
     */
    public static class AuditExportVersion extends SdkException {
      public AuditExportVersion(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * An order form an `msig` cannot sign on this DEX (CLI-SDK-0041 (2)): one the DEX itself checks, by an address's signature or
     * ERC-1271 (an outside sell token's order, a cancel in the DEX's domain, a liquidity order with an outside input or an
     * input position), and an `msig` has no address. Refused before a slot is asked.
     */
    public static class MsigDexFormRefused extends SdkException {
      public MsigDexFormRefused(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A registered derived UA whose kind the entry's receiver rule does not take (spec §7.1; CTR-UA-0027).
     */
    public static class ReceiverKindNotAccepted extends SdkException {
      public ReceiverKindNotAccepted(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * ABS-0017: an auditor's read on a PQZ token with its own key and no opening, asked without `accept_token_key_exposure`. That key
     * exists only once its holder accepts that the token's verifier can recover it: it was not derived.
     */
    public static class TokenKeyExposureNotAccepted extends SdkException {
      public TokenKeyExposureNotAccepted(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * PQP-0143 point 4: the operation waits for its payout recipient's signature of the verifier request
     * (`pqz_anon_payout_handoff`): none was attached yet, or the one attached expired with no verdict. Nothing was asked
     */
    public static class RequestAuthDue extends SdkException {
      public RequestAuthDue(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * PQP-0143 point 4: the recipient's signature handed for the verifier request is not one this device sends: its times passed or are
     * beyond the signers' caps, the operation's last block is not ahead, or it is not the recipient's over this statement and proof.
     * Nothing was asked and nothing sent: the recipient signs again, no proof is made again
     */
    public static class RequestAuthRefused extends SdkException {
      public RequestAuthRefused(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * a payment request whose signature is stated over another digest than its own fields' (QR spec §13)
     */
    public static class QrDigestMismatch extends SdkException {
      public QrDigestMismatch(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * SAU-0004: a payment asked for with a second auditor that names the zero UA.
     */
    public static class SecondAuditorRequired extends SdkException {
      public SecondAuditorRequired(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * SAU-0070: a call that has no form with a second auditor (a pool deposit, a burn, an unshield, a public withdraw).
     */
    public static class SecondAuditorFormUnsupported extends SdkException {
      public SecondAuditorFormUnsupported(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A taxed payment above a limit of the connected chain, a Zether multi transfer whose compact entry is not, or a payment with a
     * second auditor above one, refused before its proof is made; the figures, the limits and what fits instead (PTX-0041,
     * CLI-SDK-0042, SAU-0070).
     */
    public static class TxExceedsChainLimit extends SdkException {
      public TxExceedsChainLimit(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A payment, or its reference, that this wallet has already paid or is paying: built only once the person has confirmed it. The
     * operations that say so, all of which are handed back (OPL-0010, 8).
     */
    public static class PayIdPaid extends SdkException {
      public PayIdPaid(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * The PQZ key a registration carries belongs to another UA, this one (`0x` hex): another kind of the same seed, account and index
     * among them. The way out is another account index (spec §7; CTR-UA-0016).
     */
    public static class RegistrationPqzKeyInUse extends SdkException {
      public RegistrationPqzKeyInUse(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * The token's own name (SAU-0004): the second auditor has no key where the token reads one, and which one is missing (SAU-0027).
     */
    public static class SecondAuditorKeyMissing extends SdkException {
      public SecondAuditorKeyMissing(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * The token's own name (SAU-0004): the second auditor, this UA (`0x` hex), is a party of the payment.
     */
    public static class SecondAuditorAsParty extends SdkException {
      public SecondAuditorAsParty(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A payment with a hidden fee above a limit of the connected chain that the same payment with a public fee is under: refused,
     * never replaced, before anything is drawn or signed (SAU-0070).
     */
    public static class HiddenFeeUnfit extends SdkException {
      public HiddenFeeUnfit(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * The token's own name (SAU-0022): more payees than it takes in one payment with both auditors, by its view and no other list. A
     * larger payment is several payments, each with a signature, a proof and a landing of its own; the SDK splits none.
     */
    public static class SecondAuditorPayeesOverCap extends SdkException {
      public SecondAuditorPayeesOverCap(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * The token's own name: a form of a payment with a second auditor that this token does not take (SAU-0030, SAU-0070): several payees
     * on a token with the sealed opening, a number of payees no proof is made for, a token of the other proof system.
     */
    public static class OpUnsupported extends SdkException {
      public OpUnsupported(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * What the operation costs is above the cost the person confirmed, on a chain whose fees follow the signed call
     * (`L1Fee::Linea`): nothing was sent. The new quote, to confirm in its turn; an operation's is also
     * [`crate::op::Op::raised_quote`]'s.
     */
    public static class QuoteRaised extends SdkException {
      public QuoteRaised(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A taxed payment that is not built, by the names of its rule (PTX-0012).
     */
    public static class Tax extends SdkException {
      public Tax(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A `scaas-ua` wallet error, by its own code.
     */
    public static class Ua extends SdkException {
      public Ua(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A `scaas-rpc` error, by its own code (its text redacted by `scaas-rpc`, CLI-RPC-0011).
     */
    public static class Rpc extends SdkException {
      public Rpc(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * A refusal of the QR format, by its own name (CLI-SDK-0043). A name the SDK has already is its own variant.
     */
    public static class Qr extends SdkException {
      public Qr(java.lang.String message) {
        super(message);
      }
    }
    
    /**
     * `PAY_ENVELOPE_NO_KEY`: the UA (`0x` hex) an envelope of the payment is for has published no payment key.
     */
    public static class PayEnvelopeNoKey extends SdkException {
      public PayEnvelopeNoKey(java.lang.String message) {
        super(message);
      }
    }
    
}

